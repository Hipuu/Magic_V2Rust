//! Xtables-relevant parts of `native/tests/test_traffic.c`: hotspot counter
//! chain layout, idempotent polls, multicast purge, counter reset, legacy
//! cleanup, duplicate collapse, removal, and MAC block/quota device control.

use mv2r_helper::xtables::errno::{EINVAL, ENOENT};
use mv2r_helper::xtables::traffic::{
    collect_clients, ctl_apply_family, ctl_cmd, ctl_hook, ctl_remove_tx, family_pass,
    install_traffic_rules, known_macs, mac_norm, remove_traffic_rules, reset_traffic_counters,
    CtlAction, CtlState, Neighbour, TrafficClient, CTL_CHAIN, OLD_RX_CHAIN, OLD_TM_CHAIN, RX_CHAIN,
    TM_CHAIN, TUN_NAME,
};
use mv2r_helper::xtables::wire;
use mv2r_helper::xtables::{FakeKernel, Family, IptImage, IptSpec, IptTx, Kernel, MacStat, Target};

fn initial_table(family: Family) -> IptImage {
    let mut entries: Vec<u8> = Vec::new();
    let mut hook = [0u32; 5];
    let mut under = [0u32; 5];
    let mut num = 0u32;
    for h in [0usize, 1, 2, 4] {
        hook[h] = entries.len() as u32;
        under[h] = entries.len() as u32;
        entries.extend_from_slice(&wire::make_std_entry(family, -2));
        num += 1;
    }
    entries.extend_from_slice(&wire::make_error_entry(family, "ERROR"));
    num += 1;
    IptImage {
        valid_hooks: 0x17,
        hook_entry: hook,
        underflow: under,
        num_entries: num,
        size: entries.len() as u32,
        entries,
        ctr_map: None,
    }
}

fn ifname(idx: u32) -> Option<String> {
    match idx {
        7 => Some("ap0".to_string()),
        9 => Some("wlan0".to_string()),
        4 => Some(TUN_NAME.to_string()),
        _ => None,
    }
}

fn neigh_v4() -> Vec<Neighbour> {
    vec![
        Neighbour {
            addr: "192.168.43.10".to_string(),
            mac: Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]),
            state: 0x02,
            ifindex: 7,
        },
        // FAILED: skipped
        Neighbour {
            addr: "192.168.43.99".to_string(),
            mac: Some([0; 6]),
            state: 0x20,
            ifindex: 7,
        },
        // no mac: skipped
        Neighbour {
            addr: "192.168.43.1".to_string(),
            mac: None,
            state: 0x01,
            ifindex: 7,
        },
        // upstream gateway on wlan0: skipped by collect_clients, and its MAC
        // has the multicast bit set so known_macs skips it too
        Neighbour {
            addr: "10.0.0.1".to_string(),
            mac: Some([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]),
            state: 0x02,
            ifindex: 9,
        },
        // mDNS group: skipped
        Neighbour {
            addr: "224.0.0.251".to_string(),
            mac: Some([0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb]),
            state: 0x40,
            ifindex: 7,
        },
        // IGMP: skipped
        Neighbour {
            addr: "224.0.0.22".to_string(),
            mac: Some([0x01, 0x00, 0x5e, 0x00, 0x00, 0x16]),
            state: 0x40,
            ifindex: 7,
        },
    ]
}

fn neigh_v6() -> Vec<Neighbour> {
    vec![
        // mDNS group: skipped
        Neighbour {
            addr: "ff02::fb".to_string(),
            mac: Some([0x33, 0x33, 0x00, 0x00, 0x00, 0xfb]),
            state: 0x40,
            ifindex: 7,
        },
        // solicited-node: skipped
        Neighbour {
            addr: "ff02::1:ff00:5".to_string(),
            mac: Some([0x33, 0x33, 0xff, 0x00, 0x00, 0x05]),
            state: 0x40,
            ifindex: 7,
        },
        // link-local: skipped
        Neighbour {
            addr: "fe80::1".to_string(),
            mac: Some([0; 6]),
            state: 0x02,
            ifindex: 7,
        },
        Neighbour {
            addr: "fd00::5".to_string(),
            mac: Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x03]),
            state: 0x04,
            ifindex: 7,
        },
    ]
}

fn setup_kernel() -> FakeKernel {
    let kernel = FakeKernel::new();
    kernel.set_image(Family::V4, "mangle", initial_table(Family::V4));
    kernel.set_image(Family::V6, "mangle", initial_table(Family::V6));
    kernel
}

fn poll_family(
    kernel: &FakeKernel,
    family: Family,
    clients: &[TrafficClient],
    ifaces: &mut Vec<String>,
) -> mv2r_helper::xtables::traffic::FamilyPass {
    let mut tx = IptTx::begin(kernel, family, "mangle").expect("begin mangle");
    let pass = family_pass(&mut tx, clients, ifaces);
    assert_eq!(tx.commit(kernel), 0);
    pass
}

fn macs(kernel: &dyn Kernel, family: Family) -> Result<Vec<MacStat>, i32> {
    let tx = IptTx::begin(kernel, family, "mangle")?;
    let out = tx.chain_macs(CTL_CHAIN, 8);
    tx.abort();
    out
}

fn apply_ctl(
    kernel: &FakeKernel,
    state: &CtlState,
    known: &[String],
    refresh: Option<&str>,
    refresh_default: bool,
) -> (Vec<MacStat>, Vec<MacStat>) {
    let (v4, rc4) = ctl_apply_family(kernel, Family::V4, state, known, refresh, refresh_default);
    assert_eq!(rc4, 0);
    let (v6, rc6) = ctl_apply_family(kernel, Family::V6, state, known, refresh, refresh_default);
    assert_eq!(rc6, 0);
    (v4, v6)
}

fn run_ctl_cmd(kernel: &FakeKernel, state: &mut CtlState, known: &[String], cmd: &str) -> i32 {
    match ctl_cmd(state, cmd) {
        Ok(CtlAction::Apply {
            refresh,
            refresh_default,
        }) => {
            apply_ctl(kernel, state, known, refresh.as_deref(), refresh_default);
            0
        }
        Ok(CtlAction::ResetMac { mac }) => {
            // reset_mac_counters: zero counters for the device's addresses...
            for (family, neighbours) in [(Family::V4, neigh_v4()), (Family::V6, neigh_v6())] {
                let mut tx = IptTx::begin(kernel, family, "mangle").expect("begin");
                for entry in &neighbours {
                    if entry.mac.map(|m| mac_from_bytes(&m)) == Some(mac.clone()) {
                        let _ = tx.zero_src(TM_CHAIN, &entry.addr);
                        let _ = tx.zero_dst(RX_CHAIN, &entry.addr);
                    }
                }
                assert_eq!(tx.commit(kernel), 0);
            }
            // ... and rebuild the device's control rules with a fresh quota.
            apply_ctl(kernel, state, known, Some(&mac), false);
            0
        }
        Err(rc) => rc,
    }
}

fn mac_from_bytes(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn find_mac<'a>(list: &'a [MacStat], mac: &str) -> Option<&'a MacStat> {
    list.iter().find(|m| m.mac == mac)
}

#[test]
fn traffic_chain_layout_placement_and_idempotent_poll() {
    let kernel = setup_kernel();
    let clients_v4 = collect_clients(Family::V4, &neigh_v4(), "wlan0", ifname);
    let clients_v6 = collect_clients(Family::V6, &neigh_v6(), "wlan0", ifname);
    // only the hotspot client: no catch-all, no tun address, nothing of the
    // upstream gateway / FAILED / no-mac / multicast entries
    assert_eq!(
        clients_v4,
        vec![TrafficClient {
            ip: "192.168.43.10".to_string(),
            iface: "ap0".to_string()
        }]
    );
    assert_eq!(
        clients_v6,
        vec![TrafficClient {
            ip: "fd00::5".to_string(),
            iface: "ap0".to_string()
        }]
    );
    let mut all_neigh = neigh_v4();
    all_neigh.extend(neigh_v6());
    assert_eq!(
        known_macs(&all_neigh),
        vec![
            "aa:bb:cc:dd:ee:01".to_string(),
            "aa:bb:cc:dd:ee:03".to_string()
        ]
    );

    let mut ifaces: Vec<String> = Vec::new();
    let pass4 = poll_family(&kernel, Family::V4, &clients_v4, &mut ifaces);
    let pass6 = poll_family(&kernel, Family::V6, &clients_v6, &mut ifaces);
    assert_eq!(ifaces, vec!["ap0".to_string()]); // the door's own interface, once
    assert_eq!(kernel.stores_for(Family::V4), 1);
    assert_eq!(kernel.stores_for(Family::V6), 1);

    assert_eq!(pass4.upload.len(), 1);
    assert_eq!(pass4.upload[0].src, "192.168.43.10");
    assert!(!pass4.upload[0].any);
    assert_eq!((pass4.upload[0].pkts, pass4.upload[0].bytes), (0, 0));
    assert_eq!(pass4.download.len(), 1);
    assert_eq!(pass4.download[0].dst, "192.168.43.10");
    assert!(!pass4.download[0].any_dst);
    assert_eq!(pass6.upload.len(), 1);
    assert_eq!(pass6.upload[0].src, "fd00::5");
    assert_eq!(pass6.download.len(), 1);
    assert_eq!(pass6.download[0].dst, "fd00::5");

    // where the rules sit: upload in PREROUTING with -i ap0, download in
    // POSTROUTING with -o ap0; nothing in FORWARD/INPUT
    {
        let tx = IptTx::begin(&kernel, Family::V4, "mangle").expect("begin");
        let jump_up = IptSpec {
            target: Target::Jump,
            jump_chain: Some(TM_CHAIN.to_string()),
            ..IptSpec::default()
        };
        let jump_dn = IptSpec {
            target: Target::Jump,
            jump_chain: Some(RX_CHAIN.to_string()),
            ..IptSpec::default()
        };
        assert_eq!(tx.check("PREROUTING", &jump_up), 0);
        assert_eq!(tx.check("POSTROUTING", &jump_dn), 0);
        let up = IptSpec {
            in_if: Some("ap0".to_string()),
            src: Some("192.168.43.10".to_string()),
            target: Target::Count,
            ..IptSpec::default()
        };
        assert_eq!(tx.check(TM_CHAIN, &up), 0);
        let up_without_if = IptSpec {
            src: Some("192.168.43.10".to_string()),
            target: Target::Count,
            ..IptSpec::default()
        };
        assert_ne!(tx.check(TM_CHAIN, &up_without_if), 0); // the interface is part of the rule
        let dn = IptSpec {
            out_if: Some("ap0".to_string()),
            dst: Some("192.168.43.10".to_string()),
            target: Target::Count,
            ..IptSpec::default()
        };
        assert_eq!(tx.check(RX_CHAIN, &dn), 0);
        assert_eq!(tx.chain_stats(TM_CHAIN, 0).unwrap().total, 1);
        assert_eq!(tx.chain_stats(RX_CHAIN, 0).unwrap().total, 1);
        assert_eq!(tx.chain_stats("FORWARD", 0).unwrap().total, 0);
        assert_eq!(tx.chain_stats("INPUT", 0).unwrap().total, 0);
        tx.abort();
    }
    {
        let tx = IptTx::begin(&kernel, Family::V6, "mangle").expect("begin");
        let up = IptSpec {
            in_if: Some("ap0".to_string()),
            src: Some("fd00::5".to_string()),
            target: Target::Count,
            ..IptSpec::default()
        };
        assert_eq!(tx.check(TM_CHAIN, &up), 0);
        let dn = IptSpec {
            out_if: Some("ap0".to_string()),
            dst: Some("fd00::5".to_string()),
            target: Target::Count,
            ..IptSpec::default()
        };
        assert_eq!(tx.check(RX_CHAIN, &dn), 0);
        let jump_up = IptSpec {
            target: Target::Jump,
            jump_chain: Some(TM_CHAIN.to_string()),
            ..IptSpec::default()
        };
        let jump_dn = IptSpec {
            target: Target::Jump,
            jump_chain: Some(RX_CHAIN.to_string()),
            ..IptSpec::default()
        };
        assert_eq!(tx.check("PREROUTING", &jump_up), 0);
        assert_eq!(tx.check("POSTROUTING", &jump_dn), 0);
        tx.abort();
    }

    // a second poll finds everything in place: no store at all
    let pass4_again = poll_family(&kernel, Family::V4, &clients_v4, &mut ifaces);
    let pass6_again = poll_family(&kernel, Family::V6, &clients_v6, &mut ifaces);
    assert_eq!(kernel.stores_for(Family::V4), 1);
    assert_eq!(kernel.stores_for(Family::V6), 1);
    assert_eq!(pass4_again.upload.len(), 1);
    assert_eq!(pass6_again.upload.len(), 1);
}

#[test]
fn traffic_purges_multicast_and_keeps_client() {
    let kernel = setup_kernel();
    let clients_v4 = collect_clients(Family::V4, &neigh_v4(), "wlan0", ifname);
    let clients_v6 = collect_clients(Family::V6, &neigh_v6(), "wlan0", ifname);
    let mut ifaces: Vec<String> = Vec::new();
    poll_family(&kernel, Family::V4, &clients_v4, &mut ifaces);
    poll_family(&kernel, Family::V6, &clients_v6, &mut ifaces);

    // rules for multicast groups left by an older build
    {
        let mut tx = IptTx::begin(&kernel, Family::V4, "mangle").expect("begin");
        assert_eq!(
            tx.append(
                TM_CHAIN,
                &IptSpec {
                    in_if: Some("ap0".to_string()),
                    src: Some("224.0.0.251".to_string()),
                    target: Target::Count,
                    ..IptSpec::default()
                }
            ),
            0
        );
        assert_eq!(
            tx.append(
                RX_CHAIN,
                &IptSpec {
                    out_if: Some("ap0".to_string()),
                    dst: Some("224.0.0.251".to_string()),
                    target: Target::Count,
                    ..IptSpec::default()
                }
            ),
            0
        );
        assert_eq!(tx.commit(&kernel), 0);
        let mut tx = IptTx::begin(&kernel, Family::V6, "mangle").expect("begin");
        assert_eq!(
            tx.append(
                TM_CHAIN,
                &IptSpec {
                    in_if: Some("ap0".to_string()),
                    src: Some("ff02::fb".to_string()),
                    target: Target::Count,
                    ..IptSpec::default()
                }
            ),
            0
        );
        assert_eq!(tx.commit(&kernel), 0);
    }
    let s4 = kernel.stores_for(Family::V4);
    let s6 = kernel.stores_for(Family::V6);
    let pass4 = poll_family(&kernel, Family::V4, &clients_v4, &mut ifaces);
    let pass6 = poll_family(&kernel, Family::V6, &clients_v6, &mut ifaces);
    assert_eq!(kernel.stores_for(Family::V4), s4 + 1);
    assert_eq!(kernel.stores_for(Family::V6), s6 + 1);

    // the real client keeps its rule and counter; the multicast rule is gone
    {
        let tx = IptTx::begin(&kernel, Family::V4, "mangle").expect("begin");
        assert_eq!(tx.chain_stats(TM_CHAIN, 0).unwrap().total, 1);
        assert_eq!(tx.chain_stats(RX_CHAIN, 0).unwrap().total, 1);
        tx.abort();
        let tx = IptTx::begin(&kernel, Family::V6, "mangle").expect("begin");
        assert_eq!(tx.chain_stats(TM_CHAIN, 0).unwrap().total, 1);
        tx.abort();
    }
    assert_eq!(pass4.upload.len(), 1);
    assert_eq!(pass4.download.len(), 1);
    assert_eq!(pass6.upload.len(), 1);
    for stat in pass4
        .upload
        .iter()
        .chain(pass4.download.iter())
        .chain(pass6.upload.iter())
    {
        assert!(!stat.src.contains("224.0.0.") && !stat.src.contains("ff02::"));
        assert!(!stat.dst.contains("224.0.0.") && !stat.dst.contains("ff02::"));
    }
}

#[test]
fn traffic_reset_zeroes_counters() {
    let kernel = setup_kernel();
    let clients_v4 = collect_clients(Family::V4, &neigh_v4(), "wlan0", ifname);
    let clients_v6 = collect_clients(Family::V6, &neigh_v6(), "wlan0", ifname);
    let mut ifaces = Vec::new();
    poll_family(&kernel, Family::V4, &clients_v4, &mut ifaces);
    poll_family(&kernel, Family::V6, &clients_v6, &mut ifaces);
    let s4 = kernel.stores_for(Family::V4);
    let s6 = kernel.stores_for(Family::V6);

    for family in [Family::V4, Family::V6] {
        let mut tx = IptTx::begin(&kernel, family, "mangle").expect("begin");
        reset_traffic_counters(&mut tx);
        assert_eq!(tx.commit(&kernel), 0);
    }
    assert_eq!(kernel.stores_for(Family::V4), s4 + 1);
    assert_eq!(kernel.stores_for(Family::V6), s6 + 1);
    let map = kernel.last_ctr_map().expect("ctr_map");
    // Builtin rules/policies keep mappings; user-chain rules (zeroed) and
    // regenerated chain headers/RETURN/terminator are -1.
    assert_eq!(map, vec![0, 1, 2, 3, 4, 5, -1, -1, -1, -1, -1, -1, -1]);

    // Zeroing missing chains returns -ENOENT and makes no store.
    let fresh = setup_kernel();
    for family in [Family::V4, Family::V6] {
        let mut tx = IptTx::begin(&fresh, family, "mangle").expect("begin");
        assert_eq!(tx.zero_chain(TM_CHAIN), -ENOENT);
        assert_eq!(tx.zero_chain(RX_CHAIN), -ENOENT);
        assert_eq!(tx.commit(&fresh), 0);
    }
    assert_eq!(fresh.stores(), 0);
}

#[test]
fn legacy_cleanup_and_duplicate_collapse() {
    let kernel = setup_kernel();
    let clients_v4 = collect_clients(Family::V4, &neigh_v4(), "wlan0", ifname);
    let mut ifaces = Vec::new();
    poll_family(&kernel, Family::V4, &clients_v4, &mut ifaces);

    // what an older build left behind (xraytun0 hooks / chains, copies)
    {
        let mut tx = IptTx::begin(&kernel, Family::V4, "mangle").expect("begin");
        assert_eq!(tx.new_chain(OLD_TM_CHAIN), 0);
        assert_eq!(tx.new_chain(OLD_RX_CHAIN), 0);
        assert_eq!(tx.append(OLD_TM_CHAIN, &IptSpec::new(Target::Count)), 0);
        for _ in 0..3 {
            assert_eq!(
                tx.append(
                    OLD_TM_CHAIN,
                    &IptSpec {
                        src: Some("192.168.43.10".to_string()),
                        target: Target::Count,
                        ..IptSpec::default()
                    }
                ),
                0
            );
        }
        assert_eq!(
            tx.insert(
                "POSTROUTING",
                1,
                &IptSpec {
                    out_if: Some(TUN_NAME.to_string()),
                    target: Target::Jump,
                    jump_chain: Some(OLD_TM_CHAIN.to_string()),
                    ..IptSpec::default()
                }
            ),
            0
        );
        for chain in ["FORWARD", "INPUT"] {
            assert_eq!(
                tx.insert(
                    chain,
                    1,
                    &IptSpec {
                        in_if: Some(TUN_NAME.to_string()),
                        target: Target::Jump,
                        jump_chain: Some(OLD_RX_CHAIN.to_string()),
                        ..IptSpec::default()
                    }
                ),
                0
            );
        }
        assert_eq!(tx.commit(&kernel), 0);
    }
    poll_family(&kernel, Family::V4, &clients_v4, &mut ifaces);
    {
        let tx = IptTx::begin(&kernel, Family::V4, "mangle").expect("begin");
        assert_eq!(tx.chain_stats(OLD_TM_CHAIN, 0).unwrap_err(), -ENOENT);
        assert_eq!(tx.chain_stats(OLD_RX_CHAIN, 0).unwrap_err(), -ENOENT);
        assert_eq!(tx.chain_stats("FORWARD", 0).unwrap().total, 0);
        assert_eq!(tx.chain_stats("INPUT", 0).unwrap().total, 0);
        assert_eq!(tx.chain_stats("POSTROUTING", 0).unwrap().total, 1); // only our download hook
        tx.abort();
    }

    // duplicates in the new chains (racing writer) are collapsed by the next poll
    {
        let mut tx = IptTx::begin(&kernel, Family::V4, "mangle").expect("begin");
        for _ in 0..5 {
            assert_eq!(
                tx.append(
                    TM_CHAIN,
                    &IptSpec {
                        in_if: Some("ap0".to_string()),
                        src: Some("192.168.43.10".to_string()),
                        target: Target::Count,
                        ..IptSpec::default()
                    }
                ),
                0
            );
            assert_eq!(
                tx.append(
                    RX_CHAIN,
                    &IptSpec {
                        out_if: Some("ap0".to_string()),
                        dst: Some("192.168.43.10".to_string()),
                        target: Target::Count,
                        ..IptSpec::default()
                    }
                ),
                0
            );
            assert_eq!(
                tx.insert(
                    "PREROUTING",
                    1,
                    &IptSpec {
                        target: Target::Jump,
                        jump_chain: Some(TM_CHAIN.to_string()),
                        ..IptSpec::default()
                    }
                ),
                0
            );
        }
        assert_eq!(tx.commit(&kernel), 0);
        let tx = IptTx::begin(&kernel, Family::V4, "mangle").expect("begin");
        assert_eq!(tx.chain_stats(TM_CHAIN, 0).unwrap().total, 1 + 5);
        assert_eq!(tx.chain_stats(RX_CHAIN, 0).unwrap().total, 1 + 5);
        assert_eq!(tx.chain_stats("PREROUTING", 0).unwrap().total, 1 + 5);
        tx.abort();
    }
    poll_family(&kernel, Family::V4, &clients_v4, &mut ifaces);
    {
        let tx = IptTx::begin(&kernel, Family::V4, "mangle").expect("begin");
        assert_eq!(tx.chain_stats(TM_CHAIN, 0).unwrap().total, 1);
        assert_eq!(tx.chain_stats(RX_CHAIN, 0).unwrap().total, 1);
        assert_eq!(tx.chain_stats("PREROUTING", 0).unwrap().total, 1);
        tx.abort();
    }
    // and then it is quiet again
    let stores = kernel.stores_for(Family::V4);
    poll_family(&kernel, Family::V4, &clients_v4, &mut ifaces);
    assert_eq!(kernel.stores_for(Family::V4), stores);
}

#[test]
fn remove_traffic_rules_is_idempotent() {
    let kernel = setup_kernel();
    let clients_v4 = collect_clients(Family::V4, &neigh_v4(), "wlan0", ifname);
    let mut ifaces = Vec::new();
    poll_family(&kernel, Family::V4, &clients_v4, &mut ifaces);

    {
        let mut tx = IptTx::begin(&kernel, Family::V4, "mangle").expect("begin");
        remove_traffic_rules(&mut tx);
        assert_eq!(tx.commit(&kernel), 0);
    }
    {
        let tx = IptTx::begin(&kernel, Family::V4, "mangle").expect("begin");
        assert_eq!(tx.chain_stats(TM_CHAIN, 0).unwrap_err(), -ENOENT);
        assert_eq!(tx.chain_stats(RX_CHAIN, 0).unwrap_err(), -ENOENT);
        assert_eq!(tx.chain_stats("PREROUTING", 0).unwrap().total, 0);
        assert_eq!(tx.chain_stats("POSTROUTING", 0).unwrap().total, 0);
        assert_eq!(tx.chain_stats("FORWARD", 0).unwrap().total, 0);
        assert_eq!(tx.chain_stats("INPUT", 0).unwrap().total, 0);
        tx.abort();
    }
    let stores = kernel.stores_for(Family::V4);
    {
        let mut tx = IptTx::begin(&kernel, Family::V4, "mangle").expect("begin");
        remove_traffic_rules(&mut tx);
        assert_eq!(tx.commit(&kernel), 0);
    }
    assert_eq!(kernel.stores_for(Family::V4), stores);

    // a poll re-creates it (switch is on)
    poll_family(&kernel, Family::V4, &clients_v4, &mut ifaces);
    let tx = IptTx::begin(&kernel, Family::V4, "mangle").expect("begin");
    assert_eq!(tx.chain_stats(TM_CHAIN, 0).unwrap().total, 1);
    tx.abort();
}

#[test]
fn zero_src_and_zero_dst_rules() {
    let kernel = setup_kernel();
    let clients_v4 = collect_clients(Family::V4, &neigh_v4(), "wlan0", ifname);
    let mut ifaces = Vec::new();
    poll_family(&kernel, Family::V4, &clients_v4, &mut ifaces);
    let stores = kernel.stores_for(Family::V4);

    {
        let mut tx = IptTx::begin(&kernel, Family::V4, "mangle").expect("begin");
        assert_eq!(tx.zero_src(TM_CHAIN, "192.168.43.10"), 0);
        assert_eq!(tx.zero_dst(RX_CHAIN, "192.168.43.10"), 0);
        assert_eq!(tx.zero_src(TM_CHAIN, "192.168.43.99"), -ENOENT);
        assert_eq!(tx.zero_src(TM_CHAIN, "not-an-ip"), -EINVAL);
        assert_eq!(tx.zero_dst(RX_CHAIN, "fd00::5"), -EINVAL);
        assert_eq!(tx.commit(&kernel), 0);
    }
    assert_eq!(kernel.stores_for(Family::V4), stores + 1);
    let map = kernel.last_ctr_map().expect("ctr_map");
    assert_eq!(map, vec![0, 1, 2, 3, 4, 5, -1, -1, -1, -1, -1, -1, -1]);
    let tx = IptTx::begin(&kernel, Family::V4, "mangle").expect("begin");
    assert_eq!(tx.chain_stats(TM_CHAIN, 0).unwrap().total, 1);
    assert_eq!(tx.chain_stats(RX_CHAIN, 0).unwrap().total, 1);
    tx.abort();
}

#[test]
fn device_control_block_limit_and_quotas() {
    let kernel = setup_kernel();
    let mut all_neigh = neigh_v4();
    all_neigh.extend(neigh_v6());
    let known = known_macs(&all_neigh);
    assert_eq!(
        known,
        vec![
            "aa:bb:cc:dd:ee:01".to_string(),
            "aa:bb:cc:dd:ee:03".to_string()
        ]
    );
    let mut state = CtlState::default();

    // Pre-seed duplicate control hooks in FORWARD to exercise dedup_rule.
    {
        let mut tx = IptTx::begin(&kernel, Family::V4, "mangle").expect("begin");
        assert_eq!(tx.new_chain(CTL_CHAIN), 0);
        assert_eq!(tx.insert("FORWARD", 1, &ctl_hook()), 0);
        assert_eq!(tx.insert("FORWARD", 1, &ctl_hook()), 0);
        assert_eq!(tx.commit(&kernel), 0);
    }

    // block AA:BB:...: upper case is normalised, idempotent, both families.
    assert_eq!(
        run_ctl_cmd(&kernel, &mut state, &known, "block AA:BB:CC:DD:EE:01"),
        0
    );
    {
        let tx = IptTx::begin(&kernel, Family::V4, "mangle").expect("begin");
        assert_eq!(tx.check("FORWARD", &ctl_hook()), 0);
        assert_eq!(tx.chain_stats("FORWARD", 0).unwrap().total, 1);
        tx.abort();
    }
    let v4 = macs(&kernel, Family::V4).unwrap();
    assert_eq!(v4.len(), 1);
    assert_eq!(v4[0].mac, "aa:bb:cc:dd:ee:01");
    assert!(v4[0].drop && !v4[0].quota);
    let v6 = macs(&kernel, Family::V6).unwrap();
    assert_eq!(v6.len(), 1);
    assert!(v6[0].drop);

    assert_eq!(
        run_ctl_cmd(&kernel, &mut state, &known, "block aa:bb:cc:dd:ee:01"),
        0
    );
    assert_eq!(macs(&kernel, Family::V4).unwrap().len(), 1);

    // limit aa:..:02 1048576
    assert_eq!(
        run_ctl_cmd(
            &kernel,
            &mut state,
            &known,
            "limit aa:bb:cc:dd:ee:02 1048576"
        ),
        0
    );
    let v4 = macs(&kernel, Family::V4).unwrap();
    assert_eq!(v4.len(), 2);
    let stat = find_mac(&v4, "aa:bb:cc:dd:ee:02").expect("limited mac");
    assert!(stat.quota && stat.drop && stat.quota_left == 1_048_576);

    // blocking a limited device turns it into a plain DROP, unblocking brings the quota back
    assert_eq!(
        run_ctl_cmd(&kernel, &mut state, &known, "block aa:bb:cc:dd:ee:02"),
        0
    );
    let v4 = macs(&kernel, Family::V4).unwrap();
    assert_eq!(v4.len(), 2);
    assert!(v4.iter().all(|m| !m.quota && m.drop));
    assert_eq!(
        run_ctl_cmd(&kernel, &mut state, &known, "unblock aa:bb:cc:dd:ee:02"),
        0
    );
    let v4 = macs(&kernel, Family::V4).unwrap();
    assert_eq!(v4.len(), 2);
    let stat = find_mac(&v4, "aa:bb:cc:dd:ee:02").expect("limited mac");
    assert!(stat.quota && stat.drop && stat.quota_left == 1_048_576);
    assert_eq!(
        run_ctl_cmd(&kernel, &mut state, &known, "unblock aa:bb:cc:dd:ee:01"),
        0
    );
    let v4 = macs(&kernel, Family::V4).unwrap();
    assert_eq!(v4.len(), 1);
    assert_eq!(v4[0].mac, "aa:bb:cc:dd:ee:02");

    // the poll reports state + quota
    let (report4, report6) = apply_ctl(&kernel, &state, &known, None, false);
    let render = state.save();
    assert!(render.contains("L aa:bb:cc:dd:ee:02 1048576\n"));
    assert!(!render.contains("B "));
    assert_eq!(
        report4
            .iter()
            .filter(|m| m.quota)
            .map(|m| (m.mac.as_str(), m.quota_left))
            .collect::<Vec<_>>(),
        vec![("aa:bb:cc:dd:ee:02", 1_048_576)]
    );
    assert_eq!(report6.iter().filter(|m| m.quota).count(), 1);

    // limit for everybody: known devices get their own quota; a poll keeps it
    assert_eq!(
        run_ctl_cmd(&kernel, &mut state, &known, "limit_all 2048"),
        0
    );
    let v4 = macs(&kernel, Family::V4).unwrap();
    assert_eq!(v4.len(), 3);
    assert_eq!(
        find_mac(&v4, "aa:bb:cc:dd:ee:02").unwrap().quota_left,
        1_048_576
    );
    assert_eq!(find_mac(&v4, "aa:bb:cc:dd:ee:01").unwrap().quota_left, 2048);
    assert_eq!(find_mac(&v4, "aa:bb:cc:dd:ee:03").unwrap().quota_left, 2048);
    apply_ctl(&kernel, &state, &known, None, false);
    assert_eq!(macs(&kernel, Family::V4).unwrap().len(), 3);
    assert!(state.save().contains("L * 2048\n"));

    // reset one device: its counters and its quota start over; the explicit
    // limit is not the default
    assert_eq!(
        run_ctl_cmd(&kernel, &mut state, &known, "reset_mac aa:bb:cc:dd:ee:02"),
        0
    );
    let v4 = macs(&kernel, Family::V4).unwrap();
    assert_eq!(
        find_mac(&v4, "aa:bb:cc:dd:ee:02").unwrap().quota_left,
        1_048_576
    );
    assert_eq!(find_mac(&v4, "aa:bb:cc:dd:ee:01").unwrap().quota_left, 2048);
    assert_eq!(
        run_ctl_cmd(&kernel, &mut state, &known, "reset_mac aa:bb:cc:dd:ee:01"),
        0
    );
    let v4 = macs(&kernel, Family::V4).unwrap();
    assert_eq!(find_mac(&v4, "aa:bb:cc:dd:ee:01").unwrap().quota_left, 2048);

    // removing limits
    assert_eq!(run_ctl_cmd(&kernel, &mut state, &known, "limit_all 0"), 0);
    let v4 = macs(&kernel, Family::V4).unwrap();
    assert_eq!(v4.len(), 1);
    assert_eq!(v4[0].mac, "aa:bb:cc:dd:ee:02");
    assert_eq!(
        run_ctl_cmd(&kernel, &mut state, &known, "limit aa:bb:cc:dd:ee:02 0"),
        0
    );
    assert_eq!(macs(&kernel, Family::V4).unwrap().len(), 0);

    // bad input is refused and changes nothing
    assert_eq!(
        run_ctl_cmd(&kernel, &mut state, &known, "block aa:bb:cc"),
        -EINVAL
    );
    assert_eq!(
        run_ctl_cmd(&kernel, &mut state, &known, "block 01:00:5e:00:00:01"),
        -EINVAL
    );
    assert_eq!(
        run_ctl_cmd(&kernel, &mut state, &known, "limit aa:bb:cc:dd:ee:02 12x"),
        -EINVAL
    );
    assert_eq!(
        run_ctl_cmd(&kernel, &mut state, &known, "frobnicate aa:bb:cc:dd:ee:02"),
        -EINVAL
    );
    assert_eq!(
        run_ctl_cmd(&kernel, &mut state, &known, "limit_all 1234567890123456789"),
        -EINVAL
    );
    assert_eq!(macs(&kernel, Family::V4).unwrap().len(), 0);
    assert_eq!(state.save(), "");
    assert_eq!(mac_norm("aa:bb:cc"), None);
    assert_eq!(mac_norm("01:00:5e:00:00:01"), None);
    assert_eq!(
        mac_norm("AA:BB:CC:DD:EE:02").as_deref(),
        Some("aa:bb:cc:dd:ee:02")
    );

    // settings survive the chain being removed (service restart)
    assert_eq!(
        run_ctl_cmd(&kernel, &mut state, &known, "block aa:bb:cc:dd:ee:09"),
        0
    );
    let v4 = macs(&kernel, Family::V4).unwrap();
    assert_eq!(v4.len(), 1);
    assert!(v4[0].drop);
    for family in [Family::V4, Family::V6] {
        let mut tx = IptTx::begin(&kernel, family, "mangle").expect("begin");
        ctl_remove_tx(&mut tx);
        assert_eq!(tx.commit(&kernel), 0);
    }
    assert_eq!(macs(&kernel, Family::V4).unwrap_err(), -ENOENT);

    let saved = state.save();
    let mut restarted = CtlState::load(&saved);
    assert_eq!(restarted, state);
    apply_ctl(&kernel, &restarted, &known, None, false);
    let v4 = macs(&kernel, Family::V4).unwrap();
    assert_eq!(v4.len(), 1);
    assert!(v4[0].drop && v4[0].mac == "aa:bb:cc:dd:ee:09");
    assert_eq!(
        run_ctl_cmd(&kernel, &mut restarted, &known, "unblock aa:bb:cc:dd:ee:09"),
        0
    );
    assert_eq!(macs(&kernel, Family::V4).unwrap().len(), 0);
}

#[test]
fn traffic_rules_install_helper_returns_counts() {
    // Direct use of install_traffic_rules matches family_pass's bookkeeping.
    let kernel = setup_kernel();
    let clients = collect_clients(Family::V4, &neigh_v4(), "wlan0", ifname);
    let mut tx = IptTx::begin(&kernel, Family::V4, "mangle").expect("begin");
    let counts = install_traffic_rules(&mut tx, &clients);
    assert_eq!((counts.nrules, counts.nrx), (1, 1));
    assert_eq!(tx.commit(&kernel), 0);
    let mut tx = IptTx::begin(&kernel, Family::V4, "mangle").expect("begin");
    let counts = install_traffic_rules(&mut tx, &clients);
    assert_eq!((counts.nrules, counts.nrx), (1, 1));
    assert_eq!(tx.commit(&kernel), 0);
    assert_eq!(kernel.stores_for(Family::V4), 1);
}
