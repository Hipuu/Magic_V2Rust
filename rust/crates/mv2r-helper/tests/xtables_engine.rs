//! Port of `native/tests/test_ipt.c`: offline xtables engine tests against a
//! validating fake kernel (same rule setups, same assertions, IPv4 + IPv6).

use mv2r_helper::xtables::errno::{EEXIST, EINVAL, ENOENT, EPROTO};
use mv2r_helper::xtables::wire;
use mv2r_helper::xtables::{
    diagnose, probe_match, probe_target, proto, FakeKernel, Family, IptImage, IptSpec, IptTx,
    RejectWith, Target,
};

fn init_table(family: Family, valid: u32, netd_chain: bool) -> IptImage {
    let mut entries: Vec<u8> = Vec::new();
    let mut hook = [0u32; 5];
    let mut under = [0u32; 5];
    let mut num = 0u32;
    for (h, slot) in hook.iter_mut().enumerate() {
        if valid & (1u32 << h) != 0 {
            *slot = entries.len() as u32;
            under[h] = entries.len() as u32;
            entries.extend_from_slice(&wire::make_std_entry(family, -2));
            num += 1;
        }
    }
    if netd_chain {
        // a netd-style user chain with one RETURN-only body
        entries.extend_from_slice(&wire::make_error_entry(family, "netd_chain"));
        entries.extend_from_slice(&wire::make_std_entry(family, -5));
        num += 2;
    }
    entries.extend_from_slice(&wire::make_error_entry(family, "ERROR"));
    num += 1;
    IptImage {
        valid_hooks: valid,
        hook_entry: hook,
        underflow: under,
        num_entries: num,
        size: entries.len() as u32,
        entries,
        ctr_map: None,
    }
}

fn jump(chain: &str) -> IptSpec {
    IptSpec {
        target: Target::Jump,
        jump_chain: Some(chain.to_string()),
        ..IptSpec::default()
    }
}

fn icmp_rule(v6: bool) -> IptSpec {
    IptSpec {
        in_if: Some("xraytun0".to_string()),
        in_inv: true,
        proto: proto::ICMP + if v6 { 57 } else { 0 },
        target: Target::Mark,
        set_mark: 1,
        ..IptSpec::default()
    }
}

fn tcpmss_rule() -> IptSpec {
    IptSpec {
        out_if: Some("xraytun0".to_string()),
        proto: proto::TCP,
        tcp_flags_mask: 6,
        tcp_flags_cmp: 2,
        target: Target::Tcpmss,
        mss: 1350,
        ..IptSpec::default()
    }
}

fn reject_rule(v6: bool) -> IptSpec {
    IptSpec {
        target: Target::Reject,
        reject_with: if v6 {
            RejectWith::NoRoute
        } else {
            RejectWith::TcpReset
        },
        proto: proto::TCP,
        dport_lo: 808,
        ..IptSpec::default()
    }
}

fn dnat_rule() -> IptSpec {
    IptSpec {
        in_if: Some("xraytun0".to_string()),
        in_inv: true,
        dst: Some("192.168.0.0/16".to_string()),
        proto: proto::UDP,
        dport_lo: 53,
        target: Target::Dnat,
        dnat_to: Some("1.1.1.1".to_string()),
        ..IptSpec::default()
    }
}

fn scenario(family: Family, v6: bool) {
    let image = init_table(family, 0x1f, true);
    let osz = image.size as usize;
    let orig = image.entries.clone();
    let orig_num_entries = image.num_entries;
    let kernel = FakeKernel::new().with_validation(true);
    kernel.set_image(family, "mangle", image);

    {
        let mut t = IptTx::begin(&kernel, family, "mangle").expect("begin mangle");
        assert_eq!(t.new_chain("XRAY_EXCLUDE_APP"), 0);
        assert_eq!(t.new_chain("XRAY_MARK"), 0);
        assert_eq!(t.append("XRAY_MARK", &jump("XRAY_EXCLUDE_APP")), 0);
        assert_eq!(
            t.append(
                "XRAY_MARK",
                &IptSpec {
                    mark_match: true,
                    mark_val: 255,
                    target: Target::Return,
                    ..IptSpec::default()
                }
            ),
            0
        );
        assert_eq!(
            t.append(
                "XRAY_MARK",
                &IptSpec {
                    out_if: Some("tailscale0".to_string()),
                    target: Target::Return,
                    ..IptSpec::default()
                }
            ),
            0
        );
        assert_eq!(
            t.append(
                "XRAY_MARK",
                &IptSpec {
                    proto: proto::UDP,
                    dport_lo: 53,
                    dst: Some(if v6 {
                        "::1/128".to_string()
                    } else {
                        "127.0.0.0/8".to_string()
                    }),
                    dst_inv: true,
                    target: Target::Mark,
                    set_mark: 1,
                    ..IptSpec::default()
                }
            ),
            0
        );
        assert_eq!(
            t.append(
                "XRAY_MARK",
                &IptSpec {
                    proto: proto::TCP,
                    dport_lo: 53,
                    target: Target::Return,
                    ..IptSpec::default()
                }
            ),
            0
        );
        assert_eq!(
            t.append(
                "XRAY_MARK",
                &IptSpec {
                    dst: Some(if v6 {
                        "fc00::/7".to_string()
                    } else {
                        "10.0.0.0/8".to_string()
                    }),
                    target: Target::Return,
                    ..IptSpec::default()
                }
            ),
            0
        );
        assert_eq!(
            t.append(
                "XRAY_MARK",
                &IptSpec {
                    owner: true,
                    uid_lo: 1001,
                    uid_hi: 1001,
                    target: Target::Return,
                    ..IptSpec::default()
                }
            ),
            0
        );
        assert_eq!(
            t.append(
                "XRAY_MARK",
                &IptSpec {
                    out_if: Some("rmnet+".to_string()),
                    owner: true,
                    uid_lo: 0,
                    uid_hi: 2_147_483_647,
                    target: Target::Mark,
                    set_mark: 1,
                    ..IptSpec::default()
                }
            ),
            0
        );
        assert_eq!(
            t.append(
                "XRAY_EXCLUDE_APP",
                &IptSpec {
                    owner: true,
                    uid_lo: 10123,
                    uid_hi: 10123,
                    target: Target::Accept,
                    ..IptSpec::default()
                }
            ),
            0
        );
        assert_eq!(t.append("OUTPUT", &jump("XRAY_MARK")), 0);
        assert_eq!(t.insert("PREROUTING", 1, &icmp_rule(v6)), 0);
        assert_eq!(t.insert("FORWARD", 1, &tcpmss_rule()), 0);
        assert_eq!(t.append("FORWARD", &reject_rule(v6)), 0);
        if !v6 {
            assert_eq!(t.insert("PREROUTING", 1, &dnat_rule()), 0);
        }
        assert_eq!(t.new_chain("XRAY_MARK"), -EEXIST);
        assert!(t.delete_chain("XRAY_MARK") < 0); // in use
        assert_eq!(t.check("OUTPUT", &jump("XRAY_MARK")), 0);
        kernel.force_eagain_once(); // force a reload + replay
        assert_eq!(t.commit(&kernel), 0);
        assert!(kernel.stores() >= 1);
        let cur = kernel.image(family, "mangle").unwrap();
        assert!(cur.num_entries > orig_num_entries);
        let _ = (cur.size, osz);
    }

    // a second transaction must re-parse what the first wrote
    {
        let mut t = IptTx::begin(&kernel, family, "mangle").expect("begin second");
        assert_eq!(t.check("OUTPUT", &jump("XRAY_MARK")), 0);
        assert_eq!(
            t.check(
                "XRAY_EXCLUDE_APP",
                &IptSpec {
                    owner: true,
                    uid_lo: 10123,
                    uid_hi: 10123,
                    target: Target::Accept,
                    ..IptSpec::default()
                }
            ),
            0
        );
        assert_eq!(
            t.check(
                "XRAY_EXCLUDE_APP",
                &IptSpec {
                    owner: true,
                    uid_lo: 10124,
                    uid_hi: 10124,
                    target: Target::Accept,
                    ..IptSpec::default()
                }
            ),
            -ENOENT
        );
        // teardown, in the order clear_routing_rules uses
        assert_eq!(t.delete("OUTPUT", &jump("XRAY_MARK")), 0);
        assert_eq!(t.flush_chain("XRAY_MARK"), 0);
        assert_eq!(t.delete_chain("XRAY_MARK"), 0);
        assert_eq!(t.flush_chain("XRAY_EXCLUDE_APP"), 0);
        assert_eq!(t.delete_chain("XRAY_EXCLUDE_APP"), 0);
        assert_eq!(t.delete("PREROUTING", &icmp_rule(v6)), 0);
        assert_eq!(t.delete("FORWARD", &tcpmss_rule()), 0);
        assert_eq!(t.delete("FORWARD", &reject_rule(v6)), 0);
        if !v6 {
            assert_eq!(t.delete("PREROUTING", &dnat_rule()), 0);
        }
        assert_eq!(t.commit(&kernel), 0);
    }

    let cur = kernel.image(family, "mangle").expect("table present");
    assert_eq!(cur.size as usize, osz, "table size after teardown");
    assert_eq!(
        cur.entries, orig,
        "table did not return to its original bytes"
    );
    assert_eq!(cur.num_entries, orig_num_entries);
}

/// filter/OUTPUT -o xraytun0 -> XRAY_EXCLUDE_TUN -> per-uid DROP.
fn tun_block_scenario(family: Family, v6: bool) {
    let image = init_table(family, 0x1f, true);
    let osz = image.size as usize;
    let orig = image.entries.clone();
    let kernel = FakeKernel::new().with_validation(true);
    kernel.set_image(family, "filter", image);

    let hook = IptSpec {
        out_if: Some("xraytun0".to_string()),
        target: Target::Jump,
        jump_chain: Some("XRAY_EXCLUDE_TUN".to_string()),
        ..IptSpec::default()
    };
    let blk1 = IptSpec {
        owner: true,
        uid_lo: 10123,
        uid_hi: 10123,
        target: Target::Drop,
        ..IptSpec::default()
    };
    let blk2 = IptSpec {
        owner: true,
        uid_lo: 10124,
        uid_hi: 10124,
        target: Target::Drop,
        ..IptSpec::default()
    };

    {
        let mut t = IptTx::begin(&kernel, family, "filter").expect("begin filter");
        assert_eq!(t.new_chain("XRAY_EXCLUDE_TUN"), 0);
        assert_eq!(t.insert("OUTPUT", 1, &hook), 0);
        assert_eq!(t.append("XRAY_EXCLUDE_TUN", &blk1), 0);
        assert_eq!(t.append("XRAY_EXCLUDE_TUN", &blk2), 0);
        assert_eq!(t.commit(&kernel), 0);
    }
    {
        let mut t = IptTx::begin(&kernel, family, "filter").expect("begin filter 2");
        assert_eq!(t.check("OUTPUT", &hook), 0); // only -o xraytun0 traffic is diverted
        assert_eq!(t.check("OUTPUT", &jump("XRAY_EXCLUDE_TUN")), -ENOENT);
        assert_eq!(t.check("XRAY_EXCLUDE_TUN", &blk1), 0);
        assert_eq!(t.check("XRAY_EXCLUDE_TUN", &blk2), 0);
        assert_eq!(t.delete("XRAY_EXCLUDE_TUN", &blk1), 0); // app no longer excluded
        assert_eq!(t.check("XRAY_EXCLUDE_TUN", &blk1), -ENOENT);
        assert_eq!(t.check("XRAY_EXCLUDE_TUN", &blk2), 0);
        assert_eq!(t.commit(&kernel), 0);
    }
    {
        let mut t = IptTx::begin(&kernel, family, "filter").expect("begin filter 3");
        assert_eq!(t.delete("OUTPUT", &hook), 0);
        assert_eq!(t.flush_chain("XRAY_EXCLUDE_TUN"), 0);
        assert_eq!(t.delete_chain("XRAY_EXCLUDE_TUN"), 0);
        assert_eq!(t.commit(&kernel), 0);
    }

    let cur = kernel.image(family, "filter").expect("table present");
    assert_eq!(
        cur.size as usize, osz,
        "tun-block teardown left residue (size)"
    );
    assert_eq!(cur.entries, orig, "tun-block teardown left residue (bytes)");
    let _ = v6;
}

/// Port of `tproxy_scenario` from `native/tests/test_ipt.c`: TPROXY target +
/// socket match + gid-owner match round-trip through EAGAIN replay and full
/// teardown.
fn tproxy_scenario(family: Family, v6: bool) {
    let image = init_table(family, 0x1f, true);
    let osz = image.size as usize;
    let orig = image.entries.clone();
    let kernel = FakeKernel::new().with_validation(true);
    kernel.set_image(family, "mangle", image);
    let on_ip = if v6 { "::1" } else { "127.0.0.1" };
    let tp_tcp = IptSpec {
        in_if: Some("lo".into()),
        proto: proto::TCP,
        mark_match: true,
        mark_val: 0x4000_0000,
        mark_mask: 0x4000_0000,
        target: Target::Tproxy,
        tproxy_ip: Some(on_ip.into()),
        tproxy_port: 810,
        set_mark: 0x4000_0000,
        set_mask: 0x4000_0000,
        ..IptSpec::default()
    };
    let tp_udp = IptSpec {
        proto: proto::UDP,
        ..tp_tcp.clone()
    };
    let div_sk = IptSpec {
        in_if: Some("lo".into()),
        proto: proto::TCP,
        sock_match: true,
        sock_transparent: true,
        target: Target::Mark,
        set_mark: 0x4000_0000,
        set_mask: 0x4000_0000,
        ..IptSpec::default()
    };
    let gid_bp = IptSpec {
        gid_owner: true,
        gid_lo: 999_909_999,
        gid_hi: 999_909_999,
        target: Target::Return,
        ..IptSpec::default()
    };

    {
        let mut t = IptTx::begin(&kernel, family, "mangle").expect("begin mangle");
        assert_eq!(t.new_chain("XRAY_TP_PRE"), 0);
        assert_eq!(t.new_chain("XRAY_TP_OUT"), 0);
        // invalid TPROXY specs must fail cleanly without dirtying the chain
        assert_eq!(
            t.append(
                "XRAY_TP_PRE",
                &IptSpec {
                    target: Target::Tproxy,
                    tproxy_port: 810,
                    ..IptSpec::default()
                }
            ),
            -EINVAL
        );
        assert_eq!(
            t.append(
                "XRAY_TP_PRE",
                &IptSpec {
                    proto: proto::TCP,
                    target: Target::Tproxy,
                    tproxy_port: 0,
                    ..IptSpec::default()
                }
            ),
            -EINVAL
        );
        assert_eq!(
            t.append(
                "XRAY_TP_PRE",
                &IptSpec {
                    proto: proto::TCP,
                    target: Target::Tproxy,
                    tproxy_ip: Some(if v6 { "127.0.0.1" } else { "::1" }.into()),
                    tproxy_port: 810,
                    ..IptSpec::default()
                }
            ),
            -EINVAL
        );
        assert_eq!(t.append("XRAY_TP_PRE", &div_sk), 0);
        assert_eq!(t.append("XRAY_TP_PRE", &tp_tcp), 0);
        assert_eq!(t.append("XRAY_TP_PRE", &tp_udp), 0);
        assert_eq!(t.append("XRAY_TP_OUT", &gid_bp), 0);
        assert_eq!(t.insert("PREROUTING", 1, &jump("XRAY_TP_PRE")), 0);
        assert_eq!(t.append("OUTPUT", &jump("XRAY_TP_OUT")), 0);
        kernel.force_eagain_once(); // exercises spec_store copy/fixup of tproxy_ip
        assert_eq!(t.commit(&kernel), 0);
    }
    {
        let mut t = IptTx::begin(&kernel, family, "mangle").expect("begin mangle 2");
        assert_eq!(t.check("XRAY_TP_PRE", &div_sk), 0);
        assert_eq!(t.check("XRAY_TP_PRE", &tp_tcp), 0);
        assert_eq!(t.check("XRAY_TP_PRE", &tp_udp), 0);
        assert_eq!(t.check("XRAY_TP_OUT", &gid_bp), 0);
        assert_eq!(t.delete("PREROUTING", &jump("XRAY_TP_PRE")), 0);
        assert_eq!(t.delete("OUTPUT", &jump("XRAY_TP_OUT")), 0);
        assert_eq!(t.flush_chain("XRAY_TP_PRE"), 0);
        assert_eq!(t.delete_chain("XRAY_TP_PRE"), 0);
        assert_eq!(t.flush_chain("XRAY_TP_OUT"), 0);
        assert_eq!(t.delete_chain("XRAY_TP_OUT"), 0);
        assert_eq!(t.commit(&kernel), 0);
    }
    let cur = kernel.image(family, "mangle").expect("table present");
    assert_eq!(
        cur.size as usize, osz,
        "tproxy teardown left residue (size)"
    );
    assert_eq!(cur.entries, orig, "tproxy teardown left residue (bytes)");
}

#[test]
fn tproxy_v4() {
    tproxy_scenario(Family::V4, false);
}

#[test]
fn tproxy_v6() {
    tproxy_scenario(Family::V6, true);
}

#[test]
fn probe_revision_fake_backend_contract() {
    let kernel = FakeKernel::new();
    assert_eq!(probe_target(&kernel, Family::V4, "TPROXY", 0, 1), 1);
    assert_eq!(probe_target(&kernel, Family::V6, "TPROXY", 1, 1), 1);
    assert_eq!(probe_match(&kernel, Family::V6, "socket", 1, 3), 3);
    assert_eq!(probe_target(&kernel, Family::V4, "", 0, 1), -EINVAL);
    assert_eq!(probe_target(&kernel, Family::V4, "x", -1, 1), -EINVAL);
    assert_eq!(probe_target(&kernel, Family::V4, "x", 2, 1), -EINVAL);
    assert_eq!(probe_target(&kernel, Family::V4, "x", 0, 256), -EINVAL);
}

#[test]
fn ipt_scenario_v4() {
    scenario(Family::V4, false);
}

#[test]
fn ipt_scenario_v6() {
    scenario(Family::V6, true);
}

#[test]
fn tun_block_v4() {
    tun_block_scenario(Family::V4, false);
}

#[test]
fn tun_block_v6() {
    tun_block_scenario(Family::V6, true);
}

#[test]
fn diagnose_reports_geometry_and_unresolved_jump() {
    // A healthy table: diagnose still returns -EPROTO like ipt_diagnose, with
    // the geometry and parser success in the text.
    let kernel = FakeKernel::new();
    kernel.set_image(Family::V4, "mangle", init_table(Family::V4, 0x1f, true));
    let (rc, text) = diagnose(&kernel, Family::V4, "mangle");
    assert_eq!(rc, -EPROTO);
    assert!(text.contains("walk ok"), "{text}");
    assert!(text.contains("load_table rc=0"), "{text}");
    assert!(text.contains("hdr=112"), "{text}");
    assert!(text.contains("valid=0x1f"), "{text}");

    // Missing table: load error is reported directly.
    let empty = FakeKernel::new();
    let (rc, text) = diagnose(&empty, Family::V4, "nope");
    assert_eq!(rc, -ENOENT);
    assert_eq!(text, "load: No such file or directory");

    // A jump to an offset inside no entry breaks the parser at the
    // unresolved-jump check (C line 437, a = target offset, b = chain index).
    let mut entries = Vec::new();
    entries.extend_from_slice(&wire::make_error_entry(Family::V4, "A"));
    let mut rule = wire::make_std_entry(Family::V4, 999);
    let layout = Family::V4.layout();
    let toff = wire::rd16(&rule, layout.target_offset) as usize;
    wire::wr32s(&mut rule, toff + wire::EXT_HEADER_SIZE, 999);
    entries.extend_from_slice(&rule);
    entries.extend_from_slice(&wire::make_std_entry(Family::V4, -5));
    entries.extend_from_slice(&wire::make_error_entry(Family::V4, "ERROR"));
    let image = IptImage {
        valid_hooks: 0,
        hook_entry: [0; 5],
        underflow: [0; 5],
        num_entries: 4,
        size: entries.len() as u32,
        entries,
        ctr_map: None,
    };
    kernel.set_image(Family::V4, "broken", image);
    let (rc, text) = diagnose(&kernel, Family::V4, "broken");
    assert_eq!(rc, -EPROTO);
    assert!(text.contains("walk ok"), "{text}");
    assert!(
        text.contains("load_table rc=-71 src_line=437 a=999 b=0"),
        "{text}"
    );
    assert!(
        text.contains("jump a=999 points at inside no entry boundary"),
        "{text}"
    );
    assert!(text.contains("chains(hdr/first): A:0/176"), "{text}");
}
