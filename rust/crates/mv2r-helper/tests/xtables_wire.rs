//! Wire encoding/decoding edge cases: kernel header geometry, alignment,
//! 64-bit counters, quotas, mac match, match/target payloads and error paths.

use mv2r_helper::xtables::errno::ENOENT;
use mv2r_helper::xtables::wire;
use mv2r_helper::xtables::{
    proto, FakeKernel, Family, IptImage, IptSpec, IptTx, RejectWith, Target,
};

fn empty_table(family: Family) -> IptImage {
    let entries = wire::make_error_entry(family, "ERROR");
    IptImage {
        valid_hooks: 0,
        hook_entry: [0; 5],
        underflow: [0; 5],
        num_entries: 1,
        size: entries.len() as u32,
        entries,
        ctr_map: None,
    }
}

/// Encodes `rules` into user chain `T` and returns the stored rule bytes.
fn encode_rules(family: Family, rules: &[IptSpec]) -> Result<Vec<Vec<u8>>, i32> {
    let kernel = FakeKernel::new();
    kernel.set_image(family, "t", empty_table(family));
    let mut tx = IptTx::begin(&kernel, family, "t").expect("begin");
    assert_eq!(tx.new_chain("T"), 0);
    for rule in rules {
        let rc = tx.append("T", rule);
        if rc < 0 {
            tx.abort();
            return Err(rc);
        }
    }
    assert_eq!(tx.commit(&kernel), 0);
    let stored = kernel.last_stored().expect("stored");
    let layout = family.layout();
    let mut off = layout.hdr + wire::ERR_TARGET_SIZE;
    let mut out = Vec::new();
    for _ in rules {
        let len = wire::rd16(&stored.entries, off + layout.next_offset) as usize;
        out.push(stored.entries[off..off + len].to_vec());
        off += len;
    }
    Ok(out)
}

fn one_rule(family: Family, spec: &IptSpec) -> Vec<u8> {
    encode_rules(family, std::slice::from_ref(spec))
        .expect("rule encodes")
        .remove(0)
}

#[test]
fn layout_matches_kernel_headers() {
    let v4 = Family::V4.layout();
    assert_eq!((v4.hdr, v4.ip_size), (112, 84));
    assert_eq!(
        (v4.target_offset, v4.next_offset, v4.counters_offset),
        (88, 90, 96)
    );
    let v6 = Family::V6.layout();
    assert_eq!((v6.hdr, v6.ip_size), (168, 136));
    assert_eq!(
        (v6.target_offset, v6.next_offset, v6.counters_offset),
        (140, 142, 152)
    );
    assert_eq!((wire::STD_TARGET_SIZE, wire::ERR_TARGET_SIZE), (40, 64));
    assert_eq!(wire::EXT_HEADER_SIZE, 32);
    assert_eq!(wire::align8(0), 0);
    assert_eq!(wire::align8(32), 32);
    assert_eq!(wire::align8(33), 40);
    assert_eq!(wire::align8(44), 48);
    assert_eq!(wire::align8(42), 48);
    assert_eq!(wire::align8(64), 64);
    assert_eq!(Family::from_raw(2), Some(Family::V4));
    assert_eq!(Family::from_raw(10), Some(Family::V6));
    assert_eq!(Family::from_raw(0), None);
}

#[test]
fn std_and_error_entries() {
    for family in [Family::V4, Family::V6] {
        let layout = family.layout();
        let std = wire::make_std_entry(family, -2);
        assert_eq!(std.len(), layout.hdr + 40);
        assert_eq!(wire::rd16(&std, layout.target_offset) as usize, layout.hdr);
        assert_eq!(wire::rd16(&std, layout.next_offset) as usize, std.len());
        assert_eq!(wire::rd16(&std, layout.hdr), 40);
        assert_eq!(&std[layout.hdr + 2..layout.hdr + 31], &[0u8; 29]);
        assert_eq!(std[layout.hdr + 31], 0);
        assert_eq!(wire::rd32s(&std, layout.hdr + 32), -2);
        assert!(std[layout.hdr + 36..].iter().all(|&b| b == 0));
        let view = wire::entry_target(&std, family).unwrap();
        assert_eq!((view.name, view.revision, view.raw.len()), ("", 0, 40));
        assert_eq!(wire::standard_verdict(view.data), Some(-2));

        let err = wire::make_error_entry(family, "chainA");
        assert_eq!(err.len(), layout.hdr + 64);
        assert_eq!(wire::rd16(&err, layout.target_offset) as usize, layout.hdr);
        assert_eq!(wire::rd16(&err, layout.next_offset) as usize, err.len());
        assert_eq!(wire::rd16(&err, layout.hdr), 64);
        let view = wire::entry_target(&err, family).unwrap();
        assert_eq!((view.name, view.revision, view.raw.len()), ("ERROR", 0, 64));
        assert_eq!(wire::read_cstr(view.data), "chainA");
        assert!(view.data[7..].iter().all(|&b| b == 0));
    }
}

#[test]
fn match_and_target_alignment() {
    for (name, rev, data_len, expect) in [
        ("tcp", 0u8, 12usize, 48usize),
        ("udp", 0, 10, 48),
        ("icmp", 0, 4, 40),
        ("mark", 1, 12, 48),
        ("owner", 1, 20, 56),
        ("mac", 0, 12, 48),
        ("quota", 0, 24, 56),
    ] {
        let data = vec![0xaa; data_len];
        let m = wire::make_match(name, rev, &data);
        assert_eq!(m.len(), expect, "{name}");
        assert_eq!(m.len() % 8, 0);
        assert_eq!(wire::rd16(&m, 0) as usize, expect);
        assert_eq!(wire::read_cstr(&m[2..31]), name);
        assert_eq!(m[31], rev);
        assert_eq!(&m[32..32 + data_len], &data[..]);
        assert!(m[32 + data_len..].iter().all(|&b| b == 0), "{name} padding");
    }
    // 13 bytes of payload still fits in the 48-byte aligned slot (32 + 13 = 45 -> 48).
    let m = wire::make_match("x", 0, &[1u8; 13]);
    assert_eq!(m.len(), 48);
    assert_eq!(wire::rd16(&m, 0), 48);
    assert_eq!(&m[32..45], &[1u8; 13]);
    assert_eq!(&m[45..48], &[0u8; 3]);

    for (name, rev, data_len, expect) in [
        ("", 0u8, 4usize, 40usize),
        ("MARK", 2, 8, 40),
        ("REJECT", 0, 4, 40),
        ("TCPMSS", 0, 2, 40),
        ("DNAT", 0, 24, 56),
        ("REDIRECT", 0, 24, 56),
    ] {
        let data = vec![0x55; data_len];
        let t = wire::make_target(name, rev, &data);
        assert_eq!(t.len(), expect, "{name}");
        assert_eq!(t.len() % 8, 0);
        assert_eq!(wire::rd16(&t, 0) as usize, expect);
        assert_eq!(wire::read_cstr(&t[2..31]), name);
        assert_eq!(t[31], rev);
        assert_eq!(&t[32..32 + data_len], &data[..]);
        assert!(t[32 + data_len..].iter().all(|&b| b == 0), "{name} padding");
    }
}

#[test]
fn counters_are_64_bit_little_endian() {
    for family in [Family::V4, Family::V6] {
        let layout = family.layout();
        let mut entry = wire::make_std_entry(family, -2);
        let pkts = 0x1122_3344_5566_7788u64;
        let bytes = 0x99aa_bbcc_ddee_ff00u64;
        wire::write_counters(&mut entry, family, pkts, bytes);
        let off = layout.counters_offset;
        assert_eq!(
            &entry[off..off + 8],
            &[0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11]
        );
        assert_eq!(
            &entry[off + 8..off + 16],
            &[0x00, 0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99]
        );
        assert_eq!(wire::read_counters(&entry, family), (pkts, bytes));
    }
}

#[test]
fn quota_match_carries_full_u64() {
    let quota = 0x0102_0304_0506_0708u64;
    let rule = one_rule(
        Family::V4,
        &IptSpec {
            quota_on: true,
            quota,
            target: Target::Count,
            ..IptSpec::default()
        },
    );
    let layout = Family::V4.layout();
    let matches = wire::entry_matches(&rule, Family::V4);
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].name, "quota");
    assert_eq!(matches[0].revision, 0);
    assert_eq!(matches[0].raw.len(), 56);
    let data = matches[0].data;
    assert_eq!(data.len(), 24);
    assert_eq!(&data[0..4], &[0; 4]); // flags
    assert_eq!(&data[4..8], &[0; 4]); // pad
    assert_eq!(
        &data[8..16],
        &[0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]
    );
    assert_eq!(&data[16..24], &[0; 8]); // master pointer
    assert_eq!(wire::find_match(&rule, Family::V4, "quota"), Some(data));

    let toff = wire::rd16(&rule, layout.target_offset) as usize;
    assert_eq!(toff, layout.hdr + 56);
    assert_eq!(
        wire::rd16(&rule, layout.next_offset) as usize,
        layout.hdr + 56 + 40
    );
    let target = wire::entry_target(&rule, Family::V4).unwrap();
    assert_eq!(target.name, "");
    // A Count rule is a fallthrough: its verdict is patched to the offset of
    // the next entry (chain T header + this rule).
    let next_entry = layout.hdr + wire::ERR_TARGET_SIZE + rule.len();
    assert_eq!(wire::standard_verdict(target.data), Some(next_entry as i32));
}

#[test]
fn mac_match_encoding_and_errors() {
    let rule = one_rule(
        Family::V4,
        &IptSpec {
            mac: Some("AA:bb:CC:dd:EE:ff".to_string()),
            target: Target::Drop,
            ..IptSpec::default()
        },
    );
    let matches = wire::entry_matches(&rule, Family::V4);
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].name, "mac");
    assert_eq!(matches[0].revision, 0);
    assert_eq!(matches[0].raw.len(), 48);
    let data = matches[0].data;
    assert_eq!(data.len(), 16); // 12-byte payload + 4 zero padding bytes
    assert_eq!(&data[0..6], &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    assert_eq!(&data[6..8], &[0, 0]);
    assert_eq!(&data[8..12], &[0, 0, 0, 0]);
    assert_eq!(&data[12..16], &[0, 0, 0, 0]);

    let inverted = one_rule(
        Family::V4,
        &IptSpec {
            mac: Some("01:00:5e:00:00:01".to_string()),
            mac_inv: true,
            target: Target::Drop,
            ..IptSpec::default()
        },
    );
    let data = wire::find_match(&inverted, Family::V4, "mac").unwrap();
    assert_eq!(&data[0..6], &[0x01, 0x00, 0x5e, 0x00, 0x00, 0x01]);
    assert_eq!(&data[8..12], &[1, 0, 0, 0]);
    assert_eq!(&data[12..16], &[0, 0, 0, 0]);

    for bad in [
        "",
        "aa:bb:cc",
        "aa-bb-cc-dd-ee-ff",
        "gg:bb:cc:dd:ee:ff",
        "aa:bb:cc:dd:ee:ff ",
        "aa:bb:cc:dd:ee:fff",
    ] {
        let spec = IptSpec {
            mac: Some(bad.to_string()),
            target: Target::Drop,
            ..IptSpec::default()
        };
        assert_eq!(
            encode_rules(Family::V4, &[spec]).unwrap_err(),
            -22,
            "mac {bad:?}"
        );
    }
}

#[test]
fn match_list_order_and_sizes() {
    // Build order in ipt.c: tcp/udp, icmp, mark, owner, mac, quota.
    let rule = one_rule(
        Family::V4,
        &IptSpec {
            proto: proto::TCP,
            dport_lo: 443,
            mark_match: true,
            mark_val: 7,
            owner: true,
            uid_lo: 1000,
            uid_hi: 2000,
            mac: Some("aa:bb:cc:dd:ee:01".to_string()),
            quota_on: true,
            quota: 10,
            target: Target::Accept,
            ..IptSpec::default()
        },
    );
    let matches = wire::entry_matches(&rule, Family::V4);
    let names: Vec<&str> = matches.iter().map(|m| m.name).collect();
    assert_eq!(names, vec!["tcp", "mark", "owner", "mac", "quota"]);
    let sizes: Vec<usize> = matches.iter().map(|m| m.raw.len()).collect();
    assert_eq!(sizes, vec![48, 48, 56, 48, 56]);
    let toff = wire::rd16(&rule, Family::V4.layout().target_offset) as usize;
    assert_eq!(toff, 112 + 48 + 48 + 56 + 48 + 56);
    assert_eq!(toff % 8, 0);
    assert_eq!(
        wire::find_match(&rule, Family::V4, "mark").unwrap()[0..4],
        [7, 0, 0, 0]
    );
    assert_eq!(
        wire::find_match(&rule, Family::V4, "mark").unwrap()[4..8],
        [0xff, 0xff, 0xff, 0xff]
    );
    let owner = wire::find_match(&rule, Family::V4, "owner").unwrap();
    assert_eq!(&owner[0..4], &1000u32.to_le_bytes());
    assert_eq!(&owner[4..8], &2000u32.to_le_bytes());
    assert_eq!(owner[16], 1); // XT_OWNER_UID
    assert_eq!(owner[17], 0);
}

#[test]
fn port_and_flag_matches() {
    let udp = one_rule(
        Family::V4,
        &IptSpec {
            proto: proto::UDP,
            src: Some("192.168.0.0/16".to_string()),
            sport_lo: 1234,
            sport_hi: 1234,
            dport_lo: 53,
            dport_hi: 100,
            target: Target::Return,
            ..IptSpec::default()
        },
    );
    let m = wire::find_match(&udp, Family::V4, "udp").unwrap();
    // 10-byte xt_udp payload, padded to the aligned match size (48 - 32 = 16).
    assert_eq!(m.len(), 16);
    assert_eq!(wire::rd16(m, 0), 1234);
    assert_eq!(wire::rd16(m, 2), 1234);
    assert_eq!(wire::rd16(m, 4), 53);
    assert_eq!(wire::rd16(m, 6), 100);
    assert_eq!(m[8], 0);
    assert!(m[10..16].iter().all(|&b| b == 0));

    let tcp = one_rule(
        Family::V4,
        &IptSpec {
            proto: proto::TCP,
            sport_lo: 1000,
            dport_lo: 53,
            dport_hi: 54,
            tcp_flags_mask: 0x12,
            tcp_flags_cmp: 0x02,
            target: Target::Return,
            ..IptSpec::default()
        },
    );
    let m = wire::find_match(&tcp, Family::V4, "tcp").unwrap();
    // 12-byte xt_tcp payload, padded to the aligned match size (48 - 32 = 16).
    assert_eq!(m.len(), 16);
    assert_eq!(wire::rd16(m, 0), 1000);
    assert_eq!(wire::rd16(m, 2), 1000);
    assert_eq!(wire::rd16(m, 4), 53);
    assert_eq!(wire::rd16(m, 6), 54);
    assert_eq!(&m[8..12], &[0, 0x12, 0x02, 0]);
    assert!(m[12..16].iter().all(|&b| b == 0));

    // TCP with only ports gets the default "no source port" 0/0xffff and 0/0xffff flags.
    let tcp_ports = one_rule(
        Family::V4,
        &IptSpec {
            proto: proto::TCP,
            dport_lo: 80,
            target: Target::Accept,
            ..IptSpec::default()
        },
    );
    let m = wire::find_match(&tcp_ports, Family::V4, "tcp").unwrap();
    assert_eq!(&m[0..4], &[0, 0, 0xff, 0xff]); // spts 0..=0xffff
    assert_eq!(&m[4..8], &80u16.to_le_bytes().repeat(2));
    assert_eq!(&m[8..12], &[0, 0, 0, 0]);

    // dport_hi/sport_hi without their lo values are ignored entirely.
    let none = one_rule(
        Family::V4,
        &IptSpec {
            dport_hi: 10,
            sport_hi: 20,
            target: Target::Accept,
            ..IptSpec::default()
        },
    );
    assert!(wire::entry_matches(&none, Family::V4).is_empty());
}

#[test]
fn icmp_matches_and_proto_errors() {
    let icmp = one_rule(
        Family::V4,
        &IptSpec {
            proto: proto::ICMP,
            icmp: true,
            icmp_type: 8,
            target: Target::Accept,
            ..IptSpec::default()
        },
    );
    let m = wire::find_match(&icmp, Family::V4, "icmp").unwrap();
    assert_eq!(m.len(), 8); // 4-byte payload + 4 zero padding bytes
    assert_eq!(&m[..4], &[8, 0, 0xff, 0]);
    assert!(m[4..].iter().all(|&b| b == 0));
    assert_eq!(wire::entry_matches(&icmp, Family::V4)[0].raw.len(), 40);

    let icmp6 = one_rule(
        Family::V6,
        &IptSpec {
            proto: proto::ICMPV6,
            icmp: true,
            icmp_type: 128,
            target: Target::Accept,
            ..IptSpec::default()
        },
    );
    let m = wire::find_match(&icmp6, Family::V6, "icmp6").unwrap();
    assert_eq!(m.len(), 8);
    assert_eq!(&m[..4], &[128, 0, 0xff, 0]);
    assert!(m[4..].iter().all(|&b| b == 0));

    let wrong_v4 = IptSpec {
        proto: proto::TCP,
        icmp: true,
        target: Target::Accept,
        ..IptSpec::default()
    };
    assert_eq!(encode_rules(Family::V4, &[wrong_v4]).unwrap_err(), -22);
    let wrong_v6 = IptSpec {
        proto: proto::ICMP,
        icmp: true,
        target: Target::Accept,
        ..IptSpec::default()
    };
    assert_eq!(encode_rules(Family::V6, &[wrong_v6]).unwrap_err(), -22);
}

#[test]
fn unsupported_match_combinations_error() {
    // Ports/flags require TCP or UDP.
    let no_proto = IptSpec {
        dport_lo: 53,
        target: Target::Return,
        ..IptSpec::default()
    };
    assert_eq!(encode_rules(Family::V4, &[no_proto]).unwrap_err(), -22);

    // UDP does not support TCP flags.
    let udp_flags_ports = IptSpec {
        proto: proto::UDP,
        dport_lo: 53,
        tcp_flags_mask: 2,
        target: Target::Return,
        ..IptSpec::default()
    };
    assert_eq!(
        encode_rules(Family::V4, &[udp_flags_ports]).unwrap_err(),
        -22
    );
    let udp_flags_only = IptSpec {
        proto: proto::UDP,
        tcp_flags_mask: 2,
        target: Target::Return,
        ..IptSpec::default()
    };
    assert_eq!(
        encode_rules(Family::V4, &[udp_flags_only]).unwrap_err(),
        -22
    );

    // Invalid CIDRs and mismatched families.
    for (family, src) in [
        (Family::V4, "10.0.0.0/33"),
        (Family::V4, "10.0.0.256/8"),
        (Family::V4, "nope"),
        (Family::V4, "::1/128"),
        (Family::V6, "10.0.0.1/8"),
        (Family::V6, "2001:db8::1/129"),
    ] {
        let spec = IptSpec {
            src: Some(src.to_string()),
            target: Target::Accept,
            ..IptSpec::default()
        };
        assert_eq!(
            encode_rules(family, &[spec]).unwrap_err(),
            -22,
            "cidr {src:?} in {family:?}"
        );
    }
}

#[test]
fn target_payloads_and_errors() {
    // MARK revision 2, default mask is 0xffffffff.
    let mark = one_rule(
        Family::V4,
        &IptSpec {
            target: Target::Mark,
            set_mark: 0x1234_5678,
            ..IptSpec::default()
        },
    );
    let t = wire::entry_target(&mark, Family::V4).unwrap();
    assert_eq!((t.name, t.revision), ("MARK", 2));
    assert_eq!(wire::rd32(t.data, 0), 0x1234_5678);
    assert_eq!(wire::rd32(t.data, 4), 0xffff_ffff);
    let mark_mask = one_rule(
        Family::V4,
        &IptSpec {
            target: Target::Mark,
            set_mark: 0x1234_5678,
            set_mask: 0xff00_ff00,
            ..IptSpec::default()
        },
    );
    let t = wire::entry_target(&mark_mask, Family::V4).unwrap();
    assert_eq!(wire::rd32(t.data, 4), 0xff00_ff00);

    // REJECT encodings.
    for (family, reject_with, expect) in [
        (Family::V4, RejectWith::Default, 3),
        (Family::V4, RejectWith::TcpReset, 7),
        (Family::V4, RejectWith::NoRoute, 3),
        (Family::V6, RejectWith::Default, 4),
        (Family::V6, RejectWith::TcpReset, 6),
        (Family::V6, RejectWith::NoRoute, 0),
    ] {
        let rule = one_rule(
            family,
            &IptSpec {
                target: Target::Reject,
                reject_with,
                ..IptSpec::default()
            },
        );
        let t = wire::entry_target(&rule, family).unwrap();
        assert_eq!((t.name, t.revision), ("REJECT", 0));
        assert_eq!(wire::rd32s(t.data, 0), expect);
    }

    // TCPMSS payload is a u16.
    let mss = one_rule(
        Family::V4,
        &IptSpec {
            target: Target::Tcpmss,
            mss: 1350,
            ..IptSpec::default()
        },
    );
    let t = wire::entry_target(&mss, Family::V4).unwrap();
    assert_eq!((t.name, t.revision), ("TCPMSS", 0));
    assert_eq!(&t.data[..2], &1350u16.to_le_bytes());
    assert!(t.data[2..].iter().all(|&b| b == 0));
    assert_eq!(t.raw.len(), 40);

    // DNAT: rangesize 1, flags MAP_IPS (1), min_ip == max_ip == 1.1.1.1, ports 0.
    let dnat = one_rule(
        Family::V4,
        &IptSpec {
            target: Target::Dnat,
            dnat_to: Some("1.1.1.1".to_string()),
            ..IptSpec::default()
        },
    );
    let t = wire::entry_target(&dnat, Family::V4).unwrap();
    assert_eq!((t.name, t.revision), ("DNAT", 0));
    assert_eq!(t.raw.len(), 56);
    assert_eq!(t.data.len(), 24);
    assert_eq!(wire::rd32(t.data, 0), 1);
    assert_eq!(wire::rd32(t.data, 4), 1);
    assert_eq!(&t.data[8..12], &[1, 1, 1, 1]);
    assert_eq!(&t.data[12..16], &[1, 1, 1, 1]);
    assert_eq!(&t.data[16..24], &[0u8; 8]);

    // REDIRECT payload.
    let redirect = one_rule(
        Family::V4,
        &IptSpec {
            target: Target::Redirect,
            ..IptSpec::default()
        },
    );
    let t = wire::entry_target(&redirect, Family::V4).unwrap();
    assert_eq!((t.name, t.revision), ("REDIRECT", 0));
    assert_eq!(t.data.len(), 24);
    assert_eq!(wire::rd32(t.data, 0), 1);
    assert!(t.data[4..].iter().all(|&b| b == 0));

    // Errors: IPv6 nat targets, missing/invalid DNAT address, omitted target,
    // bad jump targets.
    let spec_err = |family: Family, spec: IptSpec| encode_rules(family, &[spec]).unwrap_err();
    assert_eq!(
        spec_err(
            Family::V6,
            IptSpec {
                target: Target::Dnat,
                dnat_to: Some("1.1.1.1".to_string()),
                ..IptSpec::default()
            }
        ),
        -22
    );
    assert_eq!(
        spec_err(
            Family::V6,
            IptSpec {
                target: Target::Redirect,
                ..IptSpec::default()
            }
        ),
        -22
    );
    assert_eq!(
        spec_err(
            Family::V4,
            IptSpec {
                target: Target::Dnat,
                dnat_to: None,
                ..IptSpec::default()
            }
        ),
        -22
    );
    assert_eq!(
        spec_err(
            Family::V4,
            IptSpec {
                target: Target::Dnat,
                dnat_to: Some("1.1.1".to_string()),
                ..IptSpec::default()
            }
        ),
        -22
    );
    assert_eq!(spec_err(Family::V4, IptSpec::default()), -22);
    assert_eq!(
        spec_err(
            Family::V4,
            IptSpec {
                target: Target::Jump,
                jump_chain: None,
                ..IptSpec::default()
            }
        ),
        -22
    );
    assert_eq!(
        spec_err(
            Family::V4,
            IptSpec {
                target: Target::Jump,
                jump_chain: Some("NOPE".to_string()),
                ..IptSpec::default()
            }
        ),
        -ENOENT
    );
}

#[test]
fn jump_to_builtin_chain_is_enoent() {
    let kernel = FakeKernel::new();
    kernel.set_image(Family::V4, "filter", {
        let mut image = empty_table(Family::V4);
        // Add a builtin chain? Simpler: seed a table with only a policy ERROR
        // terminator is not a builtin. Use a real minimal table with one hook.
        let entries = wire::make_std_entry(Family::V4, -2);
        let mut all = entries.clone();
        all.extend_from_slice(&wire::make_error_entry(Family::V4, "ERROR"));
        image.valid_hooks = 0x1;
        image.hook_entry[0] = 0;
        image.underflow[0] = 0;
        image.entries = all.clone();
        image.size = all.len() as u32;
        image.num_entries = 2;
        image
    });
    let mut tx = IptTx::begin(&kernel, Family::V4, "filter").expect("begin");
    assert_eq!(
        tx.append(
            "PREROUTING",
            &IptSpec {
                target: Target::Jump,
                jump_chain: Some("PREROUTING".to_string()),
                ..IptSpec::default()
            }
        ),
        -ENOENT
    );
    tx.abort();
    assert_eq!(kernel.stores(), 0);
}

#[test]
fn ip_header_cidr_iface_encoding() {
    let v4 = one_rule(
        Family::V4,
        &IptSpec {
            src: Some("10.1.2.3/8".to_string()),
            dst: Some("192.168.1.5/24".to_string()),
            in_if: Some("rmnet+".to_string()),
            out_if: Some("tailscale0".to_string()),
            in_inv: false,
            out_inv: true,
            src_inv: true,
            dst_inv: false,
            proto: proto::UDP,
            target: Target::Accept,
            ..IptSpec::default()
        },
    );
    assert_eq!(&v4[0..4], &[10, 0, 0, 0]);
    assert_eq!(&v4[4..8], &[192, 168, 1, 0]);
    assert_eq!(&v4[8..12], &[255, 0, 0, 0]);
    assert_eq!(&v4[12..16], &[255, 255, 255, 0]);
    assert_eq!(wire::read_cstr(&v4[16..32]), "rmnet");
    assert!(v4[21..32].iter().all(|&b| b == 0));
    assert_eq!(wire::read_cstr(&v4[32..48]), "tailscale0");
    assert!(v4[42..48].iter().all(|&b| b == 0));
    // in_if "rmnet+" wildcard: 5-byte prefix mask, no NUL terminator covered.
    assert_eq!(
        &v4[48..64],
        &[0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    // out_if "tailscale0" exact: name length + NUL = 11 mask bytes.
    assert_eq!(&v4[64..75], &[0xff; 11]);
    assert_eq!(&v4[75..80], &[0u8; 5]);
    assert_eq!(wire::rd16(&v4, 80), proto::UDP as u16);
    assert_eq!(v4[82], 0);
    assert_eq!(v4[83], 0x02 | 0x08);

    let v6 = one_rule(
        Family::V6,
        &IptSpec {
            src: Some("2001:db8::1/32".to_string()),
            dst: Some("fc00::/7".to_string()),
            in_if: Some("ap0+".to_string()),
            proto: proto::TCP,
            in_inv: true,
            dst_inv: true,
            target: Target::Accept,
            ..IptSpec::default()
        },
    );
    assert_eq!(
        &v6[0..16],
        &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(&v6[16..18], &[0xfc, 0x00]);
    assert!(v6[18..32].iter().all(|&b| b == 0));
    assert_eq!(
        &v6[32..48],
        &[0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(&v6[48..50], &[0xfe, 0x00]);
    assert!(v6[50..64].iter().all(|&b| b == 0));
    assert_eq!(wire::read_cstr(&v6[64..80]), "ap0");
    assert!(v6[68..96].iter().all(|&b| b == 0));
    assert_eq!(&v6[96..99], &[0xff; 3]);
    assert!(v6[99..96 + 16].iter().all(|&b| b == 0));
    assert!(v6[112..128].iter().all(|&b| b == 0));
    assert_eq!(wire::rd16(&v6, 128), proto::TCP as u16);
    assert_eq!(v6[130], 0);
    assert_eq!(v6[131], 0x01); // IP6T_F_PROTO
    assert_eq!(v6[132], 0x01 | 0x10);

    // Without a protocol, IP6T_F_PROTO stays clear and proto is zero.
    let v6_any = one_rule(Family::V6, &IptSpec::new(Target::Accept));
    assert_eq!(wire::rd16(&v6_any, 128), 0);
    assert_eq!(v6_any[131], 0);
    assert_eq!(v6_any[132], 0);
}

#[test]
fn gid_owner_and_combined_owner_wire_bytes() {
    // GID-only owner match: gid_min/max at offsets 8/12, XT_OWNER_GID (2).
    let gid = one_rule(
        Family::V4,
        &IptSpec {
            gid_owner: true,
            gid_lo: 999_909_999,
            gid_hi: 999_909_999,
            target: Target::Return,
            ..IptSpec::default()
        },
    );
    let owner = wire::find_match(&gid, Family::V4, "owner").unwrap();
    assert_eq!(owner[16], 2);
    assert_eq!(owner[17], 0);
    assert_eq!(&owner[8..12], &999_909_999u32.to_le_bytes());
    assert_eq!(&owner[12..16], &999_909_999u32.to_le_bytes());
    assert!(owner[0..8].iter().all(|&b| b == 0));

    // Combined uid + gid match is still a single owner match with both bits.
    let both = one_rule(
        Family::V4,
        &IptSpec {
            owner: true,
            owner_inv: true,
            uid_lo: 1000,
            uid_hi: 2000,
            gid_owner: true,
            gid_inv: true,
            gid_lo: 3000,
            gid_hi: 4000,
            target: Target::Accept,
            ..IptSpec::default()
        },
    );
    let matches = wire::entry_matches(&both, Family::V4);
    assert_eq!(matches.len(), 1);
    let owner = wire::find_match(&both, Family::V4, "owner").unwrap();
    assert_eq!(owner[16], 3);
    assert_eq!(owner[17], 3);
    assert_eq!(&owner[0..4], &1000u32.to_le_bytes());
    assert_eq!(&owner[4..8], &2000u32.to_le_bytes());
    assert_eq!(&owner[8..12], &3000u32.to_le_bytes());
    assert_eq!(&owner[12..16], &4000u32.to_le_bytes());
}

#[test]
fn socket_match_wire_bytes_on_fake_backend() {
    // Fake backend: socket match uses revision 1 with a one-byte flags payload.
    let sk = one_rule(
        Family::V4,
        &IptSpec {
            in_if: Some("lo".into()),
            proto: proto::TCP,
            sock_match: true,
            sock_transparent: true,
            sock_nowildcard: true,
            target: Target::Mark,
            set_mark: 0x4000_0000,
            set_mask: 0x4000_0000,
            ..IptSpec::default()
        },
    );
    let matches = wire::entry_matches(&sk, Family::V4);
    let sock = matches.iter().find(|m| m.name == "socket").unwrap();
    assert_eq!(sock.revision, 1);
    assert_eq!(sock.raw.len(), 40); // 32 header + 1 byte padded to 8
    assert_eq!(sock.data[0], 0x3);
    assert!(sock.data[1..].iter().all(|&b| b == 0));
}

#[test]
fn tproxy_target_v1_wire_bytes() {
    let v4 = one_rule(
        Family::V4,
        &IptSpec {
            proto: proto::TCP,
            target: Target::Tproxy,
            tproxy_ip: Some("127.0.0.1".into()),
            tproxy_port: 810,
            set_mark: 0x4000_0000,
            set_mask: 0x4000_0000,
            ..IptSpec::default()
        },
    );
    let t = wire::entry_target(&v4, Family::V4).unwrap();
    assert_eq!(t.name, "TPROXY");
    assert_eq!(t.revision, 1);
    assert_eq!(t.raw.len(), 64); // 32 + 28 padded to 8
    assert_eq!(wire::rd32(t.data, 0), 0x4000_0000);
    assert_eq!(wire::rd32(t.data, 4), 0x4000_0000);
    assert_eq!(&t.data[8..12], &[127, 0, 0, 1]);
    assert!(t.data[12..24].iter().all(|&b| b == 0));
    assert_eq!(&t.data[24..26], &810u16.to_be_bytes());
    assert!(t.data[26..28].iter().all(|&b| b == 0));

    let v6 = one_rule(
        Family::V6,
        &IptSpec {
            proto: proto::UDP,
            target: Target::Tproxy,
            tproxy_ip: Some("::1".into()),
            tproxy_port: 810,
            ..IptSpec::default()
        },
    );
    let t = wire::entry_target(&v6, Family::V6).unwrap();
    assert_eq!(t.name, "TPROXY");
    assert_eq!(t.revision, 1);
    assert_eq!(wire::rd32(t.data, 0), 0); // no mark: mask 0, value 0
    assert_eq!(wire::rd32(t.data, 4), 0);
    let mut lo6 = [0u8; 16];
    lo6[15] = 1;
    assert_eq!(&t.data[8..24], &lo6);
    assert_eq!(&t.data[24..26], &810u16.to_be_bytes());
    // No --on-ip: all-zero address.
    let any = one_rule(
        Family::V6,
        &IptSpec {
            proto: proto::TCP,
            target: Target::Tproxy,
            tproxy_port: 810,
            ..IptSpec::default()
        },
    );
    let t = wire::entry_target(&any, Family::V6).unwrap();
    assert!(t.data[8..24].iter().all(|&b| b == 0));
}

#[test]
fn tproxy_invalid_specs_and_mask_rule() {
    let bad = |spec: IptSpec, family: Family| encode_rules(family, &[spec]).unwrap_err();
    assert_eq!(
        bad(
            IptSpec {
                proto: proto::ICMP,
                target: Target::Tproxy,
                tproxy_port: 810,
                ..IptSpec::default()
            },
            Family::V4
        ),
        -22
    );
    assert_eq!(
        bad(
            IptSpec {
                proto: proto::TCP,
                target: Target::Tproxy,
                tproxy_port: 0,
                ..IptSpec::default()
            },
            Family::V4
        ),
        -22
    );
    assert_eq!(
        bad(
            IptSpec {
                proto: proto::TCP,
                target: Target::Tproxy,
                tproxy_ip: Some("::1".into()),
                tproxy_port: 810,
                ..IptSpec::default()
            },
            Family::V4
        ),
        -22
    );
    assert_eq!(
        bad(
            IptSpec {
                proto: proto::TCP,
                target: Target::Tproxy,
                tproxy_ip: Some("127.0.0.1".into()),
                tproxy_port: 810,
                ..IptSpec::default()
            },
            Family::V6
        ),
        -22
    );
    // set_mask 0 with set_mark != 0 => mask 0xffffffff, value set_mark & mask.
    let rule = one_rule(
        Family::V4,
        &IptSpec {
            proto: proto::TCP,
            target: Target::Tproxy,
            tproxy_port: 810,
            set_mark: 0x4000_0000,
            set_mask: 0,
            ..IptSpec::default()
        },
    );
    let t = wire::entry_target(&rule, Family::V4).unwrap();
    assert_eq!(wire::rd32(t.data, 0), 0xffff_ffff);
    assert_eq!(wire::rd32(t.data, 4), 0x4000_0000);
}

/// Kernel double that reports real-backend probing so the legacy revision 0
/// paths (TPROXY v0 target and socket rev 0 match) are exercised.
struct RevKernel {
    inner: FakeKernel,
}

impl mv2r_helper::xtables::Kernel for RevKernel {
    fn load(&self, family: Family, table: &str, out: &mut IptImage) -> i32 {
        self.inner.load(family, table, out)
    }
    fn store(&self, family: Family, table: &str, image: &IptImage, old: u32) -> i32 {
        self.inner.store(family, table, image, old)
    }
    fn is_real_backend(&self) -> bool {
        true
    }
    fn probe_revision(
        &self,
        _family: Family,
        name: &str,
        is_target: bool,
        min_rev: i32,
        max_rev: i32,
    ) -> i32 {
        if name == "TPROXY" && is_target {
            if min_rev <= 0 {
                return 0;
            }
            return if max_rev >= 1 { 1 } else { -2 };
        }
        if name == "socket" && !is_target {
            if min_rev <= 0 && max_rev >= 0 {
                return 0;
            }
            return if max_rev >= 1 { 1 } else { -2 };
        }
        max_rev
    }
}

fn encode_with(
    kernel: &dyn mv2r_helper::xtables::Kernel,
    family: Family,
    spec: &IptSpec,
) -> Result<Vec<u8>, i32> {
    let mut tx = IptTx::begin(kernel, family, "t")?;
    let _ = tx.new_chain("T");
    let rc = tx.append("T", spec);
    if rc < 0 {
        tx.abort();
        return Err(rc);
    }
    assert_eq!(tx.commit(kernel), 0);
    // Read back the first rule of chain T by walking the raw image.
    let img = kernel_image(kernel, family);
    let layout = family.layout();
    let off = layout.hdr + wire::ERR_TARGET_SIZE;
    let len = wire::rd16(&img, off + layout.next_offset) as usize;
    Ok(img[off..off + len].to_vec())
}

fn kernel_image(kernel: &dyn mv2r_helper::xtables::Kernel, family: Family) -> Vec<u8> {
    let mut im = IptImage::default();
    assert_eq!(kernel.load(family, "t", &mut im), 0);
    im.entries[..im.size as usize].to_vec()
}

#[test]
fn tproxy_v0_target_and_socket_rev0_on_real_backend_probe() {
    let kernel = RevKernel {
        inner: FakeKernel::new(),
    };
    kernel
        .inner
        .set_image(Family::V4, "t", empty_table(Family::V4));
    // v4 TPROXY probes revision 0 on the real backend => v0 target (16 bytes).
    let rule = encode_with(
        &kernel,
        Family::V4,
        &IptSpec {
            proto: proto::TCP,
            target: Target::Tproxy,
            tproxy_ip: Some("127.0.0.1".into()),
            tproxy_port: 810,
            set_mark: 0x4000_0000,
            set_mask: 0x4000_0000,
            ..IptSpec::default()
        },
    )
    .unwrap();
    let t = wire::entry_target(&rule, Family::V4).unwrap();
    assert_eq!(t.name, "TPROXY");
    assert_eq!(t.revision, 0);
    assert_eq!(t.raw.len(), 48); // 32 + 16
    assert_eq!(wire::rd32(t.data, 0), 0x4000_0000);
    assert_eq!(wire::rd32(t.data, 4), 0x4000_0000);
    assert_eq!(&t.data[8..12], &[127, 0, 0, 1]);
    assert_eq!(&t.data[12..14], &810u16.to_be_bytes());
    assert!(t.data[14..16].iter().all(|&b| b == 0));

    // v4 plain socket match probes 0..3 => revision 0, no payload at all.
    let kernel2 = RevKernel {
        inner: FakeKernel::new(),
    };
    kernel2
        .inner
        .set_image(Family::V4, "t", empty_table(Family::V4));
    let sk = encode_with(
        &kernel2,
        Family::V4,
        &IptSpec {
            proto: proto::TCP,
            sock_match: true,
            target: Target::Return,
            ..IptSpec::default()
        },
    )
    .unwrap();
    let m = wire::entry_matches(&sk, Family::V4)
        .into_iter()
        .find(|m| m.name == "socket")
        .unwrap();
    assert_eq!(m.revision, 0);
    assert_eq!(m.raw.len(), 32);
    assert!(m.data.is_empty());
}
