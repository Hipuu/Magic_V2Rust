//! Port of `native/tests/test_counters.c`: counter reading, capture of
//! `ctr_map` across a store, zeroing and fallthrough rule verdicts, plus the
//! dedup survivor choice (biggest byte counter).

use mv2r_helper::xtables::errno::ENOENT;
use mv2r_helper::xtables::wire;
use mv2r_helper::xtables::{FakeKernel, Family, IptImage, IptSpec, IptTx, Target};

fn put(
    img: &mut Vec<u8>,
    family: Family,
    err: Option<&str>,
    verdict: i32,
    ctr_p: u64,
    ctr_b: u64,
    src: Option<[u8; 4]>,
) -> u32 {
    let layout = family.layout();
    let off = img.len() as u32;
    let len = if err.is_some() {
        layout.hdr + wire::ERR_TARGET_SIZE
    } else {
        layout.hdr + wire::STD_TARGET_SIZE
    };
    let mut entry = vec![0u8; len];
    wire::wr16(&mut entry, layout.target_offset, layout.hdr as u16);
    wire::wr16(&mut entry, layout.next_offset, len as u16);
    if let Some(name) = err {
        wire::wr16(&mut entry, layout.hdr, wire::ERR_TARGET_SIZE as u16);
        wire::write_cstr(
            &mut entry[layout.hdr + 2..layout.hdr + 2 + wire::XT_EXTENSION_MAXNAMELEN],
            "ERROR",
        );
        wire::write_cstr(&mut entry[layout.hdr + wire::EXT_HEADER_SIZE..len], name);
    } else {
        wire::wr16(&mut entry, layout.hdr, wire::STD_TARGET_SIZE as u16);
        wire::wr32s(&mut entry, layout.hdr + wire::EXT_HEADER_SIZE, verdict);
    }
    wire::write_counters(&mut entry, family, ctr_p, ctr_b);
    if let Some(src) = src {
        entry[0..4].copy_from_slice(&src);
        entry[8..12].copy_from_slice(&[0xff; 4]);
    }
    img.extend_from_slice(&entry);
    off
}

fn initial_image(with_duplicate: bool) -> IptImage {
    let mut img = Vec::new();
    // 0: POSTROUTING policy (7 pkts / 700 B)
    put(&mut img, Family::V4, None, -2, 7, 700, None);
    // 1: chain header
    put(&mut img, Family::V4, Some("CH"), 0, 0, 0, None);
    // 2: catch-all count rule
    let r2 = img.len() as u32;
    put(&mut img, Family::V4, None, (r2 + 152) as i32, 5, 500, None);
    // 3: count rule for 10.0.0.2
    let r3 = img.len() as u32;
    put(
        &mut img,
        Family::V4,
        None,
        (r3 + 152) as i32,
        3,
        300,
        Some([10, 0, 0, 2]),
    );
    if with_duplicate {
        // 4: duplicate of rule 3 with a bigger byte counter
        let r4 = img.len() as u32;
        put(
            &mut img,
            Family::V4,
            None,
            (r4 + 152) as i32,
            2,
            500,
            Some([10, 0, 0, 2]),
        );
        put(&mut img, Family::V4, None, -5, 9, 900, None); // implicit RETURN
        put(&mut img, Family::V4, Some("ERROR"), 0, 0, 0, None);
    } else {
        put(&mut img, Family::V4, None, -5, 9, 900, None); // 4: implicit RETURN
        put(&mut img, Family::V4, Some("ERROR"), 0, 0, 0, None); // 5: terminator
    }
    let num_entries = if with_duplicate { 7 } else { 6 };
    let mut image = IptImage {
        valid_hooks: 0x10,
        hook_entry: [0; 5],
        underflow: [0; 5],
        num_entries,
        size: img.len() as u32,
        entries: img,
        ctr_map: None,
    };
    image.hook_entry[4] = 0;
    image.underflow[4] = 0;
    image
}

#[test]
fn counters_flow() {
    let kernel = FakeKernel::new();
    kernel.set_image(Family::V4, "mangle", initial_image(false));

    // 1. read counters
    {
        let t = IptTx::begin(&kernel, Family::V4, "mangle").expect("begin");
        let empty = t.chain_stats("CH", 0).expect("count");
        assert_eq!(empty.total, 2);
        assert!(empty.rules.is_empty());
        assert_eq!(t.chain_stats("NOPE", 8).unwrap_err(), -ENOENT);
        let stats = t.chain_stats("CH", 8).expect("stats");
        assert_eq!(stats.total, 2);
        assert_eq!(stats.rules.len(), 2);
        assert!(stats.rules[0].any && stats.rules[0].pkts == 5 && stats.rules[0].bytes == 500);
        assert!(!stats.rules[1].any);
        assert_eq!(stats.rules[1].src, "10.0.0.2");
        assert_eq!(stats.rules[1].pkts, 3);
        assert_eq!(stats.rules[1].bytes, 300);
        t.abort();
    }

    // 2. add a rule: old counters must be mapped onto the surviving entries
    {
        let mut t = IptTx::begin(&kernel, Family::V4, "mangle").expect("begin");
        let newr = IptSpec {
            src: Some("10.0.0.9".to_string()),
            target: Target::Count,
            ..IptSpec::default()
        };
        assert_ne!(t.check("CH", &newr), 0);
        assert_eq!(t.append("CH", &newr), 0);
        assert_eq!(t.check("CH", &newr), 0);
        let have = IptSpec {
            src: Some("10.0.0.2".to_string()),
            target: Target::Count,
            ..IptSpec::default()
        };
        assert_eq!(
            t.check("CH", &have),
            0,
            "loaded count rule must equal a freshly built one"
        );
        assert_eq!(t.commit(&kernel), 0);
        assert_eq!(kernel.stores(), 1);

        // new order: 0 policy, 1 hdr, 2 catch-all, 3 10.0.0.2, 4 NEW 10.0.0.9, 5 RETURN, 6 terminator
        let map = kernel.last_ctr_map().expect("ctr_map");
        assert_eq!(map.len(), 7);
        assert_eq!(map, vec![0, -1, 2, 3, -1, -1, -1]);

        // the new no-target rule's verdict points at the next entry
        let stored = kernel.last_stored().expect("stored image");
        let layout = Family::V4.layout();
        let entries = &stored.entries;
        let first_next = wire::rd16(entries, layout.next_offset) as usize;
        let mut off = first_next + layout.hdr + wire::ERR_TARGET_SIZE;
        for _ in 2..=4 {
            let next = wire::rd16(entries, off + layout.next_offset) as usize;
            let toff = wire::rd16(entries, off + layout.target_offset) as usize;
            let verdict = wire::rd32s(entries, off + toff + wire::EXT_HEADER_SIZE);
            assert_eq!(verdict, (off + next) as i32);
            off += next;
        }
    }

    // The C test's fake kernel (`ld`) rebuilds the same 6-entry table on every
    // load and ignores what was stored, so restore the seed to mirror it.
    kernel.set_image(Family::V4, "mangle", initial_image(false));

    // 3. zero the chain: its rules lose their counters, the policy keeps them
    {
        let mut t = IptTx::begin(&kernel, Family::V4, "mangle").expect("begin");
        assert_eq!(t.zero_chain("CH"), 0);
        assert_ne!(t.zero_chain("NOPE"), 0);
        assert_eq!(t.commit(&kernel), 0);
        assert_eq!(kernel.stores(), 2);
        let map = kernel.last_ctr_map().expect("ctr_map");
        assert_eq!(map.len(), 6);
        assert_eq!(map, vec![0, -1, -1, -1, -1, -1]);
    }

    // 4. an untouched transaction does not store anything
    {
        let t = IptTx::begin(&kernel, Family::V4, "mangle").expect("begin");
        assert_eq!(t.commit(&kernel), 0);
        assert_eq!(kernel.stores(), 2);
    }
}

#[test]
fn dedup_chain_keeps_biggest_counter() {
    let kernel = FakeKernel::new();
    kernel.set_image(Family::V4, "mangle", initial_image(true));

    let t = IptTx::begin(&kernel, Family::V4, "mangle").expect("begin");
    assert_eq!(t.chain_stats("CH", 8).unwrap().total, 3);
    t.abort();

    {
        let mut t = IptTx::begin(&kernel, Family::V4, "mangle").expect("begin");
        assert_eq!(t.dedup_chain("CH"), 0);
        assert_eq!(t.dedup_chain("CH"), -ENOENT);
        assert_eq!(t.commit(&kernel), 0);
    }
    // Entry indices: 0 policy, 1 header, 2 catch-all, 3 rule A, 4 rule B
    // (bigger), 5 RETURN, 6 terminator.
    assert_eq!(kernel.last_ctr_map().unwrap(), vec![0, -1, 2, 4, -1, -1]);

    let t = IptTx::begin(&kernel, Family::V4, "mangle").expect("begin");
    let stats = t.chain_stats("CH", 8).expect("stats");
    assert_eq!(stats.total, 2);
    assert!(stats.rules[0].any);
    assert_eq!(stats.rules[1].src, "10.0.0.2");
    assert_eq!(stats.rules[1].pkts, 2);
    assert_eq!(stats.rules[1].bytes, 500);
    t.abort();
}
