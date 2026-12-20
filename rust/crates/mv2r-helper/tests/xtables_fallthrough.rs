//! Port of `native/tests/test_fallthrough.c`: a rule with no target (libiptc
//! "fallthrough", verdict = offset of the next entry) must load, and its
//! verdict must be re-pointed when rules are inserted before it.

use mv2r_helper::xtables::wire;
use mv2r_helper::xtables::{FakeKernel, Family, IptImage, IptSpec, IptTx, Target};

fn put(img: &mut Vec<u8>, err: Option<&str>, verdict: i32) -> u32 {
    let layout = Family::V4.layout();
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
    img.extend_from_slice(&entry);
    off
}

fn initial_image() -> IptImage {
    let mut img = Vec::new();
    put(&mut img, None, -2); // OUTPUT policy @0
    put(&mut img, Some("chainA"), 0); // user chain header
    let fall_off = img.len() as u32;
    // no-target rule: verdict = offset of the next entry (the implicit RETURN)
    let next_entry = fall_off + 112 + 40;
    put(&mut img, None, next_entry as i32);
    put(&mut img, None, -5); // implicit RETURN
    put(&mut img, Some("ERROR"), 0);
    let mut image = IptImage {
        valid_hooks: 0x8,
        hook_entry: [0; 5],
        underflow: [0; 5],
        num_entries: 5,
        size: img.len() as u32,
        entries: img,
        ctr_map: None,
    };
    image.hook_entry[3] = 0;
    image.underflow[3] = 0;
    image
}

#[test]
fn fallthrough_rule_loads_and_repoints_verdict() {
    let kernel = FakeKernel::new();
    kernel.set_image(Family::V4, "x", initial_image());

    let mut t = IptTx::begin(&kernel, Family::V4, "x").expect("fallthrough rule must load");
    assert_eq!(t.insert("chainA", 1, &IptSpec::new(Target::Accept)), 0);
    assert_eq!(t.commit(&kernel), 0);
    assert_eq!(kernel.stores(), 1);

    // chainA header @152 (176), new rule @328 (152), old fallthrough rule @480 (152)
    let stored = kernel.last_stored().expect("stored image");
    let layout = Family::V4.layout();
    let entry = &stored.entries[480..];
    let toff = wire::rd16(entry, layout.target_offset) as usize;
    let verdict = wire::rd32s(entry, toff + wire::EXT_HEADER_SIZE);
    assert_eq!(verdict, 480 + 152);
    assert_eq!(stored.size, 960);
    assert_eq!(kernel.last_ctr_map().unwrap(), vec![0, -1, -1, 2, -1, -1]);
}
