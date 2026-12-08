//! Offline checks for wire-only Always-MISS rewriting.

use maplestory_classic::godmode::{
    CLIENT_USER_HIT_OPCODE, MAX_HIT_STATUS, MIN_HIT_STATUS, MISS_DAMAGE, MISS_STATUS,
    USER_HIT_ATTACK_INDEX_AT, USER_HIT_DAMAGE_AT, USER_HIT_DAMAGE_MIRROR_AT, USER_HIT_MIN_LEN,
    USER_HIT_MOB_ID_AT, USER_HIT_REMOTE_DAMAGE_AT, USER_HIT_REMOTE_DAMAGE_MIRROR_AT,
    USER_HIT_REMOTE_HITINFO_LEN, USER_HIT_REMOTE_MIN_LEN, USER_HIT_REMOTE_OPCODE,
    USER_HIT_REMOTE_STATUS_AT, USER_HIT_STATUS_AT, USER_HIT_TEMPLATE_AT, is_user_hit_local_body,
    is_user_hit_remote_body, parse_user_hit_local, parse_user_hit_remote,
    rewrite_user_hit_local_miss, rewrite_user_hit_remote_miss,
};
use maplestory_classic::packet::u32;

/// Real `0x00E5` HITINFO bodies from `research/user-hit.md` §2.2.
const CAPTURE_2004: &str = "00000000ffffffff0100000002002100b663ed0a0000000000000000000001000000010000000100000001000000d4070000d407000001000000000000000000000000000000000000490300008b010000000000000000000000000000ffffffff00000000ffffffff000000000000000002000000000000000000000000000000000000000100000000000000000000000000";
const CAPTURE_2000: &str = "00000000ffffffff0100000096048598f262ee0a0000000000000000000001000000010000000100000001000000d0070000d0070000000000000000000000000000000000000000006e0300008b010000000000000000000000000000ffffffff00000000ffffffff000000000000000002000000000000000000000000000000000000000100000000000000000000000000";

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn hitinfo(hex: &str) -> Vec<u8> {
    let body = bytes(hex);
    assert_eq!(
        body.len(),
        USER_HIT_REMOTE_HITINFO_LEN,
        "captured HITINFO length"
    );
    body
}

fn remote_body(char_id: u32, info: &[u8]) -> Vec<u8> {
    let mut body = char_id.to_le_bytes().to_vec();
    body.extend_from_slice(info);
    body
}

#[test]
fn opcode_and_offsets_are_the_pinned_shape() {
    assert_eq!(USER_HIT_REMOTE_OPCODE, 0x02A5);
    assert_eq!(USER_HIT_REMOTE_HITINFO_LEN, 147);
    assert_eq!(USER_HIT_REMOTE_MIN_LEN, 151);
    assert_eq!(USER_HIT_REMOTE_STATUS_AT, 38);
    assert_eq!(USER_HIT_REMOTE_DAMAGE_AT, 147);
    assert_eq!(USER_HIT_REMOTE_DAMAGE_MIRROR_AT, 46);
    assert_eq!(MIN_HIT_STATUS, 1);
    assert_eq!(MAX_HIT_STATUS, 3);
}

#[test]
fn parses_one_hit_and_preserves_its_ids_and_counts() {
    let info = hitinfo(CAPTURE_2004);
    let body = remote_body(2004, &info);
    let parsed = parse_user_hit_remote(&body).expect("151-byte 0x02A5 body");
    assert_eq!(parsed.char_id, 2004);
    assert_eq!(parsed.attack_index, -1, "body/touch attack");
    assert_eq!(parsed.damage, 1, "the client's claimed damage");
    assert_eq!(parsed.status, 1, "native status before rewrite");
    assert_eq!(parsed.mob_object_id, 2004);
    assert_eq!(parsed.mob_template_id, 2);

    let out = rewrite_user_hit_remote_miss(&body).expect("valid body rewrites");
    assert_eq!(out.len(), body.len(), "length preserved");
    assert_eq!(u32(&out, 0), 2004, "character id preserved");
    assert_eq!(u32(&out, 8) as i32, -1, "attack index preserved");
    assert_eq!(u32(&out, 50), 2004, "mob object id preserved");
    assert_eq!(u32(&out, 117), 2, "mob template id preserved");
    assert_eq!(u32(&out, USER_HIT_REMOTE_STATUS_AT), MISS_STATUS);
    assert_eq!(u32(&out, USER_HIT_REMOTE_DAMAGE_AT), MISS_DAMAGE);
}

#[test]
fn rewrites_multiple_hits_without_touching_their_ids() {
    let hits = [
        (2004u32, hitinfo(CAPTURE_2004), 2004u32),
        (2000u32, hitinfo(CAPTURE_2000), 2000u32),
        (777u32, hitinfo(CAPTURE_2000), 2000u32),
    ];
    for (char_id, info, mob_object_id) in hits {
        let body = remote_body(char_id, &info);
        let parsed = parse_user_hit_remote(&body).expect("valid remote hit");
        assert_eq!(parsed.char_id, char_id);
        assert_eq!(parsed.mob_object_id, mob_object_id);
        assert_eq!(parsed.mob_template_id, 2);

        let out = rewrite_user_hit_remote_miss(&body).expect("valid body rewrites");
        assert_eq!(u32(&out, 0), char_id, "each hit keeps its character id");
        assert_eq!(
            u32(&out, 50),
            mob_object_id,
            "each hit keeps its mob object id"
        );
        assert_eq!(u32(&out, 117), 2, "each hit keeps its template id");
        assert_eq!(u32(&out, USER_HIT_REMOTE_STATUS_AT), MISS_STATUS);
        assert_eq!(u32(&out, USER_HIT_REMOTE_DAMAGE_AT), MISS_DAMAGE);
    }
}

#[test]
fn rejects_malformed_bodies() {
    let info = hitinfo(CAPTURE_2004);
    assert!(parse_user_hit_remote(&[]).is_err());
    assert!(
        parse_user_hit_remote(&remote_body(2004, &info)[..USER_HIT_REMOTE_MIN_LEN - 1]).is_err()
    );
    assert!(rewrite_user_hit_remote_miss(&[0u8; USER_HIT_REMOTE_MIN_LEN - 1]).is_none());
}

/// Third real `0x00E5` capture (§2.2 cap 3): mob object id `2000`, template `2`.
const CAPTURE_2000_THIRD: &str = "00000000ffffffff01000000b1b02240a087ee0a0000000000000000000001000000010000000100000001000000d0070000d0070000000000000000000000000000000000000000000f0300008b010000000000000000000000000000ffffffff00000000ffffffff000000000000000002000000000000000000000000000000000000000100000000000000000000000000";

const LOCAL_CAPTURES: [(&str, u32); 3] = [
    (CAPTURE_2004, 2004),
    (CAPTURE_2000, 2000),
    (CAPTURE_2000_THIRD, 2000),
];

/// Real outgoing hit body, damage `3` (`attack-handover-made-mobs-teleport-world.log:23793`).
const CAPTURE_HIT3: &str = "00000000ffffffff03000000020021007971d1420000000000000000000003000000010000000300000003000000d0070000d007000001000000000000000000000000000000000000dd0100008b010000000000000000000000000000ffffffff00000000ffffffff000000000000000002000000000000000000000000000000000000000100000000000000000000000000";
/// Real outgoing miss body, damage `0`, raw status `2`
/// (`attack-handover-made-mobs-teleport-world.log:27659`).
const CAPTURE_MISS0: &str = "00000000ffffffff00000000960485984acfd1420000000000000000000001000000020000000100000000000000d1070000d107000000000000000000000000000000000000000000d70100008b0100000000000000000000000000000700000007000000ffffffff000000000000000002000000000000000000000000000000000000000100000000000000000000000000";
/// Real incoming echo, char `214`, claim `3`, server damage `3`
/// (`attack-handover-made-mobs-teleport-world.log:23857`).
const REMOTE_ECHO_HIT3: &str = "d600000000000000ffffffff03000000020021007971d1420000000000000000000003000000010000000300000003000000d0070000d007000001000000000000000000000000000000000000dd0100008b010000000000000000000000000000ffffffff00000000ffffffff000000000000000002000000000000000000000000000000000000000100000000000000000003000000";
/// Real incoming echo, char `213`, claim `1`, server damage `2`
/// (`attack-handover-made-mobs-teleport-world.log:26823`).
const REMOTE_ECHO_CLAIM1: &str = "d500000000000000ffffffff0100000002002100d6bbd1420000000000000000000001000000010000000100000001000000d4070000d4070000000000000000000000000000000000000000005b0100004f0100000000000000000000000000000700000007000000ffffffff000000000000000002000000000000000000000000000000000000000100000000000000000002000000";

#[test]
fn outgoing_opcode_and_offsets_are_the_pinned_shape() {
    assert_eq!(CLIENT_USER_HIT_OPCODE, 0x00E5);
    assert_eq!(USER_HIT_MIN_LEN, 147);
    assert_eq!(USER_HIT_ATTACK_INDEX_AT, 4);
    assert_eq!(USER_HIT_DAMAGE_AT, 8);
    assert_eq!(USER_HIT_STATUS_AT, 34);
    assert_eq!(USER_HIT_DAMAGE_MIRROR_AT, 42);
    assert_eq!(USER_HIT_MOB_ID_AT, 46);
    assert_eq!(USER_HIT_TEMPLATE_AT, 113);
}

#[test]
fn parses_all_three_real_user_hit_bodies() {
    for (hex, mob_object_id) in LOCAL_CAPTURES {
        let body = hitinfo(hex);
        assert_eq!(body.len(), USER_HIT_MIN_LEN, "captured body length");
        let parsed = parse_user_hit_local(&body).expect("147-byte 0x00E5 body");
        assert_eq!(parsed.attack_index, -1, "body/touch attack");
        assert_eq!(parsed.damage, 1, "the client's claimed damage");
        assert_eq!(parsed.status, 1, "native status before rewrite");
        assert_eq!(parsed.mob_object_id, mob_object_id, "mob object id");
        assert_eq!(parsed.mob_template_id, 2, "mob template id");
    }
}

#[test]
fn rewrites_all_three_real_bodies_to_miss() {
    for (hex, mob_object_id) in LOCAL_CAPTURES {
        let body = hitinfo(hex);
        let out = rewrite_user_hit_local_miss(&body).expect("valid body rewrites");
        assert_eq!(out.len(), body.len(), "length preserved");
        assert_eq!(u32(&out, USER_HIT_DAMAGE_AT), MISS_DAMAGE, "damage zeroed");
        assert_eq!(
            u32(&out, USER_HIT_STATUS_AT),
            MISS_STATUS,
            "status set to MISS"
        );
        assert_eq!(
            u32(&out, USER_HIT_ATTACK_INDEX_AT) as i32,
            -1,
            "attack index preserved"
        );
        assert_eq!(
            u32(&out, USER_HIT_MOB_ID_AT),
            mob_object_id,
            "mob object id preserved"
        );
        assert_eq!(
            u32(&out, USER_HIT_TEMPLATE_AT),
            2,
            "mob template id preserved"
        );
    }
}

#[test]
fn longer_user_hit_bodies_keep_their_trailing_bytes() {
    let mut body = hitinfo(CAPTURE_2004);
    body.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
    let out = rewrite_user_hit_local_miss(&body).expect("longer body rewrites");
    assert_eq!(out.len(), body.len());
    assert_eq!(&out[USER_HIT_MIN_LEN..], &[0xaa, 0xbb, 0xcc, 0xdd]);
    assert_eq!(u32(&out, USER_HIT_DAMAGE_AT), MISS_DAMAGE);
    assert_eq!(u32(&out, USER_HIT_STATUS_AT), MISS_STATUS);
}

#[test]
fn rejects_malformed_user_hit_bodies() {
    assert!(parse_user_hit_local(&[]).is_err());
    assert!(parse_user_hit_local(&hitinfo(CAPTURE_2004)[..USER_HIT_MIN_LEN - 1]).is_err());
    assert!(rewrite_user_hit_local_miss(&[0u8; USER_HIT_MIN_LEN - 1]).is_none());
}

#[test]
fn shape_predicates_accept_real_hitinfo_and_remote_prefix() {
    for (hex, _) in LOCAL_CAPTURES {
        assert!(
            is_user_hit_local_body(&hitinfo(hex)),
            "captured local HITINFO"
        );
    }
    let info = hitinfo(CAPTURE_2004);
    assert!(
        is_user_hit_remote_body(&remote_body(2004, &info)),
        "char id + captured HITINFO"
    );
    assert!(!is_user_hit_local_body(&hitinfo(CAPTURE_2004)[..146]));
    assert!(!is_user_hit_remote_body(&remote_body(2004, &info)[..150]));
}

#[test]
fn real_fixture_bodies_put_status_at_raw_34_and_damage_mirror_at_42() {
    let hit = hitinfo(CAPTURE_HIT3);
    assert_eq!(u32(&hit, USER_HIT_STATUS_AT), 1, "hit status");
    assert_eq!(u32(&hit, USER_HIT_DAMAGE_AT), 3);
    assert_eq!(u32(&hit, USER_HIT_DAMAGE_MIRROR_AT), 3, "mirror == damage");
    assert_eq!(u32(&hit, 30), u32(&hit, 38), "result amount duplicated");

    let miss = hitinfo(CAPTURE_MISS0);
    assert_eq!(u32(&miss, USER_HIT_STATUS_AT), 2, "miss status");
    assert_eq!(u32(&miss, USER_HIT_DAMAGE_AT), 0);
    assert_eq!(u32(&miss, USER_HIT_DAMAGE_MIRROR_AT), 0, "mirror == damage");
    assert_eq!(u32(&miss, 30), u32(&miss, 38), "result amount duplicated");
}

#[test]
fn shape_accepts_real_hit_miss_and_server_echo_bodies() {
    assert!(is_user_hit_local_body(&hitinfo(CAPTURE_HIT3)));
    assert!(is_user_hit_local_body(&hitinfo(CAPTURE_MISS0)));
    assert!(is_user_hit_remote_body(&bytes(REMOTE_ECHO_HIT3)));
    assert!(is_user_hit_remote_body(&bytes(REMOTE_ECHO_CLAIM1)));
}

#[test]
fn shape_rejects_status_outside_the_native_set() {
    let mut body = hitinfo(CAPTURE_MISS0);
    body[USER_HIT_STATUS_AT..USER_HIT_STATUS_AT + 4].copy_from_slice(&0u32.to_le_bytes());
    assert!(!is_user_hit_local_body(&body), "status 0");
    body[USER_HIT_STATUS_AT..USER_HIT_STATUS_AT + 4].copy_from_slice(&4u32.to_le_bytes());
    assert!(!is_user_hit_local_body(&body), "status 4");
}

#[test]
fn incoming_echo_rewrites_raw_status_and_server_damage_but_keeps_the_claim() {
    let body = bytes(REMOTE_ECHO_HIT3);
    let parsed = parse_user_hit_remote(&body).expect("151-byte echo");
    assert_eq!(parsed.char_id, 214);
    assert_eq!(parsed.attack_index, -1);
    assert_eq!(parsed.damage, 3, "the hurt client's claim at body 12");
    assert_eq!(parsed.status, 1, "raw status before rewrite");
    assert_eq!(parsed.mob_object_id, 2000);
    assert_eq!(parsed.mob_template_id, 2);

    let out = rewrite_user_hit_remote_miss(&body).expect("valid body rewrites");
    assert_eq!(u32(&out, USER_HIT_REMOTE_STATUS_AT), MISS_STATUS);
    assert_eq!(u32(&out, USER_HIT_REMOTE_DAMAGE_AT), MISS_DAMAGE);
    assert_eq!(u32(&out, 12), 3, "claim preserved");
    assert_eq!(
        u32(&out, USER_HIT_REMOTE_DAMAGE_MIRROR_AT),
        3,
        "claim mirror preserved"
    );
    assert_eq!(u32(&out, 0), 214, "character id preserved");
    assert_eq!(u32(&out, 34), 3, "result amount preserved");
    assert_eq!(u32(&out, 42), 3, "result amount duplicate preserved");
    assert_eq!(u32(&out, 50), 2000, "mob object id preserved");
    assert_eq!(u32(&out, 117), 2, "template id preserved");
}

#[test]
fn outgoing_rewrite_matches_the_natural_miss_fields() {
    let body = hitinfo(CAPTURE_HIT3);
    let out = rewrite_user_hit_local_miss(&body).expect("valid body rewrites");
    assert_eq!(u32(&out, USER_HIT_STATUS_AT), MISS_STATUS);
    assert_eq!(u32(&out, USER_HIT_DAMAGE_AT), MISS_DAMAGE);
    assert_eq!(u32(&out, USER_HIT_DAMAGE_MIRROR_AT), MISS_DAMAGE);
    assert_eq!(u32(&out, USER_HIT_ATTACK_INDEX_AT) as i32, -1);
    assert_eq!(u32(&out, USER_HIT_MOB_ID_AT), 2000);
    assert_eq!(u32(&out, USER_HIT_TEMPLATE_AT), 2);
    assert_eq!(u32(&out, 30), 3, "result amount preserved");
    assert_eq!(u32(&out, 38), 3, "result amount duplicate preserved");
}

#[test]
fn remote_rewrite_preserves_every_other_byte_and_trailing_bytes() {
    let mut body = bytes(REMOTE_ECHO_HIT3);
    body.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
    let out = rewrite_user_hit_remote_miss(&body).expect("longer body rewrites");
    assert_eq!(out.len(), body.len());
    assert_eq!(&out[USER_HIT_REMOTE_MIN_LEN..], &[0xaa, 0xbb, 0xcc, 0xdd]);
    for (i, (a, b)) in body.iter().zip(out.iter()).enumerate() {
        if !(USER_HIT_REMOTE_STATUS_AT..USER_HIT_REMOTE_STATUS_AT + 4).contains(&i)
            && !(USER_HIT_REMOTE_DAMAGE_AT..USER_HIT_REMOTE_DAMAGE_AT + 4).contains(&i)
        {
            assert_eq!(a, b, "byte {i} preserved");
        }
    }
}
