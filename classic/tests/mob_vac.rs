//! Offline checks for MSCW-derived mob-move/user-move path rewriting.

use std::fs;
use std::time::{Duration, Instant};

use maplestory_classic::fma::{
    ATTACK_OPCODE, FmaHook, MobTable, build_fma_body, is_skill_attack_body, parse_attack_body,
    parse_vac_control,
};
use maplestory_classic::mob_vac::{
    ForcedMob, ParkUpdate, build_broadcast_from_controller, build_broadcast_from_move,
    build_controller_release, element_carries_position, find_marker, is_mob_broadcast_body,
    is_mob_move_body, is_user_move_body, mob_offset, parse_mob_broadcast, parse_mob_controller,
    parse_mob_controller_release, parse_mob_ctrl_ack, parse_mob_move, parse_user_move,
    rewrite_mob_broadcast, rewrite_mob_move, update_forced, user_element_len,
};
use maplestory_classic::packet::{Direction, Header, Packet, u16};
use maplestory_classic::relay::Hook;

const ATTACK238_HEX: &str = concat!(
    "0201000000000000000000000000000000110000009fae340801040000000558",
    "3f01de023f0200000000de023f02000000000000000000000000000000000000",
    "0000000000000000000100000001000000000a0055736572204d656c65653101",
    "0000000000000000000000000000000100000000000000000000005fd7210107",
    "0000000100001c0000000000000001000007f9023f02fb023f0206032a023101",
    "0000000000000100000700000000000101dc02160215033f02a4a632b13cd11c",
    "b7a4a632b1040000000000fc34e154010000006772f6b402000000dcca5b8507",
    "0000008b2dc52e000080e8da8f00"
);
const ON_ALIVE_REQ_HEX: &str = concat!(
    "6400000015cd5b075520000000000000000040feffff15cd5b070000000000000000",
    "0000000000000000b979379e0000000015cd5b07000000000000000015cd5b072e",
    "1e3a6865ae9bd78d43e61563975bfcc67e7927000000000000000015cd5b076b0900",
    "5c6f09005c9cca96aa15cd5b0701f5b02f000000000044d83100000000000a11d38b",
    "0d0000000d00000000000000"
);
const SKILL_ATTACK_HEX: &str = concat!(
    "0c0f1d01010000ff00000000000000000000000000000000000001000000ccddff00ccddff",
    "005087d93c00000000010000000019114f010000000001000019114f0100000000250000",
    "0000000000000438040000000000000faa8ebe57f5c29925000000000000000000000000",
    "0003000000010000b6256203"
);
const MOB_ONE_HEX: &str = concat!(
    "8c7a2001010000ff00000000000000000000000000000000000001000000ccddff00ccddff",
    "005087d93c00000000010000000067136fff00000000010000a8136fff3e0000009c0000",
    "00000000000238040000000faa8ebe809c4a2d9c0000002267393d000000000300000000",
    "0100006e8ff403"
);
const MOB_TWO_HEX: &str = concat!(
    "d17b2001010000ff00000000000000000000000000000000000001000000ccddff00ccddff",
    "005087d93c000000000100000000d8136fff000000000200000a146fff3e0000009a0000",
    "0000000000024d03000019146fff3e0000009b0000000000000002eb000000000faa8ebe",
    "ebd3599d9b0000002267393d0000000003000000000100006e8ff403"
);
const USER_ONE_HEX: &str = concat!(
    "0127bf45b0ad193f0100000000006f11b50196000000010000bc11b5019600000074000000",
    "0000ffff02fe010011444444444444444404"
);
const USER_LIVE_HEX: &str = concat!(
    "012be41e72ecf1c7040000000000e0038805960000000100002d04880596000000cb0000",
    "000000ffff02fe010011444444444444444404"
);
const USER_REJOIN_HEX: &str = concat!(
    "015affe03d9e0fcb040000000000a412850200000000010000a4124b0200000000ffff00000000",
    "ffff10fe010011222022222222222202"
);
const MOB_REJOIN_HEX: &str = concat!(
    "a8232401010000ff00000000000000000000000000000000000001000000ccddff00ccddff005087d93c",
    "000000000200000000970ff30200000000020000d20ff30283000000100000000000000002ee010000",
    "1f10f302830000000f00000000000000024a020000000faa8ebec206cfc90f000000000000000000000003",
    "00000000010000ecfdca04"
);
const MOB_BROADCAST_HEX: &str = concat!(
    "edef260100ff00000000000000000000000000000000000000000000800e4f01000000000200006a0e4f01",
    "c2ff0000ef00000000000000035d0100003c0e4f01c2ff0000f90000000000000003db020000"
);
const USER_MOVE5_HEX: &str = "015affe03dec4b04050000000000a412770200000000010000a4123a0200000000ffff00000000ffff10fe0100112222222222222202";
const USER_MOVE8_HEX: &str = "015affe03d14173b080000000000a4129e0200000000010000a412610200000000ffff00000000ffff10fe010011222222222222222202";
const USER_FIVE_HEX: &str = concat!(
    "0127bf45b0bb0b3f01000000000034117d010000000005000034117e0100003c0000000000",
    "0000ffff061e00000a01003411a9010000a401000000000000ffff06b40000003411b501",
    "00000000000000000000ffff06190000003411b50100000000680000000000ffff04130100",
    "11000000000000000000"
);
/// Live server-to-client controller/enter body (311 bytes, opcode not part of body).
const CONTROLLER_HEX: &str = concat!(
    "01e4b561010106000000000000e0ff00000000830000000080ffff0000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "000000000000000000000000000000000000006bca0000000000000000000000",
    "0000000000000000000000000000000000000000000000006bca000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000006bca",
    "0000000000000000000000004610230004a200af0000ff081123006400000085",
    "0000000000000000000000000000000000000000000000ffffffff0000000000",
    "0000007400000000640000000000000000000000000000000000000000000000",
    "00000000000000000000000000000000000036c0000000",
);
/// Live `MobCtrlAck` body (26 bytes): oid, move id, flag, MP, skill id, skill level,
/// then the two discarded u32s and trailing u8 from `mob_ctrl_ack_with`.
const CTRL_ACK_HEX: &str = "c660960101000000000000000000000000000000000000000000";

fn hex_bytes(value: &str) -> Vec<u8> {
    hex::decode(value).expect("test hex")
}

fn op_bytes(op: u16) -> Vec<u8> {
    op.to_le_bytes().to_vec()
}

fn packet(direction: Direction, plaintext: Vec<u8>) -> Packet {
    Packet {
        direction,
        header: Header {
            a: 0,
            b: 0,
            payload_len: plaintext.len(),
            header_len: 4,
            expected_a: 0,
        },
        iv: vec![0, 0, 0, 0],
        ciphertext: plaintext.clone(),
        plaintext,
    }
}

fn i16_at(data: &[u8], off: usize) -> i16 {
    i16::from_le_bytes([data[off], data[off + 1]])
}

fn synthetic_mob_without_foothold() -> Vec<u8> {
    let live = hex_bytes(MOB_ONE_HEX);
    let mut body = live[..47].to_vec();
    let mut head = vec![0u8; 14];
    head[4..6].copy_from_slice(&1000i16.to_le_bytes());
    head[6..8].copy_from_slice(&200i16.to_le_bytes());
    head[12..14].copy_from_slice(&1i16.to_le_bytes());
    body.extend_from_slice(&head);
    body.push(0x01);
    body.extend_from_slice(&1000i16.to_le_bytes());
    body.extend_from_slice(&200i16.to_le_bytes());
    body.extend_from_slice(&[0u8; 4]);
    body.extend_from_slice(&[0u8; 34]);
    assert_eq!(body.len(), 104);
    assert_eq!(find_marker(&body), Some(30));
    body
}

fn broadcast_body(object_id: u32, x: i16, y: i16) -> Vec<u8> {
    let mut body = hex_bytes(MOB_BROADCAST_HEX);
    body[0..4].copy_from_slice(&object_id.to_le_bytes());
    body[28..30].copy_from_slice(&x.to_le_bytes());
    body[30..32].copy_from_slice(&y.to_le_bytes());
    body[60..62].copy_from_slice(&x.to_le_bytes());
    body[62..64].copy_from_slice(&y.to_le_bytes());
    assert!(is_mob_broadcast_body(&body));
    body
}

#[test]
fn parse_one_mob_move() {
    let mob = parse_mob_move(&hex_bytes(MOB_ONE_HEX)).expect("parse");
    assert_eq!(mob.object_id, 0x01207A8C);
    assert_eq!(mob.path_start, 47);
    assert_eq!(mob.head_x, 4967);
    assert_eq!(mob.head_y, -145);
    assert_eq!(mob.element_count, 1);
    assert_eq!(mob.elements.len(), 1);
    assert_eq!(mob.elements[0].start, 61);
    assert_eq!(mob.elements[0].len, 21);
    assert_eq!(mob.end_x, 5032);
    assert_eq!(mob.end_y, -145);
    assert_eq!(mob.end_foothold, Some(156));
    assert_eq!(mob.path_end, 82);
}

#[test]
fn parse_mob_move_accepts_live_sequence() {
    let mut body = hex_bytes(MOB_ONE_HEX);
    body[4..6].copy_from_slice(&2u16.to_le_bytes());
    let mob = parse_mob_move(&body).expect("live sequence parse");
    assert_eq!(mob.object_id, 0x01207A8C);
    assert_eq!(mob.element_count, 1);
    assert_eq!(mob.end_x, 5032);
    assert_eq!(mob.end_y, -145);
}

#[test]
fn parse_server_mob_broadcast() {
    let body = hex_bytes(MOB_BROADCAST_HEX);
    assert!(is_mob_broadcast_body(&body));
    let broadcast = parse_mob_broadcast(&body).expect("broadcast parse");
    assert_eq!(broadcast.object_id, 0x0126efed);
    assert_eq!(broadcast.head_x, 3712);
    assert_eq!(broadcast.head_y, 335);
    assert_eq!(broadcast.element_count, 2);
    assert_eq!(broadcast.end_x, 3644);
    assert_eq!(broadcast.end_y, 335);
    assert_eq!(broadcast.end_foothold, Some(249));
}

#[test]
fn rewrite_server_mob_broadcast_x_only() {
    let body = hex_bytes(MOB_BROADCAST_HEX);
    let broadcast = parse_mob_broadcast(&body).expect("broadcast parse");
    let out = rewrite_mob_broadcast(&body, &broadcast, 4772, 455, 116, false).expect("rewrite");
    let rewritten = parse_mob_broadcast(&out).expect("rewritten parse");
    assert_eq!(rewritten.head_x, 4772);
    assert_eq!(rewritten.head_y, 455);
    assert_eq!(rewritten.end_x, 4772);
    assert_eq!(rewritten.end_y, 455);
    assert_eq!(rewritten.end_foothold, Some(249));
}

#[test]
fn rewrite_server_mob_broadcast_y_syncs_foothold() {
    let body = hex_bytes(MOB_BROADCAST_HEX);
    let broadcast = parse_mob_broadcast(&body).expect("broadcast parse");
    let out = rewrite_mob_broadcast(&body, &broadcast, 4772, 455, 116, true).expect("rewrite");
    let rewritten = parse_mob_broadcast(&out).expect("rewritten parse");
    assert_eq!(rewritten.head_x, 4772);
    assert_eq!(rewritten.head_y, 455);
    assert_eq!(rewritten.end_x, 4772);
    assert_eq!(rewritten.end_y, 455);
    assert_eq!(rewritten.end_foothold, Some(116));
}

#[test]
fn parse_two_mob_move_elements() {
    let mob = parse_mob_move(&hex_bytes(MOB_TWO_HEX)).expect("parse");
    assert_eq!(mob.object_id, 0x01207BD1);
    assert_eq!(mob.element_count, 2);
    assert_eq!(
        mob.elements.iter().map(|e| e.start).collect::<Vec<_>>(),
        vec![61, 82]
    );
    assert_eq!(mob.end_x, 5145);
    assert_eq!(mob.end_y, -145);
    assert_eq!(mob.end_foothold, Some(155));
    assert_eq!(mob.path_end, 103);
}

#[test]
fn parse_user_move_one_element() {
    let user = parse_user_move(&hex_bytes(USER_ONE_HEX)).expect("parse");
    assert_eq!(user.element_count, 1);
    assert_eq!(user.x, 4540);
    assert_eq!(user.y, 437);
    assert_eq!(user.foothold, Some(116));
    assert_eq!(user.path_end, 45);
}

#[test]
fn parse_user_move_live_body() {
    let body = hex_bytes(USER_LIVE_HEX);
    assert!(is_user_move_body(&body));
    let user = parse_user_move(&body).expect("live user parse");
    assert_eq!(user.x, 1069);
    assert_eq!(user.y, 1416);
    assert_eq!(user.foothold, Some(203));
    assert_eq!(user.element_count, 1);
}

#[test]
fn parse_user_move_five_elements() {
    let user = parse_user_move(&hex_bytes(USER_FIVE_HEX)).expect("parse");
    assert_eq!(user.element_count, 5);
    // The vendor walk reads the truncated fifth element's position and stops.
    assert_eq!(user.x, -256);
    assert_eq!(user.y, 1279);
    assert_eq!(user.foothold, Some(4404));
    assert_eq!(user.path_end, 102);
}

#[test]
fn user_move_element_table_matches_vendor() {
    assert_eq!(user_element_len(0x01), 9);
    assert_eq!(user_element_len(0x0a), 15);
    assert_eq!(user_element_len(0x37), 21);
    assert_eq!(user_element_len(0x44), 21);
    assert_eq!(user_element_len(0x4e), 21);
    assert!(!element_carries_position(0x01));
    assert!(element_carries_position(0x0a));
    assert!(element_carries_position(0x37));
    assert!(element_carries_position(0x44));
    assert!(element_carries_position(0x4e));
    assert!(!element_carries_position(0x19));
    assert!(!element_carries_position(0x30));
}

#[test]
fn parse_user_move_log_shape_uses_last_carried_position() {
    let body = hex_bytes(concat!(
        "015affe03d344e3e080000000000f913f3020000000002000a0600f913f30200000000010000000000",
        "ffff04fe010011000000000000000000"
    ));
    let user = parse_user_move(&body).expect("log-shaped user move");
    assert_eq!(user.element_count, 2);
    assert_eq!(user.path_end, 39);
    assert_eq!(user.x, -256);
    assert_eq!(user.y, 1279);
    assert_eq!(user.foothold, None);
}

#[test]
fn shape_detection() {
    assert!(is_user_move_body(&hex_bytes(USER_ONE_HEX)));
    assert!(!is_user_move_body(&hex_bytes(ATTACK238_HEX)));
    assert!(!is_user_move_body(&hex_bytes(ON_ALIVE_REQ_HEX)));
    assert!(!is_user_move_body(&hex_bytes(SKILL_ATTACK_HEX)));
    assert!(!is_user_move_body(&hex_bytes(MOB_ONE_HEX)));

    assert!(is_mob_move_body(&hex_bytes(MOB_ONE_HEX)));
    assert!(!is_mob_move_body(&hex_bytes(SKILL_ATTACK_HEX)));
    assert!(!is_mob_move_body(&hex_bytes(USER_ONE_HEX)));
    assert!(!is_mob_move_body(&hex_bytes(ATTACK238_HEX)));
    assert!(!is_mob_move_body(&hex_bytes(ON_ALIVE_REQ_HEX)));
}

#[test]
fn rewrite_x_only_mob_move() {
    let body = hex_bytes(MOB_ONE_HEX);
    let mob = parse_mob_move(&body).expect("parse");
    let out = rewrite_mob_move(&body, &mob, 4972, -145, 156, false).expect("rewrite");
    let rewritten = parse_mob_move(&out).expect("parse rewritten");
    assert_eq!(rewritten.head_x, 4972);
    assert_eq!(rewritten.head_y, -145);
    assert_eq!(rewritten.end_x, 4972);
    assert_eq!(rewritten.end_y, -145);
    assert_eq!(rewritten.end_foothold, Some(156));
}

#[test]
fn rewrite_y_syncs_foothold() {
    let body = hex_bytes(MOB_ONE_HEX);
    let mob = parse_mob_move(&body).expect("parse");
    let out = rewrite_mob_move(&body, &mob, 4972, -85, 116, true).expect("rewrite");
    let rewritten = parse_mob_move(&out).expect("parse rewritten");
    assert_eq!(rewritten.end_x, 4972);
    assert_eq!(rewritten.end_y, -85);
    assert_eq!(rewritten.end_foothold, Some(116));
    assert_eq!(rewritten.element_count, 1);
}

#[test]
fn rewrite_appends_foothold_element_when_missing() {
    let body = synthetic_mob_without_foothold();
    let mob = parse_mob_move(&body).expect("parse");
    assert_eq!(mob.end_foothold, None);
    let out = rewrite_mob_move(&body, &mob, 1060, 260, 116, true).expect("rewrite");
    assert_eq!(out.len(), body.len() + 21);
    let rewritten = parse_mob_move(&out).expect("parse rewritten");
    assert_eq!(rewritten.element_count, 2);
    assert_eq!(
        rewritten
            .elements
            .iter()
            .map(|e| e.start)
            .collect::<Vec<_>>(),
        vec![61, 70]
    );
    assert_eq!(rewritten.end_x, 1060);
    assert_eq!(rewritten.end_y, 260);
    assert_eq!(rewritten.end_foothold, Some(116));
}

#[test]
fn update_forced_glides_toward_player() {
    let now = std::time::Instant::now();
    let forced = ForcedMob::new(
        5032,
        -145,
        156,
        now - std::time::Duration::from_secs_f64(0.5),
    );
    let updated = update_forced(
        Some(forced),
        ParkUpdate {
            mob_x: 5032,
            mob_y: -145,
            mob_foothold: Some(156),
            player_x: 4540,
            player_y: 437,
            player_foothold: Some(116),
            speed: 120.0,
            hold_y: false,
            sync_foothold: false,
            slot: 0,
            now,
        },
    );
    assert_eq!(updated.x, 4972.0);
    assert_eq!(updated.y, -145.0);
    assert_eq!(updated.foothold, 156);
}

#[test]
fn parking_slots_are_distinct_and_outside_the_stack_box() {
    let mut seen = std::collections::HashSet::new();
    let cells: Vec<(i16, i16)> = (0..256).map(mob_offset).collect();
    for (slot, cell) in cells.iter().enumerate() {
        assert!(seen.insert(*cell), "slot {slot} collides at {cell:?}");
    }
    assert_eq!(mob_offset(0), (0, 0));
    for (i, a) in cells.iter().enumerate() {
        for b in &cells[i + 1..] {
            assert!(
                (i32::from(a.0) - i32::from(b.0)).abs() > 25
                    || (i32::from(a.1) - i32::from(b.1)).abs() > 25,
                "slots {a:?} and {b:?} are within the server's 25 px stack box"
            );
        }
    }
}

#[test]
fn parking_slots_are_ordered_nearest_first() {
    let mut previous = 0i64;
    for slot in 1..256 {
        let (x, y) = mob_offset(slot);
        let distance = i64::from(x) * i64::from(x) + i64::from(y) * i64::from(y);
        assert!(
            distance >= previous,
            "slot {slot} at ({x},{y}) is closer than an earlier slot"
        );
        previous = distance;
    }
    let (x, y) = mob_offset(1);
    assert_eq!(
        i64::from(x) * i64::from(x) + i64::from(y) * i64::from(y),
        676
    );
}

#[test]
fn hook_updates_player_position_and_rewrites_mob_move() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false);
    let mut user_packet = op_bytes(0x4583);
    user_packet.extend_from_slice(&hex_bytes(USER_ONE_HEX));
    let out = hook
        .apply(&packet(Direction::ClientToServer, user_packet))
        .expect("user out")
        .to_server;
    assert_eq!(out.len(), 1);
    assert_eq!(hook.player_pos, Some((4540, 437, Some(116))));

    let mut mob_packet = op_bytes(0x69ea);
    mob_packet.extend_from_slice(&hex_bytes(MOB_ONE_HEX));
    let out = hook
        .apply(&packet(Direction::ClientToServer, mob_packet))
        .expect("mob out")
        .to_server;
    assert_eq!(out.len(), 1);
    assert_eq!(u16(&out[0], 0), 0x69ea);
    let rewritten = parse_mob_move(&out[0][2..]).expect("parse rewritten");
    assert_eq!(rewritten.head_x, 4972);
    assert_eq!(rewritten.head_y, -145);
    assert_eq!(rewritten.end_x, 4972);
    assert_eq!(rewritten.end_y, -145);
    assert_eq!(rewritten.end_foothold, Some(156));
    assert_eq!(hook.mob_park_rewrites, 1);
}

#[test]
fn hook_rewrites_server_broadcast_toward_player() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, true, true);
    let mut user_packet = op_bytes(0x4583);
    user_packet.extend_from_slice(&hex_bytes(USER_ONE_HEX));
    hook.apply(&packet(Direction::ClientToServer, user_packet))
        .expect("user out");
    assert_eq!(hook.player_pos, Some((4540, 437, Some(116))));

    let mut broadcast = op_bytes(0x03D7);
    broadcast.extend_from_slice(&hex_bytes(MOB_BROADCAST_HEX));
    let out = hook
        .apply(&packet(Direction::ServerToClient, broadcast.clone()))
        .expect("broadcast out")
        .to_client;
    assert_eq!(out.len(), 1);
    assert_eq!(u16(&out[0], 0), 0x03D7);
    let rewritten = parse_mob_broadcast(&out[0][2..]).expect("rewritten broadcast");
    assert_eq!(rewritten.head_x, 3704);
    assert_eq!(rewritten.head_y, 395);
    assert_eq!(rewritten.end_x, 3704);
    assert_eq!(rewritten.end_y, 395);
    assert_eq!(rewritten.end_foothold, Some(116));
    assert_eq!(hook.mob_broadcast_rewrites, 1);
}

#[test]
fn hook_dry_run_forwards_unchanged_server_broadcast() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, true, true)
        .with_mob_park_dry_run(true);
    let mut user_packet = op_bytes(0x4583);
    user_packet.extend_from_slice(&hex_bytes(USER_ONE_HEX));
    hook.apply(&packet(Direction::ClientToServer, user_packet))
        .expect("user out");
    assert_eq!(hook.player_pos, Some((4540, 437, Some(116))));

    let mut broadcast = op_bytes(0x03D7);
    broadcast.extend_from_slice(&hex_bytes(MOB_BROADCAST_HEX));
    let out = hook
        .apply(&packet(Direction::ServerToClient, broadcast.clone()))
        .expect("broadcast out")
        .to_client;
    assert_eq!(out.len(), 1);
    assert_eq!(out[0], broadcast);
    assert_eq!(hook.mob_broadcast_rewrites, 0);
    assert_eq!(hook.mob_park_dry_broadcasts.len(), 1);
    assert!(hook.mob_park_dry_broadcasts.contains(&0x0126efed));
    let unchanged = parse_mob_broadcast(&out[0][2..]).expect("parse unchanged broadcast");
    assert_eq!(unchanged.end_x, 3644);
    assert_eq!(unchanged.end_y, 335);
    assert_eq!(unchanged.end_foothold, Some(249));
}

#[test]
fn hook_dry_run_forwards_unchanged_mob_move() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false)
        .with_mob_park_dry_run(true);
    let mut user_packet = op_bytes(0x4583);
    user_packet.extend_from_slice(&hex_bytes(USER_ONE_HEX));
    hook.apply(&packet(Direction::ClientToServer, user_packet))
        .expect("user out");
    let mut mob_packet = op_bytes(0x69ea);
    mob_packet.extend_from_slice(&hex_bytes(MOB_ONE_HEX));
    let out = hook
        .apply(&packet(Direction::ClientToServer, mob_packet.clone()))
        .expect("mob out")
        .to_server;
    assert_eq!(out.len(), 1);
    assert_eq!(out[0], mob_packet);
    assert_eq!(hook.mob_park_rewrites, 0);
    assert_eq!(hook.mob_park_dry_runs, 1);
    let unchanged = parse_mob_move(&out[0][2..]).expect("parse unchanged");
    assert_eq!(unchanged.end_x, 5032);
}

#[test]
fn hook_dry_run_live_rejoin_bodies() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false)
        .with_mob_park_dry_run(true);
    let mut user_packet = op_bytes(0x760d);
    user_packet.extend_from_slice(&hex_bytes(USER_REJOIN_HEX));
    hook.apply(&packet(Direction::ClientToServer, user_packet))
        .expect("live user out");
    assert_eq!(hook.player_pos, Some((4772, 587, Some(-1))));
    let mut mob_packet = op_bytes(0x4ba6);
    mob_packet.extend_from_slice(&hex_bytes(MOB_REJOIN_HEX));
    let out = hook
        .apply(&packet(Direction::ClientToServer, mob_packet.clone()))
        .expect("live mob out")
        .to_server;
    assert_eq!(out.len(), 1);
    assert_eq!(out[0], mob_packet);
    assert_eq!(hook.mob_park_rewrites, 0);
    assert_eq!(hook.mob_park_dry_runs, 1);
    let unchanged = parse_mob_move(&out[0][2..]).expect("parse unchanged");
    assert_eq!(unchanged.end_x, 4127);
    assert_eq!(unchanged.end_y, 755);
}

#[test]
fn hook_limit_stops_after_one_rewrite() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false)
        .with_mob_park_limit(1);
    let mut user_packet = op_bytes(0x4583);
    user_packet.extend_from_slice(&hex_bytes(USER_ONE_HEX));
    hook.apply(&packet(Direction::ClientToServer, user_packet))
        .expect("user out");
    let mut mob_packet = op_bytes(0x69ea);
    mob_packet.extend_from_slice(&hex_bytes(MOB_ONE_HEX));
    let first = hook
        .apply(&packet(Direction::ClientToServer, mob_packet.clone()))
        .expect("first mob")
        .to_server;
    assert_ne!(first[0], mob_packet);
    assert_eq!(hook.mob_park_rewrites, 1);
    let second = hook
        .apply(&packet(Direction::ClientToServer, mob_packet.clone()))
        .expect("second mob")
        .to_server;
    assert_eq!(second[0], mob_packet);
    assert_eq!(hook.mob_park_rewrites, 1);
}

#[test]
fn hook_same_foothold_skips_mismatched() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false)
        .with_mob_park_same_foothold(true);
    let mut user_packet = op_bytes(0x760d);
    user_packet.extend_from_slice(&hex_bytes(USER_REJOIN_HEX));
    hook.apply(&packet(Direction::ClientToServer, user_packet))
        .expect("user out");
    assert_eq!(hook.player_pos, Some((4772, 587, Some(-1))));
    let mut mob_packet = op_bytes(0x4ba6);
    mob_packet.extend_from_slice(&hex_bytes(MOB_REJOIN_HEX));
    let out = hook
        .apply(&packet(Direction::ClientToServer, mob_packet.clone()))
        .expect("mob out")
        .to_server;
    assert_eq!(out[0], mob_packet);
    assert_eq!(hook.mob_park_rewrites, 0);
}

#[test]
fn hook_same_foothold_rewrites_matching() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false)
        .with_mob_park_same_foothold(true);
    let mut user_body = hex_bytes(USER_REJOIN_HEX);
    user_body[33..35].copy_from_slice(&15i16.to_le_bytes());
    let mut user_packet = op_bytes(0x760d);
    user_packet.extend_from_slice(&user_body);
    hook.apply(&packet(Direction::ClientToServer, user_packet))
        .expect("user out");
    assert_eq!(hook.player_pos, Some((4772, 587, Some(15))));
    let mut mob_packet = op_bytes(0x4ba6);
    mob_packet.extend_from_slice(&hex_bytes(MOB_REJOIN_HEX));
    let out = hook
        .apply(&packet(Direction::ClientToServer, mob_packet.clone()))
        .expect("mob out")
        .to_server;
    assert_ne!(out[0], mob_packet);
    assert_eq!(hook.mob_park_rewrites, 1);
}

#[test]
fn hook_y_mode_rewrites_y_and_foothold() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, true, true);
    let mut user_packet = op_bytes(0x4583);
    user_packet.extend_from_slice(&hex_bytes(USER_ONE_HEX));
    hook.apply(&packet(Direction::ClientToServer, user_packet))
        .expect("user out");
    let mut mob_packet = op_bytes(0x69ea);
    mob_packet.extend_from_slice(&hex_bytes(MOB_ONE_HEX));
    let out = hook
        .apply(&packet(Direction::ClientToServer, mob_packet))
        .expect("mob out")
        .to_server;
    let rewritten = parse_mob_move(&out[0][2..]).expect("parse rewritten");
    assert_eq!(rewritten.end_x, 4972);
    assert_eq!(rewritten.end_y, -85);
    assert_eq!(rewritten.end_foothold, Some(116));
}

#[test]
fn hook_appends_foothold_for_y_mode() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, true, true);
    let mut user_packet = op_bytes(0x4583);
    user_packet.extend_from_slice(&hex_bytes(USER_ONE_HEX));
    hook.apply(&packet(Direction::ClientToServer, user_packet))
        .expect("user out");
    let body = synthetic_mob_without_foothold();
    let mut mob_packet = op_bytes(0x69ea);
    mob_packet.extend_from_slice(&body);
    let out = hook
        .apply(&packet(Direction::ClientToServer, mob_packet))
        .expect("mob out")
        .to_server;
    let rewritten = parse_mob_move(&out[0][2..]).expect("parse rewritten");
    assert_eq!(rewritten.element_count, 2);
    assert_eq!(rewritten.end_x, 1060);
    assert_eq!(rewritten.end_y, 260);
    assert_eq!(rewritten.end_foothold, Some(116));
}

#[test]
fn parse_live_user_move_body8_five() {
    let user = parse_user_move(&hex_bytes(USER_MOVE5_HEX)).expect("live user move body8=5");
    assert_eq!(user.x, 4772);
    assert_eq!(user.y, 570);
    assert_eq!(user.foothold, Some(-1));
}

#[test]
fn parse_live_user_move_body8_eight() {
    let user = parse_user_move(&hex_bytes(USER_MOVE8_HEX)).expect("live user move body8=8");
    assert_eq!(user.x, 4772);
    assert_eq!(user.y, 609);
    assert_eq!(user.foothold, Some(-1));
    assert_eq!(user.element_count, 1);
}

#[test]
fn parse_user_move_accepts_body9_one() {
    let mut body = hex_bytes(USER_MOVE5_HEX);
    body[9] = 1;
    assert!(is_user_move_body(&body));
    let user = parse_user_move(&body).expect("live user move body9=1");
    assert_eq!(user.x, 4772);
    assert_eq!(user.y, 570);
    assert_eq!(user.foothold, Some(-1));
}

#[test]
fn parse_vac_control_reads_keys() {
    let control = parse_vac_control("enabled=1\nlimit=0\nspeed=120\ny=1\nfh=0\nsame_foothold=1\n");
    assert_eq!(control.enabled, Some(true));
    assert_eq!(control.limit, Some(0));
    assert_eq!(control.speed, Some(120.0));
    assert_eq!(control.hold_y, Some(true));
    assert_eq!(control.sync_foothold, Some(false));
    assert_eq!(control.same_foothold, Some(true));
}

#[test]
fn control_file_toggles_mob_park_and_resets_limit() {
    let path =
        std::env::temp_dir().join(format!("maplestory-vac-control-{}.txt", std::process::id()));
    fs::write(&path, "enabled=1\nlimit=1\nspeed=120\ny=0\nfh=0\n").expect("control write");
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(false, 120.0, false, false)
        .with_control_file(Some(path.clone()));
    hook.control_last_check = Instant::now() - Duration::from_secs(1);
    let mut user_packet = op_bytes(0x4583);
    user_packet.extend_from_slice(&hex_bytes(USER_ONE_HEX));
    hook.apply(&packet(Direction::ClientToServer, user_packet))
        .expect("user out");
    assert!(hook.mob_park);
    assert!(!hook.mob_park_hold_y);
    assert!(!hook.mob_park_sync_foothold);
    let mut mob_packet = op_bytes(0x69ea);
    mob_packet.extend_from_slice(&hex_bytes(MOB_ONE_HEX));
    let first = hook
        .apply(&packet(Direction::ClientToServer, mob_packet.clone()))
        .expect("first mob")
        .to_server;
    assert_ne!(first[0], mob_packet);
    assert_eq!(hook.mob_park_rewrites, 1);

    fs::write(&path, "enabled=0\nlimit=1\nspeed=120\ny=0\nfh=0\n").expect("control write");
    hook.control_last_check = Instant::now() - Duration::from_secs(1);
    let second = hook
        .apply(&packet(Direction::ClientToServer, mob_packet.clone()))
        .expect("second mob")
        .to_server;
    assert_eq!(second[0], mob_packet);
    assert!(!hook.mob_park);
    assert_eq!(hook.mob_park_rewrites, 1);

    fs::write(&path, "enabled=1\nlimit=1\nspeed=120\ny=0\nfh=0\n").expect("control write");
    hook.control_last_check = Instant::now() - Duration::from_secs(1);
    let third = hook
        .apply(&packet(Direction::ClientToServer, mob_packet.clone()))
        .expect("third mob")
        .to_server;
    assert_ne!(third[0], mob_packet);
    assert!(hook.mob_park);
    assert_eq!(hook.mob_park_rewrites, 1);
    let _ = fs::remove_file(path);
}

#[test]
fn attack_server_positions_rewrite_controlled_target_to_forced_slot() {
    let mut table = MobTable::new();
    let mut spawn = op_bytes(0x043C);
    spawn.extend_from_slice(&0x0121D75Fu32.to_le_bytes());
    spawn.extend_from_slice(&0u32.to_le_bytes());
    table.feed(&packet(Direction::ServerToClient, spawn));
    let mut spawn = op_bytes(0x043C);
    spawn.extend_from_slice(&0x0121D819u32.to_le_bytes());
    spawn.extend_from_slice(&0u32.to_le_bytes());
    table.feed(&packet(Direction::ServerToClient, spawn));
    let mut hook = FmaHook::new(table, true, 2, 0.0, true, true)
        .with_mob_park(true, 120.0, true, true)
        .with_attack_server_positions(true);
    let mut user_packet = op_bytes(0x4583);
    user_packet.extend_from_slice(&hex_bytes(USER_REJOIN_HEX));
    hook.apply(&packet(Direction::ClientToServer, user_packet))
        .expect("user out");
    let mut mob_body = hex_bytes(MOB_REJOIN_HEX);
    mob_body[0..4].copy_from_slice(&0x0121D75Fu32.to_le_bytes());
    let mut mob_packet = op_bytes(0x69ea);
    mob_packet.extend_from_slice(&mob_body);
    hook.apply(&packet(Direction::ClientToServer, mob_packet))
        .expect("mob out");
    let forced = hook.forced_mobs.get(&0x0121D75F).expect("forced mob");
    let x = forced.x.round() as i16;
    let y = forced.y.round() as i16;
    let attack_body = hex_bytes(ATTACK238_HEX);
    let origin_x = i16_at(&attack_body, 34);
    let origin_y = i16_at(&attack_body, 36);
    let mut attack = op_bytes(0x5942);
    attack.extend_from_slice(&attack_body);
    let out = hook
        .apply(&packet(Direction::ClientToServer, attack))
        .expect("attack out")
        .to_server;
    let parsed = parse_attack_body(&out[0][2..]).expect("parse rewritten attack");
    assert_eq!(parsed.target_count, 2);
    assert_eq!(parsed.targets[0].object_id, 0x0121D75F);
    assert_eq!(parsed.targets[1].object_id, 0x0121D819);
    assert_eq!(i16_at(&parsed.targets[0].raw, 23), x);
    assert_eq!(i16_at(&parsed.targets[0].raw, 25), y);
    assert_eq!(i16_at(&parsed.targets[0].raw, 27), x);
    assert_eq!(i16_at(&parsed.targets[0].raw, 29), y);
    assert_eq!(i16_at(&parsed.targets[1].raw, 23), origin_x);
    assert_eq!(i16_at(&parsed.targets[1].raw, 25), origin_y);
    assert_eq!(i16_at(&parsed.targets[1].raw, 27), origin_x);
    assert_eq!(i16_at(&parsed.targets[1].raw, 29), origin_y);
    let original = parse_attack_body(&attack_body).expect("parse original attack");
    assert_eq!(parsed.targets[0].t14, original.targets[0].t14);
    assert_eq!(parsed.targets[1].t14, original.targets[0].t14);
    assert_eq!(parsed.targets[0].hit_count, original.targets[0].hit_count);
    assert_eq!(parsed.targets[1].hit_count, original.targets[0].hit_count);
    assert_eq!(parsed.targets[0].hits, original.targets[0].hits);
    assert_eq!(parsed.targets[1].hits, original.targets[0].hits);
    assert_eq!(parsed.trailer, original.trailer);
    assert_eq!(parsed.target_head[4..], original.target_head[4..]);
}

#[test]
fn mob_move_body_is_not_a_skill_attack_and_is_forwarded_unchanged() {
    let body = hex_bytes(MOB_ONE_HEX);
    assert!(!is_skill_attack_body(&body));
    let mut table = MobTable::new();
    let mut spawn = op_bytes(0x043C);
    spawn.extend_from_slice(&0x01207A8Cu32.to_le_bytes());
    spawn.extend_from_slice(&0u32.to_le_bytes());
    table.feed(&packet(Direction::ServerToClient, spawn));
    let mut hook = FmaHook::new(table, false, 255, 0.0, true, true);
    let mut mob_packet = op_bytes(0x03E2);
    mob_packet.extend_from_slice(&body);
    let out = hook
        .apply(&packet(Direction::ClientToServer, mob_packet.clone()))
        .expect("mob move out")
        .to_server;
    assert_eq!(out.len(), 1);
    assert_eq!(out[0], mob_packet);
}

#[test]
fn fma_clones_rewrite_target_positions_to_attack_origin() {
    let body = hex_bytes(ATTACK238_HEX);
    let origin_x = i16_at(&body, 34);
    let origin_y = i16_at(&body, 36);
    assert_eq!(origin_x, 734);
    assert_eq!(origin_y, 575);
    let built = build_fma_body(&body, [0x0121D75F, 0x0121D819], None).expect("build");
    let parsed = parse_attack_body(&built).expect("parse built");
    assert_eq!(parsed.target_count, 2);
    for target in &parsed.targets {
        assert_eq!(i16_at(&target.raw, 23), origin_x);
        assert_eq!(i16_at(&target.raw, 25), origin_y);
        assert_eq!(i16_at(&target.raw, 27), origin_x);
        assert_eq!(i16_at(&target.raw, 29), origin_y);
    }
    assert_eq!(u16(&parsed.targets[0].raw, 0), 0xD75F);
    assert_eq!(ATTACK_OPCODE, 0x5942);
}

#[test]
fn parse_vac_control_reads_hp_clone_closest_keys() {
    let numeric = parse_vac_control("hp_to_max=1\nclone=0\nclosest_only=on\n");
    assert_eq!(numeric.hp_to_max, Some(true));
    assert_eq!(numeric.clone, Some(false));
    assert_eq!(numeric.closest_only, Some(true));

    let words = parse_vac_control("hp_to_max=yes\nclone=false\nclosest_only=off\n");
    assert_eq!(words.hp_to_max, Some(true));
    assert_eq!(words.clone, Some(false));
    assert_eq!(words.closest_only, Some(false));
}

#[test]
fn control_file_applies_hp_clone_and_closest() {
    let path = std::env::temp_dir().join(format!(
        "maplestory-vac-control-{}-hp.txt",
        std::process::id()
    ));
    fs::write(&path, "enabled=0\nhp_to_max=1\nclone=1\nclosest_only=1\n").expect("control write");
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_control_file(Some(path.clone()));
    hook.control_last_check = Instant::now() - Duration::from_secs(1);
    let mut user_packet = op_bytes(0x4583);
    user_packet.extend_from_slice(&hex_bytes(USER_ONE_HEX));
    hook.apply(&packet(Direction::ClientToServer, user_packet))
        .expect("user out");
    assert!(hook.hp_to_max);
    assert!(hook.clone_skill);
    assert!(hook.mob_park_closest_only);

    fs::write(
        &path,
        "enabled=0\nhp_to_max=0\nclone=off\nclosest_only=no\n",
    )
    .expect("control write");
    hook.control_last_check = Instant::now() - Duration::from_secs(1);
    let mut user_packet = op_bytes(0x4583);
    user_packet.extend_from_slice(&hex_bytes(USER_ONE_HEX));
    hook.apply(&packet(Direction::ClientToServer, user_packet))
        .expect("user out");
    assert!(!hook.hp_to_max);
    assert!(!hook.clone_skill);
    assert!(!hook.mob_park_closest_only);
    let _ = fs::remove_file(path);
}

#[test]
fn hook_closest_only_rewrites_nearest_limit() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false)
        .with_mob_park_limit(2)
        .with_mob_park_closest_only(true);

    // Seed known positions before the player position is known.
    for (op, body) in [
        (0x69ea, MOB_ONE_HEX),
        (0x69ea, MOB_TWO_HEX),
        (0x4ba6, MOB_REJOIN_HEX),
    ] {
        let mut mob_packet = op_bytes(op);
        mob_packet.extend_from_slice(&hex_bytes(body));
        hook.apply(&packet(Direction::ClientToServer, mob_packet))
            .expect("seed mob");
    }
    assert_eq!(hook.known_mob_positions.len(), 3);

    let mut user_packet = op_bytes(0x4583);
    user_packet.extend_from_slice(&hex_bytes(USER_ONE_HEX));
    hook.apply(&packet(Direction::ClientToServer, user_packet))
        .expect("user out");
    assert_eq!(hook.player_pos, Some((4540, 437, Some(116))));

    let mut nearest_packet = op_bytes(0x4ba6);
    nearest_packet.extend_from_slice(&hex_bytes(MOB_REJOIN_HEX));
    let nearest = hook
        .apply(&packet(Direction::ClientToServer, nearest_packet.clone()))
        .expect("nearest mob")
        .to_server;
    assert_ne!(nearest[0], nearest_packet);
    assert_eq!(hook.mob_park_rewrites, 1);

    let mut second_packet = op_bytes(0x69ea);
    second_packet.extend_from_slice(&hex_bytes(MOB_ONE_HEX));
    let second = hook
        .apply(&packet(Direction::ClientToServer, second_packet.clone()))
        .expect("second mob")
        .to_server;
    assert_ne!(second[0], second_packet);
    assert_eq!(hook.mob_park_rewrites, 2);

    let mut far_packet = op_bytes(0x69ea);
    far_packet.extend_from_slice(&hex_bytes(MOB_TWO_HEX));
    let far = hook
        .apply(&packet(Direction::ClientToServer, far_packet.clone()))
        .expect("far mob")
        .to_server;
    assert_eq!(far[0], far_packet);
    assert_eq!(hook.mob_park_rewrites, 2);
}

#[test]
fn hook_closest_only_unlimited_rewrites_far_mob() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false)
        .with_mob_park_closest_only(true);

    for (op, body) in [
        (0x69ea, MOB_ONE_HEX),
        (0x69ea, MOB_TWO_HEX),
        (0x4ba6, MOB_REJOIN_HEX),
    ] {
        let mut mob_packet = op_bytes(op);
        mob_packet.extend_from_slice(&hex_bytes(body));
        hook.apply(&packet(Direction::ClientToServer, mob_packet))
            .expect("seed mob");
    }
    let mut user_packet = op_bytes(0x4583);
    user_packet.extend_from_slice(&hex_bytes(USER_ONE_HEX));
    hook.apply(&packet(Direction::ClientToServer, user_packet))
        .expect("user out");

    let mut far_packet = op_bytes(0x69ea);
    far_packet.extend_from_slice(&hex_bytes(MOB_TWO_HEX));
    let far = hook
        .apply(&packet(Direction::ClientToServer, far_packet.clone()))
        .expect("far mob")
        .to_server;
    assert_ne!(far[0], far_packet);
    assert_eq!(hook.mob_park_rewrites, 1);
}

#[test]
fn hook_closest_only_false_rewrites_all_mobs() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false);

    for (op, body) in [
        (0x69ea, MOB_ONE_HEX),
        (0x69ea, MOB_TWO_HEX),
        (0x4ba6, MOB_REJOIN_HEX),
    ] {
        let mut mob_packet = op_bytes(op);
        mob_packet.extend_from_slice(&hex_bytes(body));
        hook.apply(&packet(Direction::ClientToServer, mob_packet))
            .expect("seed mob");
    }
    let mut user_packet = op_bytes(0x4583);
    user_packet.extend_from_slice(&hex_bytes(USER_ONE_HEX));
    hook.apply(&packet(Direction::ClientToServer, user_packet))
        .expect("user out");

    for (op, body) in [
        (0x4ba6, MOB_REJOIN_HEX),
        (0x69ea, MOB_ONE_HEX),
        (0x69ea, MOB_TWO_HEX),
    ] {
        let mut mob_packet = op_bytes(op);
        mob_packet.extend_from_slice(&hex_bytes(body));
        let out = hook
            .apply(&packet(Direction::ClientToServer, mob_packet.clone()))
            .expect("mob out")
            .to_server;
        assert_ne!(out[0], mob_packet);
    }
    assert_eq!(hook.mob_park_rewrites, 3);
}

#[test]
fn hook_records_broadcast_positions_and_gates_closest() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false)
        .with_mob_park_limit(2)
        .with_mob_park_closest_only(true);

    let near_id = 0x0126EFED;
    let mid_id = 0x0126EFE0;
    let far_id = 0x0126EFE1;
    let broadcasts = [
        (near_id, broadcast_body(near_id, 4540, 437)),
        (mid_id, broadcast_body(mid_id, 4700, 437)),
        (far_id, broadcast_body(far_id, 6000, 437)),
    ];
    for (_, body) in &broadcasts {
        let mut packet_bytes = op_bytes(0x03D7);
        packet_bytes.extend_from_slice(body);
        hook.apply(&packet(Direction::ServerToClient, packet_bytes))
            .expect("seed broadcast");
    }
    assert_eq!(hook.known_mob_positions.len(), 3);
    assert_eq!(hook.known_mob_positions.get(&near_id), Some(&(4540, 437)));

    let mut user_packet = op_bytes(0x4583);
    user_packet.extend_from_slice(&hex_bytes(USER_ONE_HEX));
    hook.apply(&packet(Direction::ClientToServer, user_packet))
        .expect("user out");

    let mut nearest = op_bytes(0x03D7);
    nearest.extend_from_slice(&broadcasts[0].1);
    let out = hook
        .apply(&packet(Direction::ServerToClient, nearest.clone()))
        .expect("near broadcast")
        .to_client;
    assert_ne!(out[0], nearest);
    assert_eq!(hook.mob_broadcast_rewrites, 1);

    let mut second = op_bytes(0x03D7);
    second.extend_from_slice(&broadcasts[1].1);
    let out = hook
        .apply(&packet(Direction::ServerToClient, second.clone()))
        .expect("mid broadcast")
        .to_client;
    assert_ne!(out[0], second);
    assert_eq!(hook.mob_broadcast_rewrites, 2);

    let mut far = op_bytes(0x03D7);
    far.extend_from_slice(&broadcasts[2].1);
    let out = hook
        .apply(&packet(Direction::ServerToClient, far.clone()))
        .expect("far broadcast")
        .to_client;
    assert_eq!(out[0], far);
    assert_eq!(hook.mob_broadcast_rewrites, 2);
}

#[test]
fn build_broadcast_from_move_shapes_header_and_path() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false);
    let mut user_packet = op_bytes(0x4583);
    user_packet.extend_from_slice(&hex_bytes(USER_ONE_HEX));
    hook.apply(&packet(Direction::ClientToServer, user_packet))
        .expect("user out");
    let mut mob_packet = op_bytes(0x69ea);
    mob_packet.extend_from_slice(&hex_bytes(MOB_ONE_HEX));
    let out = hook
        .apply(&packet(Direction::ClientToServer, mob_packet))
        .expect("mob out");
    let rewritten = parse_mob_move(&out.to_server[0][2..]).expect("parse rewritten");
    let broadcast_body =
        build_broadcast_from_move(&out.to_server[0][2..], &rewritten).expect("broadcast body");
    let broadcast = parse_mob_broadcast(&broadcast_body).expect("parse broadcast");
    assert_eq!(broadcast.object_id, rewritten.object_id);
    assert_eq!(broadcast.path_start, 24);
    assert_eq!(broadcast.end_x, rewritten.end_x);
    assert_eq!(broadcast.end_y, rewritten.end_y);
    assert_eq!(broadcast.element_count, rewritten.element_count);
    assert_eq!(broadcast_body.len(), broadcast.path_end + 1);
    assert_eq!(broadcast_body[broadcast.path_end], 0);
    assert_eq!(broadcast_body[6..24], vec![0u8; 18]);
    assert_eq!(broadcast_body[4..6], out.to_server[0][2..].to_vec()[6..8]);
}

#[test]
fn hook_injects_synthetic_broadcast_for_rewritten_mob_move() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false);
    let mut user_packet = op_bytes(0x4583);
    user_packet.extend_from_slice(&hex_bytes(USER_ONE_HEX));
    hook.apply(&packet(Direction::ClientToServer, user_packet))
        .expect("user out");
    let mut mob_packet = op_bytes(0x69ea);
    mob_packet.extend_from_slice(&hex_bytes(MOB_ONE_HEX));
    let out = hook
        .apply(&packet(Direction::ClientToServer, mob_packet))
        .expect("mob out");
    assert_eq!(out.to_client.len(), 1);
    assert_eq!(u16(&out.to_client[0], 0), 0x03D7);
    let rewritten = parse_mob_move(&out.to_server[0][2..]).expect("parse rewritten");
    let broadcast = parse_mob_broadcast(&out.to_client[0][2..]).expect("parse broadcast");
    assert_eq!(broadcast.object_id, rewritten.object_id);
    assert_eq!(broadcast.end_x, rewritten.end_x);
    assert_eq!(broadcast.end_y, rewritten.end_y);
}

#[test]
fn hook_dry_run_does_not_inject_client_broadcast() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false)
        .with_mob_park_dry_run(true);
    let mut user_packet = op_bytes(0x4583);
    user_packet.extend_from_slice(&hex_bytes(USER_ONE_HEX));
    hook.apply(&packet(Direction::ClientToServer, user_packet))
        .expect("user out");
    let mut mob_packet = op_bytes(0x69ea);
    mob_packet.extend_from_slice(&hex_bytes(MOB_ONE_HEX));
    let out = hook
        .apply(&packet(Direction::ClientToServer, mob_packet.clone()))
        .expect("mob out");
    assert!(out.to_client.is_empty());
    assert_eq!(out.to_server.len(), 1);
    assert_eq!(out.to_server[0], mob_packet);
}

#[test]
fn hook_suppresses_duplicate_synthetic_broadcast() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false);
    let mut user_packet = op_bytes(0x4583);
    user_packet.extend_from_slice(&hex_bytes(USER_ONE_HEX));
    hook.apply(&packet(Direction::ClientToServer, user_packet))
        .expect("user out");
    let mut mob_packet = op_bytes(0x69ea);
    mob_packet.extend_from_slice(&hex_bytes(MOB_ONE_HEX));
    let first = hook
        .apply(&packet(Direction::ClientToServer, mob_packet.clone()))
        .expect("first mob");
    assert_eq!(first.to_client.len(), 1);
    let second = hook
        .apply(&packet(Direction::ClientToServer, mob_packet.clone()))
        .expect("second mob");
    assert!(second.to_client.is_empty());
    assert_eq!(hook.last_injected.len(), 1);
    hook.reset();
    assert!(hook.last_injected.is_empty());
}

#[test]
fn parse_live_controller_body() {
    let controller = parse_mob_controller(&hex_bytes(CONTROLLER_HEX)).expect("controller body");
    assert_eq!(controller.level, 1);
    assert_eq!(controller.object_id, 0x0161B5E4);
    assert_eq!(controller.template_id, 6);
    assert_eq!(controller.x, 4166);
    assert_eq!(controller.y, 35);
    assert_eq!(controller.foothold, Some(162));
    assert_eq!(controller.move_action, 4);
}

#[test]
fn parse_live_mob_ctrl_ack() {
    let ack = parse_mob_ctrl_ack(&hex_bytes(CTRL_ACK_HEX)).expect("ctrl ack body");
    assert_eq!(ack.object_id, 0x019660C6);
    assert_eq!(ack.move_id, 1);
    assert!(!ack.next_attack_possible);
    assert_eq!(ack.mp, 0);
    assert_eq!(ack.skill_id, 0);
    assert_eq!(ack.skill_level, 0);
}

#[test]
fn parse_controller_release_body() {
    assert_eq!(
        parse_mob_controller_release(&hex_bytes("00a5ca2101")),
        Some(0x0121CAA5)
    );
    assert_eq!(parse_mob_controller_release(&hex_bytes("01a5ca2101")), None);
    assert_eq!(
        parse_mob_controller_release(&hex_bytes("00a5ca210100")),
        None
    );
}

#[test]
fn build_controller_release_shapes_body() {
    let body = build_controller_release(0x0121CAA5);
    assert_eq!(body.len(), 5);
    assert_eq!(body, hex_bytes("00a5ca2101"));
    assert_eq!(parse_mob_controller_release(&body), Some(0x0121CAA5));
}

#[test]
fn enter_controller_broadcast_body_parses() {
    let mut body = hex_bytes(CONTROLLER_HEX);
    body[0] = 0;
    let controller = parse_mob_controller(&body).expect("enter controller");
    assert_eq!(controller.level, 0);
    let broadcast_body = build_broadcast_from_controller(
        controller.object_id,
        controller.x,
        controller.y,
        controller.foothold.expect("foothold"),
    )
    .expect("controller broadcast");
    let broadcast = parse_mob_broadcast(&broadcast_body).expect("parse broadcast");
    assert_eq!(broadcast.object_id, controller.object_id);
    assert_eq!(broadcast.end_x, controller.x);
    assert_eq!(broadcast.end_y, controller.y);
    assert_eq!(broadcast.end_foothold, controller.foothold);
}

#[test]
fn build_broadcast_from_controller_shapes_path() {
    let body =
        build_broadcast_from_controller(0x0161B5E4, 1000, 200, 156).expect("controller broadcast");
    let broadcast = parse_mob_broadcast(&body).expect("parse broadcast");
    assert_eq!(body[4], 0);
    assert_eq!(body[5], 0xff);
    assert_eq!(broadcast.object_id, 0x0161B5E4);
    assert_eq!(broadcast.head_x, 1000);
    assert_eq!(broadcast.head_y, 200);
    assert_eq!(broadcast.element_count, 1);
    assert_eq!(broadcast.end_x, 1000);
    assert_eq!(broadcast.end_y, 200);
    assert_eq!(broadcast.end_foothold, Some(156));
    assert_eq!(body.len(), broadcast.path_end + 1);
    assert_eq!(body[broadcast.path_end], 0);
}

#[test]
fn hook_controller_grant_injects_synthetic_broadcast_without_c2s_report() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false);
    let mut user_packet = op_bytes(0x4583);
    user_packet.extend_from_slice(&hex_bytes(USER_ONE_HEX));
    hook.apply(&packet(Direction::ClientToServer, user_packet))
        .expect("user out");
    let mut controller_packet = op_bytes(0x03d0);
    controller_packet.extend_from_slice(&hex_bytes(CONTROLLER_HEX));
    let out = hook
        .apply(&packet(Direction::ServerToClient, controller_packet))
        .expect("controller out");
    assert_eq!(out.to_client.len(), 3);
    assert_eq!(u16(&out.to_client[0], 0), 0x03D0);
    assert_eq!(u16(&out.to_client[1], 0), 0x03D0);
    assert_eq!(
        &out.to_client[1][2..],
        &build_controller_release(0x0161B5E4)
    );
    assert_eq!(u16(&out.to_client[2], 0), 0x03D7);
    assert!(!hook.controlled_mobs.contains(&0x0161B5E4));
    assert!(hook.released_mobs.contains(&0x0161B5E4));
    let broadcast = parse_mob_broadcast(&out.to_client[2][2..]).expect("parse broadcast");
    assert_eq!(broadcast.object_id, 0x0161B5E4);
    assert_eq!(broadcast.element_count, 1);
    assert!(hook.last_controller_injected.contains_key(&0x0161B5E4));
}

#[test]
fn hook_re_grant_releases_again() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false);
    let mut user_packet = op_bytes(0x4583);
    user_packet.extend_from_slice(&hex_bytes(USER_ONE_HEX));
    hook.apply(&packet(Direction::ClientToServer, user_packet))
        .expect("user out");
    let mut controller_packet = op_bytes(0x03d0);
    controller_packet.extend_from_slice(&hex_bytes(CONTROLLER_HEX));
    let first = hook
        .apply(&packet(
            Direction::ServerToClient,
            controller_packet.clone(),
        ))
        .expect("first controller");
    assert_eq!(first.to_client.len(), 3);
    let second = hook
        .apply(&packet(
            Direction::ServerToClient,
            controller_packet.clone(),
        ))
        .expect("second controller");
    assert_eq!(second.to_client.len(), 3);
    assert_eq!(u16(&second.to_client[0], 0), 0x03D0);
    assert_eq!(u16(&second.to_client[1], 0), 0x03D0);
    assert_eq!(
        &second.to_client[1][2..],
        &build_controller_release(0x0161B5E4)
    );
    assert!(hook.released_mobs.contains(&0x0161B5E4));
}

#[test]
fn hook_release_removes_controlled_mob() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false);
    let mut controller_packet = op_bytes(0x03d0);
    controller_packet.extend_from_slice(&hex_bytes(CONTROLLER_HEX));
    hook.apply(&packet(Direction::ServerToClient, controller_packet))
        .expect("controller out");
    assert!(hook.controlled_mobs.contains(&0x0161B5E4));
    let mut release_packet = op_bytes(0x03d0);
    release_packet.extend_from_slice(&hex_bytes("00e4b56101"));
    hook.apply(&packet(Direction::ServerToClient, release_packet))
        .expect("release out");
    assert!(!hook.controlled_mobs.contains(&0x0161B5E4));
    assert!(hook.released_mobs.contains(&0x0161B5E4));
}

#[test]
fn non_mob_client_packet_has_no_client_broadcast() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false);
    let mut user_packet = op_bytes(0x4583);
    user_packet.extend_from_slice(&hex_bytes(USER_ONE_HEX));
    let out = hook
        .apply(&packet(Direction::ClientToServer, user_packet.clone()))
        .expect("user out");
    assert!(out.to_client.is_empty());
    assert_eq!(out.to_server.len(), 1);
    assert_eq!(out.to_server[0], user_packet);
}
