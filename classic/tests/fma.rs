//! Offline checks for the Classic FMA/mob-vac packet rewrite.

use std::time::{Duration, Instant};

use maplestory_classic::fma::{
    ATTACK_OPCODE, FmaHook, MobTable, PLAYER_SPAWN_OPCODE, SKILL_ATTACK_OPCODE, build_fma_body,
    clone_skill_attack, is_attack_body, is_skill_attack_body, parse_attack_body, rewrite_stat_hp,
    stat_maxhp,
};
use maplestory_classic::godmode::{CLIENT_USER_HIT_OPCODE, USER_HIT_REMOTE_OPCODE};
use maplestory_classic::mob_vac::{
    build_broadcast_from_controller, build_controller_release, i16_at, parse_mob_broadcast,
};
use maplestory_classic::packet::{Direction, Header, Packet, u16, u32};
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
const ATTACK128_HEX: &str = concat!(
    "0200000000000000000000000000000000100000009fae340801040000003555",
    "3f01ce023f0200000000ce023f02000000000000000000000000000000000000",
    "0000000000000000000100000001000000000a0055736572204d656c65653101",
    "00000000000000000000000000000000000000000000000000000080e8da8f00"
);
const SPAWN_HEX: &str = "ba9e210136c00000";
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
const LIVE_SHOOT_HEX: &str = concat!(
    "0101000000000000000000000000000000060000009fae3408070500000002231705bf12c701",
    "0f000000bf12ab010000000000fa000000000000000800f0951f000013ab019f13ab0101000000",
    "01000000000a00557365722053686f6f74930200000000000000000000000000000001000000",
    "010000000000000061f02601090000000100001f0000000000000001000207a513c701a913c701",
    "9f13ab019302000000000000010000090000000000010186139001c913c701dc267da760da95a9",
    "dc267da7030000000000313fea3f0100000018102083020000008cae95af000080e8da8f00"
);
const LIVE_MELEE_HEX: &str = concat!(
    "0101000000000000000000000000000000110000009fae34080705000000ba2e1705cf12c701",
    "0f000000cf12c7010000000000000000000000000000000000000000000000000000000100",
    "000001000000000a0055736572204d656c656547010000000000000000000000000000000100",
    "00000000000000000000a3f42601080000000100000a00000000000000010001070c13c7011013",
    "c701fd12b00147010000000000000100000800000000000101eb129a013213c701dc267da76866",
    "46abdc267da7030000000000c96014f701000000f2e248090200000088ad72aa000080e8da8f00"
);
const MAXHP_BODY_HEX: &str = "00000100280000bc0100006b0100000000";
const HP_BODY_HEX: &str = "00000100040000a30000000000";
const USER_MOVE_HEX: &str = "0127bf45b0ad193f0100000000006f11b50196000000010000bc11b50196000000740000000000ffff02fe010011444444444444444404";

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

/// Minimal controller/enter body: head plus an existing-mob `encodeInit` prefix.
fn controller_body(level: u8, object_id: u32) -> Vec<u8> {
    let mut body = vec![0u8; 87];
    body[0] = level;
    body[1..5].copy_from_slice(&object_id.to_le_bytes());
    body[5] = 1;
    body[6..10].copy_from_slice(&6u32.to_le_bytes());
    body[31..33].copy_from_slice(&1000i16.to_le_bytes());
    body[33..35].copy_from_slice(&200i16.to_le_bytes());
    body[35] = 4;
    body[36..38].copy_from_slice(&156i16.to_le_bytes());
    body
}

#[test]
fn captured_target_body() {
    let parsed = parse_attack_body(&hex_bytes(ATTACK238_HEX)).expect("parse");
    assert_eq!(parsed.target_count, 1);
    assert_eq!(parsed.targets.len(), 1);
    assert_eq!(parsed.targets[0].object_id, 0x0121D75F);
    assert_eq!(parsed.targets[0].hit_count, 1);
    assert_eq!(parsed.targets[0].hits[0].2, 28);
    assert_eq!(parsed.trailer.len(), 5);
    assert_eq!(parsed.header.len(), 111);
    assert_eq!(parsed.targets[0].raw.len(), 110);
}

#[test]
fn attack_shape_detection_accepts_live_bodies() {
    assert!(is_attack_body(&hex_bytes(ATTACK238_HEX)));
    assert!(is_attack_body(&hex_bytes(LIVE_SHOOT_HEX)));
    assert!(is_attack_body(&hex_bytes(LIVE_MELEE_HEX)));
    assert!(!is_attack_body(&hex_bytes(SKILL_ATTACK_HEX)));
}

#[test]
fn regular_attack_records_actual_clones_when_cap_exceeds_max_targets() {
    let mut table = MobTable::new();
    for i in 0..256u32 {
        let mut spawn = op_bytes(0x043C);
        spawn.extend_from_slice(&(0x01000000 + i).to_le_bytes());
        spawn.extend_from_slice(&0u32.to_le_bytes());
        table.feed(&packet(Direction::ServerToClient, spawn));
    }
    let mut hook = FmaHook::new(table, false, 300, 0.0, true, false);
    let mut attack = op_bytes(ATTACK_OPCODE);
    attack.extend_from_slice(&hex_bytes(ATTACK238_HEX));
    let out = hook
        .apply(&packet(Direction::ClientToServer, attack))
        .expect("attack out")
        .to_server;
    assert_eq!(out.len(), 1);
    let parsed = parse_attack_body(&out[0][2..]).expect("parse rewritten attack");
    assert_eq!(parsed.target_count, 255);
    assert_eq!(parsed.header[1], 255);
    assert_eq!(hook.last_attack_targets, 255);
}

#[test]
fn regular_attack_cap_zero_keeps_attack_and_records_no_clones() {
    let mut table = MobTable::new();
    let mut spawn = op_bytes(0x043C);
    spawn.extend_from_slice(&0x01219EBAu32.to_le_bytes());
    spawn.extend_from_slice(&0u32.to_le_bytes());
    table.feed(&packet(Direction::ServerToClient, spawn));
    let mut hook = FmaHook::new(table, false, 0, 0.0, true, false);
    let mut attack = op_bytes(ATTACK_OPCODE);
    attack.extend_from_slice(&hex_bytes(ATTACK238_HEX));
    let out = hook
        .apply(&packet(Direction::ClientToServer, attack.clone()))
        .expect("attack out")
        .to_server;
    assert_eq!(out.len(), 1);
    assert_eq!(out[0], attack);
    assert_eq!(hook.last_attack_targets, 0);
}

#[test]
fn hook_rewrites_live_attack_body() {
    let mut table = MobTable::new();
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x043C)
            .into_iter()
            .chain(hex_bytes(SPAWN_HEX))
            .collect(),
    ));
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x043C)
            .into_iter()
            .chain(hex_bytes("a5ca21014dc00000"))
            .collect(),
    ));
    let mut hook = FmaHook::new(table, false, 255, 0.0, true, false);
    let mut attack = op_bytes(0xFE7A);
    attack.extend_from_slice(&hex_bytes(LIVE_SHOOT_HEX));
    let out = hook
        .apply(&packet(Direction::ClientToServer, attack.clone()))
        .expect("out")
        .to_server;
    assert_eq!(out.len(), 1);
    assert_eq!(out[0][..2], op_bytes(0xFE7A));
    assert_ne!(out[0], attack);
    let parsed = parse_attack_body(&out[0][2..]).expect("parse rewritten live attack");
    assert_eq!(parsed.target_count, 2);
    assert_eq!(
        parsed
            .targets
            .iter()
            .map(|t| t.object_id)
            .collect::<Vec<_>>(),
        vec![0x01219EBA, 0x0121CAA5]
    );
    let body = hex_bytes(LIVE_SHOOT_HEX);
    let origin_x = i16_at(&body, 34);
    let origin_y = i16_at(&body, 36);
    assert_eq!(origin_x, 4799);
    assert_eq!(origin_y, 455);
    for target in &parsed.targets {
        assert_eq!(i16_at(&target.raw, 23), origin_x);
        assert_eq!(i16_at(&target.raw, 25), origin_y);
    }
}

#[test]
fn empty_body() {
    let parsed = parse_attack_body(&hex_bytes(ATTACK128_HEX)).expect("parse");
    assert_eq!(parsed.target_count, 0);
    assert!(parsed.targets.is_empty());
    assert_eq!(parsed.trailer.len(), 5);
}

#[test]
fn clone_one_block_for_two_mobs() {
    let body = hex_bytes(ATTACK238_HEX);
    let built = build_fma_body(&body, [0x0121D75F, 0x0121D819], None).expect("build");
    let parsed = parse_attack_body(&built).expect("parse");
    assert_eq!(parsed.target_count, 2);
    assert_eq!(
        parsed
            .targets
            .iter()
            .map(|t| t.object_id)
            .collect::<Vec<_>>(),
        vec![0x0121D75F, 0x0121D819]
    );
    assert_eq!(parsed.header[1], 2);
    assert_eq!(built.len(), 111 + 12 + 2 * 110 + 5);
    assert_eq!(parsed.trailer.len(), 5);
}

#[test]
fn empty_attack_uses_supplied_template() {
    let template = parse_attack_body(&hex_bytes(ATTACK238_HEX))
        .expect("parse")
        .targets[0]
        .raw
        .clone();
    let built =
        build_fma_body(&hex_bytes(ATTACK128_HEX), [0x0121D75F], Some(&template)).expect("build");
    let parsed = parse_attack_body(&built).expect("parse");
    assert_eq!(parsed.target_count, 1);
    assert_eq!(parsed.targets[0].object_id, 0x0121D75F);
}

#[test]
fn clone_skill_attack_per_mob() {
    let body = hex_bytes(SKILL_ATTACK_HEX);
    let clones = clone_skill_attack(&body, [0x011D0F0C, 0x011D52FA]).expect("clone");
    assert_eq!(clones.len(), 2);
    assert_eq!(u32(&clones[0], 0), 0x011D0F0C);
    assert_eq!(u32(&clones[1], 0), 0x011D52FA);
    assert_eq!(clones[0][4..], body[4..]);
    assert_eq!(clones[1][4..], body[4..]);
}

#[test]
fn hook_returns_one_packet_per_live_mob() {
    let mut table = MobTable::new();
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x043C)
            .into_iter()
            .chain(hex_bytes("ba9e210136c00000"))
            .collect(),
    ));
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x043C)
            .into_iter()
            .chain(hex_bytes("a5ca21014dc00000"))
            .collect(),
    ));
    let mut hook = FmaHook::new(table, false, 255, 0.0, true, true);
    let mut attack = op_bytes(SKILL_ATTACK_OPCODE);
    attack.extend_from_slice(&hex_bytes(SKILL_ATTACK_HEX));
    let out = hook
        .apply(&packet(Direction::ClientToServer, attack))
        .expect("out")
        .to_server;
    assert_eq!(out.len(), 2);
    assert_eq!(
        out.iter().map(|p| u32(p, 2)).collect::<Vec<_>>(),
        vec![0x01219EBA, 0x0121CAA5]
    );
    assert!(out.iter().all(|p| p[..2] == op_bytes(SKILL_ATTACK_OPCODE)));
}

#[test]
fn hook_rewrites_session_scrambled_attack_opcode() {
    let body = hex_bytes(SKILL_ATTACK_HEX);
    assert!(is_skill_attack_body(&body));
    let mut table = MobTable::new();
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x043C)
            .into_iter()
            .chain(hex_bytes("ba9e210136c00000"))
            .collect(),
    ));
    let mut hook = FmaHook::new(table, false, 255, 0.0, true, true);
    let mut attack = op_bytes(0x9F00);
    attack.extend_from_slice(&body);
    let out = hook
        .apply(&packet(Direction::ClientToServer, attack))
        .expect("out")
        .to_server;
    assert_eq!(out.len(), 1);
    assert_eq!(out[0][..2], op_bytes(0x9F00));
    assert_eq!(u32(&out[0], 2), 0x01219EBA);
}

#[test]
fn cap_one_cycles_live_targets() {
    let mut table = MobTable::new();
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x043C)
            .into_iter()
            .chain(hex_bytes("ba9e210136c00000"))
            .collect(),
    ));
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x043C)
            .into_iter()
            .chain(hex_bytes("a5ca21014dc00000"))
            .collect(),
    ));
    let mut hook = FmaHook::new(table, false, 255, 0.0, true, true);
    hook.cap = 1;
    let body = hex_bytes(SKILL_ATTACK_HEX);
    let mut targets = Vec::new();
    for _ in 0..3 {
        let mut attack = op_bytes(0x5929);
        attack.extend_from_slice(&body);
        let out = hook
            .apply(&packet(Direction::ClientToServer, attack))
            .expect("out")
            .to_server;
        assert_eq!(out.len(), 1);
        targets.push(u32(&out[0], 2));
    }
    assert_eq!(targets, vec![0x01219EBA, 0x0121CAA5, 0x01219EBA]);
}

#[test]
fn spawn_and_leave() {
    let mut table = MobTable::new();
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x043C)
            .into_iter()
            .chain(hex_bytes(SPAWN_HEX))
            .collect(),
    ));
    assert_eq!(table.live_ids(), vec![0x01219EBA]);
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x03D0)
            .into_iter()
            .chain(hex_bytes("00a5ca2101"))
            .collect(),
    ));
    assert_eq!(table.live_ids(), vec![0x01219EBA]);
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x043C)
            .into_iter()
            .chain(hex_bytes("a5ca21014dc00000"))
            .collect(),
    ));
    assert_eq!(table.live_ids(), vec![0x01219EBA, 0x0121CAA5]);
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x03D0)
            .into_iter()
            .chain(hex_bytes("00a5ca2101"))
            .collect(),
    ));
    assert_eq!(table.live_ids(), vec![0x01219EBA, 0x0121CAA5]);
}

#[test]
fn death_packet_removes() {
    let mut table = MobTable::new();
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x043C)
            .into_iter()
            .chain(hex_bytes("a5ca21014dc00000"))
            .collect(),
    ));
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x03CF)
            .into_iter()
            .chain(hex_bytes("a5ca210100000000000000000000"))
            .collect(),
    ));
    assert!(table.live_ids().is_empty());
}

#[test]
fn controller_release_keeps_live() {
    let mut table = MobTable::new();
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x043C)
            .into_iter()
            .chain(hex_bytes("a5ca21014dc00000"))
            .collect(),
    ));
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x03D0)
            .into_iter()
            .chain(hex_bytes("00a5ca2101"))
            .collect(),
    ));
    assert_eq!(table.live_ids(), vec![0x0121CAA5]);
}

#[test]
fn leave_len14_removes_live() {
    let mut table = MobTable::new();
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x043C)
            .into_iter()
            .chain(hex_bytes("a5ca21014dc00000"))
            .collect(),
    ));
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x03CF)
            .into_iter()
            .chain(hex_bytes("a5ca210100000000000000000000"))
            .collect(),
    ));
    assert!(table.live_ids().is_empty());
}

#[test]
fn hp_len9_zero_removes_live() {
    let mut table = MobTable::new();
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x043C)
            .into_iter()
            .chain(hex_bytes("a5ca21014dc00000"))
            .collect(),
    ));
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x03EE)
            .into_iter()
            .chain(hex_bytes("a5ca21010000000000"))
            .collect(),
    ));
    assert!(table.live_ids().is_empty());
}

#[test]
fn controller_shape_adds_live_regardless_of_raw() {
    let mut table = MobTable::new();
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x03C4)
            .into_iter()
            .chain(controller_body(0, 0x0121CAA5))
            .collect(),
    ));
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x1234)
            .into_iter()
            .chain(controller_body(1, 0x0161B5E4))
            .collect(),
    ));
    assert_eq!(table.live_ids(), vec![0x0121CAA5, 0x0161B5E4]);
}

#[test]
fn controller_grant_injects_release_then_broadcast_with_learned_raw() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false);
    hook.player_pos = Some((4799, 455, Some(156)));
    // Learn the broadcast raw from a broadcast-shaped packet.
    let broadcast_body =
        build_broadcast_from_controller(0x0121CAA5, 1000, 200, 156).expect("broadcast body");
    let mut server_broadcast = op_bytes(0x0BAD);
    server_broadcast.extend_from_slice(&broadcast_body);
    hook.apply(&packet(Direction::ServerToClient, server_broadcast))
        .expect("broadcast out");
    assert_eq!(hook.broadcast_raw, Some(0x0BAD));
    // Learn the controller raw from the first controller-shaped packet.
    let mut grant = op_bytes(0x03C4);
    grant.extend_from_slice(&controller_body(1, 0x0121CAA5));
    let out = hook
        .apply(&packet(Direction::ServerToClient, grant.clone()))
        .expect("grant out");
    assert_eq!(out.to_client.len(), 3);
    assert_eq!(out.to_client[0], grant);
    assert_eq!(u16(&out.to_client[1], 0), 0x03C4);
    assert_eq!(
        &out.to_client[1][2..],
        &build_controller_release(0x0121CAA5)
    );
    assert_eq!(u16(&out.to_client[2], 0), 0x0BAD);
    let broadcast = parse_mob_broadcast(&out.to_client[2][2..]).expect("broadcast parse");
    assert_eq!(broadcast.object_id, 0x0121CAA5);
    assert!(!hook.controlled_mobs.contains(&0x0121CAA5));
    assert!(hook.released_mobs.contains(&0x0121CAA5));
}

#[test]
fn ack_for_released_oid_is_suppressed() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false);
    hook.player_pos = Some((4799, 455, Some(156)));
    let mut grant = op_bytes(0x03D0);
    grant.extend_from_slice(&controller_body(1, 0x0121CAA5));
    hook.apply(&packet(Direction::ServerToClient, grant))
        .expect("grant out");
    assert!(hook.released_mobs.contains(&0x0121CAA5));
    let mut ack_body = vec![0u8; 26];
    ack_body[0..4].copy_from_slice(&0x0121CAA5u32.to_le_bytes());
    ack_body[4..6].copy_from_slice(&1u16.to_le_bytes());
    ack_body[6] = 0;
    let mut ack_packet = op_bytes(0x03E2);
    ack_packet.extend_from_slice(&ack_body);
    let out = hook
        .apply(&packet(Direction::ServerToClient, ack_packet))
        .expect("ack out");
    assert!(out.to_client.is_empty());
    assert!(!hook.controlled_mobs.contains(&0x0121CAA5));
}

#[test]
fn later_grant_re_releases_released_oid() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false);
    hook.player_pos = Some((4799, 455, Some(156)));
    let mut grant = op_bytes(0x03D0);
    grant.extend_from_slice(&controller_body(1, 0x0121CAA5));
    let first = hook
        .apply(&packet(Direction::ServerToClient, grant.clone()))
        .expect("first grant");
    assert_eq!(first.to_client.len(), 3);
    assert!(hook.released_mobs.contains(&0x0121CAA5));
    let second = hook
        .apply(&packet(Direction::ServerToClient, grant.clone()))
        .expect("second grant");
    assert_eq!(second.to_client.len(), 3);
    assert_eq!(second.to_client[0], grant);
    assert_eq!(u16(&second.to_client[1], 0), 0x03D0);
    assert_eq!(
        &second.to_client[1][2..],
        &build_controller_release(0x0121CAA5)
    );
    assert!(hook.released_mobs.contains(&0x0121CAA5));
}

#[test]
fn dry_run_forwards_controller_and_emits_no_synthetic() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false)
        .with_mob_park_dry_run(true);
    hook.player_pos = Some((4799, 455, Some(156)));
    let mut grant = op_bytes(0x03D0);
    grant.extend_from_slice(&controller_body(1, 0x0121CAA5));
    let out = hook
        .apply(&packet(Direction::ServerToClient, grant.clone()))
        .expect("grant out");
    assert_eq!(out.to_client.len(), 1);
    assert_eq!(out.to_client[0], grant);
    assert!(hook.released_mobs.is_empty());
    assert!(hook.controlled_mobs.contains(&0x0121CAA5));
}

#[test]
fn controller_body_does_not_remove_live_mob() {
    let mut table = MobTable::new();
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x043C)
            .into_iter()
            .chain(hex_bytes("a5ca21014dc00000"))
            .collect(),
    ));
    let mut body = hex_bytes("01a5ca2101");
    body.extend(std::iter::repeat_n(0u8, 308));
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x03D0).into_iter().chain(body).collect(),
    ));
    assert_eq!(table.live_ids(), vec![0x0121CAA5]);
}

#[test]
fn controller_body_adds_live_mob() {
    let mut body = vec![0u8; 87];
    body[0] = 1;
    body[1..5].copy_from_slice(&0x0121CAA5u32.to_le_bytes());
    body[5] = 1;
    body[6..10].copy_from_slice(&6u32.to_le_bytes());
    body[31..33].copy_from_slice(&1000i16.to_le_bytes());
    body[33..35].copy_from_slice(&200i16.to_le_bytes());
    body[35] = 4;
    body[36..38].copy_from_slice(&156i16.to_le_bytes());
    let mut table = MobTable::new();
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x03D0).into_iter().chain(body).collect(),
    ));
    assert_eq!(table.live_ids(), vec![0x0121CAA5]);
}

#[test]
fn second_hp_pct_zero_removes() {
    let mut table = MobTable::new();
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x043C)
            .into_iter()
            .chain(hex_bytes("a5ca21014dc00000"))
            .collect(),
    ));
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x03CF)
            .into_iter()
            .chain(hex_bytes("a5ca210100000000000000000000"))
            .collect(),
    ));
    assert!(table.live_ids().is_empty());
}

#[test]
fn move_does_not_resurrect_dead_mob() {
    let mut table = MobTable::new();
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x043C)
            .into_iter()
            .chain(hex_bytes("a5ca21014dc00000"))
            .collect(),
    ));
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x03CF)
            .into_iter()
            .chain(hex_bytes("a5ca210100000000000000000000"))
            .collect(),
    ));
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x03E2)
            .into_iter()
            .chain(hex_bytes(
                "a5ca21010100001e000000000000000000000000000000000000",
            ))
            .collect(),
    ));
    assert!(table.live_ids().is_empty());
}

#[test]
fn hp_pct_zero_removes() {
    let mut table = MobTable::new();
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x043C)
            .into_iter()
            .chain(hex_bytes("a5ca21014dc00000"))
            .collect(),
    ));
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x03EE)
            .into_iter()
            .chain(hex_bytes("a5ca21010000000000"))
            .collect(),
    ));
    assert!(table.live_ids().is_empty());
}

#[test]
fn player_spawn_starts_pause() {
    let mut hook = FmaHook::new(MobTable::new(), true, 255, 3.0, true, true);
    hook.apply(&packet(
        Direction::ServerToClient,
        op_bytes(PLAYER_SPAWN_OPCODE)
            .into_iter()
            .chain(hex_bytes(SPAWN_HEX))
            .collect(),
    ));
    assert!(hook.pause_until > Instant::now());
}

#[test]
fn panic_drops_attack() {
    let mut hook = FmaHook::new(MobTable::new(), true, 255, 3.0, true, true);
    hook.apply(&packet(
        Direction::ServerToClient,
        op_bytes(PLAYER_SPAWN_OPCODE)
            .into_iter()
            .chain(hex_bytes(SPAWN_HEX))
            .collect(),
    ));
    let mut attack = op_bytes(ATTACK_OPCODE);
    attack.extend_from_slice(&hex_bytes(ATTACK238_HEX));
    assert!(
        hook.apply(&packet(Direction::ClientToServer, attack))
            .is_none()
    );
}

#[test]
fn no_clone_forwards_skill_attack() {
    let mut table = MobTable::new();
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x043C)
            .into_iter()
            .chain(hex_bytes(SPAWN_HEX))
            .collect(),
    ));
    let mut hook = FmaHook::new(table, false, 255, 3.0, true, false);
    let mut attack = op_bytes(SKILL_ATTACK_OPCODE);
    attack.extend_from_slice(&hex_bytes(SKILL_ATTACK_HEX));
    let out = hook
        .apply(&packet(Direction::ClientToServer, attack.clone()))
        .expect("out")
        .to_server;
    assert_eq!(out, vec![attack]);
}

#[test]
fn no_panic_forwards_attack() {
    let mut hook = FmaHook::new(MobTable::new(), true, 255, 3.0, false, true);
    hook.apply(&packet(
        Direction::ServerToClient,
        op_bytes(PLAYER_SPAWN_OPCODE)
            .into_iter()
            .chain(hex_bytes(SPAWN_HEX))
            .collect(),
    ));
    let mut attack = op_bytes(ATTACK_OPCODE);
    attack.extend_from_slice(&hex_bytes(ATTACK238_HEX));
    let out = hook
        .apply(&packet(Direction::ClientToServer, attack.clone()))
        .expect("out")
        .to_server;
    assert_eq!(out, vec![attack]);
}

#[test]
fn drop_on_alive_req() {
    let mut hook = FmaHook::new(MobTable::new(), true, 255, 3.0, true, true);
    let mut hit = op_bytes(0x009C);
    hit.extend_from_slice(&hex_bytes(ON_ALIVE_REQ_HEX));
    assert!(
        hook.apply(&packet(Direction::ClientToServer, hit))
            .is_none()
    );
}

#[test]
fn rewrite_attack_with_live_mobs() {
    let mut table = MobTable::new();
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x043C)
            .into_iter()
            .chain(hex_bytes(SPAWN_HEX))
            .collect(),
    ));
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x043C)
            .into_iter()
            .chain(hex_bytes("a5ca21014dc00000"))
            .collect(),
    ));
    let mut hook = FmaHook::new(table, true, 255, 3.0, true, true);
    let mut attack = op_bytes(0x5942);
    attack.extend_from_slice(&hex_bytes(ATTACK238_HEX));
    let out = hook
        .apply(&packet(Direction::ClientToServer, attack))
        .expect("out")
        .to_server;
    let parsed = parse_attack_body(&out[0][2..]).expect("parse");
    assert_eq!(parsed.target_count, 2);
    assert_eq!(
        parsed
            .targets
            .iter()
            .map(|t| t.object_id)
            .collect::<Vec<_>>(),
        vec![0x01219EBA, 0x0121CAA5]
    );
}

#[test]
fn empty_attack_reuses_previous_template() {
    let mut table = MobTable::new();
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x043C)
            .into_iter()
            .chain(hex_bytes(SPAWN_HEX))
            .collect(),
    ));
    let mut hook = FmaHook::new(table, true, 255, 3.0, true, true);
    let mut attack = op_bytes(0x5942);
    attack.extend_from_slice(&hex_bytes(ATTACK238_HEX));
    hook.apply(&packet(Direction::ClientToServer, attack));
    let mut empty = op_bytes(0x5942);
    empty.extend_from_slice(&hex_bytes(ATTACK128_HEX));
    let out = hook
        .apply(&packet(Direction::ClientToServer, empty))
        .expect("out")
        .to_server;
    let parsed = parse_attack_body(&out[0][2..]).expect("parse");
    assert_eq!(parsed.target_count, 1);
    assert_eq!(parsed.targets[0].object_id, 0x01219EBA);
}

#[test]
fn hp_rewrite_tracks_maxhp() {
    let maxhp_body = hex_bytes(MAXHP_BODY_HEX);
    assert_eq!(stat_maxhp(&maxhp_body), Some(444));
    let hp_body = hex_bytes(HP_BODY_HEX);
    assert_eq!(
        rewrite_stat_hp(&hp_body, 444),
        Some({
            let mut body = hp_body.clone();
            body[7..11].copy_from_slice(&444u32.to_le_bytes());
            body
        })
    );

    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, true).with_hp_to_max(true);
    let mut maxhp_packet = op_bytes(0x007E);
    maxhp_packet.extend_from_slice(&maxhp_body);
    hook.apply(&packet(Direction::ServerToClient, maxhp_packet));
    assert_eq!(hook.max_hp, Some(444));

    let mut hp_packet = op_bytes(0x007E);
    hp_packet.extend_from_slice(&hp_body);
    let out = hook
        .apply(&packet(Direction::ServerToClient, hp_packet))
        .expect("out")
        .to_client;
    assert_eq!(u32(&out[0], 9), 444);
}

const USER_HIT_INFO_HEX: &str = "00000000ffffffff0100000002002100b663ed0a0000000000000000000001000000010000000100000001000000d4070000d407000001000000000000000000000000000000000000490300008b010000000000000000000000000000ffffffff00000000ffffffff000000000000000002000000000000000000000000000000000000000100000000000000000000000000";

#[test]
fn godmode_rewrites_incoming_remote_hit() {
    let info = hex_bytes(USER_HIT_INFO_HEX);
    let mut body = 2004u32.to_le_bytes().to_vec();
    body.extend_from_slice(&info);
    let mut bytes = op_bytes(USER_HIT_REMOTE_OPCODE);
    bytes.extend_from_slice(&body);
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, true).with_godmode(true);
    let out = hook
        .apply(&packet(Direction::ServerToClient, bytes))
        .expect("out")
        .to_client;
    assert_eq!(u32(&out[0], 2), 2004);
    assert_eq!(u32(&out[0], 40), 2);
    assert_eq!(u32(&out[0], 149), 0);
}

#[test]
fn godmode_hp_rewrites_outgoing_local_hit() {
    let mut bytes = op_bytes(CLIENT_USER_HIT_OPCODE);
    bytes.extend_from_slice(&hex_bytes(USER_HIT_INFO_HEX));
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, true).with_godmode_hp(true);
    let out = hook
        .apply(&packet(Direction::ClientToServer, bytes))
        .expect("out")
        .to_server;
    assert_eq!(u32(&out[0], 10), 0);
    assert_eq!(u32(&out[0], 36), 2);
}

#[test]
fn godmode_learns_session_scrambled_hit_raw_by_shape() {
    let info = hex_bytes(USER_HIT_INFO_HEX);
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, true)
        .with_godmode(true)
        .with_godmode_hp(true);

    let mut remote = op_bytes(0xABCD);
    remote.extend_from_slice(&2004u32.to_le_bytes());
    remote.extend_from_slice(&info);
    let out = hook
        .apply(&packet(Direction::ServerToClient, remote.clone()))
        .expect("out")
        .to_client;
    assert_eq!(hook.remote_hit_raw, Some(0xABCD));
    assert_eq!(u32(&out[0], 40), 2);
    assert_eq!(u32(&out[0], 149), 0);

    let mut local = op_bytes(0x1234);
    local.extend_from_slice(&info);
    let out = hook
        .apply(&packet(Direction::ClientToServer, local.clone()))
        .expect("out")
        .to_server;
    assert_eq!(hook.local_hit_raw, Some(0x1234));
    assert_eq!(u32(&out[0], 36), 2);
    assert_eq!(u32(&out[0], 10), 0);

    hook.reset();
    assert_eq!(hook.remote_hit_raw, None);
    assert_eq!(hook.local_hit_raw, None);

    let out = hook
        .apply(&packet(Direction::ClientToServer, local))
        .expect("relearn out")
        .to_server;
    assert_eq!(hook.local_hit_raw, Some(0x1234));
    assert_eq!(u32(&out[0], 36), 2);
    let out = hook
        .apply(&packet(Direction::ServerToClient, remote))
        .expect("relearn remote out")
        .to_client;
    assert_eq!(hook.remote_hit_raw, Some(0xABCD));
    assert_eq!(u32(&out[0], 40), 2);
}

#[test]
fn godmode_hp_forwards_malformed_local_hit() {
    let mut bytes = op_bytes(CLIENT_USER_HIT_OPCODE);
    bytes.extend_from_slice(&hex_bytes(USER_HIT_INFO_HEX)[..146]);
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, true).with_godmode_hp(true);
    let packet = packet(Direction::ClientToServer, bytes.clone());
    let out = hook.apply(&packet).expect("out").to_server;
    assert_eq!(out[0], bytes);
}

#[test]
fn controller_raw_ignores_level_zero_enter() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false);
    hook.player_pos = Some((4799, 455, Some(156)));
    let mut enter = op_bytes(0x03C4);
    enter.extend_from_slice(&controller_body(0, 0x0121CAA5));
    hook.apply(&packet(Direction::ServerToClient, enter))
        .expect("enter out");
    assert_eq!(hook.controller_raw, None);

    let mut grant = op_bytes(0x03D0);
    grant.extend_from_slice(&controller_body(1, 0x0121CAA5));
    let out = hook
        .apply(&packet(Direction::ServerToClient, grant))
        .expect("grant out");
    assert_eq!(hook.controller_raw, Some(0x03D0));
    assert_eq!(u16(&out.to_client[1], 0), 0x03D0);
    assert_eq!(
        &out.to_client[1][2..],
        &build_controller_release(0x0121CAA5)
    );
}

#[test]
fn enter_only_controller_injects_synthetic_broadcast() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false);
    hook.player_pos = Some((4799, 455, Some(156)));
    let mut enter = op_bytes(0x03C4);
    enter.extend_from_slice(&controller_body(0, 0x0121CAA5));
    let out = hook
        .apply(&packet(Direction::ServerToClient, enter.clone()))
        .expect("enter out");
    assert_eq!(out.to_client.len(), 2);
    assert_eq!(out.to_client[0], enter);
    assert_eq!(u16(&out.to_client[1], 0), 0x03D7);
    assert_eq!(out.to_client[1][7], 0xff);
    let broadcast = parse_mob_broadcast(&out.to_client[1][2..]).expect("broadcast parse");
    assert_eq!(broadcast.object_id, 0x0121CAA5);
    assert_eq!(broadcast.end_x, 4799);
    assert_eq!(broadcast.end_y, 455);
    assert_eq!(hook.controller_raw, None);
    assert_eq!(hook.broadcast_raw, None);
    assert!(hook.released_mobs.is_empty());
    assert!(!hook.controlled_mobs.contains(&0x0121CAA5));
    assert!(hook.forced_mobs.contains_key(&0x0121CAA5));
}

#[test]
fn repeated_enter_body_is_suppressed() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false);
    hook.player_pos = Some((4799, 455, Some(156)));
    let mut enter = op_bytes(0x03C4);
    enter.extend_from_slice(&controller_body(0, 0x0121CAA5));
    let first = hook
        .apply(&packet(Direction::ServerToClient, enter.clone()))
        .expect("first enter");
    assert_eq!(first.to_client.len(), 2);
    let second = hook
        .apply(&packet(Direction::ServerToClient, enter.clone()))
        .expect("second enter");
    assert_eq!(second.to_client.len(), 1);
    assert_eq!(second.to_client[0], enter);
    assert_eq!(hook.last_controller_injected.len(), 1);
}

#[test]
fn grant_after_enter_releases_then_broadcasts() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false);
    hook.player_pos = Some((4799, 455, Some(156)));
    let mut enter = op_bytes(0x03C4);
    enter.extend_from_slice(&controller_body(0, 0x0121CAA5));
    let enter_out = hook
        .apply(&packet(Direction::ServerToClient, enter.clone()))
        .expect("enter out");
    assert_eq!(enter_out.to_client.len(), 2);
    assert_eq!(u16(&enter_out.to_client[1], 0), 0x03D7);

    let mut grant = op_bytes(0x03D0);
    grant.extend_from_slice(&controller_body(1, 0x0121CAA5));
    let out = hook
        .apply(&packet(Direction::ServerToClient, grant.clone()))
        .expect("grant out");
    assert_eq!(out.to_client.len(), 3);
    assert_eq!(out.to_client[0], grant);
    assert_eq!(u16(&out.to_client[1], 0), 0x03D0);
    assert_eq!(
        &out.to_client[1][2..],
        &build_controller_release(0x0121CAA5)
    );
    assert_eq!(u16(&out.to_client[2], 0), 0x03D7);
    assert!(hook.released_mobs.contains(&0x0121CAA5));
    assert!(!hook.controlled_mobs.contains(&0x0121CAA5));
}

#[test]
fn dry_run_enter_logs_injection_and_emits_no_synthetic() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false)
        .with_mob_park_dry_run(true);
    hook.player_pos = Some((4799, 455, Some(156)));
    let mut enter = op_bytes(0x03C4);
    enter.extend_from_slice(&controller_body(0, 0x0121CAA5));
    let out = hook
        .apply(&packet(Direction::ServerToClient, enter.clone()))
        .expect("enter out");
    assert_eq!(out.to_client.len(), 1);
    assert_eq!(out.to_client[0], enter);
    assert!(hook.released_mobs.is_empty());
    assert!(hook.forced_mobs.contains_key(&0x0121CAA5));
    assert!(hook.last_controller_injected.contains_key(&0x0121CAA5));
}

#[test]
fn ack_after_enter_only_is_not_suppressed() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false);
    hook.player_pos = Some((4799, 455, Some(156)));
    let mut enter = op_bytes(0x03C4);
    enter.extend_from_slice(&controller_body(0, 0x0121CAA5));
    hook.apply(&packet(Direction::ServerToClient, enter))
        .expect("enter out");

    let mut ack_body = vec![0u8; 26];
    ack_body[0..4].copy_from_slice(&0x0121CAA5u32.to_le_bytes());
    ack_body[4..6].copy_from_slice(&1u16.to_le_bytes());
    ack_body[6] = 0;
    let mut ack_packet = op_bytes(0x03E2);
    ack_packet.extend_from_slice(&ack_body);
    let out = hook
        .apply(&packet(Direction::ServerToClient, ack_packet.clone()))
        .expect("ack out");
    assert_eq!(out.to_client.len(), 1);
    assert_eq!(out.to_client[0], ack_packet);
    assert!(hook.released_mobs.is_empty());
    assert!(hook.controlled_mobs.contains(&0x0121CAA5));
}

#[test]
fn grant_before_user_move_is_queued_and_injected_after_user_move() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false);
    let mut grant = op_bytes(0x03D0);
    grant.extend_from_slice(&controller_body(1, 0x0121CAA5));
    let out = hook
        .apply(&packet(Direction::ServerToClient, grant.clone()))
        .expect("grant out");
    assert_eq!(out.to_client.len(), 1);
    assert_eq!(out.to_client[0], grant);
    assert_eq!(hook.pending_controllers.len(), 1);
    assert!(hook.released_mobs.is_empty());

    let mut user = op_bytes(0x4583);
    user.extend_from_slice(&hex_bytes(USER_MOVE_HEX));
    let out = hook
        .apply(&packet(Direction::ClientToServer, user.clone()))
        .expect("user out");
    assert_eq!(out.to_server.len(), 1);
    assert_eq!(out.to_server[0], user);
    assert_eq!(out.to_client.len(), 2);
    assert_eq!(u16(&out.to_client[0], 0), 0x03D0);
    assert_eq!(
        &out.to_client[0][2..],
        &build_controller_release(0x0121CAA5)
    );
    assert_eq!(u16(&out.to_client[1], 0), 0x03D7);
    let broadcast = parse_mob_broadcast(&out.to_client[1][2..]).expect("broadcast parse");
    assert_eq!(broadcast.object_id, 0x0121CAA5);
    assert_eq!(broadcast.end_x, hook.player_pos.expect("player position").0);
    assert_eq!(broadcast.end_y, hook.player_pos.expect("player position").1);
    assert!(hook.pending_controllers.is_empty());
    assert!(hook.released_mobs.contains(&0x0121CAA5));

    let mut spawn = op_bytes(0x043C);
    spawn.extend_from_slice(&hex_bytes(SPAWN_HEX));
    let out = hook
        .apply(&packet(Direction::ServerToClient, spawn.clone()))
        .expect("spawn out");
    assert_eq!(out.to_client.len(), 1);
    assert_eq!(out.to_client[0], spawn);
    assert!(hook.pending_controllers.is_empty());
}

#[test]
fn paused_grant_is_queued_and_injected_after_pause() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 3.0, true, false)
        .with_mob_park(true, 120.0, false, false);
    hook.player_pos = Some((4799, 455, Some(156)));
    hook.apply(&packet(
        Direction::ServerToClient,
        op_bytes(PLAYER_SPAWN_OPCODE),
    ))
    .expect("spawn out");
    assert!(hook.pause_until > Instant::now());

    let mut grant = op_bytes(0x03D0);
    grant.extend_from_slice(&controller_body(1, 0x0121CAA5));
    let out = hook
        .apply(&packet(Direction::ServerToClient, grant.clone()))
        .expect("grant out");
    assert_eq!(out.to_client.len(), 1);
    assert_eq!(hook.pending_controllers.len(), 1);

    hook.pause_until = Instant::now() - Duration::from_secs(1);
    let mut spawn = op_bytes(0x043C);
    spawn.extend_from_slice(&hex_bytes(SPAWN_HEX));
    let out = hook
        .apply(&packet(Direction::ServerToClient, spawn.clone()))
        .expect("spawn out");
    assert_eq!(out.to_client.len(), 3);
    assert_eq!(out.to_client[0], spawn);
    assert_eq!(u16(&out.to_client[1], 0), 0x03D0);
    assert_eq!(
        &out.to_client[1][2..],
        &build_controller_release(0x0121CAA5)
    );
    assert_eq!(u16(&out.to_client[2], 0), 0x03D7);
    let broadcast = parse_mob_broadcast(&out.to_client[2][2..]).expect("broadcast parse");
    assert_eq!(broadcast.object_id, 0x0121CAA5);
    assert!(hook.pending_controllers.is_empty());
    assert!(hook.released_mobs.contains(&0x0121CAA5));

    let mut spawn = op_bytes(0x043C);
    spawn.extend_from_slice(&hex_bytes(SPAWN_HEX));
    let out = hook
        .apply(&packet(Direction::ServerToClient, spawn.clone()))
        .expect("spawn out");
    assert_eq!(out.to_client.len(), 1);
    assert_eq!(out.to_client[0], spawn);
    assert!(hook.pending_controllers.is_empty());
}

#[test]
fn paused_enter_is_queued_and_injected_after_pause() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 3.0, true, false)
        .with_mob_park(true, 120.0, false, false);
    hook.player_pos = Some((4799, 455, Some(156)));
    hook.apply(&packet(
        Direction::ServerToClient,
        op_bytes(PLAYER_SPAWN_OPCODE),
    ))
    .expect("spawn out");
    assert!(hook.pause_until > Instant::now());

    let mut enter = op_bytes(0x03C4);
    enter.extend_from_slice(&controller_body(0, 0x0121CAA5));
    let out = hook
        .apply(&packet(Direction::ServerToClient, enter.clone()))
        .expect("enter out");
    assert_eq!(out.to_client.len(), 1);
    assert_eq!(hook.pending_controllers.len(), 1);
    assert!(hook.released_mobs.is_empty());

    hook.pause_until = Instant::now() - Duration::from_secs(1);
    let mut spawn = op_bytes(0x043C);
    spawn.extend_from_slice(&hex_bytes(SPAWN_HEX));
    let out = hook
        .apply(&packet(Direction::ServerToClient, spawn.clone()))
        .expect("spawn out");
    assert_eq!(out.to_client.len(), 2);
    assert_eq!(out.to_client[0], spawn);
    assert_eq!(u16(&out.to_client[1], 0), 0x03D7);
    let broadcast = parse_mob_broadcast(&out.to_client[1][2..]).expect("broadcast parse");
    assert_eq!(broadcast.object_id, 0x0121CAA5);
    assert_eq!(broadcast.end_x, 4799);
    assert_eq!(broadcast.end_y, 455);
    assert!(hook.pending_controllers.is_empty());
    assert!(hook.released_mobs.is_empty());
    assert!(!hook.controlled_mobs.contains(&0x0121CAA5));
}

#[test]
fn attack_body_seeds_player_pos_and_flushes_pending_controllers() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false);
    let mut grant = op_bytes(0x027F);
    grant.extend_from_slice(&controller_body(1, 0x0121CAA5));
    let out = hook
        .apply(&packet(Direction::ServerToClient, grant.clone()))
        .expect("grant out");
    assert_eq!(out.to_client.len(), 1);
    assert_eq!(out.to_client[0], grant);
    assert_eq!(hook.controller_raw, Some(0x027F));
    assert_eq!(hook.pending_controllers.len(), 1);
    assert_eq!(hook.player_pos, None);

    let mut attack = op_bytes(ATTACK_OPCODE);
    attack.extend_from_slice(&hex_bytes(LIVE_SHOOT_HEX));
    let out = hook
        .apply(&packet(Direction::ClientToServer, attack.clone()))
        .expect("attack out");
    assert_eq!(hook.player_pos, Some((4799, 455, None)));
    assert!(hook.pending_controllers.is_empty());
    assert_eq!(out.to_server.len(), 1);
    assert_eq!(u16(&out.to_server[0], 0), ATTACK_OPCODE);
    let parsed = parse_attack_body(&out.to_server[0][2..]).expect("attack clone parse");
    assert_eq!(parsed.target_count, 1);
    assert_eq!(parsed.targets[0].object_id, 0x0121CAA5);
    assert_eq!(out.to_client.len(), 2);
    assert_eq!(u16(&out.to_client[0], 0), 0x027F);
    assert_eq!(
        &out.to_client[0][2..],
        &build_controller_release(0x0121CAA5)
    );
    assert_eq!(u16(&out.to_client[1], 0), 0x03D7);
    assert_eq!(out.to_client[1][7], 0xff);
    let broadcast = parse_mob_broadcast(&out.to_client[1][2..]).expect("broadcast parse");
    assert_eq!(broadcast.object_id, 0x0121CAA5);
    assert_eq!(broadcast.end_x, 4799);
    assert_eq!(broadcast.end_y, 455);
}

#[test]
fn skill_attack_seeds_player_pos() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false);
    let body = hex_bytes(SKILL_ATTACK_HEX);
    assert!(!is_attack_body(&body));
    let mut attack = op_bytes(SKILL_ATTACK_OPCODE);
    attack.extend_from_slice(&body);
    hook.apply(&packet(Direction::ClientToServer, attack))
        .expect("skill attack out");
    assert_eq!(hook.player_pos, Some((4377, 335, None)));
}

#[test]
fn stationary_skill_attack_seeds_and_flushes_pending_controller() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false);
    let mut grant = op_bytes(0x027F);
    grant.extend_from_slice(&controller_body(1, 0x0121CAA5));
    let out = hook
        .apply(&packet(Direction::ServerToClient, grant.clone()))
        .expect("grant out");
    assert_eq!(out.to_client.len(), 1);
    assert_eq!(hook.pending_controllers.len(), 1);
    assert_eq!(hook.player_pos, None);
    assert_eq!(hook.broadcast_raw, None);

    let mut attack = op_bytes(SKILL_ATTACK_OPCODE);
    attack.extend_from_slice(&hex_bytes(SKILL_ATTACK_HEX));
    let out = hook
        .apply(&packet(Direction::ClientToServer, attack.clone()))
        .expect("skill attack out");
    assert_eq!(hook.player_pos, Some((4377, 335, None)));
    assert!(hook.pending_controllers.is_empty());
    assert_eq!(hook.broadcast_raw, None);
    assert_eq!(hook.last_attack_targets, 0);

    // Skill attack only: no regular attack rewrite, join, or server broadcast.
    assert_eq!(out.to_server.len(), 1);
    assert_eq!(out.to_server[0], attack);
    assert_eq!(u16(&out.to_server[0], 0), SKILL_ATTACK_OPCODE);
    assert_eq!(out.to_client.len(), 2);
    assert_eq!(u16(&out.to_client[0], 0), 0x027F);
    assert_eq!(
        &out.to_client[0][2..],
        &build_controller_release(0x0121CAA5)
    );
    assert_eq!(u16(&out.to_client[1], 0), 0x03D7);
    assert!(
        out.to_client
            .iter()
            .all(|p| u16(p, 0) != PLAYER_SPAWN_OPCODE)
    );
    let broadcast = parse_mob_broadcast(&out.to_client[1][2..]).expect("broadcast parse");
    assert_eq!(broadcast.object_id, 0x0121CAA5);
    assert_eq!(broadcast.end_x, 4377);
    assert_eq!(broadcast.end_y, 335);
}

#[test]
fn short_skill_attack_body_leaves_player_pos_unchanged() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false);
    hook.player_pos = Some((4799, 455, Some(156)));
    let body = hex_bytes(SKILL_ATTACK_HEX)[..54].to_vec();
    assert!(is_skill_attack_body(&body));
    let mut attack = op_bytes(SKILL_ATTACK_OPCODE);
    attack.extend_from_slice(&body);
    let out = hook
        .apply(&packet(Direction::ClientToServer, attack.clone()))
        .expect("skill attack out");
    assert_eq!(hook.player_pos, Some((4799, 455, Some(156))));
    assert_eq!(out.to_server, vec![attack]);
    assert!(out.to_client.is_empty());
}

#[test]
fn skill_attack_preserves_existing_foothold() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false);
    hook.player_pos = Some((4799, 455, Some(156)));
    let mut attack = op_bytes(SKILL_ATTACK_OPCODE);
    attack.extend_from_slice(&hex_bytes(SKILL_ATTACK_HEX));
    hook.apply(&packet(Direction::ClientToServer, attack))
        .expect("skill attack out");
    assert_eq!(hook.player_pos, Some((4377, 335, Some(156))));
}

#[test]
fn skill_attack_with_clone_seeds_and_clones() {
    let mut table = MobTable::new();
    table.feed(&packet(
        Direction::ServerToClient,
        op_bytes(0x043C)
            .into_iter()
            .chain(hex_bytes(SPAWN_HEX))
            .collect(),
    ));
    let mut hook = FmaHook::new(table, false, 255, 0.0, true, true);
    let body = hex_bytes(SKILL_ATTACK_HEX);
    let mut attack = op_bytes(SKILL_ATTACK_OPCODE);
    attack.extend_from_slice(&body);
    let out = hook
        .apply(&packet(Direction::ClientToServer, attack.clone()))
        .expect("skill attack out");
    assert_eq!(hook.player_pos, Some((4377, 335, None)));
    assert_eq!(out.to_server.len(), 1);
    assert_eq!(u16(&out.to_server[0], 0), SKILL_ATTACK_OPCODE);
    assert_eq!(u32(&out.to_server[0], 2), 0x01219EBA);
    assert_eq!(out.to_server[0][6..], body[4..]);
}

#[test]
fn synthetic_broadcast_raw_uses_stable_fallback_without_learned_raw() {
    let mut hook = FmaHook::new(MobTable::new(), false, 255, 0.0, true, false)
        .with_mob_park(true, 120.0, false, false);
    hook.player_pos = Some((4799, 455, Some(156)));
    let mut grant = op_bytes(0x027F);
    grant.extend_from_slice(&controller_body(1, 0x0121CAA5));
    let out = hook
        .apply(&packet(Direction::ServerToClient, grant))
        .expect("grant out");
    assert_eq!(hook.controller_raw, Some(0x027F));
    assert_eq!(hook.broadcast_raw, None);
    assert_eq!(out.to_client.len(), 3);
    assert_eq!(u16(&out.to_client[0], 0), 0x027F);
    assert_eq!(u16(&out.to_client[1], 0), 0x027F);
    assert_eq!(
        &out.to_client[1][2..],
        &build_controller_release(0x0121CAA5)
    );
    assert_eq!(u16(&out.to_client[2], 0), 0x03D7);
    assert_eq!(out.to_client[2][7], 0xff);
}
