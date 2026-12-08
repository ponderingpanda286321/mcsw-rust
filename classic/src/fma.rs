//! Wire-level MapleStory Classic FMA/mob-vac packet rewriting.
//!
//! Attack `0x5942` bodies have a fixed 82-byte header, a length-prefixed attack
//! type, a 12-byte target-list head, and 110-byte target blocks. Skill attacks
//! (`0xEFCC`, `0x9F00`) use a 26-byte header and one raw target block. The hook
//! derives a live mob table from server packets and clones target blocks for
//! each live mob without reading game memory.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::godmode::{
    is_user_hit_local_body, is_user_hit_remote_body, rewrite_user_hit_local_miss,
    rewrite_user_hit_remote_miss,
};
use crate::mob_vac::{
    DEFAULT_GLIDE_PX_PER_SEC, ForcedMob, MobController, ParkUpdate,
    build_broadcast_from_controller, build_broadcast_from_move, build_controller_release, i16_at,
    is_mob_move_body, is_user_move_body, mob_offset, parse_mob_broadcast, parse_mob_controller,
    parse_mob_controller_release, parse_mob_ctrl_ack, parse_mob_move, parse_user_move,
    rewrite_mob_broadcast, rewrite_mob_move, update_forced,
};
use crate::packet::{Direction, Packet, u16, u32, u64};
use crate::relay::{Hook, HookOutput};

pub const ATTACK_OPCODE: u16 = 0x5942;
pub const SKILL_ATTACK_OPCODE: u16 = 0xEFCC;
pub const ON_ALIVE_REQ_OPCODE: u16 = 0x009C;
pub const STAT_OPCODE: u16 = 0x007E;
pub const MOB_SPAWN_OPCODE: u16 = 0x043C;
pub const MOB_LEAVE_OPCODE: u16 = 0x03D0;
pub const MOB_MOVE_BROADCAST_OPCODE: u16 = 0x03D7;
pub const MOB_HP_PCT_OPCODE: u16 = 0x03EE;
pub const MOB_HP_PCT2_OPCODE: u16 = 0x03CF;
pub const MOB_MOVE_OPCODE: u16 = 0x03E2;
/// Number of controller/ack packets logged at startup for shape confirmation.
pub const CONTROLLER_LOG_LIMIT: u64 = 8;
pub const PLAYER_SPAWN_OPCODE: u16 = 0x0229;

pub const ATTACK_TYPE_LEN_OFF: usize = 82;
pub const ATTACK_POST_TYPE_LEN: usize = 17;
pub const TARGET_LIST_HEAD_LEN: usize = 12;
pub const TARGET_MIDDLE_LEN: usize = 55;
pub const TARGET_TRAILER_LEN: usize = 5;
pub const MAX_TARGET_COUNT: usize = 255;

pub const SKILL_ATTACK_HEADER_LEN: usize = 26;
pub const SKILL_ATTACK_TARGET_HEAD_LEN: usize = 12;
pub const SKILL_ATTACK_MARKER: [u8; 8] = [0xCC, 0xDD, 0xFF, 0x00, 0xCC, 0xDD, 0xFF, 0x00];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModePayload {
    pub text: Vec<u8>,
    pub value: u32,
    pub flag: u8,
    pub subflag: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttackTarget {
    pub object_id: u32,
    pub t14: u32,
    pub hit_count: u8,
    pub hits: Vec<(u8, u8, u64)>,
    pub middle: Vec<u8>,
    pub pair_count: u16,
    pub pairs: Vec<(u32, u32)>,
    pub has_object: bool,
    pub mode: Option<u8>,
    pub mode_payload: Option<ModePayload>,
    pub raw: Vec<u8>,
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttackPacket {
    pub header: Vec<u8>,
    pub target_head: Vec<u8>,
    pub target_count: u32,
    pub targets: Vec<AttackTarget>,
    pub trailer: Vec<u8>,
    pub header_len: usize,
}

fn parse_mode(b: &[u8], pos: usize) -> Result<(u8, Option<ModePayload>, usize), String> {
    let mode = b[pos];
    let mut pos = pos + 1;
    if mode == 0 {
        return Ok((mode, None, pos));
    }
    if mode == 1 {
        if pos + 2 > b.len() {
            return Err(format!("mode 1 length underrun at {pos}"));
        }
        let ln = u16(b, pos) as usize;
        pos += 2;
        if pos + ln + 4 + 2 > b.len() {
            return Err(format!("mode 1 text/value/flags underrun at {pos}"));
        }
        let text = b[pos..pos + ln].to_vec();
        pos += ln;
        let value = u32(b, pos);
        pos += 4;
        let flag = b[pos];
        pos += 1;
        let subflag = b[pos];
        pos += 1;
        if subflag != 0 {
            if pos + 4 + 2 > b.len() {
                return Err(format!("mode 1 sub-object underrun at {pos}"));
            }
            pos += 4;
            let sublen = u16(b, pos) as usize;
            pos += 2;
            if pos + sublen > b.len() {
                return Err(format!("mode 1 sub-object text underrun at {pos}"));
            }
            pos += sublen;
        }
        return Ok((
            mode,
            Some(ModePayload {
                text,
                value,
                flag,
                subflag,
            }),
            pos,
        ));
    }
    if mode == 2 {
        if pos + 2 > b.len() {
            return Err(format!("mode 2 length underrun at {pos}"));
        }
        let ln = u16(b, pos) as usize;
        pos += 2;
        if pos + ln + 4 + 1 > b.len() {
            return Err(format!("mode 2 text/value/flag underrun at {pos}"));
        }
        let text = b[pos..pos + ln].to_vec();
        pos += ln;
        let value = u32(b, pos);
        pos += 4;
        let flag = b[pos];
        pos += 1;
        return Ok((
            mode,
            Some(ModePayload {
                text,
                value,
                flag,
                subflag: 0,
            }),
            pos,
        ));
    }
    Err(format!("unknown target mode {mode} at {pos}"))
}

pub fn parse_attack_body(body: &[u8]) -> Result<AttackPacket, String> {
    if body.len() < ATTACK_TYPE_LEN_OFF + 2 {
        return Err("attack body too short".to_string());
    }
    let type_len = u16(body, ATTACK_TYPE_LEN_OFF) as usize;
    let header_len = ATTACK_TYPE_LEN_OFF + 2 + type_len + ATTACK_POST_TYPE_LEN;
    if header_len + TARGET_LIST_HEAD_LEN > body.len() {
        return Err("attack header/target head underrun".to_string());
    }

    let header = body[..header_len].to_vec();
    let target_head = body[header_len..header_len + TARGET_LIST_HEAD_LEN].to_vec();
    let target_count = u32(&target_head, 0);
    let mut pos = header_len + TARGET_LIST_HEAD_LEN;
    let mut targets = Vec::new();

    for _ in 0..target_count {
        let start = pos;
        if pos + 9 > body.len() {
            return Err("target head underrun".to_string());
        }
        let object_id = u32(body, pos);
        pos += 4;
        let t14 = u32(body, pos);
        pos += 4;
        let hit_count = body[pos];
        pos += 1;
        let mut hits = Vec::new();
        for _ in 0..hit_count {
            if pos + 10 > body.len() {
                return Err("target hit underrun".to_string());
            }
            let flag_a = body[pos];
            let flag_b = body[pos + 1];
            let damage = u64(body, pos + 2);
            pos += 10;
            hits.push((flag_a, flag_b, damage));
        }
        if pos + TARGET_MIDDLE_LEN > body.len() {
            return Err("target middle underrun".to_string());
        }
        let middle = body[pos..pos + TARGET_MIDDLE_LEN].to_vec();
        pos += TARGET_MIDDLE_LEN;
        if pos + 2 > body.len() {
            return Err("target pair count underrun".to_string());
        }
        let pair_count = u16(body, pos);
        pos += 2;
        let mut pairs = Vec::new();
        for _ in 0..pair_count {
            if pos + 8 > body.len() {
                return Err("target pair underrun".to_string());
            }
            pairs.push((u32(body, pos), u32(body, pos + 4)));
            pos += 8;
        }
        if pos + 1 > body.len() {
            return Err("target has_object underrun".to_string());
        }
        let has_object = body[pos] != 0;
        pos += 1;
        let (mode, mode_payload) = if has_object {
            (None, None)
        } else {
            let (mode, payload, next_pos) = parse_mode(body, pos)?;
            pos = next_pos;
            (Some(mode), payload)
        };
        let raw = body[start..pos].to_vec();
        targets.push(AttackTarget {
            object_id,
            t14,
            hit_count,
            hits,
            middle,
            pair_count,
            pairs,
            has_object,
            mode,
            mode_payload,
            raw,
            start,
            end: pos,
        });
    }

    let trailer = body[pos..].to_vec();
    if trailer.len() < TARGET_TRAILER_LEN {
        return Err(format!("attack trailer short: {} bytes", trailer.len()));
    }
    Ok(AttackPacket {
        header,
        target_head,
        target_count,
        targets,
        trailer,
        header_len,
    })
}

pub fn is_attack_body(body: &[u8]) -> bool {
    if body.len() < ATTACK_TYPE_LEN_OFF + 2 {
        return false;
    }
    let type_len = u16(body, ATTACK_TYPE_LEN_OFF) as usize;
    let type_start = ATTACK_TYPE_LEN_OFF + 2;
    if type_len == 0 || body.len() < type_start + type_len {
        return false;
    }
    body[type_start..type_start + type_len].starts_with(b"User ") && parse_attack_body(body).is_ok()
}

fn to_i16(value: f64) -> i16 {
    value
        .clamp(f64::from(i16::MIN), f64::from(i16::MAX))
        .round() as i16
}

pub fn rewrite_target_positions(block: &mut [u8], x: i16, y: i16) -> bool {
    if block.len() < 9 {
        return false;
    }
    let hit_count = block[8] as usize;
    let middle_start = 9 + hit_count * 10;
    if middle_start + 12 > block.len() {
        return false;
    }
    block[middle_start + 4..middle_start + 6].copy_from_slice(&x.to_le_bytes());
    block[middle_start + 6..middle_start + 8].copy_from_slice(&y.to_le_bytes());
    block[middle_start + 8..middle_start + 10].copy_from_slice(&x.to_le_bytes());
    block[middle_start + 10..middle_start + 12].copy_from_slice(&y.to_le_bytes());
    true
}

/// Rewrite attack target coordinate pairs to the controller-B/server positions of
/// mobs this client controls. Targets stay unchanged in id, hit count and damage;
/// only the middle coordinate pairs move, so the server sees target positions that
/// match its own parked mob positions.
pub fn rewrite_attack_server_positions(
    body: &[u8],
    forced_mobs: &HashMap<u32, ForcedMob>,
    controlled_mobs: &HashSet<u32>,
) -> Option<Vec<u8>> {
    let parsed = parse_attack_body(body).ok()?;
    let mut changed = false;
    let mut out = Vec::with_capacity(body.len());
    out.extend_from_slice(&parsed.header);
    out.extend_from_slice(&parsed.target_head);
    for target in &parsed.targets {
        let mut raw = target.raw.clone();
        if controlled_mobs.contains(&target.object_id)
            && let Some(forced) = forced_mobs.get(&target.object_id)
            && rewrite_target_positions(&mut raw, to_i16(forced.x), to_i16(forced.y))
        {
            changed = true;
        }
        out.extend_from_slice(&raw);
    }
    out.extend_from_slice(&parsed.trailer);
    changed.then_some(out)
}

fn dedup_ids(mob_ids: impl IntoIterator<Item = u32>) -> Vec<u32> {
    let mut seen = HashSet::new();
    let mut ids = Vec::new();
    for id in mob_ids {
        if seen.insert(id) {
            ids.push(id);
        }
    }
    ids
}

pub fn build_fma_body(
    body: &[u8],
    mob_ids: impl IntoIterator<Item = u32>,
    template_raw: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    build_fma_body_with_server_positions(body, mob_ids, template_raw, None)
}

/// Clone attack target blocks, positioning controlled mobs at their forced
/// controller-B/server slots and every other clone at the attack origin.
pub fn build_fma_body_with_server_positions(
    body: &[u8],
    mob_ids: impl IntoIterator<Item = u32>,
    template_raw: Option<&[u8]>,
    server_positions: Option<(&HashMap<u32, ForcedMob>, &HashSet<u32>)>,
) -> Result<Vec<u8>, String> {
    let parsed = parse_attack_body(body)?;
    let ids = dedup_ids(mob_ids);
    if ids.is_empty() {
        return Ok(body.to_vec());
    }
    let template = if let Some(target) = parsed.targets.first() {
        target.raw.as_slice()
    } else if let Some(template) = template_raw {
        template
    } else {
        return Err("attack has no target block and no template was supplied".to_string());
    };

    let n = ids.len().min(MAX_TARGET_COUNT);
    let mut header = parsed.header.clone();
    header[1] = n as u8;
    let mut target_head = parsed.target_head.clone();
    target_head[0..4].copy_from_slice(&(n as u32).to_le_bytes());

    let origin = if body.len() >= 38 {
        Some((i16_at(body, 34), i16_at(body, 36)))
    } else {
        None
    };

    let mut out = header;
    out.extend_from_slice(&target_head);
    for oid in ids.iter().take(n) {
        let mut block = template.to_vec();
        block[0..4].copy_from_slice(&oid.to_le_bytes());
        let position = server_positions
            .and_then(|(forced, controlled)| {
                forced
                    .get(oid)
                    .filter(|_| controlled.contains(oid))
                    .map(|f| (to_i16(f.x), to_i16(f.y)))
            })
            .or(origin);
        if let Some((x, y)) = position {
            rewrite_target_positions(&mut block, x, y);
        }
        out.extend_from_slice(&block);
    }
    out.extend_from_slice(&parsed.trailer);
    Ok(out)
}

pub fn is_skill_attack_body(body: &[u8]) -> bool {
    body.len() >= SKILL_ATTACK_HEADER_LEN + SKILL_ATTACK_TARGET_HEAD_LEN
        && body[30..38] == SKILL_ATTACK_MARKER
        && !is_mob_move_body(body)
}

/// Player position carried by a solo skill-attack body.
///
/// Stationary solo players may never send a user move, so a skill attack's
/// target block carries the attack origin as signed i16 x/y at offsets 51/53.
pub fn skill_attack_origin(body: &[u8]) -> Option<(i16, i16)> {
    if body.len() < 55 || !is_skill_attack_body(body) {
        return None;
    }
    Some((i16_at(body, 51), i16_at(body, 53)))
}

pub fn clone_skill_attack(
    body: &[u8],
    mob_ids: impl IntoIterator<Item = u32>,
) -> Result<Vec<Vec<u8>>, String> {
    if body.len() < SKILL_ATTACK_HEADER_LEN + SKILL_ATTACK_TARGET_HEAD_LEN {
        return Err("skill attack body too short".to_string());
    }
    let mut out = Vec::new();
    for oid in dedup_ids(mob_ids) {
        let mut cloned = body.to_vec();
        cloned[0..4].copy_from_slice(&oid.to_le_bytes());
        out.push(cloned);
    }
    Ok(out)
}

pub struct MobTable {
    pub spawn: HashMap<u32, u32>,
    pub live: BTreeSet<u32>,
}

impl MobTable {
    pub fn new() -> Self {
        Self {
            spawn: HashMap::new(),
            live: BTreeSet::new(),
        }
    }

    pub fn feed(&mut self, packet: &Packet) {
        if packet.direction != Direction::ServerToClient {
            return;
        }
        let body = &packet.plaintext[2..];
        // Controller-shaped enter/grant bodies add the mob regardless of raw opcode.
        if let Some(controller) = parse_mob_controller(body) {
            self.spawn
                .insert(controller.object_id, controller.template_id);
            self.live.insert(controller.object_id);
            return;
        }
        // A five-byte controller release stops simulation but does not despawn the mob.
        if parse_mob_controller_release(body).is_some() {
            return;
        }
        // MobLeaveField: oid u32 at 0, deathType/gate bytes, two zero trailing u32s.
        if body.len() == 14
            && body[4] <= 1
            && body[5] <= 1
            && u32(body, 6) == 0
            && u32(body, 10) == 0
        {
            self.live.remove(&u32(body, 0));
            return;
        }
        // Mob HP percent: oid u32 at 0, HP u32 at 4, show-bar byte at 8.
        if body.len() == 9 && u32(body, 4) == 0 && body[8] <= 1 {
            self.live.remove(&u32(body, 0));
            return;
        }
        // Spawn notification still adds the mob to spawn/live.
        if packet.opcode() == MOB_SPAWN_OPCODE && body.len() >= 8 {
            let oid = u32(body, 0);
            let template = u32(body, 4);
            self.spawn.insert(oid, template);
            self.live.insert(oid);
        }
    }

    pub fn live_ids(&self) -> Vec<u32> {
        self.live.iter().copied().collect()
    }

    pub fn reset(&mut self) {
        self.spawn.clear();
        self.live.clear();
    }
}

impl Default for MobTable {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct VacControl {
    pub enabled: Option<bool>,
    pub limit: Option<u64>,
    pub speed: Option<f64>,
    pub hold_y: Option<bool>,
    pub sync_foothold: Option<bool>,
    pub same_foothold: Option<bool>,
    pub attack_positions: Option<bool>,
    pub hp_to_max: Option<bool>,
    pub clone: Option<bool>,
    pub closest_only: Option<bool>,
    pub godmode: Option<bool>,
    pub godmode_hp: Option<bool>,
}

pub fn parse_vac_control(text: &str) -> VacControl {
    let mut control = VacControl::default();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "enabled" => control.enabled = parse_bool(value),
            "limit" => control.limit = value.parse::<u64>().ok(),
            "speed" => {
                if let Ok(speed) = value.parse::<f64>()
                    && speed > 0.0
                {
                    control.speed = Some(speed);
                }
            }
            "y" | "hold_y" => control.hold_y = parse_bool(value),
            "fh" | "sync_foothold" => control.sync_foothold = parse_bool(value),
            "same" | "same_foothold" => control.same_foothold = parse_bool(value),
            "attack" | "attack_positions" => control.attack_positions = parse_bool(value),
            "hp_to_max" => control.hp_to_max = parse_bool(value),
            "clone" => control.clone = parse_bool(value),
            "closest_only" => control.closest_only = parse_bool(value),
            "godmode" => control.godmode = parse_bool(value),
            "godmode_hp" => control.godmode_hp = parse_bool(value),
            _ => {}
        }
    }
    control
}

fn parse_bool(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" => Some(true),
        "0" | "false" | "off" | "no" => Some(false),
        _ => None,
    }
}

const STAT_WIDTHS: &[(u32, &[usize])] = &[
    (0x1, &[1, 4]),
    (0x2, &[4]),
    (0x4, &[4]),
    (0x10, &[4]),
    (0x20, &[2, 2]),
    (0x40, &[2]),
    (0x80, &[2]),
    (0x100, &[2]),
    (0x200, &[2]),
    (0x400, &[4]),
    (0x800, &[4]),
];

fn stat_layout(body: &[u8]) -> Option<(Option<usize>, Option<usize>)> {
    if body.len() < 7 {
        return None;
    }
    let mask = u32(body, 3);
    let mut pos = 7;
    let mut hp = None;
    let mut maxhp = None;
    for (bit, widths) in STAT_WIDTHS {
        if mask & bit == 0 {
            continue;
        }
        for width in *widths {
            if pos + width > body.len() {
                return None;
            }
            pos += width;
        }
        if *bit == 0x400 {
            hp = Some(pos - 4);
        }
        if *bit == 0x800 {
            maxhp = Some(pos - 4);
        }
    }
    Some((hp, maxhp))
}

pub fn stat_maxhp(body: &[u8]) -> Option<u32> {
    let (_, maxhp) = stat_layout(body)?;
    let offset = maxhp?;
    if offset + 4 > body.len() {
        return None;
    }
    Some(u32(body, offset))
}

pub fn rewrite_stat_hp(body: &[u8], max_hp: u32) -> Option<Vec<u8>> {
    let (hp, _) = stat_layout(body)?;
    let offset = hp?;
    if offset + 4 > body.len() {
        return None;
    }
    let mut out = body.to_vec();
    out[offset..offset + 4].copy_from_slice(&max_hp.to_le_bytes());
    Some(out)
}

pub struct FmaHook {
    pub mob_table: MobTable,
    pub drop_on_alive_req: bool,
    pub cap: usize,
    pub pause_on_player_spawn: f64,
    pub panic_drop_attacks: bool,
    pub clone_skill: bool,
    pub hp_to_max: bool,
    /// Rewrite incoming remote-hit echoes to display MISS.
    pub godmode: bool,
    /// Rewrite outgoing local hit reports to zero damage and MISS status.
    pub godmode_hp: bool,
    pub pause_until: Instant,
    pub last_template: Option<Vec<u8>>,
    pub last_attack_targets: usize,
    pub next_target_index: usize,
    pub max_hp: Option<u32>,
    pub mob_park: bool,
    pub mob_park_speed: f64,
    pub mob_park_hold_y: bool,
    pub mob_park_sync_foothold: bool,
    pub player_pos: Option<(i16, i16, Option<i16>)>,
    pub forced_mobs: HashMap<u32, ForcedMob>,
    pub next_mob_slot: u32,
    pub mob_park_rewrites: u64,
    pub mob_broadcast_rewrites: u64,
    pub mob_park_dry_run: bool,
    pub mob_park_dry_runs: u64,
    pub mob_park_dry_broadcasts: HashSet<u32>,
    pub mob_park_same_foothold: bool,
    pub mob_park_limit: u64,
    pub mob_park_closest_only: bool,
    pub known_mob_positions: HashMap<u32, (i16, i16)>,
    pub attack_server_positions: bool,
    pub controlled_mobs: HashSet<u32>,
    /// Learned raw opcode of the first server controller-shaped packet.
    pub controller_raw: Option<u16>,
    /// Learned raw opcode of the first server broadcast-shaped packet.
    pub broadcast_raw: Option<u16>,
    /// Learned raw opcode of the first server remote-hit-shaped packet.
    pub remote_hit_raw: Option<u16>,
    /// Learned raw opcode of the first client local-hit-shaped packet.
    pub local_hit_raw: Option<u16>,
    /// Mobs released by an injected or server controller release; server acks are suppressed.
    pub released_mobs: HashSet<u32>,
    /// Number of controller/ack packets already logged, capped by [`CONTROLLER_LOG_LIMIT`].
    pub controller_logs: u64,
    /// Last synthetic broadcast signature per mob: `(x, y, foothold)`.
    pub last_injected: HashMap<u32, (i16, i16, i16)>,
    /// Controller-source signature separate from client-to-server move signatures.
    pub last_controller_injected: HashMap<u32, (i16, i16, i16)>,
    /// Controller/enter packets deferred until player position is known and spawn pause expires.
    pub pending_controllers: Vec<MobController>,
    pub control_file: Option<PathBuf>,
    pub control_last_check: Instant,
}

impl FmaHook {
    pub fn new(
        mob_table: MobTable,
        drop_on_alive_req: bool,
        cap: usize,
        pause_on_player_spawn: f64,
        panic_drop_attacks: bool,
        clone_skill: bool,
    ) -> Self {
        Self {
            mob_table,
            drop_on_alive_req,
            cap,
            pause_on_player_spawn,
            panic_drop_attacks,
            clone_skill,
            hp_to_max: false,
            godmode: false,
            godmode_hp: false,
            pause_until: Instant::now(),
            last_template: None,
            last_attack_targets: 0,
            next_target_index: 0,
            max_hp: None,
            mob_park: false,
            mob_park_speed: DEFAULT_GLIDE_PX_PER_SEC,
            mob_park_hold_y: false,
            mob_park_sync_foothold: false,
            player_pos: None,
            forced_mobs: HashMap::new(),
            next_mob_slot: 0,
            mob_park_rewrites: 0,
            mob_broadcast_rewrites: 0,
            mob_park_dry_run: false,
            mob_park_dry_runs: 0,
            mob_park_dry_broadcasts: HashSet::new(),
            mob_park_same_foothold: false,
            mob_park_limit: u64::MAX,
            mob_park_closest_only: false,
            known_mob_positions: HashMap::new(),
            attack_server_positions: false,
            controlled_mobs: HashSet::new(),
            controller_raw: None,
            broadcast_raw: None,
            remote_hit_raw: None,
            local_hit_raw: None,
            released_mobs: HashSet::new(),
            controller_logs: 0,
            last_injected: HashMap::new(),
            last_controller_injected: HashMap::new(),
            pending_controllers: Vec::new(),
            control_file: None,
            control_last_check: Instant::now() - Duration::from_secs(1),
        }
    }

    pub fn with_hp_to_max(mut self, enabled: bool) -> Self {
        self.hp_to_max = enabled;
        self
    }

    pub fn with_godmode(mut self, enabled: bool) -> Self {
        self.godmode = enabled;
        self
    }

    pub fn with_godmode_hp(mut self, enabled: bool) -> Self {
        self.godmode_hp = enabled;
        self
    }

    pub fn with_mob_park(
        mut self,
        enabled: bool,
        speed: f64,
        hold_y: bool,
        sync_foothold: bool,
    ) -> Self {
        self.mob_park = enabled;
        self.mob_park_speed = speed;
        self.mob_park_hold_y = hold_y;
        self.mob_park_sync_foothold = sync_foothold;
        self
    }

    pub fn with_mob_park_dry_run(mut self, enabled: bool) -> Self {
        self.mob_park_dry_run = enabled;
        self
    }

    pub fn with_mob_park_same_foothold(mut self, enabled: bool) -> Self {
        self.mob_park_same_foothold = enabled;
        self
    }

    pub fn with_mob_park_limit(mut self, limit: u64) -> Self {
        self.mob_park_limit = limit;
        self
    }

    pub fn with_mob_park_closest_only(mut self, enabled: bool) -> Self {
        self.mob_park_closest_only = enabled;
        self
    }

    pub fn with_attack_server_positions(mut self, enabled: bool) -> Self {
        self.attack_server_positions = enabled;
        self
    }

    pub fn with_control_file(mut self, path: Option<PathBuf>) -> Self {
        self.control_file = path;
        self.control_last_check = Instant::now() - Duration::from_secs(1);
        self
    }

    fn park_slot(&mut self, forced: Option<ForcedMob>) -> u32 {
        forced.map(|f| f.slot).unwrap_or_else(|| {
            let slot = self.next_mob_slot;
            self.next_mob_slot = self.next_mob_slot.wrapping_add(1);
            slot
        })
    }

    fn refresh_control(&mut self) {
        let Some(path) = self.control_file.as_ref() else {
            return;
        };
        if self.control_last_check.elapsed() < Duration::from_millis(250) {
            return;
        }
        self.control_last_check = Instant::now();
        let Ok(text) = fs::read_to_string(path) else {
            return;
        };
        let control = parse_vac_control(&text);
        if let Some(enabled) = control.enabled {
            if enabled && !self.mob_park {
                self.mob_park_rewrites = 0;
            }
            self.mob_park = enabled;
        }
        if let Some(limit) = control.limit {
            let limit = if limit == 0 { u64::MAX } else { limit };
            if limit != self.mob_park_limit {
                self.mob_park_limit = limit;
                self.mob_park_rewrites = 0;
            }
        }
        if let Some(speed) = control.speed {
            self.mob_park_speed = speed;
        }
        if let Some(hold_y) = control.hold_y {
            self.mob_park_hold_y = hold_y;
        }
        if let Some(sync) = control.sync_foothold {
            self.mob_park_sync_foothold = sync;
        }
        if let Some(same) = control.same_foothold {
            self.mob_park_same_foothold = same;
        }
        if let Some(attack) = control.attack_positions {
            self.attack_server_positions = attack;
        }
        if let Some(hp_to_max) = control.hp_to_max {
            self.hp_to_max = hp_to_max;
        }
        if let Some(godmode) = control.godmode {
            self.godmode = godmode;
        }
        if let Some(godmode_hp) = control.godmode_hp {
            self.godmode_hp = godmode_hp;
        }
        if let Some(clone) = control.clone {
            self.clone_skill = clone;
        }
        if let Some(closest) = control.closest_only {
            self.mob_park_closest_only = closest;
        }
    }

    /// Squared Euclidean distance from a mob position to the player position.
    fn squared_distance(&self, x: i16, y: i16) -> i64 {
        let Some((player_x, player_y, _)) = self.player_pos else {
            return 0;
        };
        let dx = i64::from(x) - i64::from(player_x);
        let dy = i64::from(y) - i64::from(player_y);
        dx * dx + dy * dy
    }

    /// Rank of this mob among known positions by distance to the player.
    /// Ties are broken by object id so ranks stay unique and deterministic.
    fn nearest_rank(&self, object_id: u32, x: i16, y: i16) -> usize {
        let distance = self.squared_distance(x, y);
        let mut rank = 0;
        for (&other_id, &(other_x, other_y)) in &self.known_mob_positions {
            if other_id == object_id {
                continue;
            }
            let other_distance = self.squared_distance(other_x, other_y);
            if other_distance < distance || (other_distance == distance && other_id < object_id) {
                rank += 1;
            }
        }
        rank
    }

    /// Whether this mob falls inside the nearest `mob_park_limit` mobs.
    /// Unlimited limits (stored as `u64::MAX`) apply no nearest gate.
    fn closest_allowed(&self, object_id: u32, x: i16, y: i16) -> bool {
        if !self.mob_park_closest_only
            || self.mob_park_limit == 0
            || self.mob_park_limit == u64::MAX
        {
            return true;
        }
        self.nearest_rank(object_id, x, y) < self.mob_park_limit as usize
    }

    /// Raw server-to-client opcode for synthetic broadcasts.
    ///
    /// The learned broadcast raw is preferred. `0x03D7` is the stable
    /// `MobMoveBroadcast` raw in every preserved session, so solo enter-only
    /// maps that never receive a server broadcast use it directly. Controller
    /// and enter raws are session-scrambled and must not be used to derive it.
    fn synthetic_broadcast_raw(&self) -> u16 {
        self.broadcast_raw.unwrap_or(MOB_MOVE_BROADCAST_OPCODE)
    }

    /// Inject client-bound synthetic packets for one controller/enter packet.
    ///
    /// Controller broadcasts snap directly to the parking-slot target around the
    /// player instead of taking a single glide step: a solo mob receives one
    /// controller packet then a release stops simulation, so a glide step would
    /// never converge. Server-visible c2s rewrites keep their glide behavior.
    fn inject_controller(&mut self, c: &MobController) -> Vec<Vec<u8>> {
        let mut synthetic = Vec::new();
        let is_grant = c.level >= 1;
        if is_grant {
            self.released_mobs.remove(&c.object_id);
            self.controlled_mobs.insert(c.object_id);
        }
        let signature = (c.x, c.y, c.foothold.unwrap_or(0));
        let duplicate_enter =
            !is_grant && self.last_controller_injected.get(&c.object_id) == Some(&signature);
        if duplicate_enter || !self.mob_park {
            return synthetic;
        }
        let Some((player_x, player_y, player_foothold)) = self.player_pos else {
            return synthetic;
        };
        if self.mob_park_same_foothold && c.foothold != player_foothold {
            return synthetic;
        }
        if !self.closest_allowed(c.object_id, c.x, c.y) {
            return synthetic;
        }
        let forced = self.forced_mobs.get(&c.object_id).copied();
        let slot = self.park_slot(forced);
        let (offset_x, offset_y) = mob_offset(slot);
        let target_x = i32::from(player_x) + i32::from(offset_x);
        let target_y = i32::from(player_y) + i32::from(offset_y);
        let x = to_i16(f64::from(target_x));
        let y = to_i16(f64::from(target_y));
        let foothold = if self.mob_park_sync_foothold {
            player_foothold.unwrap_or(c.foothold.unwrap_or(0))
        } else {
            c.foothold.unwrap_or(0)
        };
        let updated = ForcedMob {
            x: f64::from(target_x),
            y: f64::from(target_y),
            foothold,
            at: Instant::now(),
            slot,
        };
        self.last_controller_injected.insert(c.object_id, signature);
        let broadcast_raw = self.synthetic_broadcast_raw();
        if self.mob_park_dry_run {
            if is_grant {
                println!(
                    "MOB PARK CTRL RELEASE DRY oid={:#010x} op={:#06x}",
                    c.object_id,
                    self.controller_raw.unwrap_or(MOB_LEAVE_OPCODE)
                );
            }
            println!(
                "MOB PARK CTRL BROADCAST DRY oid={:#010x} src=({},{}) dst=({},{}) fh={}",
                c.object_id, c.x, c.y, x, y, updated.foothold
            );
            self.forced_mobs.insert(c.object_id, updated);
            return synthetic;
        }
        let Some(broadcast_body) =
            build_broadcast_from_controller(c.object_id, x, y, updated.foothold)
        else {
            return synthetic;
        };
        if is_grant {
            let controller_raw = self.controller_raw.unwrap_or(MOB_LEAVE_OPCODE);
            let mut release_packet = controller_raw.to_le_bytes().to_vec();
            release_packet.extend_from_slice(&build_controller_release(c.object_id));
            synthetic.push(release_packet);
            self.released_mobs.insert(c.object_id);
            self.controlled_mobs.remove(&c.object_id);
        }
        let mut broadcast = broadcast_raw.to_le_bytes().to_vec();
        broadcast.extend_from_slice(&broadcast_body);
        synthetic.push(broadcast);
        self.forced_mobs.insert(c.object_id, updated);
        synthetic
    }

    /// Inject deferred controller/enter packets once player position is known
    /// and the spawn pause has expired.
    fn flush_pending_controllers(&mut self) -> Vec<Vec<u8>> {
        let mut synthetic = Vec::new();
        if !self.mob_park || Instant::now() < self.pause_until || self.player_pos.is_none() {
            return synthetic;
        }
        let pending = std::mem::take(&mut self.pending_controllers);
        for controller in pending {
            synthetic.extend(self.inject_controller(&controller));
        }
        synthetic
    }
}

impl Hook for FmaHook {
    fn reset(&mut self) {
        self.mob_table.reset();
        self.pause_until = Instant::now();
        self.last_template = None;
        self.last_attack_targets = 0;
        self.next_target_index = 0;
        self.max_hp = None;
        self.player_pos = None;
        self.known_mob_positions.clear();
        self.forced_mobs.clear();
        self.controlled_mobs.clear();
        self.controller_raw = None;
        self.broadcast_raw = None;
        self.remote_hit_raw = None;
        self.local_hit_raw = None;
        self.released_mobs.clear();
        self.controller_logs = 0;
        self.last_injected.clear();
        self.last_controller_injected.clear();
        self.pending_controllers.clear();
        self.next_mob_slot = 0;
        self.mob_park_rewrites = 0;
        self.mob_broadcast_rewrites = 0;
        self.mob_park_dry_runs = 0;
        self.mob_park_dry_broadcasts.clear();
    }

    fn apply(&mut self, packet: &Packet) -> Option<HookOutput> {
        self.refresh_control();
        let body = &packet.plaintext[2..];
        let paused = Instant::now() < self.pause_until;
        if packet.direction == Direction::ServerToClient {
            self.mob_table.feed(packet);
            if packet.opcode() == PLAYER_SPAWN_OPCODE && self.pause_on_player_spawn > 0.0 {
                self.pause_until =
                    Instant::now() + Duration::from_secs_f64(self.pause_on_player_spawn);
            }

            let controller = parse_mob_controller(body);
            let ctrl_ack = parse_mob_ctrl_ack(body);
            let release = parse_mob_controller_release(body);
            let broadcast = parse_mob_broadcast(body);
            // Raw opcodes are session-scrambled. Enter bodies (level 0) use a different
            // raw opcode from controller grants/releases, so learn only from a grant.
            if let Some(c) = controller.as_ref()
                && self.controller_raw.is_none()
                && c.level >= 1
            {
                self.controller_raw = Some(packet.opcode());
            }
            if self.broadcast_raw.is_none() && broadcast.is_some() {
                self.broadcast_raw = Some(packet.opcode());
            }
            let remote_hit = is_user_hit_remote_body(body);
            if self.remote_hit_raw.is_none() && remote_hit {
                self.remote_hit_raw = Some(packet.opcode());
            }
            if (controller.is_some() || ctrl_ack.is_some() || release.is_some())
                && self.controller_logs < CONTROLLER_LOG_LIMIT
            {
                self.controller_logs += 1;
                if let Some(c) = controller.as_ref() {
                    let kind = if c.level >= 1 { "GRANT" } else { "ENTER" };
                    println!(
                        "MOB CTRL {kind} oid={:#010x} level={} template={} x={} y={} fh={:?} move={}",
                        c.object_id, c.level, c.template_id, c.x, c.y, c.foothold, c.move_action
                    );
                } else if let Some(a) = ctrl_ack.as_ref() {
                    println!(
                        "MOB CTRL ACK oid={:#010x} move_id={} next_attack={} mp={} skill={} level={}",
                        a.object_id,
                        a.move_id,
                        a.next_attack_possible,
                        a.mp,
                        a.skill_id,
                        a.skill_level
                    );
                } else if let Some(oid) = release {
                    println!("MOB CTRL RELEASE oid={oid:#010x}");
                }
            }
            let mut synthetic = self.flush_pending_controllers();
            let mut suppress_ack = false;
            if let Some(oid) = release {
                self.released_mobs.insert(oid);
                self.controlled_mobs.remove(&oid);
            }
            if let Some(c) = controller {
                // Enter-field bodies are level 0; only a level-1 controller packet grants
                // local control. A later grant clears the released marker so it can be
                // re-released.
                let is_grant = c.level >= 1;
                if is_grant {
                    self.released_mobs.remove(&c.object_id);
                    self.controlled_mobs.insert(c.object_id);
                }
                // Inject now when player position is known and the spawn pause has
                // expired; otherwise defer until both conditions hold.
                if self.mob_park && !paused && self.player_pos.is_some() {
                    synthetic.extend(self.inject_controller(&c));
                } else if self.mob_park {
                    self.pending_controllers.push(c);
                }
            }
            if let Some(a) = ctrl_ack {
                if self.released_mobs.contains(&a.object_id) {
                    suppress_ack = true;
                } else {
                    self.controlled_mobs.insert(a.object_id);
                }
            }

            let mut plaintext = packet.plaintext.clone();
            if self.godmode
                && self.remote_hit_raw == Some(packet.opcode())
                && remote_hit
                && let Some(new_body) = rewrite_user_hit_remote_miss(body)
            {
                plaintext[2..].copy_from_slice(&new_body);
            }
            if self.hp_to_max && packet.opcode() == STAT_OPCODE {
                if let Some(maxhp) = stat_maxhp(body) {
                    self.max_hp = Some(maxhp);
                }
                if let Some(maxhp) = self.max_hp
                    && let Some(new_body) = rewrite_stat_hp(body, maxhp)
                {
                    plaintext[2..].copy_from_slice(&new_body);
                }
            }
            if self.mob_park
                && let Some(broadcast) = broadcast.as_ref()
            {
                self.known_mob_positions
                    .insert(broadcast.object_id, (broadcast.end_x, broadcast.end_y));
                if !paused
                    && let Some((player_x, player_y, player_foothold)) = self.player_pos
                    && (!self.mob_park_same_foothold
                        || (player_foothold.is_some() && broadcast.end_foothold == player_foothold))
                    && self.closest_allowed(broadcast.object_id, broadcast.end_x, broadcast.end_y)
                {
                    let forced = self.forced_mobs.get(&broadcast.object_id).copied();
                    let slot = self.park_slot(forced);
                    let updated = update_forced(
                        forced,
                        ParkUpdate {
                            mob_x: broadcast.end_x,
                            mob_y: broadcast.end_y,
                            mob_foothold: broadcast.end_foothold,
                            player_x,
                            player_y,
                            player_foothold,
                            speed: self.mob_park_speed,
                            hold_y: self.mob_park_hold_y,
                            sync_foothold: self.mob_park_sync_foothold,
                            slot,
                            now: Instant::now(),
                        },
                    );
                    let x = to_i16(updated.x);
                    let y = to_i16(updated.y);
                    if let Some(new_body) = rewrite_mob_broadcast(
                        body,
                        broadcast,
                        x,
                        y,
                        updated.foothold,
                        self.mob_park_sync_foothold,
                    ) {
                        if self.mob_park_dry_run {
                            if self.mob_park_dry_broadcasts.insert(broadcast.object_id) {
                                println!(
                                    "MOB PARK BROADCAST DRY oid={:#010x} src=({},{}) dst=({},{}) fh={}",
                                    broadcast.object_id,
                                    broadcast.end_x,
                                    broadcast.end_y,
                                    x,
                                    y,
                                    updated.foothold
                                );
                            }
                            self.forced_mobs.insert(broadcast.object_id, updated);
                            return Some(HookOutput {
                                to_server: Vec::new(),
                                to_client: vec![packet.plaintext.clone()],
                            });
                        }
                        if self.mob_broadcast_rewrites < 3 {
                            println!(
                                "MOB PARK BROADCAST oid={:#010x} src=({},{}) dst=({},{}) fh={}",
                                broadcast.object_id,
                                broadcast.end_x,
                                broadcast.end_y,
                                x,
                                y,
                                updated.foothold
                            );
                        }
                        self.forced_mobs.insert(broadcast.object_id, updated);
                        self.mob_broadcast_rewrites += 1;
                        let mut out = packet.plaintext[..2].to_vec();
                        out.extend_from_slice(&new_body);
                        plaintext = out;
                    }
                }
            }
            let mut to_client = Vec::new();
            if !suppress_ack {
                to_client.push(plaintext);
            }
            to_client.extend(synthetic);
            return Some(HookOutput {
                to_server: Vec::new(),
                to_client,
            });
        }

        if packet.direction != Direction::ClientToServer {
            return Some(HookOutput {
                to_server: Vec::new(),
                to_client: vec![packet.plaintext.clone()],
            });
        }

        let local_hit = is_user_hit_local_body(body);
        if self.local_hit_raw.is_none() && local_hit {
            self.local_hit_raw = Some(packet.opcode());
        }
        if self.godmode_hp
            && self.local_hit_raw == Some(packet.opcode())
            && local_hit
            && let Some(new_body) = rewrite_user_hit_local_miss(body)
        {
            let mut out = packet.plaintext[..2].to_vec();
            out.extend_from_slice(&new_body);
            let flushed = self.flush_pending_controllers();
            return Some(HookOutput {
                to_server: vec![out],
                to_client: flushed,
            });
        }

        if self.mob_park {
            if body.len() == 55 && self.mob_park_dry_run {
                println!(
                    "MOB PARK C2S55 op={:#06x} b8={} b9={} user={}",
                    packet.opcode(),
                    body[8],
                    body[9],
                    is_user_move_body(body)
                );
            }
            if is_user_move_body(body) {
                if let Some(user) = parse_user_move(body) {
                    println!(
                        "MOB PARK USER x={} y={} fh={:?}",
                        user.x, user.y, user.foothold
                    );
                    self.player_pos = Some((user.x, user.y, user.foothold));
                } else {
                    println!("MOB PARK USER FAIL len={}", body.len());
                }
                let flushed = self.flush_pending_controllers();
                return Some(HookOutput {
                    to_server: vec![packet.plaintext.clone()],
                    to_client: flushed,
                });
            }
            if !paused && let Some(mob) = parse_mob_move(body) {
                self.controlled_mobs.insert(mob.object_id);
                self.known_mob_positions
                    .insert(mob.object_id, (mob.end_x, mob.end_y));
                let flushed = self.flush_pending_controllers();
                if self.mob_park_dry_run && self.forced_mobs.len() < 3 {
                    println!(
                        "MOB PARK MOB oid={:#010x} end=({},{}) fh={:?}",
                        mob.object_id, mob.end_x, mob.end_y, mob.end_foothold
                    );
                }
                if let Some((player_x, player_y, player_foothold)) = self.player_pos {
                    if self.mob_park_same_foothold
                        && (player_foothold.is_none() || mob.end_foothold != player_foothold)
                    {
                        return Some(HookOutput {
                            to_server: vec![packet.plaintext.clone()],
                            to_client: flushed.clone(),
                        });
                    }
                    if !self.closest_allowed(mob.object_id, mob.end_x, mob.end_y) {
                        return Some(HookOutput {
                            to_server: vec![packet.plaintext.clone()],
                            to_client: flushed.clone(),
                        });
                    }
                    if !self.mob_park_dry_run && self.mob_park_rewrites >= self.mob_park_limit {
                        return Some(HookOutput {
                            to_server: vec![packet.plaintext.clone()],
                            to_client: flushed.clone(),
                        });
                    }
                    let forced = self.forced_mobs.get(&mob.object_id).copied();
                    let slot = self.park_slot(forced);
                    let updated = update_forced(
                        forced,
                        ParkUpdate {
                            mob_x: mob.end_x,
                            mob_y: mob.end_y,
                            mob_foothold: mob.end_foothold,
                            player_x,
                            player_y,
                            player_foothold,
                            speed: self.mob_park_speed,
                            hold_y: self.mob_park_hold_y,
                            sync_foothold: self.mob_park_sync_foothold,
                            slot,
                            now: Instant::now(),
                        },
                    );
                    let x = to_i16(updated.x);
                    let y = to_i16(updated.y);
                    if let Some(new_body) = rewrite_mob_move(
                        body,
                        &mob,
                        x,
                        y,
                        updated.foothold,
                        self.mob_park_sync_foothold,
                    ) {
                        self.forced_mobs.insert(mob.object_id, updated);
                        if self.mob_park_dry_run {
                            self.mob_park_dry_runs += 1;
                            println!(
                                "MOB PARK DRY oid={:#010x} src=({},{}) dst=({},{}) fh={}",
                                mob.object_id, mob.end_x, mob.end_y, x, y, updated.foothold
                            );
                            return Some(HookOutput {
                                to_server: vec![packet.plaintext.clone()],
                                to_client: flushed.clone(),
                            });
                        }
                        self.mob_park_rewrites += 1;
                        let mut out = packet.plaintext[..2].to_vec();
                        out.extend_from_slice(&new_body);
                        let mut to_client = Vec::new();
                        if let Some(broadcast_body) = build_broadcast_from_move(&new_body, &mob) {
                            let signature = (x, y, updated.foothold);
                            if self.last_injected.get(&mob.object_id) != Some(&signature) {
                                self.last_injected.insert(mob.object_id, signature);
                                let broadcast_raw =
                                    self.broadcast_raw.unwrap_or(MOB_MOVE_BROADCAST_OPCODE);
                                let mut broadcast = broadcast_raw.to_le_bytes().to_vec();
                                broadcast.extend_from_slice(&broadcast_body);
                                to_client.push(broadcast);
                            }
                        }
                        to_client.extend(flushed);
                        return Some(HookOutput {
                            to_server: vec![out],
                            to_client,
                        });
                    }
                }
            }
        }

        let skill_attack = is_skill_attack_body(body);
        let attack_body = is_attack_body(body);
        let attack_opcode = packet.opcode() == ATTACK_OPCODE
            || packet.opcode() == SKILL_ATTACK_OPCODE
            || skill_attack
            || attack_body;

        if packet.opcode() == ON_ALIVE_REQ_OPCODE && self.drop_on_alive_req && !paused {
            return None;
        }
        if attack_opcode && paused && self.panic_drop_attacks {
            return None;
        }

        if skill_attack && !paused {
            // Solo skill attacks carry the stationary player position in the target
            // block; seed it before flushing controllers deferred for lack of position.
            if let Some((x, y)) = skill_attack_origin(body) {
                let foothold = self.player_pos.map(|(_, _, fh)| fh).unwrap_or(None);
                self.player_pos = Some((x, y, foothold));
            }
            let flushed = self.flush_pending_controllers();
            if !self.clone_skill {
                return Some(HookOutput {
                    to_server: vec![packet.plaintext.clone()],
                    to_client: flushed,
                });
            }
            let ids = self.mob_table.live_ids();
            if ids.is_empty() {
                return Some(HookOutput {
                    to_server: vec![packet.plaintext.clone()],
                    to_client: flushed.clone(),
                });
            }
            let start = self.next_target_index % ids.len();
            let count = self.cap.min(ids.len());
            let selected: Vec<u32> = (0..count).map(|i| ids[(start + i) % ids.len()]).collect();
            self.next_target_index = (start + count) % ids.len();
            let Ok(clones) = clone_skill_attack(body, selected) else {
                return Some(HookOutput {
                    to_server: vec![packet.plaintext.clone()],
                    to_client: flushed.clone(),
                });
            };
            self.last_attack_targets = clones.len();
            let opcode = packet.plaintext[..2].to_vec();
            let mut out = Vec::new();
            for clone in clones {
                let mut packet_bytes = opcode.clone();
                packet_bytes.extend_from_slice(&clone);
                out.push(packet_bytes);
            }
            return Some(HookOutput {
                to_server: out,
                to_client: flushed,
            });
        }

        if attack_body && !paused {
            // Header fields 13/14 (vendor `attack.rs`) are the attack origin,
            // signed at body offsets 34/36. A stationary solo player may never
            // send a user move, so a regular attack seeds `player_pos`.
            let foothold = self.player_pos.map(|(_, _, fh)| fh).unwrap_or(None);
            self.player_pos = Some((i16_at(body, 34), i16_at(body, 36), foothold));
            let flushed = self.flush_pending_controllers();
            let rewritten = if self.attack_server_positions {
                rewrite_attack_server_positions(body, &self.forced_mobs, &self.controlled_mobs)
            } else {
                None
            };
            let attack_body_bytes = rewritten.as_deref().unwrap_or(body);
            let Ok(parsed) = parse_attack_body(attack_body_bytes) else {
                return Some(HookOutput {
                    to_server: vec![packet.plaintext.clone()],
                    to_client: flushed.clone(),
                });
            };
            if let Some(target) = parsed.targets.first() {
                self.last_template = Some(target.raw.clone());
            }
            let ids = self.mob_table.live_ids();
            if ids.is_empty() && rewritten.is_none() {
                return Some(HookOutput {
                    to_server: vec![packet.plaintext.clone()],
                    to_client: flushed.clone(),
                });
            }
            let selected = &ids[..ids.len().min(self.cap)];
            let server_positions = self
                .attack_server_positions
                .then_some((&self.forced_mobs, &self.controlled_mobs));
            let Ok(new_body) = build_fma_body_with_server_positions(
                attack_body_bytes,
                selected.iter().copied(),
                self.last_template.as_deref(),
                server_positions,
            ) else {
                return Some(HookOutput {
                    to_server: vec![packet.plaintext.clone()],
                    to_client: flushed.clone(),
                });
            };
            self.last_attack_targets = selected.len().min(MAX_TARGET_COUNT);
            let mut out = packet.plaintext[..2].to_vec();
            out.extend_from_slice(&new_body);
            return Some(HookOutput {
                to_server: vec![out],
                to_client: flushed,
            });
        }

        let flushed = self.flush_pending_controllers();
        Some(HookOutput {
            to_server: vec![packet.plaintext.clone()],
            to_client: flushed,
        })
    }
}
