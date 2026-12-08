//! MSCW-derived mob-move and user-move path rewriting.
//!
//! The live Classic build reports mob movement with a marker at body offset 30,
//! a 14-byte path head at marker+17, a path-element count at path head+12, and
//! positioned elements whose x/y live at element+1/+3. The server validates the
//! reported end position, so this module rewrites the whole path to a glided
//! position instead of teleporting individual elements.

use std::collections::HashMap;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use crate::packet::{u16, u32, u64};

pub const MOB_MOVE_MARKER: [u8; 8] = [0xCC, 0xDD, 0xFF, 0x00, 0xCC, 0xDD, 0xFF, 0x00];
pub const MOB_MOVE_TAIL_LEN: usize = 34;
pub const MOB_BROADCAST_PATH_START: usize = 24;
pub const MOB_BROADCAST_TAIL_LEN: usize = 1;
pub const PATH_HEAD_LEN: usize = 14;
pub const PATH_HEAD_X_OFF: usize = 4;
pub const PATH_HEAD_Y_OFF: usize = 6;
pub const PATH_COUNT_OFF: usize = 12;
pub const USER_MOVE_HEAD_LEN: usize = 10;
pub const USER_MOVE_PATH_HEAD_LEN: usize = 14;
pub const USER_MOVE_PATH_START: usize = USER_MOVE_HEAD_LEN + USER_MOVE_PATH_HEAD_LEN;
pub const DEFAULT_GLIDE_PX_PER_SEC: f64 = 120.0;
/// Server-to-client controller/enter-field head: level, object id, calcDamageIndex,
/// template id, forced-stat gate, then the 20-byte temporary-stat mask.
pub const MOB_CONTROLLER_HEAD_LEN: usize = 11;
pub const MOB_CONTROLLER_MASK_LEN: usize = 20;
/// Optional forced-stat block after the head (`mobdamage::FORCED_STAT_PRESENT`).
pub const MOB_CONTROLLER_FORCED_STAT_LEN: usize = 57;
/// Existing-mob controller tail: `encodeInit`'s first 56 bytes.
pub const MOB_CONTROLLER_EXISTING_TAIL_LEN: usize = 56;
/// Minimum `encodeInit` length (`vendor/maplestory-classic-server/crates/net/src/mob.rs`).
pub const MOB_ENCODE_INIT_MIN_LEN: usize = 106;
/// `MobCtrlAck` body length (`vendor/maplestory-classic-server/crates/net/src/mobmove.rs`).
pub const MOB_CTRL_ACK_LEN: usize = 26;
/// Templates whose `encodeInit` carries one extra byte after `move_action`.
const SPECIAL_TEMPLATE_IDS: [u32; 3] = [8_909_488, 8_909_588, 9_990_545];
/// Mobs are parked on distinct grid cells around the player, not all at one point.
/// The server's mob watch flags ten mobs within a 25 px box for three seconds
/// (`vendor/maplestory-classic-server/crates/world/src/session/mobwatch.rs`).
pub const MOB_GRID_SPACING: i32 = 26;
pub const MOB_GRID_COLS: u32 = 16;
pub const MOB_GRID_ROWS: u32 = 16;
const MOB_GRID_CELLS: usize = MOB_GRID_COLS as usize * MOB_GRID_ROWS as usize;

static MOB_SLOT_OFFSETS: LazyLock<[(i16, i16); MOB_GRID_CELLS]> = LazyLock::new(build_slot_offsets);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathElement {
    pub start: usize,
    pub len: usize,
    pub positioned: bool,
    pub carries_foothold: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobMove {
    pub object_id: u32,
    pub marker_start: usize,
    pub path_start: usize,
    pub head_x: i16,
    pub head_y: i16,
    pub element_count: i16,
    pub elements: Vec<PathElement>,
    pub path_end: usize,
    pub end_x: i16,
    pub end_y: i16,
    pub end_foothold: Option<i16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobBroadcast {
    pub object_id: u32,
    pub path_start: usize,
    pub head_x: i16,
    pub head_y: i16,
    pub element_count: i16,
    pub elements: Vec<PathElement>,
    pub path_end: usize,
    pub end_x: i16,
    pub end_y: i16,
    pub end_foothold: Option<i16>,
}

/// Server-to-client controller/enter-field packet (`MobChangeController` or
/// `MobEnterField`). The raw opcode is session-scrambled, so the shape is the
/// discriminator: level byte, object id, template id, then the `encodeInit`
/// position block after the temporary-stat mask.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobController {
    pub level: u8,
    pub object_id: u32,
    pub template_id: u32,
    pub x: i16,
    pub y: i16,
    pub foothold: Option<i16>,
    pub move_action: u8,
}

/// Server-to-client `MobCtrlAck` (`0x03E4` canonically). Fixed 26-byte body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobCtrlAck {
    pub object_id: u32,
    pub move_id: u16,
    pub next_attack_possible: bool,
    pub mp: u32,
    pub skill_id: u32,
    pub skill_level: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserMove {
    pub x: i16,
    pub y: i16,
    pub foothold: Option<i16>,
    pub element_count: i16,
    pub path_end: usize,
}

#[derive(Debug, Clone, Copy)]
pub struct ForcedMob {
    pub x: f64,
    pub y: f64,
    pub foothold: i16,
    pub at: Instant,
    /// Stable parking cell for this mob, assigned on first sight.
    pub slot: u32,
}

impl ForcedMob {
    pub fn new(x: i16, y: i16, foothold: i16, at: Instant) -> Self {
        Self {
            x: f64::from(x),
            y: f64::from(y),
            foothold,
            at,
            slot: 0,
        }
    }
}

/// Offset from the player for a parking slot. Slot 0 is the player's own cell;
/// slots 1..=255 enumerate the 16x16 grid nearest-first, skipping the centre.
/// Early slots sit 26 px from the player; every pair of cells differs by more
/// than the server's 25 px stack box in at least one axis.
pub fn mob_offset(slot: u32) -> (i16, i16) {
    let offsets = &*MOB_SLOT_OFFSETS;
    offsets[(slot as usize) % offsets.len()]
}

fn build_slot_offsets() -> [(i16, i16); MOB_GRID_CELLS] {
    let mut ranked = Vec::with_capacity(MOB_GRID_CELLS - 1);
    let center_row = MOB_GRID_ROWS / 2;
    let center_col = MOB_GRID_COLS / 2;
    for row in 0..MOB_GRID_ROWS {
        for col in 0..MOB_GRID_COLS {
            if row == center_row && col == center_col {
                continue;
            }
            let dx = col as i32 - center_col as i32;
            let dy = row as i32 - center_row as i32;
            ranked.push((dx * dx + dy * dy, dy, dx));
        }
    }
    ranked.sort_unstable();
    let mut offsets = [(0i16, 0i16); MOB_GRID_CELLS];
    for (slot, &(_, dy, dx)) in ranked.iter().enumerate() {
        offsets[slot + 1] = (
            (dx * MOB_GRID_SPACING) as i16,
            (dy * MOB_GRID_SPACING) as i16,
        );
    }
    offsets
}

pub fn i16_at(data: &[u8], off: usize) -> i16 {
    i16::from_le_bytes([data[off], data[off + 1]])
}

fn i32_at(data: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

fn has_special_template_byte(template_id: u32) -> bool {
    SPECIAL_TEMPLATE_IDS.contains(&template_id)
}

/// Head length before `encodeInit`: fixed head, optional forced-stat block, mask.
fn controller_head_len(body: &[u8]) -> usize {
    let forced = usize::from(body[10]) * MOB_CONTROLLER_FORCED_STAT_LEN;
    MOB_CONTROLLER_HEAD_LEN + forced + MOB_CONTROLLER_MASK_LEN
}

/// Locate the `encodeInit` position block inside a controller/enter body.
///
/// Live controller/enter bodies place a variable temporary-stat block between the
/// 31-byte head and `encodeInit`. The block is located by the fixed `encodeInit`
/// invariants: HP scale percent `100`, a negative sentinel at offset 43 (plus any
/// optional appear/template bytes), and a safe nonzero `move_action`.
fn encode_init_start(body: &[u8], template_id: u32) -> Option<usize> {
    let head_len = controller_head_len(body);
    let special = usize::from(has_special_template_byte(template_id));
    if body.len() >= head_len + MOB_ENCODE_INIT_MIN_LEN {
        let mut start = body.len() - MOB_ENCODE_INIT_MIN_LEN;
        while start >= head_len {
            let appear_off = start + 10 + special;
            if appear_off >= body.len() {
                start -= 1;
                continue;
            }
            let appear = body[appear_off] as i8;
            let option_len = usize::from(appear >= 0 || appear == -3 || appear == -6) * 4;
            let shift = special + option_len;
            let hp_scale_off = start + 15 + shift;
            let sentinel_off = start + 43 + shift;
            if hp_scale_off + 4 <= body.len() && sentinel_off + 4 <= body.len() {
                let hp_scale = u32(body, hp_scale_off);
                let sentinel = i32_at(body, sentinel_off);
                let x = i16_at(body, start);
                let y = i16_at(body, start + 2);
                let move_action = body[start + 4];
                if hp_scale == 100 && sentinel < 0 && move_action >= 2 && (x != 0 || y != 0) {
                    return Some(start);
                }
            }
            start -= 1;
        }
    }
    // Existing-mob controller body: head + 56-byte `encodeInit` prefix.
    if body.len() >= head_len + MOB_CONTROLLER_EXISTING_TAIL_LEN {
        return Some(head_len);
    }
    None
}

/// Parse a server-to-client controller/enter packet by body shape.
///
/// The fixed head is 31 bytes, optionally followed by a 57-byte forced-stat block.
/// `x`/`y`/`foothold` are taken from `encodeInit`; bodies shorter than the
/// existing-mob tail are rejected.
pub fn parse_mob_controller(body: &[u8]) -> Option<MobController> {
    if body.len() < MOB_CONTROLLER_HEAD_LEN + MOB_CONTROLLER_MASK_LEN {
        return None;
    }
    let head_len = controller_head_len(body);
    if body.len() < head_len {
        return None;
    }
    let level = body[0];
    if level > 2 {
        return None;
    }
    let object_id = u32(body, 1);
    if object_id == 0 {
        return None;
    }
    // `calcDamageIndex` is 1 in every observed controller/enter body.
    if body[5] != 1 {
        return None;
    }
    let template_id = u32(body, 6);
    if template_id == 0 {
        return None;
    }
    // The forced-stat gate costs 57 bytes and is 0 in the live controller bodies.
    if body[10] > 1 {
        return None;
    }
    let start = encode_init_start(body, template_id)?;
    let special = usize::from(has_special_template_byte(template_id));
    let x = i16_at(body, start);
    let y = i16_at(body, start + 2);
    let move_action = body[start + 4];
    // Foothold follows `move_action` (plus the special-template byte); the optional
    // appear block starts after `home_fh`, so it does not shift the foothold.
    let foothold_off = start + 5 + special;
    let foothold = if foothold_off + 2 <= body.len() {
        Some(i16_at(body, foothold_off))
    } else {
        None
    };
    Some(MobController {
        level,
        object_id,
        template_id,
        x,
        y,
        foothold,
        move_action,
    })
}

/// Build the five-byte controller release body: `level 0` + object id.
pub fn build_controller_release(object_id: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(5);
    body.push(0);
    body.extend_from_slice(&object_id.to_le_bytes());
    body
}

/// Parse the five-byte controller release/leave body: `level 0` + object id.
pub fn parse_mob_controller_release(body: &[u8]) -> Option<u32> {
    if body.len() == 5 && body[0] == 0 {
        Some(u32(body, 1))
    } else {
        None
    }
}

/// Parse `MobCtrlAck` (`0x03E4` canonically): object id, move id, flag, MP,
/// skill id/level. The raw opcode is session-scrambled, so this is shape-only.
pub fn parse_mob_ctrl_ack(body: &[u8]) -> Option<MobCtrlAck> {
    if body.len() != MOB_CTRL_ACK_LEN {
        return None;
    }
    let object_id = u32(body, 0);
    if object_id == 0 {
        return None;
    }
    let next_attack_possible = body[6];
    if next_attack_possible > 1 {
        return None;
    }
    Some(MobCtrlAck {
        object_id,
        move_id: u16(body, 4),
        next_attack_possible: next_attack_possible != 0,
        mp: u32(body, 7),
        skill_id: u32(body, 11),
        skill_level: u16(body, 15),
    })
}

pub fn find_marker(body: &[u8]) -> Option<usize> {
    body.windows(MOB_MOVE_MARKER.len())
        .position(|window| window == MOB_MOVE_MARKER)
}

pub fn mob_element_len(command: u8) -> usize {
    match command {
        0x00 | 0x08 | 0x13 | 0x37..=0x3c | 0x44 | 0x4e => 21,
        0x0f | 0x11 => 23,
        0x2c | 0x36 => 15,
        0x01 | 0x02 | 0x12 | 0x15 | 0x30..=0x35 | 0x46 => 9,
        0x19..=0x20
        | 0x22..=0x26
        | 0x28
        | 0x2b
        | 0x2d..=0x2f
        | 0x3e
        | 0x45
        | 0x47
        | 0x40..=0x43
        | 0x4a..=0x4d => 5,
        0x18 | 0x21 => 9,
        0x17 => 13,
        0x03..=0x07 | 0x09..=0x0b | 0x0d | 0x29 | 0x2a => 15,
        0x16 | 0x0e | 0x10 => 11,
        0x14 | 0x48 | 0x49 => 13,
        0x27 => 15,
        0x0c => 2,
        0x3d | 0x3f => 15,
        _ => 5,
    }
}

/// Element length for a user-move path element, from the vendor table at
/// `vendor/maplestory-classic-server/crates/net/src/usermove.rs:183-233`.
/// It is the same table the mob path uses.
pub fn user_element_len(command: u8) -> usize {
    mob_element_len(command)
}

pub fn element_carries_position(command: u8) -> bool {
    matches!(
        command,
        0x00 | 0x08 | 0x13 | 0x37..=0x3c | 0x44 | 0x4e
            | 0x0f
            | 0x11
            | 0x2c
            | 0x36
            | 0x03..=0x07
            | 0x09..=0x0b
            | 0x0d
            | 0x29
            | 0x2a
            | 0x16
            | 0x14
            | 0x48
            | 0x49
            | 0x27
    )
}

type ParsedPath = (Vec<PathElement>, usize, i16, i16, Option<i16>);

fn parse_path_elements(body: &[u8], path_start: usize, element_count: i16) -> Option<ParsedPath> {
    if !(0..=64).contains(&element_count) {
        return None;
    }
    let mut elements = Vec::with_capacity(element_count as usize);
    let mut at = path_start + PATH_HEAD_LEN;
    let mut end_x = i16_at(body, path_start + PATH_HEAD_X_OFF);
    let mut end_y = i16_at(body, path_start + PATH_HEAD_Y_OFF);
    let mut end_foothold = None;
    for _ in 0..element_count {
        if at >= body.len() {
            return None;
        }
        let command = body[at];
        let len = mob_element_len(command);
        if len == 0 || at + len > body.len() {
            return None;
        }
        let positioned = element_carries_position(command);
        let carries_foothold = positioned && len >= 21;
        if positioned {
            end_x = i16_at(body, at + 1);
            end_y = i16_at(body, at + 3);
            end_foothold = if carries_foothold {
                Some(i16_at(body, at + 9))
            } else {
                None
            };
        }
        elements.push(PathElement {
            start: at,
            len,
            positioned,
            carries_foothold,
        });
        at += len;
    }
    Some((elements, at, end_x, end_y, end_foothold))
}

pub fn parse_mob_move(body: &[u8]) -> Option<MobMove> {
    if body.len() < 16 {
        return None;
    }
    // body[4..6] is a per-mob move sequence, not a fixed value. Live reports
    // carry 1..=149; requiring 1 rejected every report after the first move.
    if body[6] != 0 || body[7] != 0xff || u64(body, 8) != 0 {
        return None;
    }
    let marker_start = find_marker(body)?;
    let path_start = marker_start + 17;
    if path_start + PATH_HEAD_LEN > body.len() {
        return None;
    }
    let head_x = i16_at(body, path_start + PATH_HEAD_X_OFF);
    let head_y = i16_at(body, path_start + PATH_HEAD_Y_OFF);
    let element_count = i16_at(body, path_start + PATH_COUNT_OFF);
    if !(0..=64).contains(&element_count) {
        return None;
    }

    let (elements, path_end, end_x, end_y, end_foothold) =
        parse_path_elements(body, path_start, element_count)?;
    // Mob-move reports carry a 34-byte tail (MSCW fixture: 30). Skill-attack
    // bodies share the marker/path shape but carry a 39-byte tail.
    let tail_len = body.len() - path_end;
    if !matches!(tail_len, 30 | MOB_MOVE_TAIL_LEN) {
        return None;
    }
    Some(MobMove {
        object_id: u32(body, 0),
        marker_start,
        path_start,
        head_x,
        head_y,
        element_count,
        elements,
        path_end,
        end_x,
        end_y,
        end_foothold,
    })
}

pub fn is_mob_move_body(body: &[u8]) -> bool {
    parse_mob_move(body).is_some()
}

/// Server-to-client mob move broadcast: fixed 24-byte header, 14-byte path
/// head, positioned path elements, and a 1-byte tail. The live Classic server
/// broadcasts the authoritative mob path with this shape (raw `0x03D7`).
pub fn parse_mob_broadcast(body: &[u8]) -> Option<MobBroadcast> {
    if body.len() < MOB_BROADCAST_PATH_START + PATH_HEAD_LEN + MOB_BROADCAST_TAIL_LEN {
        return None;
    }
    // body[4..6] carries the move sequence/action and body[6..14] may carry a
    // skill id; only the fixed path-header words are stable across broadcasts.
    if body[14] != 0 || body[15] != 0 || u32(body, 16) != 0 || u32(body, 20) != 0 {
        return None;
    }
    let path_start = MOB_BROADCAST_PATH_START;
    let head_x = i16_at(body, path_start + PATH_HEAD_X_OFF);
    let head_y = i16_at(body, path_start + PATH_HEAD_Y_OFF);
    let element_count = i16_at(body, path_start + PATH_COUNT_OFF);
    let (elements, path_end, end_x, end_y, end_foothold) =
        parse_path_elements(body, path_start, element_count)?;
    if body.len() < path_end + MOB_BROADCAST_TAIL_LEN {
        return None;
    }
    Some(MobBroadcast {
        object_id: u32(body, 0),
        path_start,
        head_x,
        head_y,
        element_count,
        elements,
        path_end,
        end_x,
        end_y,
        end_foothold,
    })
}

pub fn is_mob_broadcast_body(body: &[u8]) -> bool {
    parse_mob_broadcast(body).is_some()
}

pub fn parse_user_move(body: &[u8]) -> Option<UserMove> {
    if body.len() < USER_MOVE_PATH_START {
        return None;
    }
    // Installed Classic user moves carry body[0] == 1, body[9] <= 1, and a zero
    // path-head word at body[10]. body[8] is the tick high byte and varies.
    if body[0] != 1 || body[9] > 1 || u32(body, USER_MOVE_HEAD_LEN) != 0 {
        return None;
    }
    let element_count = i16_at(body, USER_MOVE_PATH_START - 2);
    if !(1..=64).contains(&element_count) {
        return None;
    }

    let mut at = USER_MOVE_PATH_START;
    let mut parsed = 0usize;
    let mut last_x = None;
    let mut last_y = None;
    let mut last_foothold = None;
    for _ in 0..element_count {
        if at >= body.len() {
            break;
        }
        let command = body[at];
        let len = user_element_len(command);
        if at + len > body.len() {
            // Installed build can end with a short final position element.
            if element_carries_position(command) && at + 4 <= body.len() {
                last_x = Some(i16_at(body, at + 1));
                last_y = Some(i16_at(body, at + 3));
            }
            break;
        }
        if element_carries_position(command) {
            last_x = Some(i16_at(body, at + 1));
            last_y = Some(i16_at(body, at + 3));
            last_foothold = if len >= 21 {
                Some(i16_at(body, at + 9))
            } else {
                None
            };
        }
        parsed += 1;
        at += len;
    }
    if parsed == 0 {
        return None;
    }
    let head_x = i16_at(body, USER_MOVE_HEAD_LEN + PATH_HEAD_X_OFF);
    let head_y = i16_at(body, USER_MOVE_HEAD_LEN + PATH_HEAD_Y_OFF);
    let (x, y) = match (last_x, last_y) {
        (Some(x), Some(y)) => (x, y),
        _ => (head_x, head_y),
    };
    Some(UserMove {
        x,
        y,
        foothold: last_foothold,
        element_count,
        path_end: at,
    })
}

pub fn is_user_move_body(body: &[u8]) -> bool {
    parse_user_move(body).is_some()
}

#[allow(clippy::too_many_arguments)]
fn rewrite_path(
    body: &[u8],
    path_start: usize,
    elements: &[PathElement],
    path_end: usize,
    element_count: i16,
    end_foothold: Option<i16>,
    x: i16,
    y: i16,
    foothold: i16,
    sync_foothold: bool,
) -> Option<Vec<u8>> {
    if path_start + PATH_HEAD_LEN > body.len() {
        return None;
    }
    let mut out = body.to_vec();
    out[path_start + PATH_HEAD_X_OFF..path_start + PATH_HEAD_X_OFF + 2]
        .copy_from_slice(&x.to_le_bytes());
    out[path_start + PATH_HEAD_Y_OFF..path_start + PATH_HEAD_Y_OFF + 2]
        .copy_from_slice(&y.to_le_bytes());

    for element in elements {
        if !element.positioned || element.start + 5 > out.len() {
            continue;
        }
        out[element.start + 1..element.start + 3].copy_from_slice(&x.to_le_bytes());
        out[element.start + 3..element.start + 5].copy_from_slice(&y.to_le_bytes());
        if sync_foothold && element.carries_foothold && element.start + 11 <= out.len() {
            out[element.start + 9..element.start + 11].copy_from_slice(&foothold.to_le_bytes());
        }
    }

    if sync_foothold && end_foothold.is_none() {
        let mut appended = Vec::with_capacity(21);
        appended.push(0x00);
        appended.extend_from_slice(&x.to_le_bytes());
        appended.extend_from_slice(&y.to_le_bytes());
        appended.extend_from_slice(&[0u8; 4]);
        appended.extend_from_slice(&foothold.to_le_bytes());
        appended.extend_from_slice(&[0u8; 6]);
        appended.extend_from_slice(&[0u8; 4]);
        out.splice(path_end..path_end, appended);
        let count = element_count.saturating_add(1);
        out[path_start + PATH_COUNT_OFF..path_start + PATH_COUNT_OFF + 2]
            .copy_from_slice(&count.to_le_bytes());
    }

    Some(out)
}

pub fn rewrite_mob_move(
    body: &[u8],
    mob: &MobMove,
    x: i16,
    y: i16,
    foothold: i16,
    sync_foothold: bool,
) -> Option<Vec<u8>> {
    rewrite_path(
        body,
        mob.path_start,
        &mob.elements,
        mob.path_end,
        mob.element_count,
        mob.end_foothold,
        x,
        y,
        foothold,
        sync_foothold,
    )
}

pub fn rewrite_mob_broadcast(
    body: &[u8],
    broadcast: &MobBroadcast,
    x: i16,
    y: i16,
    foothold: i16,
    sync_foothold: bool,
) -> Option<Vec<u8>> {
    rewrite_path(
        body,
        broadcast.path_start,
        &broadcast.elements,
        broadcast.path_end,
        broadcast.element_count,
        broadcast.end_foothold,
        x,
        y,
        foothold,
        sync_foothold,
    )
}

/// Build a server-to-client `0x03D7` broadcast body from a rewritten
/// client-to-server mob move body. The broadcast header mirrors the move's
/// object id and packed action byte (`body[6]`/`body[7]`), then carries the
/// rewritten path block.
pub fn build_broadcast_from_move(body: &[u8], mob: &MobMove) -> Option<Vec<u8>> {
    let path_start = mob.path_start;
    if path_start + PATH_HEAD_LEN > body.len() || body.len() < 8 {
        return None;
    }
    // Rewriting can append a foothold element, so take the path end from the
    // rewritten body itself rather than the original move.
    let rewritten = parse_mob_move(body)?;
    let path_end = rewritten.path_end;
    if path_end < path_start || path_end > body.len() {
        return None;
    }
    let mut broadcast = vec![0u8; MOB_BROADCAST_PATH_START];
    broadcast[0..4].copy_from_slice(&mob.object_id.to_le_bytes());
    broadcast[4..6].copy_from_slice(&body[6..8]);
    broadcast.extend_from_slice(&body[path_start..path_end]);
    broadcast.push(0);
    parse_mob_broadcast(&broadcast)?;
    Some(broadcast)
}

/// Build a server-to-client `0x03D7` broadcast body from a controller/enter
/// packet's position. The controller body carries no client-to-server packed
/// byte; server broadcasts carry `0xFF` at byte 5, so synthetic broadcasts use
/// the same server-faithful value.
pub fn build_broadcast_from_controller(
    object_id: u32,
    x: i16,
    y: i16,
    foothold: i16,
) -> Option<Vec<u8>> {
    let mut broadcast = vec![0u8; MOB_BROADCAST_PATH_START];
    broadcast[0..4].copy_from_slice(&object_id.to_le_bytes());
    broadcast[4] = 0;
    broadcast[5] = 0xff;
    let mut head = vec![0u8; PATH_HEAD_LEN];
    head[PATH_HEAD_X_OFF..PATH_HEAD_X_OFF + 2].copy_from_slice(&x.to_le_bytes());
    head[PATH_HEAD_Y_OFF..PATH_HEAD_Y_OFF + 2].copy_from_slice(&y.to_le_bytes());
    head[PATH_COUNT_OFF..PATH_COUNT_OFF + 2].copy_from_slice(&1i16.to_le_bytes());
    broadcast.extend_from_slice(&head);
    broadcast.push(0x00);
    broadcast.extend_from_slice(&x.to_le_bytes());
    broadcast.extend_from_slice(&y.to_le_bytes());
    broadcast.extend_from_slice(&[0u8; 4]);
    broadcast.extend_from_slice(&foothold.to_le_bytes());
    broadcast.extend_from_slice(&[0u8; 6]);
    broadcast.extend_from_slice(&[0u8; 4]);
    broadcast.push(0);
    parse_mob_broadcast(&broadcast)?;
    Some(broadcast)
}

pub fn glide_toward(current: f64, target: f64, step: f64) -> f64 {
    let delta = target - current;
    if delta.abs() <= step {
        target
    } else {
        current + step.copysign(delta)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ParkUpdate {
    pub mob_x: i16,
    pub mob_y: i16,
    pub mob_foothold: Option<i16>,
    pub player_x: i16,
    pub player_y: i16,
    pub player_foothold: Option<i16>,
    pub speed: f64,
    pub hold_y: bool,
    pub sync_foothold: bool,
    pub slot: u32,
    pub now: Instant,
}

pub fn update_forced(forced: Option<ForcedMob>, update: ParkUpdate) -> ForcedMob {
    let current = forced.unwrap_or_else(|| ForcedMob {
        x: f64::from(update.mob_x),
        y: f64::from(update.mob_y),
        foothold: update.mob_foothold.unwrap_or(0),
        at: update.now - Duration::from_secs_f64(0.5),
        slot: update.slot,
    });
    let (offset_x, offset_y) = mob_offset(current.slot);
    let target_x = i32::from(update.player_x) + i32::from(offset_x);
    let target_y = i32::from(update.player_y) + i32::from(offset_y);
    let dt = (update.now - current.at).as_secs_f64().min(0.5);
    let step = update.speed * dt;
    let x = glide_toward(current.x, f64::from(target_x), step);
    let y = if update.hold_y {
        glide_toward(current.y, f64::from(target_y), step)
    } else {
        f64::from(update.mob_y)
    };
    let foothold = if update.sync_foothold {
        update
            .player_foothold
            .unwrap_or(update.mob_foothold.unwrap_or(current.foothold))
    } else {
        update.mob_foothold.unwrap_or(current.foothold)
    };
    ForcedMob {
        x,
        y,
        foothold,
        at: update.now,
        slot: current.slot,
    }
}

pub fn forced_map() -> HashMap<u32, ForcedMob> {
    HashMap::new()
}
