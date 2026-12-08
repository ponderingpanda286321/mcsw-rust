//! Wire-only Always-MISS parsing and rewriting.
//!
//! The supported incoming packet is `0x02A5` `USER_HIT_REMOTE`: a `u32` character
//! id followed by the client's 147-byte HITINFO. The server fills the remote damage
//! dword at HITINFO `+0xa8`; the client draws a MISS when that value is `0`.
//!
//! MSCW's Always-MISS forces the client's incoming-collision result to status
//! `2 = MISS`. On the wire that status is the 4-byte raw field at HITINFO `+0x28`
//! (body offset 34 in `0x00E5`, body offset 38 in `0x02A5`): real bodies carry
//! `1` for a hit and `2` for a miss. HITINFO `+0x30` (body 38/42) is a result
//! amount, not the status; HITINFO `+0x2c` (body 42/46) mirrors the claimed damage.
//! The damage `0` MISS path at HITINFO `+0xa8` is proven from the remote renderer.
//!
//! This rewrite is client-display-only for other players. It does not change the
//! server-authoritative HP of the hurt player, which is driven by outgoing
//! `0x00E5` damage and the server's `0x007C` reply.

/// Server-to-client remote user hit echo.
pub const USER_HIT_REMOTE_OPCODE: u16 = 0x02A5;
/// `u32` character id before the echoed HITINFO.
pub const USER_HIT_REMOTE_CHAR_ID_LEN: usize = 4;
/// HITINFO length: fixed, zero-branch decoder.
pub const USER_HIT_REMOTE_HITINFO_LEN: usize = 147;
/// Shortest valid `0x02A5` body: character id + HITINFO.
pub const USER_HIT_REMOTE_MIN_LEN: usize =
    USER_HIT_REMOTE_CHAR_ID_LEN + USER_HIT_REMOTE_HITINFO_LEN;

/// HITINFO body offset of the 4-byte raw damage-result status field (struct `+0x28`).
/// Real bodies carry `1` for a hit and `2` for a miss.
pub const HITINFO_STATUS_AT: usize = 34;
/// `0x02A5` body offset of that status field: `charId` then HITINFO.
pub const USER_HIT_REMOTE_STATUS_AT: usize = USER_HIT_REMOTE_CHAR_ID_LEN + HITINFO_STATUS_AT;
/// HITINFO body offset of the server-filled remote damage dword (struct `+0xa8`).
pub const HITINFO_REMOTE_DAMAGE_AT: usize = 143;
/// `0x02A5` body offset of the remote damage dword.
pub const USER_HIT_REMOTE_DAMAGE_AT: usize = USER_HIT_REMOTE_CHAR_ID_LEN + HITINFO_REMOTE_DAMAGE_AT;
/// HITINFO body offset of the damage mirror (struct `+0x2c`); equals HITINFO `+0x08`.
pub const HITINFO_DAMAGE_MIRROR_AT: usize = 42;
/// `0x02A5` body offset of the damage mirror.
pub const USER_HIT_REMOTE_DAMAGE_MIRROR_AT: usize =
    USER_HIT_REMOTE_CHAR_ID_LEN + HITINFO_DAMAGE_MIRROR_AT;

/// MSCW's collision result for MISS.
pub const MISS_STATUS: u32 = 2;
/// The client's remote-hit renderer draws a MISS for damage `0`.
pub const MISS_DAMAGE: u32 = 0;
/// Native hit-result statuses observed on the wire and by MSCW's observer.
pub const MIN_HIT_STATUS: u32 = 1;
/// The highest native hit-result status (`1` hit, `2` miss, `3` guard).
pub const MAX_HIT_STATUS: u32 = 3;

/// Fields of an incoming `0x02A5` body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserHitRemote {
    /// The remote player's character id.
    pub char_id: u32,
    /// Mob attack index: `-1` is body/touch damage.
    pub attack_index: i32,
    /// The hurt client's claimed damage in the echoed HITINFO.
    pub damage: u32,
    /// Damage-result status field (`2` is MSCW MISS).
    pub status: u32,
    /// Mob object id.
    pub mob_object_id: u32,
    /// Mob template id.
    pub mob_template_id: u32,
}

fn u32_at(body: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(body.get(off..off + 4)?.try_into().ok()?))
}

/// Parse an incoming `0x02A5` body. Bodies longer than 151 bytes are accepted;
/// only the first character id and 147-byte HITINFO are read.
pub fn parse_user_hit_remote(body: &[u8]) -> Result<UserHitRemote, String> {
    if body.len() < USER_HIT_REMOTE_MIN_LEN {
        return Err(format!(
            "user hit remote body underrun: {} bytes, need at least {}",
            body.len(),
            USER_HIT_REMOTE_MIN_LEN
        ));
    }
    let char_id = u32_at(body, 0).ok_or("character id underrun")?;
    let attack_index = u32_at(body, USER_HIT_REMOTE_CHAR_ID_LEN + USER_HIT_ATTACK_INDEX_AT)
        .ok_or("attack index underrun")? as i32;
    let damage =
        u32_at(body, USER_HIT_REMOTE_CHAR_ID_LEN + USER_HIT_DAMAGE_AT).ok_or("damage underrun")?;
    let status = u32_at(body, USER_HIT_REMOTE_STATUS_AT).ok_or("status underrun")?;
    let mob_object_id = u32_at(body, USER_HIT_REMOTE_CHAR_ID_LEN + USER_HIT_MOB_ID_AT)
        .ok_or("mob object id underrun")?;
    let mob_template_id = u32_at(body, USER_HIT_REMOTE_CHAR_ID_LEN + USER_HIT_TEMPLATE_AT)
        .ok_or("mob template id underrun")?;
    Ok(UserHitRemote {
        char_id,
        attack_index,
        damage,
        status,
        mob_object_id,
        mob_template_id,
    })
}

/// Rewrite an incoming `0x02A5` body to MISS: raw status `2` at body 38 and the
/// server-filled remote damage `0` at body 147.
///
/// Every other byte is preserved, including the character id, attack index, the
/// hurt client's claimed damage at body 12 and its mirror at body 46, mob ids and
/// all other HITINFO fields. Returns `None` for a malformed body.
pub fn rewrite_user_hit_remote_miss(body: &[u8]) -> Option<Vec<u8>> {
    parse_user_hit_remote(body).ok()?;
    let mut out = body.to_vec();
    out[USER_HIT_REMOTE_STATUS_AT..USER_HIT_REMOTE_STATUS_AT + 4]
        .copy_from_slice(&MISS_STATUS.to_le_bytes());
    out[USER_HIT_REMOTE_DAMAGE_AT..USER_HIT_REMOTE_DAMAGE_AT + 4]
        .copy_from_slice(&MISS_DAMAGE.to_le_bytes());
    Some(out)
}

/// Client-to-server user hit report opcode.
pub const CLIENT_USER_HIT_OPCODE: u16 = 0x00E5;
/// Fixed outgoing HITINFO body length: the encoder has no branches.
pub const USER_HIT_MIN_LEN: usize = 147;
/// Body offset of the mob attack index (`-1` is body/touch damage).
pub const USER_HIT_ATTACK_INDEX_AT: usize = 4;
/// Body offset of the damage the client claims.
pub const USER_HIT_DAMAGE_AT: usize = 8;
/// Body offset of the 4-byte raw damage-result status field (`1` hit, `2` miss).
pub const USER_HIT_STATUS_AT: usize = 34;
/// Body offset of the damage mirror; equals the damage at `USER_HIT_DAMAGE_AT`.
pub const USER_HIT_DAMAGE_MIRROR_AT: usize = 42;
/// Body offset of the mob object id.
pub const USER_HIT_MOB_ID_AT: usize = 46;
/// Body offset of the mob template id.
pub const USER_HIT_TEMPLATE_AT: usize = 113;

/// Fields of an outgoing `0x00E5` body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserHitLocal {
    /// Mob attack index: `-1` is body/touch damage.
    pub attack_index: i32,
    /// The hurt client's claimed damage.
    pub damage: u32,
    /// Damage-result status field (`2` is MSCW MISS).
    pub status: u32,
    /// Mob object id.
    pub mob_object_id: u32,
    /// Mob template id.
    pub mob_template_id: u32,
}

/// Parse an outgoing `0x00E5` body. Bodies longer than 147 bytes are accepted;
/// only the first 147 bytes are read.
pub fn parse_user_hit_local(body: &[u8]) -> Result<UserHitLocal, String> {
    if body.len() < USER_HIT_MIN_LEN {
        return Err(format!(
            "user hit local body underrun: {} bytes, need at least {}",
            body.len(),
            USER_HIT_MIN_LEN
        ));
    }
    let attack_index =
        u32_at(body, USER_HIT_ATTACK_INDEX_AT).ok_or("attack index underrun")? as i32;
    let damage = u32_at(body, USER_HIT_DAMAGE_AT).ok_or("damage underrun")?;
    let status = u32_at(body, USER_HIT_STATUS_AT).ok_or("status underrun")?;
    let mob_object_id = u32_at(body, USER_HIT_MOB_ID_AT).ok_or("mob object id underrun")?;
    let mob_template_id = u32_at(body, USER_HIT_TEMPLATE_AT).ok_or("mob template id underrun")?;
    Ok(UserHitLocal {
        attack_index,
        damage,
        status,
        mob_object_id,
        mob_template_id,
    })
}

/// Rewrite an outgoing `0x00E5` body to MISS: raw status `2`, damage `0`, and the
/// damage mirror `0`.
///
/// Every other byte is preserved, including the attack index, mob ids and any
/// trailing bytes beyond the fixed 147-byte HITINFO. Returns `None` for a
/// malformed body.
pub fn rewrite_user_hit_local_miss(body: &[u8]) -> Option<Vec<u8>> {
    parse_user_hit_local(body).ok()?;
    let mut out = body.to_vec();
    out[USER_HIT_STATUS_AT..USER_HIT_STATUS_AT + 4].copy_from_slice(&MISS_STATUS.to_le_bytes());
    out[USER_HIT_DAMAGE_AT..USER_HIT_DAMAGE_AT + 4].copy_from_slice(&MISS_DAMAGE.to_le_bytes());
    out[USER_HIT_DAMAGE_MIRROR_AT..USER_HIT_DAMAGE_MIRROR_AT + 4]
        .copy_from_slice(&MISS_DAMAGE.to_le_bytes());
    Some(out)
}

/// Shared HITINFO shape discriminator. Raw opcodes are session-scrambled
/// (`docs/PROTOCOL.md`), so the hook learns hit raw opcodes from these
/// captured body invariants instead of trusting `0x00E5`/`0x02A5` across sessions.
fn hitinfo_shape(body: &[u8], base: usize) -> bool {
    let hitinfo_end = base + USER_HIT_MIN_LEN;
    if body.len() < hitinfo_end {
        return false;
    }
    let Some(status) = u32_at(body, base + USER_HIT_STATUS_AT) else {
        return false;
    };
    if !(MIN_HIT_STATUS..=MAX_HIT_STATUS).contains(&status) {
        return false;
    }
    let Some(damage) = u32_at(body, base + USER_HIT_DAMAGE_AT) else {
        return false;
    };
    let Some(mirror) = u32_at(body, base + USER_HIT_DAMAGE_MIRROR_AT) else {
        return false;
    };
    if mirror != damage {
        return false;
    }
    let Some(result_amount) = u32_at(body, base + 30) else {
        return false;
    };
    if u32_at(body, base + USER_HIT_STATUS_AT + 4) != Some(result_amount) {
        return false;
    }
    let Some(mob_object_id) = u32_at(body, base + USER_HIT_MOB_ID_AT) else {
        return false;
    };
    if mob_object_id == 0 || u32_at(body, base + USER_HIT_MOB_ID_AT + 4) != Some(mob_object_id) {
        return false;
    }
    // HITINFO `+0x78` stays `-1`; `+0x70` varies on real bodies (7 in a miss body),
    // so it is not a discriminator.
    if u32_at(body, base + 101) != Some(u32::MAX) {
        return false;
    }
    let Some(template_id) = u32_at(body, base + USER_HIT_TEMPLATE_AT) else {
        return false;
    };
    template_id != 0
}

/// Whether a client-to-server body is a captured `0x00E5` HITINFO shape.
pub fn is_user_hit_local_body(body: &[u8]) -> bool {
    hitinfo_shape(body, 0)
}

/// Whether a server-to-client body is a captured `0x02A5` remote-hit shape.
pub fn is_user_hit_remote_body(body: &[u8]) -> bool {
    hitinfo_shape(body, USER_HIT_REMOTE_CHAR_ID_LEN)
}
