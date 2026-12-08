//! Relay packet logger used by the FMA relay binary.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use crate::fma::{
    ATTACK_OPCODE, MOB_HP_PCT_OPCODE, MOB_HP_PCT2_OPCODE, MOB_LEAVE_OPCODE,
    MOB_MOVE_BROADCAST_OPCODE, MOB_MOVE_OPCODE, MOB_SPAWN_OPCODE, PLAYER_SPAWN_OPCODE,
    SKILL_ATTACK_HEADER_LEN, SKILL_ATTACK_OPCODE, is_attack_body, is_skill_attack_body,
    parse_attack_body,
};
use crate::mob_vac::{is_mob_move_body, is_user_move_body};
use crate::packet::{Direction, Packet, u32};
use crate::relay::{HookOutput, Logger};

const DUMP_OPCODES: [u16; 7] = [
    ATTACK_OPCODE,
    0xB4DD,
    0xF089,
    0x469A,
    0x3250,
    0x2E71,
    0x2EF7,
];
const DUMP_LENGTHS: [usize; 12] = [118, 139, 160, 181, 202, 211, 223, 232, 253, 265, 274, 295];

pub struct PacketLogger {
    dump_all: bool,
    pause_seconds: f64,
    panic_drop_attacks: bool,
    seen_bodies: HashSet<(u16, usize)>,
    seen_spawn_ids: HashSet<u32>,
    seen_hp_ids: HashSet<u32>,
    attack_count: u64,
    last_attack_at: Option<Instant>,
    last_attack_interval: Option<Duration>,
    last_attack_targets: u32,
    last_attack_hits: u64,
}

impl PacketLogger {
    pub fn new(dump_all: bool, pause_seconds: f64, panic_drop_attacks: bool) -> Self {
        Self {
            dump_all,
            pause_seconds,
            panic_drop_attacks,
            seen_bodies: HashSet::new(),
            seen_spawn_ids: HashSet::new(),
            seen_hp_ids: HashSet::new(),
            attack_count: 0,
            last_attack_at: None,
            last_attack_interval: None,
            last_attack_targets: 0,
            last_attack_hits: 0,
        }
    }

    /// Number of attack packets logged so far, including repeated bodies.
    pub fn attack_count(&self) -> u64 {
        self.attack_count
    }

    /// Interval between the latest attack and the attack before it.
    pub fn last_attack_interval(&self) -> Option<Duration> {
        self.last_attack_interval
    }

    /// Parsed target count of the latest attack (skill attacks use their header).
    pub fn last_attack_targets(&self) -> u32 {
        self.last_attack_targets
    }

    /// Parsed hit count summed over targets of the latest attack.
    pub fn last_attack_hits(&self) -> u64 {
        self.last_attack_hits
    }
}

impl Logger for PacketLogger {
    fn log(&mut self, packet: &Packet, outgoing: &Option<HookOutput>) {
        let body = &packet.plaintext[2..];
        if packet.direction == Direction::ClientToServer
            && (self.dump_all
                || DUMP_OPCODES.contains(&packet.opcode())
                || DUMP_LENGTHS.contains(&packet.header.payload_len)
                || is_user_move_body(body)
                || is_mob_move_body(body))
        {
            let key = (packet.opcode(), packet.plaintext.len() - 2);
            if self.dump_all || !self.seen_bodies.contains(&key) {
                self.seen_bodies.insert(key);
                println!(
                    "{} op={:#06x} len={} body={}",
                    packet.direction.as_str(),
                    packet.opcode(),
                    packet.header.payload_len,
                    hex::encode(body)
                );
            }
        }
        if packet.direction == Direction::ServerToClient
            && packet.opcode() == MOB_SPAWN_OPCODE
            && packet.plaintext.len() >= 10
        {
            let oid = u32(&packet.plaintext, 2);
            if self.dump_all || !self.seen_spawn_ids.contains(&oid) {
                self.seen_spawn_ids.insert(oid);
                println!(
                    "{} op={:#06x} len={} spawn={:#010x} body={}",
                    packet.direction.as_str(),
                    packet.opcode(),
                    packet.header.payload_len,
                    oid,
                    hex::encode(body)
                );
            }
        }
        if packet.direction == Direction::ServerToClient
            && packet.opcode() == MOB_MOVE_BROADCAST_OPCODE
            && packet.plaintext.len() >= 6
        {
            let oid = u32(&packet.plaintext, 2);
            if self.dump_all || !self.seen_hp_ids.contains(&oid) {
                self.seen_hp_ids.insert(oid);
                println!(
                    "{} op={:#06x} len={} MOB_MOVE_BROADCAST oid={:#010x} body={}",
                    packet.direction.as_str(),
                    packet.opcode(),
                    packet.header.payload_len,
                    oid,
                    hex::encode(body)
                );
            }
        }
        if self.dump_all
            && packet.direction == Direction::ServerToClient
            && matches!(
                packet.opcode(),
                MOB_LEAVE_OPCODE | MOB_HP_PCT_OPCODE | MOB_HP_PCT2_OPCODE | MOB_MOVE_OPCODE
            )
        {
            let oid = if packet.plaintext.len() >= 6 {
                format!("{:#010x}", u32(&packet.plaintext, 2))
            } else {
                "None".to_string()
            };
            println!(
                "{} op={:#06x} len={} oid={} body={}",
                packet.direction.as_str(),
                packet.opcode(),
                packet.header.payload_len,
                oid,
                hex::encode(body)
            );
        }
        if !packet.header.valid() {
            println!(
                "{} BAD_HEADER op={:#06x} len={} a={:#06x} expected={:#06x}",
                packet.direction.as_str(),
                packet.opcode(),
                packet.header.payload_len,
                packet.header.a,
                packet.header.expected_a
            );
        }
        match outgoing {
            None => println!(
                "{} op={:#06x} len={} DROPPED",
                packet.direction.as_str(),
                packet.opcode(),
                packet.header.payload_len
            ),
            Some(output) => {
                let packets: Vec<&Vec<u8>> = output
                    .to_server
                    .iter()
                    .chain(output.to_client.iter())
                    .collect();
                if packets.len() > 1 {
                    let targets: Vec<String> = packets
                        .iter()
                        .filter(|plaintext| plaintext.len() >= 6)
                        .map(|plaintext| format!("{:#010x}", u32(plaintext, 2)))
                        .collect();
                    println!(
                        "{} op={:#06x} len={} -> {} packets (server={} client={}) targets={:?}",
                        packet.direction.as_str(),
                        packet.opcode(),
                        packet.header.payload_len,
                        packets.len(),
                        output.to_server.len(),
                        output.to_client.len(),
                        targets
                    );
                } else if packets.len() == 1
                    && packets.first().is_some_and(|p| *p != &packet.plaintext)
                {
                    println!(
                        "{} op={:#06x} len={} -> 1 REWRITTEN",
                        packet.direction.as_str(),
                        packet.opcode(),
                        packet.header.payload_len
                    );
                } else {
                    println!(
                        "{} op={:#06x} len={}",
                        packet.direction.as_str(),
                        packet.opcode(),
                        packet.header.payload_len
                    );
                }
            }
        }
        let attack_body = packet.direction == Direction::ClientToServer && is_attack_body(body);
        let skill_attack =
            packet.direction == Direction::ClientToServer && is_skill_attack_body(body);
        let attack = packet.direction == Direction::ClientToServer
            && (packet.opcode() == ATTACK_OPCODE
                || packet.opcode() == SKILL_ATTACK_OPCODE
                || attack_body
                || skill_attack);
        if attack {
            let now = Instant::now();
            let interval = self
                .last_attack_at
                .map(|previous| now.duration_since(previous));
            let (target_count, hit_count) = if attack_body || packet.opcode() == ATTACK_OPCODE {
                match parse_attack_body(body) {
                    Ok(parsed) => (
                        parsed.target_count,
                        parsed
                            .targets
                            .iter()
                            .map(|target| u64::from(target.hit_count))
                            .sum(),
                    ),
                    Err(_) => (0, 0),
                }
            } else {
                let target_count = if body.len() >= SKILL_ATTACK_HEADER_LEN + 4 {
                    u32(body, SKILL_ATTACK_HEADER_LEN)
                } else {
                    0
                };
                (target_count, 0)
            };
            let out_count = outgoing
                .as_ref()
                .map_or(0, |output| output.to_server.len() + output.to_client.len());
            let rewritten = match outgoing {
                Some(output) => {
                    let mut packets = output.to_server.iter().chain(output.to_client.iter());
                    match (packets.next(), packets.next()) {
                        (Some(plaintext), None) => plaintext != &packet.plaintext,
                        _ => true,
                    }
                }
                None => false,
            };
            println!(
                "ATTACK #{} dt_ms={} op={:#06x} target_count={} hit_count={} out={} rewritten={}",
                self.attack_count + 1,
                interval.map_or(0, |elapsed| elapsed.as_millis()),
                packet.opcode(),
                target_count,
                hit_count,
                out_count,
                rewritten
            );
            self.attack_count += 1;
            self.last_attack_interval = interval;
            self.last_attack_at = Some(now);
            self.last_attack_targets = target_count;
            self.last_attack_hits = hit_count;
        }
        if packet.opcode() == PLAYER_SPAWN_OPCODE && self.pause_seconds > 0.0 {
            println!("PLAYER_SPAWN pause={}", self.pause_seconds);
        }
        if outgoing.is_none() && packet.opcode() == ATTACK_OPCODE && self.panic_drop_attacks {
            println!("ATTACK PAUSED");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fma::{SKILL_ATTACK_MARKER, SKILL_ATTACK_TARGET_HEAD_LEN};
    use crate::packet::Header;

    fn packet(op: u16, body: Vec<u8>) -> Packet {
        let mut plaintext = op.to_le_bytes().to_vec();
        plaintext.extend_from_slice(&body);
        Packet {
            direction: Direction::ClientToServer,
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

    fn regular_attack_body() -> Vec<u8> {
        // header_len = 82 + 2 + type_len + 17 with a five-byte "User " type.
        let mut body = vec![0u8; 211];
        body[82..84].copy_from_slice(&5u16.to_le_bytes());
        body[84..89].copy_from_slice(b"User ");
        let target_head = 106;
        body[target_head..target_head + 4].copy_from_slice(&1u32.to_le_bytes());
        let target_start = target_head + 12;
        body[target_start + 8] = 2; // hit_count
        body
    }

    #[test]
    fn attack_telemetry_counts_repeated_attacks() {
        let mut logger = PacketLogger::new(false, 0.0, false);
        let attack = packet(ATTACK_OPCODE, regular_attack_body());
        let outgoing = Some(HookOutput {
            to_server: vec![attack.plaintext.clone()],
            to_client: Vec::new(),
        });

        logger.log(&attack, &outgoing);
        assert_eq!(logger.attack_count(), 1);
        assert_eq!(logger.last_attack_targets(), 1);
        assert_eq!(logger.last_attack_hits(), 2);
        assert_eq!(logger.last_attack_interval(), None);

        logger.log(&attack, &outgoing);
        assert_eq!(logger.attack_count(), 2);
        assert!(logger.last_attack_interval().is_some());
        assert_eq!(logger.last_attack_targets(), 1);
        assert_eq!(logger.last_attack_hits(), 2);
    }

    #[test]
    fn skill_attack_telemetry_uses_header_target_count() {
        let mut logger = PacketLogger::new(false, 0.0, false);
        let mut body = vec![0u8; SKILL_ATTACK_HEADER_LEN + SKILL_ATTACK_TARGET_HEAD_LEN];
        body[SKILL_ATTACK_HEADER_LEN..SKILL_ATTACK_HEADER_LEN + 4]
            .copy_from_slice(&3u32.to_le_bytes());
        body[30..38].copy_from_slice(&SKILL_ATTACK_MARKER);
        let attack = packet(SKILL_ATTACK_OPCODE, body);
        let outgoing = Some(HookOutput {
            to_server: vec![attack.plaintext.clone()],
            to_client: Vec::new(),
        });

        logger.log(&attack, &outgoing);
        assert_eq!(logger.attack_count(), 1);
        assert_eq!(logger.last_attack_targets(), 3);
        assert_eq!(logger.last_attack_hits(), 0);
    }
}
