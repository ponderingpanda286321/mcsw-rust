//! Summarize one MapleStory Classic channel capture into `SESSION_LOG.md`.
//!
//! Reads the tab-separated payload dump, reassembles both TCP directions,
//! decrypts them with the packet primitives, and reports wire-derived packet,
//! mob-table, and attack statistics.

use std::collections::HashMap;
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::process::Command;

use regex::Regex;
use sha2::{Digest, Sha256};

use crate::fma::{
    ATTACK_OPCODE, MOB_HP_PCT_OPCODE, MOB_LEAVE_OPCODE, MOB_MOVE_BROADCAST_OPCODE, MOB_MOVE_OPCODE,
    MOB_SPAWN_OPCODE, MobTable, ON_ALIVE_REQ_OPCODE, PLAYER_SPAWN_OPCODE, parse_attack_body,
};
use crate::mob_vac::is_user_move_body;
use crate::packet::{Greeting, Packet, parse_greeting, u32};

pub const SERVER_PORT: u16 = 8545;
pub const TOP_OPCODES: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadRow {
    pub frame: u64,
    pub stream: u32,
    pub src: String,
    pub dst: String,
    pub sport: u16,
    pub dport: u16,
    pub seq: u32,
    pub length: usize,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobStats {
    pub spawn_events: u64,
    pub unique_spawn_ids: u64,
    pub leave_events: u64,
    pub hp_zero_events: u64,
    pub player_spawns: u64,
    pub max_live: u64,
    pub final_live: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttackStats {
    pub attack_count: u64,
    pub parse_failures: u64,
    pub target_blocks: u64,
    pub empty_attacks: u64,
    pub max_targets: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CapinfosMetadata {
    pub source: String,
    pub packet_count: Option<u64>,
    pub duration_seconds: Option<f64>,
    pub earliest: Option<String>,
    pub latest: Option<String>,
    pub stderr: Option<String>,
}

pub fn read_payloads(path: &Path) -> io::Result<Vec<PayloadRow>> {
    let text = fs::read_to_string(path)?;
    let mut rows = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let fields: Vec<&str> = line.trim_end().split('\t').collect();
        if fields.len() != 9 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{}:{}: expected 9 tab fields, got {}",
                    path.display(),
                    index + 1,
                    fields.len()
                ),
            ));
        }
        let parse = |field: &str| -> io::Result<u64> {
            field.parse::<u64>().map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{}:{}: {error}", path.display(), index + 1),
                )
            })
        };
        let payload = hex::decode(fields[8]).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}:{}: payload hex {error}", path.display(), index + 1),
            )
        })?;
        rows.push(PayloadRow {
            frame: parse(fields[0])?,
            stream: parse(fields[1])? as u32,
            src: fields[2].to_string(),
            dst: fields[3].to_string(),
            sport: parse(fields[4])? as u16,
            dport: parse(fields[5])? as u16,
            seq: parse(fields[6])? as u32,
            length: parse(fields[7])? as usize,
            payload,
        });
    }
    Ok(rows)
}

/// SHA-256 of a capture artifact, streamed so large pcaps are not copied into
/// memory. Returns `None` when the file cannot be read.
pub fn file_sha256(path: &Path) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Some(format!("{:x}", hasher.finalize()))
}

pub fn find_greeting(rows: &[PayloadRow], stream: u32) -> Result<(PayloadRow, Greeting), String> {
    let mut candidates: Vec<&PayloadRow> = rows.iter().filter(|row| row.stream == stream).collect();
    candidates.sort_by_key(|row| row.frame);
    for row in candidates {
        if let Some(greeting) = parse_greeting(&row.payload) {
            return Ok((row.clone(), greeting));
        }
    }
    Err(format!(
        "stream {stream}: no server->client greeting accepted by parse_greeting"
    ))
}

pub fn split_stream_rows(
    rows: &[PayloadRow],
    stream: u32,
    server_port: u16,
) -> (Vec<PayloadRow>, Vec<PayloadRow>) {
    let mut c2s = Vec::new();
    let mut s2c = Vec::new();
    for row in rows {
        if row.stream != stream {
            continue;
        }
        // Direction is keyed off the observed channel server port, not a
        // recorded client port, so reconnect streams with new client ports fit.
        if row.dport == server_port {
            c2s.push(row.clone());
        } else if row.sport == server_port {
            s2c.push(row.clone());
        }
    }
    (c2s, s2c)
}

/// All TCP stream ids that carry the channel server port, including reconnect
/// streams whose client port differs from the original session.
pub fn channel_stream_ids(rows: &[PayloadRow], server_port: u16) -> Vec<u32> {
    let mut ids: Vec<u32> = rows
        .iter()
        .filter(|row| row.sport == server_port || row.dport == server_port)
        .map(|row| row.stream)
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reassembly {
    pub bytes: Vec<u8>,
    pub skipped_frames: usize,
    pub gap_count: usize,
    pub gap_bytes: u64,
    /// Missing sequence ranges as `(expected_cursor, observed_seq)`.
    pub gap_ranges: Vec<(u32, u32)>,
}

pub fn reassemble_with_gaps(rows: &[PayloadRow], skip_frame: Option<u64>) -> Reassembly {
    let mut segments: Vec<&PayloadRow> = rows.iter().collect();
    segments.sort_by_key(|row| (row.seq, row.frame));
    let mut buf = Vec::new();
    let mut expected: Option<u32> = None;
    let mut skipped_frames = 0usize;
    let mut gap_count = 0usize;
    let mut gap_bytes = 0u64;
    let mut gap_ranges = Vec::new();
    for row in segments {
        let seq = row.seq;
        let len = row.payload.len() as u32;
        if skip_frame == Some(row.frame) {
            skipped_frames += 1;
            expected = Some(match expected {
                Some(cursor) => cursor.max(seq + len),
                None => seq + len,
            });
            continue;
        }
        match expected {
            None => {
                expected = Some(seq + len);
                buf.extend_from_slice(&row.payload);
            }
            Some(cursor) => {
                if seq > cursor {
                    gap_count += 1;
                    gap_bytes += u64::from(seq - cursor);
                    gap_ranges.push((cursor, seq));
                    expected = Some(seq + len);
                    buf.extend_from_slice(&row.payload);
                } else {
                    let skip = (cursor - seq) as usize;
                    if skip < row.payload.len() {
                        buf.extend_from_slice(&row.payload[skip..]);
                    }
                    expected = Some(cursor.max(seq + len));
                }
            }
        }
    }
    Reassembly {
        bytes: buf,
        skipped_frames,
        gap_count,
        gap_bytes,
        gap_ranges,
    }
}

pub fn reassemble(rows: &[PayloadRow], skip_frame: Option<u64>) -> (Vec<u8>, usize) {
    let reassembly = reassemble_with_gaps(rows, skip_frame);
    (reassembly.bytes, reassembly.skipped_frames)
}

pub fn opcode_label(opcode: u16) -> &'static str {
    match opcode {
        ATTACK_OPCODE => "attack",
        ON_ALIVE_REQ_OPCODE => "OnAliveReq liveness",
        MOB_SPAWN_OPCODE => "mob spawn",
        MOB_LEAVE_OPCODE => "mob leave",
        MOB_MOVE_BROADCAST_OPCODE => "mob move broadcast",
        MOB_HP_PCT_OPCODE => "mob hp percent",
        MOB_MOVE_OPCODE => "mob move",
        PLAYER_SPAWN_OPCODE => "player spawn",
        _ => "-",
    }
}

pub fn top_opcodes(packets: &[Packet]) -> Vec<(u16, u64, &'static str)> {
    let mut counts: HashMap<u16, u64> = HashMap::new();
    for packet in packets {
        *counts.entry(packet.opcode()).or_insert(0) += 1;
    }
    let mut entries: Vec<(u16, u64)> = counts.into_iter().collect();
    entries.sort_by(|(op_a, count_a), (op_b, count_b)| count_b.cmp(count_a).then(op_a.cmp(op_b)));
    entries
        .into_iter()
        .take(TOP_OPCODES)
        .map(|(op, count)| (op, count, opcode_label(op)))
        .collect()
}

pub fn mob_stats(packets: &[Packet]) -> MobStats {
    let mut table = MobTable::new();
    let mut spawn_events = 0u64;
    let mut leave_events = 0u64;
    let mut hp_zero_events = 0u64;
    let mut player_spawns = 0u64;
    let mut max_live = 0u64;
    for packet in packets {
        table.feed(packet);
        let body = &packet.plaintext[2..];
        if packet.opcode() == MOB_SPAWN_OPCODE && body.len() >= 8 {
            spawn_events += 1;
        } else if packet.opcode() == MOB_LEAVE_OPCODE && body.len() == 5 && body[0] == 0 {
            leave_events += 1;
        } else if packet.opcode() == MOB_HP_PCT_OPCODE && body.len() >= 9 && u32(body, 4) == 0 {
            hp_zero_events += 1;
        } else if packet.opcode() == PLAYER_SPAWN_OPCODE {
            player_spawns += 1;
        }
        max_live = max_live.max(table.live.len() as u64);
    }
    MobStats {
        spawn_events,
        unique_spawn_ids: table.spawn.len() as u64,
        leave_events,
        hp_zero_events,
        player_spawns,
        max_live,
        final_live: table.live.len() as u64,
    }
}

pub fn attack_stats(packets: &[Packet]) -> AttackStats {
    let mut attack_count = 0u64;
    let mut parse_failures = 0u64;
    let mut target_blocks = 0u64;
    let mut empty_attacks = 0u64;
    let mut max_targets = 0u64;
    for packet in packets {
        if packet.opcode() != ATTACK_OPCODE {
            continue;
        }
        attack_count += 1;
        let Ok(parsed) = parse_attack_body(&packet.plaintext[2..]) else {
            parse_failures += 1;
            continue;
        };
        target_blocks += parsed.targets.len() as u64;
        if parsed.targets.is_empty() {
            empty_attacks += 1;
        }
        max_targets = max_targets.max(parsed.targets.len() as u64);
    }
    AttackStats {
        attack_count,
        parse_failures,
        target_blocks,
        empty_attacks,
        max_targets,
    }
}

pub fn capinfos_metadata(pcap: &Path) -> CapinfosMetadata {
    let output = Command::new("capinfos")
        .args(["-M", "-c", "-u", "-a", "-e", &pcap.to_string_lossy()])
        .output();
    let Ok(output) = output else {
        return CapinfosMetadata {
            source: "unavailable".to_string(),
            packet_count: None,
            duration_seconds: None,
            earliest: None,
            latest: None,
            stderr: None,
        };
    };
    if !output.status.success() {
        return CapinfosMetadata {
            source: "unavailable".to_string(),
            packet_count: None,
            duration_seconds: None,
            earliest: None,
            latest: None,
            stderr: Some(String::from_utf8_lossy(&output.stderr).trim().to_string()),
        };
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let packet_re = Regex::new(r"Number of packets:\s*(\d+)").expect("packet regex");
    let duration_re =
        Regex::new(r"Capture duration:\s*([\d.]+)\s+seconds").expect("duration regex");
    let earliest_re = Regex::new(r"Earliest packet time:\s*(.+)").expect("earliest regex");
    let latest_re = Regex::new(r"Latest packet time:\s*(.+)").expect("latest regex");
    CapinfosMetadata {
        source: "capinfos".to_string(),
        packet_count: packet_re
            .captures(&text)
            .and_then(|captures| captures.get(1))
            .and_then(|match_| match_.as_str().parse::<u64>().ok()),
        duration_seconds: duration_re
            .captures(&text)
            .and_then(|captures| captures.get(1))
            .and_then(|match_| match_.as_str().parse::<f64>().ok()),
        earliest: earliest_re
            .captures(&text)
            .and_then(|captures| captures.get(1))
            .map(|match_| match_.as_str().trim().to_string()),
        latest: latest_re
            .captures(&text)
            .and_then(|captures| captures.get(1))
            .map(|match_| match_.as_str().trim().to_string()),
        stderr: None,
    }
}

fn is_relay_executable(token: &str) -> bool {
    let name = token.rsplit('/').next().unwrap_or(token);
    matches!(name, "fma-relay" | "relay")
}

fn redact_home_paths(text: &str) -> String {
    let home_re = Regex::new(r"(?:/Users|/home)/[^/\s]+").expect("home path regex");
    home_re.replace_all(text, "~").into_owned()
}

pub fn filter_relay_processes(text: &str) -> Vec<String> {
    let mut hits = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("PID ") {
            continue;
        }
        let mut fields = trimmed.splitn(2, char::is_whitespace);
        let _pid = fields.next();
        let Some(args) = fields.next() else {
            continue;
        };
        let args = args.trim_start();
        if args.contains("__omp_worker_shell_process")
            || args.contains("/bin/sh")
            || args.contains(";")
            || args.contains("&&")
            || args.contains('|')
            || args.contains('>')
            || args.contains('<')
        {
            continue;
        }
        let tokens: Vec<&str> = args.split_whitespace().collect();
        let Some(index) = tokens.iter().position(|token| is_relay_executable(token)) else {
            continue;
        };
        let prefix = &tokens[..index];
        if index == 0
            || prefix
                .iter()
                .all(|token| *token == "sudo" || *token == "-n")
        {
            hits.push(redact_home_paths(args));
        }
    }
    hits
}

pub fn relay_status() -> String {
    let output = Command::new("ps").args(["-eo", "pid,args"]).output();
    let Ok(output) = output else {
        return "unknown (process table unavailable)".to_string();
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let hits = filter_relay_processes(&text);
    if hits.is_empty() {
        "not running (no Classic relay process detected)".to_string()
    } else {
        format!("running: {}", hits.join("; "))
    }
}

pub fn fmt_int(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::new();
    let len = digits.len();
    for (index, ch) in digits.chars().enumerate() {
        if index > 0 && (len - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceStatus {
    Sufficient,
    Insufficient,
}

impl EvidenceStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Sufficient => "SUFFICIENT DATA",
            Self::Insufficient => "INSUFFICIENT DATA",
        }
    }
}

pub fn insufficiency_reasons(inputs: &ReportInputs<'_>) -> Vec<String> {
    let mut reasons = Vec::new();
    if inputs.c2s_packets.is_empty() {
        reasons.push("no client->server application packets".to_string());
    }
    if inputs.s2c_packets.is_empty() {
        reasons.push("no server->client application packets".to_string());
    }
    if inputs.attack.attack_count == 0 {
        reasons.push("no attack packets".to_string());
    }
    if inputs.on_alive_req_count == 0 {
        reasons.push("no OnAliveReq packets".to_string());
    }
    reasons
}

pub fn evidence_status(inputs: &ReportInputs<'_>) -> EvidenceStatus {
    if insufficiency_reasons(inputs).is_empty() {
        EvidenceStatus::Sufficient
    } else {
        EvidenceStatus::Insufficient
    }
}

fn observed_user_actions(inputs: &ReportInputs<'_>) -> Vec<String> {
    let mut actions = Vec::new();
    if inputs.c2s_packets.is_empty() && inputs.s2c_packets.is_empty() {
        return actions;
    }
    let walking = inputs
        .c2s_packets
        .iter()
        .filter(|packet| packet.plaintext.len() >= 2 && is_user_move_body(&packet.plaintext[2..]))
        .count();
    if walking > 0 {
        actions.push(format!(
            "Walking ({} client movement packets observed)",
            fmt_int(walking as u64)
        ));
    }
    if inputs.attack.attack_count > 0 {
        actions.push(format!(
            "Attacking ({} attack packets observed)",
            fmt_int(inputs.attack.attack_count)
        ));
    }
    actions
}

pub struct ReportInputs<'a> {
    pub payloads: &'a Path,
    pub pcap: &'a Path,
    pub tsv_sha256: Option<String>,
    pub pcap_sha256: Option<String>,
    pub stream: u32,
    pub channel_stream_ids: &'a [u32],
    pub greeting_row: &'a PayloadRow,
    pub greeting: &'a Greeting,
    pub c2s_rows: &'a [PayloadRow],
    pub s2c_rows: &'a [PayloadRow],
    pub c2s_bytes: usize,
    pub s2c_bytes: usize,
    pub c2s_gap_count: usize,
    pub c2s_gap_bytes: u64,
    pub c2s_gap_ranges: &'a [(u32, u32)],
    pub s2c_gap_count: usize,
    pub s2c_gap_bytes: u64,
    pub s2c_gap_ranges: &'a [(u32, u32)],
    pub c2s_packets: &'a [Packet],
    pub s2c_packets: &'a [Packet],
    pub c2s_remainder: usize,
    pub s2c_remainder: usize,
    pub mob: &'a MobStats,
    pub attack: &'a AttackStats,
    pub on_alive_req_count: u64,
    pub metadata: &'a CapinfosMetadata,
    pub relay: &'a str,
}

fn tsv_frame_range(inputs: &ReportInputs<'_>) -> Option<(u64, u64)> {
    let mut frames = inputs
        .c2s_rows
        .iter()
        .chain(inputs.s2c_rows.iter())
        .map(|row| row.frame);
    let first = frames.next()?;
    let mut start = first;
    let mut end = first;
    for frame in frames {
        start = start.min(frame);
        end = end.max(frame);
    }
    Some((start, end))
}

fn format_gap_ranges(ranges: &[(u32, u32)]) -> String {
    if ranges.is_empty() {
        return "none".to_string();
    }
    ranges
        .iter()
        .map(|(expected, observed)| format!("{expected}->{observed}"))
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn build_report(inputs: ReportInputs<'_>) -> String {
    let status = evidence_status(&inputs);
    let reasons = insufficiency_reasons(&inputs);
    let mut lines: Vec<String> = Vec::new();
    lines.push("# MapleStory Classic Channel Session Log".to_string());
    lines.push(String::new());
    lines.push("Generated by `crates/classic/src/bin/session-report.rs` from the channel capture artifacts.".to_string());
    lines.push(String::new());
    lines.push("## Evidence status".to_string());
    lines.push(String::new());
    lines.push(format!("- Status: {}", status.label()));
    if reasons.is_empty() {
        lines.push("- Application packets, attacks, and OnAliveReq liveness observed.".to_string());
    } else {
        for reason in &reasons {
            lines.push(format!("- Missing evidence: {reason}"));
        }
    }
    lines.push(String::new());
    lines.push("## Artifacts".to_string());
    lines.push(String::new());
    lines.push(format!("- Payload dump: `{}`", inputs.payloads.display()));
    lines.push(format!("- Packet capture: `{}`", inputs.pcap.display()));
    lines.push("- Report generator: `crates/classic/src/bin/session-report.rs`".to_string());
    lines.push("- This log: `SESSION_LOG.md`".to_string());
    lines.push(String::new());
    lines.push("## Artifact binding".to_string());
    lines.push(String::new());
    let frame_text = match tsv_frame_range(&inputs) {
        Some((start, end)) => format!("{start}–{end}"),
        None => "n/a".to_string(),
    };
    lines.push(format!(
        "- TSV payload dump sha256: `{}`; frames {}; segments {}",
        inputs.tsv_sha256.as_deref().unwrap_or("unavailable"),
        frame_text,
        fmt_int((inputs.c2s_rows.len() + inputs.s2c_rows.len()) as u64)
    ));
    lines.push(format!(
        "- Packet capture sha256: `{}`",
        inputs.pcap_sha256.as_deref().unwrap_or("unavailable")
    ));
    if inputs.metadata.source == "capinfos" {
        lines.push(format!(
            "- Pcap frame/time binding: {} packets over {} seconds (earliest {}, latest {})",
            inputs
                .metadata
                .packet_count
                .map(fmt_int)
                .unwrap_or_else(|| "n/a".to_string()),
            inputs
                .metadata
                .duration_seconds
                .map(|duration| format!("{duration:.6}"))
                .unwrap_or_else(|| "n/a".to_string()),
            inputs.metadata.earliest.as_deref().unwrap_or("n/a"),
            inputs.metadata.latest.as_deref().unwrap_or("n/a")
        ));
    } else {
        lines.push(
            "- Pcap frame/time binding: capinfos unavailable; TSV frame range stands alone"
                .to_string(),
        );
    }
    lines.push(format!(
        "- Prefix scope: claim covers TSV frames {frame_text} only, not the end-to-end capture."
    ));
    lines.push(String::new());
    lines.push("## Capture metadata".to_string());
    lines.push(String::new());
    if inputs.metadata.source == "capinfos" {
        lines.push("- Source: `capinfos`".to_string());
        lines.push(format!(
            "- Packets in pcap: {}",
            inputs
                .metadata
                .packet_count
                .map(fmt_int)
                .unwrap_or_else(|| "n/a".to_string())
        ));
        lines.push(format!(
            "- Capture duration: {}",
            inputs
                .metadata
                .duration_seconds
                .map(|duration| format!("{duration:.6} seconds"))
                .unwrap_or_else(|| "n/a".to_string())
        ));
        lines.push(format!(
            "- Earliest packet: {}",
            inputs.metadata.earliest.as_deref().unwrap_or("n/a")
        ));
        lines.push(format!(
            "- Latest packet: {}",
            inputs.metadata.latest.as_deref().unwrap_or("n/a")
        ));
    } else {
        let frames: Vec<u64> = inputs
            .c2s_rows
            .iter()
            .chain(inputs.s2c_rows.iter())
            .map(|row| row.frame)
            .collect();
        let earliest = frames.iter().min().copied().unwrap_or(0);
        let latest = frames.iter().max().copied().unwrap_or(0);
        lines.push("- Source: `capinfos` unavailable; using TSV frame range".to_string());
        lines.push(format!("- TSV frame range: {earliest}–{latest}"));
        lines.push(format!(
            "- Payload segments: {}",
            fmt_int((inputs.c2s_rows.len() + inputs.s2c_rows.len()) as u64)
        ));
        lines.push("- Capture duration: n/a".to_string());
        if let Some(stderr) = &inputs.metadata.stderr {
            lines.push(format!("- capinfos stderr: {stderr}"));
        }
    }
    lines.push(String::new());
    lines.push("## Channel stream facts".to_string());
    lines.push(String::new());
    lines.push(format!("- Stream: {}", inputs.stream));
    let streams: Vec<String> = inputs
        .channel_stream_ids
        .iter()
        .map(|id| id.to_string())
        .collect();
    lines.push(format!(
        "- Channel TCP streams observed: {}",
        if streams.is_empty() {
            "none".to_string()
        } else {
            streams.join(", ")
        }
    ));
    if inputs.channel_stream_ids.len() > 1 {
        lines.push(
            "- Reconnect streams accepted: client ports may differ within the channel.".to_string(),
        );
    }
    lines.push(format!("- Greeting frame: {}", inputs.greeting_row.frame));
    lines.push(format!(
        "- Greeting payload length: {} bytes (body {} bytes)",
        inputs.greeting_row.length,
        inputs.greeting.body.len()
    ));
    lines.push(format!("- Channel greeting: {}", inputs.greeting.channel));
    lines.push(format!(
        "- J = {} (0x{:08X})",
        inputs.greeting.j, inputs.greeting.j
    ));
    lines.push(format!(
        "- K = {} (0x{:08X})",
        inputs.greeting.k, inputs.greeting.k
    ));
    lines.push("- Client -> server cipher: AES-256-OFB seeded by J".to_string());
    lines.push("- Server -> client cipher: byte-sub seeded by K".to_string());
    lines.push(String::new());
    lines.push("## Packet counts".to_string());
    lines.push(String::new());
    lines.push(format!(
        "- Client -> server segments: {}",
        fmt_int(inputs.c2s_rows.len() as u64)
    ));
    lines.push(format!(
        "- Server -> client segments: {} (greeting row skipped in reassembly)",
        fmt_int(inputs.s2c_rows.len() as u64)
    ));
    lines.push(format!(
        "- Client -> server reassembled bytes: {}",
        fmt_int(inputs.c2s_bytes as u64)
    ));
    lines.push(format!(
        "- Server -> client reassembled bytes: {}",
        fmt_int(inputs.s2c_bytes as u64)
    ));
    lines.push(format!(
        "- Client -> server reassembly gaps: {} ({} bytes missing; ranges {})",
        fmt_int(inputs.c2s_gap_count as u64),
        fmt_int(inputs.c2s_gap_bytes),
        format_gap_ranges(inputs.c2s_gap_ranges)
    ));
    lines.push(format!(
        "- Server -> client reassembly gaps: {} ({} bytes missing; ranges {})",
        fmt_int(inputs.s2c_gap_count as u64),
        fmt_int(inputs.s2c_gap_bytes),
        format_gap_ranges(inputs.s2c_gap_ranges)
    ));
    lines.push(format!(
        "- Client -> server packets: {}",
        fmt_int(inputs.c2s_packets.len() as u64)
    ));
    lines.push(format!(
        "- Server -> client packets: {}",
        fmt_int(inputs.s2c_packets.len() as u64)
    ));
    lines.push(format!(
        "- Client -> server undecoded remainder: {} bytes",
        fmt_int(inputs.c2s_remainder as u64)
    ));
    lines.push(format!(
        "- Server -> client undecoded remainder: {} bytes",
        fmt_int(inputs.s2c_remainder as u64)
    ));
    lines.push(String::new());
    lines.push("## Top opcodes".to_string());
    lines.push(String::new());
    lines.push("### Client -> server".to_string());
    lines.push(String::new());
    lines.push("| Opcode | Hex | Count | Meaning |".to_string());
    lines.push("|---:|---|---:|---|".to_string());
    for (op, count, label) in top_opcodes(inputs.c2s_packets) {
        lines.push(format!(
            "| {op} | 0x{op:04X} | {} | {label} |",
            fmt_int(count)
        ));
    }
    lines.push(String::new());
    lines.push("### Server -> client".to_string());
    lines.push(String::new());
    lines.push("| Opcode | Hex | Count | Meaning |".to_string());
    lines.push("|---:|---|---:|---|".to_string());
    for (op, count, label) in top_opcodes(inputs.s2c_packets) {
        lines.push(format!(
            "| {op} | 0x{op:04X} | {} | {label} |",
            fmt_int(count)
        ));
    }
    lines.push(String::new());
    lines.push("## Mob-table stats".to_string());
    lines.push(String::new());
    lines.push("| Metric | Value |".to_string());
    lines.push("|---|---:|".to_string());
    lines.push(format!(
        "| Spawn events | {} |",
        fmt_int(inputs.mob.spawn_events)
    ));
    lines.push(format!(
        "| Unique spawned mob ids | {} |",
        fmt_int(inputs.mob.unique_spawn_ids)
    ));
    lines.push(format!(
        "| Leave events | {} |",
        fmt_int(inputs.mob.leave_events)
    ));
    lines.push(format!(
        "| HP-percent-zero events | {} |",
        fmt_int(inputs.mob.hp_zero_events)
    ));
    lines.push(format!(
        "| Player-spawn events | {} |",
        fmt_int(inputs.mob.player_spawns)
    ));
    lines.push(format!(
        "| Maximum live ids | {} |",
        fmt_int(inputs.mob.max_live)
    ));
    lines.push(format!(
        "| Final live ids | {} |",
        fmt_int(inputs.mob.final_live)
    ));
    lines.push(String::new());
    lines.push("## Attack stats".to_string());
    lines.push(String::new());
    lines.push("| Metric | Value |".to_string());
    lines.push("|---|---:|".to_string());
    lines.push(format!(
        "| Attack packets | {} |",
        fmt_int(inputs.attack.attack_count)
    ));
    lines.push(format!(
        "| Parse failures | {} |",
        fmt_int(inputs.attack.parse_failures)
    ));
    lines.push(format!(
        "| Target blocks | {} |",
        fmt_int(inputs.attack.target_blocks)
    ));
    lines.push(format!(
        "| Empty attacks | {} |",
        fmt_int(inputs.attack.empty_attacks)
    ));
    lines.push(format!(
        "| Maximum targets in one attack | {} |",
        fmt_int(inputs.attack.max_targets)
    ));
    lines.push(format!(
        "| OnAliveReq packets | {} |",
        fmt_int(inputs.on_alive_req_count)
    ));
    lines.push(String::new());
    lines.push("## Live relay status".to_string());
    lines.push(String::new());
    lines.push(format!("- Relay process scan: {}", inputs.relay));
    let frame_text = match tsv_frame_range(&inputs) {
        Some((start, end)) => format!("{start}–{end}"),
        None => "n/a".to_string(),
    };
    let tsv_hash = inputs.tsv_sha256.as_deref().unwrap_or("unavailable");
    let pcap_hash = inputs.pcap_sha256.as_deref().unwrap_or("unavailable");
    if reasons.is_empty() {
        lines.push(format!(
            "- Capture evidence: prefix-scoped claim over TSV frames {frame_text}; TSV sha256 `{tsv_hash}`; pcap sha256 `{pcap_hash}`; attacks and OnAliveReq packets present. Claim covers only this prefix, not end-to-end."
        ));
    } else {
        lines.push(format!(
            "- Capture evidence: insufficient data — {}; prefix-scoped attack, liveness, and user-action claims withheld. TSV frames {frame_text}; TSV sha256 `{tsv_hash}`; pcap sha256 `{pcap_hash}`.",
            reasons.join("; ")
        ));
    }
    lines.push(
        "- Live attempt outcomes: `docs/ATTEMPTS.md`; current state: `docs/STATUS.md`.".to_string(),
    );
    lines.push(String::new());
    lines.push("## Live replay procedure".to_string());
    lines.push(String::new());
    lines.push(
        "- Redirect channel ports: `sudo pfctl -a com.bob.maplestory -f tools/pf_maplestory.conf`"
            .to_string(),
    );
    lines.push("- Run relay: `target/debug/fma-relay --listen-port 8611 --no-drop-alive --no-clone --no-panic-drop-attacks --pause-seconds 0 --dump-all`".to_string());
    lines.push("- Forward `0x009C` unchanged and rewrite `0x007E` HP packets to max HP; do not drop OnAliveReq.".to_string());
    lines.push("- Watch `PLAYER_SPAWN pause=...`, `ATTACK PAUSED`, `DROP`, `REWRITE`, and `SESSION RESET` in relay output.".to_string());
    lines.push(String::new());
    lines.push("## Next acceptance checklist".to_string());
    lines.push(String::new());
    let checks: [(&str, bool); 10] = [
        ("Channel greeting accepted", inputs.greeting.channel),
        (
            "Client -> server application packets observed",
            !inputs.c2s_packets.is_empty(),
        ),
        (
            "Server -> client application packets observed",
            !inputs.s2c_packets.is_empty(),
        ),
        (
            "Client -> server IV chain consumed every byte",
            !inputs.c2s_packets.is_empty() && inputs.c2s_bytes > 0 && inputs.c2s_remainder == 0,
        ),
        (
            "Server -> client IV chain consumed every byte",
            !inputs.s2c_packets.is_empty() && inputs.s2c_bytes > 0 && inputs.s2c_remainder == 0,
        ),
        (
            "TCP reassembly gap-free",
            inputs.c2s_gap_count == 0 && inputs.s2c_gap_count == 0,
        ),
        (
            "Attack bodies parsed (attacks observed)",
            inputs.attack.attack_count > 0 && inputs.attack.parse_failures == 0,
        ),
        (
            "Mob table settled to a final live count",
            inputs.mob.final_live > 0,
        ),
        (
            "OnAliveReq packets observable for forwarding/HP rewrite",
            inputs.on_alive_req_count > 0,
        ),
        (
            "Live relay running for a replay",
            inputs.relay.starts_with("running"),
        ),
    ];
    for (label, passed) in checks {
        lines.push(format!(
            "- {} — {label}",
            if passed { "PASS" } else { "TODO" }
        ));
    }
    lines.push(String::new());
    lines.push("## Observed session actions".to_string());
    lines.push(String::new());
    let actions = observed_user_actions(&inputs);
    if actions.is_empty() {
        lines.push("- No user actions observable from the captured packets.".to_string());
    } else {
        for action in actions {
            lines.push(format!("- {action}"));
        }
    }
    lines.push(String::new());
    lines.join("\n")
}
