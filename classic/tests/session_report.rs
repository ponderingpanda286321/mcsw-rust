//! Offline checks for capture port derivation, gap-aware reassembly, and
//! evidence-backed session reports.

use std::path::Path;

use maplestory_classic::packet::{Direction, Header, Packet, parse_greeting};
use maplestory_classic::session_report::{
    AttackStats, CapinfosMetadata, MobStats, PayloadRow, ReportInputs, build_report,
    channel_stream_ids, file_sha256, filter_relay_processes, find_greeting, reassemble,
    reassemble_with_gaps, split_stream_rows,
};

fn greeting_payload(j: u32, k: u32) -> Vec<u8> {
    let mut body = vec![0u8; 19];
    body[9..13].copy_from_slice(&j.to_le_bytes());
    body[13..17].copy_from_slice(&k.to_le_bytes());
    let mut payload = Vec::with_capacity(21);
    payload.extend_from_slice(&(19u16).to_le_bytes());
    payload.extend_from_slice(&body);
    payload
}

fn row(frame: u64, stream: u32, sport: u16, dport: u16, seq: u32, payload: Vec<u8>) -> PayloadRow {
    PayloadRow {
        frame,
        stream,
        src: "src".to_string(),
        dst: "dst".to_string(),
        sport,
        dport,
        seq,
        length: payload.len(),
        payload,
    }
}

fn packet(direction: Direction, opcode: u16, body: Vec<u8>) -> Packet {
    let mut plaintext = opcode.to_le_bytes().to_vec();
    plaintext.extend_from_slice(&body);
    Packet {
        direction,
        header: Header {
            a: 0,
            b: 0,
            payload_len: plaintext.len(),
            header_len: 0,
            expected_a: 0,
        },
        iv: Vec::new(),
        ciphertext: Vec::new(),
        plaintext,
    }
}

fn zero_mob() -> MobStats {
    MobStats {
        spawn_events: 0,
        unique_spawn_ids: 0,
        leave_events: 0,
        hp_zero_events: 0,
        player_spawns: 0,
        max_live: 0,
        final_live: 0,
    }
}

fn zero_attack() -> AttackStats {
    AttackStats {
        attack_count: 0,
        parse_failures: 0,
        target_blocks: 0,
        empty_attacks: 0,
        max_targets: 0,
    }
}

fn unavailable_metadata() -> CapinfosMetadata {
    CapinfosMetadata {
        source: "unavailable".to_string(),
        packet_count: None,
        duration_seconds: None,
        earliest: None,
        latest: None,
        stderr: None,
    }
}

#[test]
fn greeting_and_stream_rows_use_observed_client_port() {
    let greeting_row = row(
        1,
        4,
        9000,
        60000,
        1,
        greeting_payload(0x11223344, 0x55667788),
    );
    let rows = vec![
        greeting_row.clone(),
        row(2, 4, 60000, 9000, 1, vec![0xFF, 0xFF, 0, 0]),
        row(3, 4, 60001, 9000, 1, vec![0xFF, 0xFF, 0, 0]),
        row(4, 4, 9000, 60001, 1, vec![0xFF, 0xFF, 0, 0]),
        row(5, 5, 9000, 60000, 1, vec![0xFF, 0xFF, 0, 0]),
    ];
    let (found, greeting) = find_greeting(&rows, 4).expect("greeting");
    assert_eq!(found.frame, 1);
    assert!(greeting.channel);

    let (c2s, s2c) = split_stream_rows(&rows, 4, greeting_row.sport);
    assert_eq!(c2s.len(), 2);
    assert_eq!(s2c.len(), 2);
    assert!(c2s.iter().all(|row| row.dport == 9000));
    assert!(c2s.iter().any(|row| row.sport == 60001));
    assert!(s2c.iter().any(|row| row.dport == 60001));
    assert_eq!(channel_stream_ids(&rows, 9000), vec![4, 5]);
}

#[test]
fn artifact_hash_is_stable_and_streamed() {
    let dir = std::env::temp_dir().join(format!("session-report-hash-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create hash dir");
    let path = dir.join("artifact.bin");
    std::fs::write(&path, b"abc").expect("write hash input");
    assert_eq!(
        file_sha256(&path).expect("hash file"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    std::fs::remove_dir_all(&dir).expect("remove hash dir");
}

#[test]
fn zero_packets_withhold_attack_action_claims() {
    let greeting_payload = greeting_payload(0x11223344, 0x55667788);
    let greeting_row = row(1, 4, 9000, 60000, 1, greeting_payload.clone());
    let greeting = parse_greeting(&greeting_payload).expect("greeting parse");
    let mob = zero_mob();
    let attack = AttackStats {
        attack_count: 1,
        ..zero_attack()
    };
    let metadata = unavailable_metadata();
    let inputs = ReportInputs {
        payloads: Path::new("payloads.tsv"),
        pcap: Path::new("capture.pcap"),
        tsv_sha256: None,
        pcap_sha256: None,
        stream: 4,
        channel_stream_ids: &[4],
        greeting_row: &greeting_row,
        greeting: &greeting,
        c2s_rows: &[],
        s2c_rows: &[],
        c2s_bytes: 0,
        s2c_bytes: 0,
        c2s_gap_count: 0,
        c2s_gap_bytes: 0,
        c2s_gap_ranges: &[],
        s2c_gap_count: 0,
        s2c_gap_bytes: 0,
        s2c_gap_ranges: &[],
        c2s_packets: &[],
        s2c_packets: &[],
        c2s_remainder: 0,
        s2c_remainder: 0,
        mob: &mob,
        attack: &attack,
        on_alive_req_count: 0,
        metadata: &metadata,
        relay: "not running (no Classic relay process detected)",
    };
    let report = build_report(inputs);
    assert!(report.contains("INSUFFICIENT DATA"));
    assert!(report.contains("no client->server application packets"));
    assert!(!report.contains("Attacking"));
    assert!(report.contains("TODO — Client -> server IV chain consumed every byte"));
}

#[test]
fn missing_greeting_is_explicit_error() {
    let rows = vec![row(1, 7, 60000, 9000, 1, vec![0xFF, 0xFF, 0, 0])];
    let error = find_greeting(&rows, 7).expect_err("missing greeting");
    assert!(error.contains("no server->client greeting"));
}

#[test]
fn reassembly_reports_sequence_gaps() {
    let rows = vec![
        row(1, 4, 60000, 9000, 100, b"abcd".to_vec()),
        row(2, 4, 60000, 9000, 104, b"ef".to_vec()),
        row(3, 4, 60000, 9000, 108, b"ghi".to_vec()),
    ];
    let reassembly = reassemble_with_gaps(&rows, None);
    assert_eq!(reassembly.bytes, b"abcdefghi".to_vec());
    assert_eq!(reassembly.gap_count, 1);
    assert_eq!(reassembly.gap_bytes, 2);
    assert_eq!(reassembly.gap_ranges, vec![(106, 108)]);
    assert_eq!(reassembly.skipped_frames, 0);
}

#[test]
fn reassembly_skips_greeting_without_counting_a_gap() {
    let rows = vec![
        row(1, 4, 9000, 60000, 1, b"GRTS".to_vec()),
        row(2, 4, 9000, 60000, 5, b"abc".to_vec()),
    ];
    let reassembly = reassemble_with_gaps(&rows, Some(1));
    assert_eq!(reassembly.bytes, b"abc".to_vec());
    assert_eq!(reassembly.gap_count, 0);
    assert_eq!(reassembly.gap_bytes, 0);
    assert_eq!(reassembly.skipped_frames, 1);
    let (bytes, skipped) = reassemble(&rows, Some(1));
    assert_eq!(bytes, reassembly.bytes);
    assert_eq!(skipped, reassembly.skipped_frames);
}

#[test]
fn greeting_only_report_is_insufficient() {
    let greeting_payload = greeting_payload(0x11223344, 0x55667788);
    let greeting_row = row(1, 4, 9000, 60000, 1, greeting_payload.clone());
    let greeting = parse_greeting(&greeting_payload).expect("greeting parse");
    let mob = zero_mob();
    let attack = zero_attack();
    let metadata = unavailable_metadata();
    let inputs = ReportInputs {
        payloads: Path::new("payloads.tsv"),
        pcap: Path::new("capture.pcap"),
        tsv_sha256: None,
        pcap_sha256: None,
        stream: 4,
        channel_stream_ids: &[4],
        greeting_row: &greeting_row,
        greeting: &greeting,
        c2s_rows: &[],
        s2c_rows: &[],
        c2s_bytes: 0,
        s2c_bytes: 0,
        c2s_gap_count: 0,
        c2s_gap_bytes: 0,
        c2s_gap_ranges: &[],
        s2c_gap_count: 0,
        s2c_gap_bytes: 0,
        s2c_gap_ranges: &[],
        c2s_packets: &[],
        s2c_packets: &[],
        c2s_remainder: 0,
        s2c_remainder: 0,
        mob: &mob,
        attack: &attack,
        on_alive_req_count: 0,
        metadata: &metadata,
        relay: "not running (no Classic relay process detected)",
    };
    let report = build_report(inputs);
    assert!(report.contains("INSUFFICIENT DATA"));
    assert!(report.contains("no client->server application packets"));
    assert!(report.contains("no server->client application packets"));
    assert!(report.contains("no attack packets"));
    assert!(report.contains("no OnAliveReq packets"));
    assert!(!report.contains("with attacks and OnAliveReq packets present"));
    assert!(report.contains("TODO — Attack bodies parsed (attacks observed)"));
    assert!(report.contains("prefix-scoped"));
    assert!(!report.contains("decrypted end-to-end"));
    assert!(!report.contains("Walking"));
    assert!(!report.contains("Questing"));
    assert!(!report.contains("Looting"));
}

#[test]
fn observed_attack_report_is_sufficient_and_action_backed() {
    let greeting_payload = greeting_payload(0x11223344, 0x55667788);
    let greeting_row = row(1, 4, 9000, 60000, 1, greeting_payload.clone());
    let greeting = parse_greeting(&greeting_payload).expect("greeting parse");
    let c2s_packets = vec![
        packet(Direction::ClientToServer, 0x5942, vec![0u8; 12]),
        packet(Direction::ClientToServer, 0x009C, vec![0u8; 8]),
    ];
    let s2c_packets = vec![packet(Direction::ServerToClient, 0x043C, vec![0u8; 12])];
    let mob = MobStats {
        spawn_events: 1,
        unique_spawn_ids: 1,
        leave_events: 0,
        hp_zero_events: 0,
        player_spawns: 0,
        max_live: 1,
        final_live: 1,
    };
    let attack = AttackStats {
        attack_count: 1,
        parse_failures: 0,
        target_blocks: 0,
        empty_attacks: 0,
        max_targets: 0,
    };
    let metadata = unavailable_metadata();
    let inputs = ReportInputs {
        payloads: Path::new("payloads.tsv"),
        pcap: Path::new("capture.pcap"),
        tsv_sha256: None,
        pcap_sha256: None,
        stream: 4,
        channel_stream_ids: &[4],
        greeting_row: &greeting_row,
        greeting: &greeting,
        c2s_rows: &[],
        s2c_rows: &[],
        c2s_bytes: 1,
        s2c_bytes: 1,
        c2s_gap_count: 0,
        c2s_gap_bytes: 0,
        c2s_gap_ranges: &[],
        s2c_gap_count: 0,
        s2c_gap_bytes: 0,
        s2c_gap_ranges: &[],
        c2s_packets: &c2s_packets,
        s2c_packets: &s2c_packets,
        c2s_remainder: 0,
        s2c_remainder: 0,
        mob: &mob,
        attack: &attack,
        on_alive_req_count: 1,
        metadata: &metadata,
        relay: "running: target/debug/fma-relay",
    };
    let report = build_report(inputs);
    assert!(report.contains("SUFFICIENT DATA"));
    assert!(report.contains("Attacking (1 attack packets observed)"));
    assert!(report.contains("PASS — Attack bodies parsed (attacks observed)"));
    assert!(report.contains("prefix-scoped claim over TSV frames"));
    assert!(report.contains("TSV sha256 `unavailable`"));
    assert!(report.contains("pcap sha256 `unavailable`"));
    assert!(!report.contains("decrypted end-to-end"));
    assert!(!report.contains("Walking"));
    assert!(!report.contains("Questing"));
    assert!(!report.contains("Looting"));
}

#[test]
fn relay_process_filter_excludes_wrappers_and_redacts_home_paths() {
    let text = concat!(
        "  PID   ARGS\n",
        "54504 /Users/bob/.local/bin/omp __omp_worker_shell_process --source /Users/bob/.omp/run/daemon/services/x/shell.sh -- sudo -n target/debug/fma-relay --listen-port 8611 --control-file /Users/bob/Git/maplestory/tools/vac_control --dump-all > /tmp/log 2>&1\n",
        "54506 sudo -n target/debug/fma-relay --listen-port 8611 --control-file /Users/bob/Git/maplestory/tools/vac_control --dump-all\n",
        "54507 sudo -n tar -czf /Users/bob/archive.tar .\n",
        "54508 grep fma-relay /tmp/log\n",
        "54509 /Users/bob/Git/maplestory/target/debug/mscw-control\n",
    );
    let hits = filter_relay_processes(text);
    assert_eq!(hits.len(), 1);
    assert!(hits[0].contains("fma-relay"));
    assert!(hits[0].contains("--listen-port 8611"));
    assert!(!hits[0].contains("/Users/"));
    assert!(!hits[0].contains("archive.tar"));
    assert!(!hits[0].contains("__omp_worker_shell_process"));
    assert!(!hits.iter().any(|hit| hit.contains("mscw-control")));
}
