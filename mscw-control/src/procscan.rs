use std::process::Command;

/// Result of scanning live processes for an MSCW relay.
#[derive(Debug, Clone, Default)]
pub(crate) struct RelayStatus {
    pub running: bool,
    pub pid: Option<u32>,
    pub command: String,
    pub matches: usize,
    pub error: Option<String>,
}

/// Scan `ps` for a `relay` / `fma-relay` executable.
pub(crate) fn scan() -> RelayStatus {
    let output = match Command::new("ps").args(["-axo", "pid=,command="]).output() {
        Ok(output) => output,
        Err(error) => {
            return RelayStatus {
                error: Some(format!("ps scan failed: {error}")),
                ..RelayStatus::default()
            };
        }
    };
    if !output.status.success() {
        return RelayStatus {
            error: Some(format!("ps exited with {}", output.status)),
            ..RelayStatus::default()
        };
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut status = RelayStatus::default();
    for raw in text.lines() {
        let line = raw.trim();
        let Some((pid_text, command)) = line.split_once(' ') else {
            continue;
        };
        let Ok(pid) = pid_text.parse::<u32>() else {
            continue;
        };
        let is_relay = command.split_whitespace().any(|token| {
            let base = token.rsplit('/').next().unwrap_or(token);
            base == "relay" || base == "fma-relay"
        });
        if !is_relay {
            continue;
        }
        status.matches += 1;
        if status.pid.is_none() {
            status.pid = Some(pid);
            status.command = command.to_string();
        }
    }
    status.running = status.matches > 0;
    status
}
