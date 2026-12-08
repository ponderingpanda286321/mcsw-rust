use std::io;
use std::path::{Path, PathBuf};

use crate::control::atomic_write;

/// Repository-root relative paths used by the GUI defaults.
pub(crate) const DEFAULT_CONTROL_FILE: &str = "tools/vac_control";
pub(crate) const DEFAULT_LOG_FILE: &str = "/tmp/rust_fma_broadcast_v3.log";
pub(crate) const DEFAULT_GUI_CONFIG: &str = "tools/mscw_gui_config";

/// Repository root inferred at build time from this crate's manifest directory,
/// falling back to the launch directory only if that parent chain is unavailable.
pub(crate) fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .skip(1)
        .find(|dir| dir.join("tools").join("vac.sh").exists())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
}

/// Absolute path for a repository-root relative path.
pub(crate) fn repo_path(relative: &str) -> String {
    repo_root().join(relative).to_string_lossy().into_owned()
}

/// Resolve a stored path against the repository root unless it is already absolute.
pub(crate) fn resolve_path(value: &str) -> String {
    if Path::new(value).is_absolute() {
        value.to_string()
    } else {
        repo_path(value)
    }
}

/// Canonical control-file path shared with `tools/vac.sh`: `VAC_CONTROL` when
/// set (relative values resolve against the repository root), otherwise the
/// repository-root `tools/vac_control`.
pub(crate) fn default_control_file() -> String {
    match std::env::var_os("VAC_CONTROL") {
        Some(value) => resolve_path(&value.to_string_lossy()),
        None => repo_path(DEFAULT_CONTROL_FILE),
    }
}

/// Plain-text GUI settings persisted in `tools/mscw_gui_config`.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct GuiConfig {
    pub armed: bool,
    pub hotkey: String,
    pub mode: String,
    pub burst_seconds: f64,
    pub control_file: String,
    pub log_file: String,
}

impl Default for GuiConfig {
    fn default() -> Self {
        Self {
            armed: false,
            hotkey: "Ctrl".to_string(),
            mode: "Hold".to_string(),
            burst_seconds: 1.0,
            control_file: default_control_file(),
            log_file: DEFAULT_LOG_FILE.to_string(),
        }
    }
}

impl GuiConfig {
    pub fn load(path: &Path) -> Self {
        let Ok(text) = std::fs::read_to_string(path) else {
            return Self::default();
        };
        let mut config = Self::default();
        for raw in text.lines() {
            let line = raw.trim();
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim();
            match key.trim() {
                "armed" => config.armed = parse_bool(value).unwrap_or(config.armed),
                "hotkey" if !value.is_empty() => config.hotkey = value.to_string(),
                "mode" if !value.is_empty() => config.mode = value.to_string(),
                "burst_seconds" => {
                    if let Ok(seconds) = value.parse::<f64>() {
                        config.burst_seconds = seconds;
                    }
                }
                "control_file" if !value.is_empty() => config.control_file = value.to_string(),
                "log_file" if !value.is_empty() => config.log_file = value.to_string(),
                _ => {}
            }
        }
        config
    }

    pub fn render(&self) -> String {
        format!(
            "armed={}\nhotkey={}\nmode={}\nburst_seconds={}\ncontrol_file={}\nlog_file={}\n",
            u8::from(self.armed),
            self.hotkey,
            self.mode,
            self.burst_seconds,
            self.control_file,
            self.log_file,
        )
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        atomic_write(path, &self.render())
    }
}

fn parse_bool(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" => Some(true),
        "0" | "false" | "off" | "no" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_resolve_from_repository_root() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let root = manifest
            .parent()
            .expect("crate directory has a parent")
            .parent()
            .expect("repository root above the crates directory");
        assert_eq!(repo_root(), root);
        assert_eq!(
            repo_path(DEFAULT_CONTROL_FILE),
            root.join("tools/vac_control").to_string_lossy()
        );
        assert_eq!(
            repo_path(DEFAULT_GUI_CONFIG),
            root.join("tools/mscw_gui_config").to_string_lossy()
        );
        let config = GuiConfig::default();
        assert_eq!(config.control_file, default_control_file());
        assert!(Path::new(&config.control_file).is_absolute());
    }

    #[test]
    fn default_control_file_is_repo_root_relative_without_env() {
        let expected = repo_path(DEFAULT_CONTROL_FILE);
        assert_eq!(default_control_file(), expected);
        assert_eq!(
            resolve_path(DEFAULT_CONTROL_FILE),
            expected,
            "relative VAC_CONTROL/default paths must resolve from the repository root"
        );
    }

    #[test]
    fn relative_stored_paths_resolve_from_repository_root() {
        assert_eq!(
            resolve_path(DEFAULT_CONTROL_FILE),
            repo_path(DEFAULT_CONTROL_FILE)
        );
        assert_eq!(resolve_path(DEFAULT_LOG_FILE), DEFAULT_LOG_FILE);
    }
}
