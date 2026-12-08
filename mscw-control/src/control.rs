use std::io;
use std::path::{Path, PathBuf};

/// Live MSCW control values, matching the relay's `tools/vac_control` contract.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ControlState {
    pub enabled: bool,
    pub limit: u64,
    pub speed: f64,
    pub hold_y: bool,
    pub sync_foothold: bool,
    pub same_foothold: bool,
    pub attack_positions: bool,
    pub hp_to_max: bool,
    pub clone: bool,
    pub closest_only: bool,
    pub godmode: bool,
    pub godmode_hp: bool,
    /// Comments and unknown keys preserved from the file.
    pub extras: Vec<String>,
}

impl Default for ControlState {
    fn default() -> Self {
        Self {
            enabled: false,
            limit: 0,
            speed: 120.0,
            hold_y: true,
            sync_foothold: true,
            same_foothold: false,
            attack_positions: false,
            hp_to_max: false,
            clone: false,
            closest_only: false,
            godmode: false,
            godmode_hp: false,
            extras: Vec::new(),
        }
    }
}

impl ControlState {
    pub fn parse(text: &str) -> Self {
        let mut state = Self::default();
        let mut extras = Vec::new();
        for raw in text.lines() {
            let line = raw.trim();
            let Some((key, value)) = line.split_once('=') else {
                if !line.is_empty() {
                    extras.push(raw.to_string());
                }
                continue;
            };
            let key = key.trim();
            let value = value.trim();
            match key {
                "enabled" => state.enabled = parse_bool(value).unwrap_or(state.enabled),
                "limit" => state.limit = value.parse::<u64>().unwrap_or(state.limit),
                "speed" => {
                    if let Ok(speed) = value.parse::<f64>() {
                        state.speed = speed;
                    }
                }
                "y" | "hold_y" => state.hold_y = parse_bool(value).unwrap_or(state.hold_y),
                "fh" | "sync_foothold" => {
                    state.sync_foothold = parse_bool(value).unwrap_or(state.sync_foothold)
                }
                "same" | "same_foothold" => {
                    state.same_foothold = parse_bool(value).unwrap_or(state.same_foothold)
                }
                "attack" | "attack_positions" => {
                    state.attack_positions = parse_bool(value).unwrap_or(state.attack_positions)
                }
                "hp_to_max" => state.hp_to_max = parse_bool(value).unwrap_or(state.hp_to_max),
                "clone" | "clone_skill" => state.clone = parse_bool(value).unwrap_or(state.clone),
                "closest_only" => {
                    state.closest_only = parse_bool(value).unwrap_or(state.closest_only)
                }
                "godmode" => state.godmode = parse_bool(value).unwrap_or(state.godmode),
                "godmode_hp" => state.godmode_hp = parse_bool(value).unwrap_or(state.godmode_hp),
                _ => extras.push(raw.to_string()),
            }
        }
        state.extras = extras;
        state
    }

    pub fn render(&self) -> String {
        let mut out = format!(
            "enabled={}\nlimit={}\nspeed={}\ny={}\nfh={}\nsame_foothold={}\nattack_positions={}\nhp_to_max={}\nclone={}\nclosest_only={}\ngodmode={}\ngodmode_hp={}\n",
            bool_num(self.enabled),
            self.limit,
            self.speed,
            bool_num(self.hold_y),
            bool_num(self.sync_foothold),
            bool_num(self.same_foothold),
            bool_num(self.attack_positions),
            bool_num(self.hp_to_max),
            bool_num(self.clone),
            bool_num(self.closest_only),
            bool_num(self.godmode),
            bool_num(self.godmode_hp),
        );
        for extra in &self.extras {
            out.push_str(extra);
            out.push('\n');
        }
        out
    }

    pub fn load(path: &Path) -> io::Result<Self> {
        let text = std::fs::read_to_string(path)?;
        Ok(Self::parse(&text))
    }

    pub fn load_or_default(path: &Path) -> Self {
        Self::load(path).unwrap_or_default()
    }

    pub fn write_atomic(&self, path: &Path) -> io::Result<()> {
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

fn bool_num(value: bool) -> u8 {
    u8::from(value)
}

/// Write a text file through a sibling temp file then rename, so readers never
/// observe a partially written control/config file.
pub(crate) fn atomic_write(path: &Path, text: &str) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = temp_path(path);
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn temp_path(path: &Path) -> PathBuf {
    match path.file_name() {
        Some(name) => path.with_file_name(format!("{}.tmp", name.to_string_lossy())),
        None => PathBuf::from(format!("{}.tmp", path.display())),
    }
}
