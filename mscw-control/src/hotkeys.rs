/// Selectable global hotkey, matched from macOS virtual key codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HotKeyChoice {
    Ctrl,
    Shift,
    Alt,
    Cmd,
    F1,
    F2,
    F3,
    F4,
    F5,
    F6,
    F7,
    F8,
    F9,
    F10,
    F11,
    F12,
    Space,
    Tab,
}

impl HotKeyChoice {
    pub const ALL: &'static [Self] = &[
        Self::Ctrl,
        Self::Shift,
        Self::Alt,
        Self::Cmd,
        Self::F1,
        Self::F2,
        Self::F3,
        Self::F4,
        Self::F5,
        Self::F6,
        Self::F7,
        Self::F8,
        Self::F9,
        Self::F10,
        Self::F11,
        Self::F12,
        Self::Space,
        Self::Tab,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Ctrl => "Ctrl",
            Self::Shift => "Shift",
            Self::Alt => "Alt",
            Self::Cmd => "Cmd",
            Self::F1 => "F1",
            Self::F2 => "F2",
            Self::F3 => "F3",
            Self::F4 => "F4",
            Self::F5 => "F5",
            Self::F6 => "F6",
            Self::F7 => "F7",
            Self::F8 => "F8",
            Self::F9 => "F9",
            Self::F10 => "F10",
            Self::F11 => "F11",
            Self::F12 => "F12",
            Self::Space => "Space",
            Self::Tab => "Tab",
        }
    }

    pub fn parse(value: &str) -> Self {
        let value = value.trim();
        for choice in Self::ALL {
            if choice.label().eq_ignore_ascii_case(value) {
                return *choice;
            }
        }
        Self::Ctrl
    }

    /// Map a macOS virtual key code to a selectable hotkey. Right-side
    /// modifiers map to the same choice so both sides work.
    #[cfg(target_os = "macos")]
    pub fn from_keycode(keycode: u16) -> Option<Self> {
        match keycode {
            0x3B | 0x3E => Some(Self::Ctrl),
            0x38 | 0x3C => Some(Self::Shift),
            0x3A | 0x3D => Some(Self::Alt),
            0x37 | 0x36 => Some(Self::Cmd),
            0x7A => Some(Self::F1),
            0x78 => Some(Self::F2),
            0x63 => Some(Self::F3),
            0x76 => Some(Self::F4),
            0x60 => Some(Self::F5),
            0x61 => Some(Self::F6),
            0x62 => Some(Self::F7),
            0x64 => Some(Self::F8),
            0x65 => Some(Self::F9),
            0x6D => Some(Self::F10),
            0x67 => Some(Self::F11),
            0x6F => Some(Self::F12),
            0x31 => Some(Self::Space),
            0x30 => Some(Self::Tab),
            _ => None,
        }
    }
}

/// How a hotkey press drives the enabled flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HotkeyMode {
    Hold,
    Timed,
    Toggle,
}

impl HotkeyMode {
    pub const ALL: &'static [Self] = &[Self::Hold, Self::Timed, Self::Toggle];

    pub fn label(self) -> &'static str {
        match self {
            Self::Hold => "Hold",
            Self::Timed => "Timed",
            Self::Toggle => "Toggle",
        }
    }

    pub fn parse(value: &str) -> Self {
        let value = value.trim();
        for mode in Self::ALL {
            if mode.label().eq_ignore_ascii_case(value) {
                return *mode;
            }
        }
        Self::Hold
    }
}
