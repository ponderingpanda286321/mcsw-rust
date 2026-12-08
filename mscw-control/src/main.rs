mod config;
mod control;
mod hotkey_listener;
mod hotkeys;
mod procscan;
mod tabs;

use std::path::Path;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use eframe::egui;

use config::{
    DEFAULT_GUI_CONFIG, DEFAULT_LOG_FILE, GuiConfig, default_control_file, repo_path, resolve_path,
};
use control::ControlState;
use hotkeys::{HotKeyChoice, HotkeyMode};

pub(crate) struct App {
    pub(crate) tab: tabs::Tab,
    pub(crate) control: ControlState,
    pub(crate) armed: bool,
    pub(crate) hotkey: HotKeyChoice,
    pub(crate) mode: HotkeyMode,
    pub(crate) burst_seconds: f64,
    pub(crate) control_file: String,
    pub(crate) log_file: String,
    pub(crate) gui_config_file: String,
    pub(crate) last_control_text: String,
    pub(crate) write_error: Option<String>,
    pub(crate) config_error: Option<String>,
    pub(crate) relay_status: procscan::RelayStatus,
    pub(crate) log_tail: Vec<String>,
    pub(crate) checks: [bool; 6],
    hotkey_events: Receiver<(HotKeyChoice, bool)>,
    hotkey_error_rx: Receiver<String>,
    hotkey_error: Option<String>,
    configured_hotkey: Option<HotKeyChoice>,
    selected_down: bool,
    /// True while a Hold/Timed press actually enabled control, so a release
    /// still writes Off even if Armed was unchecked or the mode changed.
    burst_active: bool,
    timed_off_at: Option<Instant>,
    last_poll: Option<Instant>,
    last_scan: Option<Instant>,
    last_log_read: Option<Instant>,
}

impl App {
    fn new() -> Self {
        let gui_config_file = repo_path(DEFAULT_GUI_CONFIG);
        let gui_config = GuiConfig::load(Path::new(&gui_config_file));
        let hotkey = HotKeyChoice::parse(&gui_config.hotkey);
        let listener = hotkey_listener::start();
        let mut app = Self {
            tab: tabs::Tab::Control,
            control: ControlState::default(),
            armed: gui_config.armed,
            hotkey,
            mode: HotkeyMode::parse(&gui_config.mode),
            burst_seconds: gui_config.burst_seconds.max(0.1),
            control_file: resolve_path(&gui_config.control_file),
            log_file: resolve_path(&gui_config.log_file),
            gui_config_file,
            last_control_text: String::new(),
            write_error: None,
            config_error: None,
            relay_status: procscan::RelayStatus::default(),
            log_tail: Vec::new(),
            checks: [false; 6],
            hotkey_events: listener.events,
            hotkey_error_rx: listener.errors,
            hotkey_error: None,
            configured_hotkey: Some(hotkey),
            selected_down: false,
            burst_active: false,
            timed_off_at: None,
            last_poll: None,
            last_scan: None,
            last_log_read: None,
        };

        app.control = ControlState::load_or_default(Path::new(&app.control_file));
        app.set_enabled(false);

        app.save_config();
        app
    }

    pub(crate) fn hotkey_status(&self) -> String {
        if let Some(error) = &self.hotkey_error {
            format!("Error: {error}")
        } else {
            "Listening".to_string()
        }
    }

    /// Resolve the configured control path against the repository root, matching
    /// `tools/vac.sh` semantics for relative custom paths.
    fn control_path(&self) -> String {
        resolve_path(&self.control_file)
    }

    pub(crate) fn write_control(&mut self) {
        let path = self.control_path();
        match self.control.write_atomic(Path::new(&path)) {
            Ok(()) => {
                self.last_control_text = self.control.render();
                self.write_error = None;
            }
            Err(error) => {
                self.write_error = Some(format!("write {path} failed: {error}"));
            }
        }
    }

    /// Write first, then update the displayed state and last successful write.
    /// Returns `true` only when the file was written.
    pub(crate) fn set_enabled(&mut self, enabled: bool) -> bool {
        let mut desired = self.control.clone();
        desired.enabled = enabled;
        let path = self.control_path();
        match desired.write_atomic(Path::new(&path)) {
            Ok(()) => {
                self.control = desired;
                self.last_control_text = self.control.render();
                self.write_error = None;
                true
            }
            Err(error) => {
                self.write_error = Some(format!("write {path} failed: {error}"));
                false
            }
        }
    }

    fn snapshot(&self) -> GuiConfig {
        GuiConfig {
            armed: self.armed,
            hotkey: self.hotkey.label().to_string(),
            mode: self.mode.label().to_string(),
            burst_seconds: self.burst_seconds,
            control_file: self.control_file.clone(),
            log_file: self.log_file.clone(),
        }
    }

    pub(crate) fn save_config(&mut self) {
        let config = self.snapshot();
        match config.save(Path::new(&self.gui_config_file)) {
            Ok(()) => self.config_error = None,
            Err(error) => {
                self.config_error = Some(format!("save {} failed: {error}", self.gui_config_file))
            }
        }
    }

    pub(crate) fn reset_defaults(&mut self) {
        self.reset_defaults_at(default_control_file(), repo_path(DEFAULT_GUI_CONFIG));
    }

    fn reset_defaults_at(&mut self, control_file: String, gui_config_file: String) {
        // Disable the currently active file (including a custom path) before
        // switching to the canonical default, so no custom enabled file survives.
        self.set_enabled(false);
        self.control = ControlState::default();
        self.armed = false;
        self.hotkey = HotKeyChoice::Ctrl;
        self.mode = HotkeyMode::Hold;
        self.burst_seconds = 1.0;
        self.selected_down = false;
        self.burst_active = false;
        self.timed_off_at = None;
        self.control_file = control_file;
        self.log_file = DEFAULT_LOG_FILE.to_string();
        self.gui_config_file = gui_config_file;
        self.write_control();
        self.save_config();
        self.last_poll = None;
        self.last_log_read = None;
        self.last_scan = None;
    }

    fn poll_control(&mut self) {
        self.last_poll = Some(Instant::now());
        let Ok(text) = std::fs::read_to_string(self.control_path()) else {
            return;
        };
        // Compare against the last successful write. A failed write keeps the
        // displayed On state and its error; a later external change reconciles.
        if text != self.last_control_text {
            self.control = ControlState::parse(&text);
            self.last_control_text = text;
        }
    }

    fn refresh_relay(&mut self) {
        self.last_scan = Some(Instant::now());
        self.relay_status = procscan::scan();
    }

    fn refresh_log(&mut self) {
        self.last_log_read = Some(Instant::now());
        let Ok(text) = std::fs::read_to_string(&self.log_file) else {
            self.log_tail.clear();
            return;
        };
        let mut lines: Vec<String> = text.lines().rev().take(30).map(str::to_string).collect();
        lines.reverse();
        self.log_tail = lines;
    }

    fn handle_hotkeys(&mut self) {
        while let Ok(error) = self.hotkey_error_rx.try_recv() {
            self.hotkey_error = Some(error);
        }
        while let Ok((choice, pressed)) = self.hotkey_events.try_recv() {
            if choice != self.hotkey {
                continue;
            }
            if pressed {
                if self.selected_down {
                    continue;
                }
                self.selected_down = true;
                if !self.armed {
                    continue;
                }
                match self.mode {
                    HotkeyMode::Hold => {
                        self.burst_active = true;
                        self.set_enabled(true);
                    }
                    HotkeyMode::Timed => {
                        self.burst_active = true;
                        self.set_enabled(true);
                        self.timed_off_at = Some(
                            Instant::now() + Duration::from_secs_f64(self.burst_seconds.max(0.1)),
                        );
                    }
                    HotkeyMode::Toggle => {
                        self.set_enabled(!self.control.enabled);
                    }
                }
            } else {
                self.selected_down = false;
                // Release must write Off whenever the press actually activated
                // a Hold/Timed burst, even if Armed was unchecked afterwards.
                let was_active = self.burst_active;
                self.burst_active = false;
                if was_active {
                    self.set_enabled(false);
                    self.timed_off_at = None;
                }
            }
        }
        if let Some(deadline) = self.timed_off_at
            && Instant::now() >= deadline
        {
            self.set_enabled(false);
            self.burst_active = false;
            self.timed_off_at = None;
        }
    }

    fn disarm_timed(&mut self) {
        if self.mode != HotkeyMode::Timed && self.timed_off_at.is_some() {
            // Disable immediately; only clear the pending deadline once the Off
            // write succeeded, so a failed write does not silently drop it.
            if self.set_enabled(false) {
                self.burst_active = false;
                self.timed_off_at = None;
            }
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let before = self.snapshot();
        let previous_tab = self.tab;

        self.handle_hotkeys();
        if self
            .last_poll
            .is_none_or(|last| last.elapsed() >= Duration::from_millis(250))
        {
            self.poll_control();
        }
        if self
            .last_scan
            .is_none_or(|last| last.elapsed() >= Duration::from_secs(2))
        {
            self.refresh_relay();
        }
        if self
            .last_log_read
            .is_none_or(|last| last.elapsed() >= Duration::from_secs(1))
        {
            self.refresh_log();
        }

        egui::TopBottomPanel::top("mscw_tabs").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.add_space(((ui.available_width() - 260.0) / 2.0).max(0.0));
                ui.spacing_mut().item_spacing.x = 12.0;
                for tab in tabs::Tab::ALL {
                    ui.selectable_value(&mut self.tab, *tab, tab.label());
                }
            });
            ui.add_space(4.0);
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            tabs::show(self, ui);
        });

        let after = self.snapshot();
        if before != after {
            self.save_config();
        }
        if self.configured_hotkey != Some(self.hotkey) {
            self.configured_hotkey = Some(self.hotkey);
            self.selected_down = false;
        }
        self.disarm_timed();
        if self.tab != previous_tab {
            let width = ctx.input(|i| i.viewport().inner_rect.map_or(880.0, |rect| rect.width()));
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::Vec2::new(
                width,
                tabs::pane_height(self.tab),
            )));
        }

        ctx.request_repaint_after(Duration::from_millis(250));
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.set_enabled(false);
    }
}

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([880.0, 460.0])
            .with_min_inner_size([760.0, 240.0]),
        ..Default::default()
    };
    eframe::run_native(
        "MSCW Control",
        options,
        Box::new(|_cc| Ok(Box::new(App::new()))),
    )
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc::{Sender, channel};

    use crate::config::repo_root;

    use super::*;

    static TEST_DIR_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn test_dir(name: &str) -> PathBuf {
        let id = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mscw-control-{}-{}-{}",
            std::process::id(),
            name,
            id
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create test directory");
        dir
    }

    fn test_app(control_file: String) -> (App, Sender<(HotKeyChoice, bool)>) {
        let (event_tx, event_rx) = channel();
        let (_error_tx, error_rx) = channel();
        let app = App {
            tab: tabs::Tab::Control,
            control: ControlState::default(),
            armed: false,
            hotkey: HotKeyChoice::Ctrl,
            mode: HotkeyMode::Hold,
            burst_seconds: 1.0,
            control_file,
            log_file: DEFAULT_LOG_FILE.to_string(),
            gui_config_file: repo_path(DEFAULT_GUI_CONFIG),
            last_control_text: String::new(),
            write_error: None,
            config_error: None,
            relay_status: procscan::RelayStatus::default(),
            log_tail: Vec::new(),
            checks: [false; 6],
            hotkey_events: event_rx,
            hotkey_error_rx: error_rx,
            hotkey_error: None,
            configured_hotkey: Some(HotKeyChoice::Ctrl),
            selected_down: false,
            burst_active: false,
            timed_off_at: None,
            last_poll: None,
            last_scan: None,
            last_log_read: None,
        };
        (app, event_tx)
    }

    fn seed_enabled(path: &Path) -> ControlState {
        let state = ControlState {
            enabled: true,
            ..ControlState::default()
        };
        std::fs::write(path, state.render()).expect("seed enabled control file");
        state
    }

    #[test]
    fn hold_release_disarms_with_armed_unchecked() {
        let dir = test_dir("hold-release");
        let file = dir.join("vac_control");
        let state = seed_enabled(&file);
        let (mut app, events) = test_app(file.to_string_lossy().into_owned());
        app.control = state.clone();
        app.last_control_text = state.render();
        app.mode = HotkeyMode::Hold;
        app.armed = false;
        app.selected_down = true;
        app.burst_active = true;
        events
            .send((HotKeyChoice::Ctrl, false))
            .expect("send release event");
        app.handle_hotkeys();
        assert!(!app.control.enabled);
        assert_eq!(app.last_control_text, app.control.render());
        assert_eq!(app.write_error, None);
        assert!(!ControlState::load(&file).expect("read control").enabled);
    }

    #[test]
    fn timed_release_disarms_even_when_armed_unchecked() {
        let dir = test_dir("timed-release");
        let file = dir.join("vac_control");
        let (mut app, events) = test_app(file.to_string_lossy().into_owned());
        app.armed = true;
        app.mode = HotkeyMode::Timed;
        app.burst_seconds = 5.0;
        events
            .send((HotKeyChoice::Ctrl, true))
            .expect("send press event");
        app.handle_hotkeys();
        assert!(app.control.enabled);
        assert!(app.burst_active);
        assert!(app.timed_off_at.is_some());

        app.armed = false;
        events
            .send((HotKeyChoice::Ctrl, false))
            .expect("send release event");
        app.handle_hotkeys();
        assert!(!app.control.enabled);
        assert!(!app.burst_active);
        assert_eq!(app.timed_off_at, None);
        assert!(!ControlState::load(&file).expect("read control").enabled);
    }

    #[test]
    fn reset_disables_custom_file_before_switching_paths() {
        let dir = test_dir("reset-paths");
        let custom = dir.join("custom/vac_control");
        let default = dir.join("default/vac_control");
        let config = dir.join("gui_config");
        std::fs::create_dir_all(custom.parent().expect("custom parent"))
            .expect("create custom dir");
        std::fs::create_dir_all(default.parent().expect("default parent"))
            .expect("create default dir");
        let state = seed_enabled(&custom);
        let (mut app, _events) = test_app(custom.to_string_lossy().into_owned());
        app.control = state.clone();
        app.last_control_text = state.render();
        app.reset_defaults_at(
            default.to_string_lossy().into_owned(),
            config.to_string_lossy().into_owned(),
        );
        assert!(
            !ControlState::load(&custom).expect("custom control").enabled,
            "custom file must be disabled before switching paths"
        );
        assert_eq!(app.control_file, default.to_string_lossy());
        assert!(
            !ControlState::load(&default)
                .expect("default control")
                .enabled,
            "new default file starts disabled"
        );
        assert!(config.exists());
    }

    #[test]
    fn leaving_timed_mode_disarms_before_clearing_deadline() {
        let dir = test_dir("timed-switch");
        let file = dir.join("vac_control");
        let state = seed_enabled(&file);
        let (mut app, _events) = test_app(file.to_string_lossy().into_owned());
        app.control = state.clone();
        app.last_control_text = state.render();
        app.mode = HotkeyMode::Hold;
        app.timed_off_at = Some(Instant::now() + Duration::from_secs(2));
        app.disarm_timed();
        assert!(!app.control.enabled);
        assert_eq!(app.timed_off_at, None);
        assert_eq!(app.write_error, None);
        assert!(!ControlState::load(&file).expect("read control").enabled);
    }

    #[test]
    fn failed_write_keeps_display_then_poll_reconciles() {
        let dir = test_dir("failed-write");
        let file = dir.join("control_dir");
        std::fs::create_dir_all(&file).expect("create directory at control path");
        let state = ControlState {
            enabled: true,
            ..ControlState::default()
        };
        let (mut app, _events) = test_app(file.to_string_lossy().into_owned());
        app.control = state.clone();
        app.last_control_text = state.render();
        assert!(!app.set_enabled(false), "failed write must report failure");
        assert!(
            app.control.enabled,
            "display must stay On after failed Off write"
        );
        assert_eq!(app.last_control_text, state.render());
        assert!(app.write_error.is_some());

        std::fs::remove_dir(&file).expect("remove directory at control path");
        let mut off = state.clone();
        off.enabled = false;
        std::fs::write(&file, off.render()).expect("write off externally");
        app.poll_control();
        assert!(!app.control.enabled);
        assert_eq!(app.last_control_text, off.render());
    }

    #[test]
    fn status_is_read_only() {
        let dir = test_dir("status");
        let file = dir.join("vac_control");
        let script = repo_root().join("tools/vac.sh");

        let absent = std::process::Command::new("bash")
            .arg(&script)
            .arg("status")
            .env("VAC_CONTROL", &file)
            .output()
            .expect("run vac.sh status");
        assert!(
            absent.status.success(),
            "script={} stderr={}",
            script.display(),
            String::from_utf8_lossy(&absent.stderr)
        );
        assert!(!file.exists(), "status must not create the control file");
        assert!(
            String::from_utf8_lossy(&absent.stdout).contains("enabled=0"),
            "absent status must report the default disabled state"
        );

        let contents = "enabled=1\nlimit=3\n";
        std::fs::write(&file, contents).expect("seed control file");
        let present = std::process::Command::new("bash")
            .arg(&script)
            .arg("status")
            .env("VAC_CONTROL", &file)
            .output()
            .expect("run vac.sh status");
        assert!(present.status.success());
        assert_eq!(String::from_utf8_lossy(&present.stdout), contents);
        assert_eq!(
            std::fs::read_to_string(&file).expect("read control"),
            contents
        );
    }

    #[test]
    fn godmode_keys_round_trip() {
        let state = ControlState::parse("godmode=1\ngodmode_hp=on\n");
        assert!(state.godmode);
        assert!(state.godmode_hp);
        let rendered = state.render();
        assert!(rendered.contains("godmode=1\ngodmode_hp=1\n"));
        let reparsed = ControlState::parse(&rendered);
        assert!(reparsed.godmode);
        assert!(reparsed.godmode_hp);
    }
}
