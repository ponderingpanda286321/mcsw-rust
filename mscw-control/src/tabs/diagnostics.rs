use eframe::egui::{self, Color32};

use crate::App;
use crate::tabs::layout;

const CHECKS: [&str; 6] = [
    "Server DC-3",
    "GM / screenshot",
    "External-process scan",
    "Code integrity",
    "Hardware DR",
    "Dropping OnAliveReq",
];

const CHECK_DETAILS: [&str; 6] = [
    "Server-side gameplay-plausibility score; relay writes are server-visible.",
    "Visible GM spawn 0x0229 pauses edits; hidden GM spawn unmapped; screenshots may capture the terminal.",
    "grap-core can enumerate native relay/GUI processes; exact target scope unknown.",
    "Relay stays outside the game process; no .text, module, or DR writes.",
    "No debugger, ptrace, or hardware breakpoints.",
    "Forward 0x009C byte-exact; dropping it resets sessions.",
];

pub(crate) fn checklist(app: &mut App, ui: &mut egui::Ui) {
    layout::section(ui, "Pre-flight detection checklist", |ui| {
        layout::caption(
            ui,
            "Manual review acknowledgements, not live telemetry; tick each residual risk before enabling writes.",
        );
        for (index, label) in CHECKS.iter().enumerate() {
            ui.checkbox(&mut app.checks[index], *label)
                .on_hover_text(CHECK_DETAILS[index]);
        }
        let reviewed = app.checks.iter().filter(|checked| **checked).count();
        layout::value_row(ui, "Reviewed", format!("{reviewed}/6"));
        layout::value_row(
            ui,
            "Relay processes seen",
            format!("{}", app.relay_status.matches),
        );
    });
}

pub(crate) fn log(app: &mut App, ui: &mut egui::Ui) {
    layout::section(ui, "Log tail", |ui| {
        layout::value_row(ui, "Log file", &app.log_file);
        egui::ScrollArea::vertical()
            .max_height(220.0)
            .id_salt("mscw_log_tail")
            .show(ui, |ui| {
                if app.log_tail.is_empty() {
                    ui.label("(no log lines available)");
                } else {
                    for line in &app.log_tail {
                        ui.monospace(line.as_str());
                    }
                }
            });
    });
}

pub(crate) fn raw_control(app: &mut App, ui: &mut egui::Ui) {
    layout::section(ui, "Raw control file", |ui| {
        layout::value_row(ui, "Control file", &app.control_file);
        egui::ScrollArea::vertical()
            .max_height(220.0)
            .id_salt("mscw_raw_control")
            .show(ui, |ui| {
                if app.last_control_text.is_empty() {
                    ui.label("(control file not loaded)");
                } else {
                    for line in app.last_control_text.lines() {
                        ui.monospace(line);
                    }
                }
            });
    });

    if let Some(error) = &app.write_error {
        ui.colored_label(Color32::from_rgb(180, 60, 60), error);
    }
}
