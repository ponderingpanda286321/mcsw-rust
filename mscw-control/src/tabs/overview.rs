use eframe::egui::{self, Color32};

use crate::App;
use crate::tabs::layout;

pub(crate) fn relay(app: &mut App, ui: &mut egui::Ui) {
    layout::section(ui, "Relay", |ui| {
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("Status").strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let processes = format!("{} process(es)", app.relay_status.matches);
                if app.relay_status.running {
                    let pid = app
                        .relay_status
                        .pid
                        .map(|pid| format!("pid {pid}"))
                        .unwrap_or_else(|| "unknown pid".to_string());
                    ui.colored_label(
                        Color32::from_rgb(40, 160, 60),
                        format!("Running · {pid} · {processes}"),
                    );
                } else {
                    ui.colored_label(
                        Color32::from_rgb(180, 60, 60),
                        format!("Not running · {processes}"),
                    );
                }
            });
        });
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("Command").strong());
            ui.add(
                egui::Label::new(
                    egui::RichText::new(&app.relay_status.command)
                        .monospace()
                        .small()
                        .color(ui.visuals().weak_text_color()),
                )
                .truncate()
                .show_tooltip_when_elided(true),
            );
        });
        if let Some(error) = &app.relay_status.error {
            ui.colored_label(Color32::from_rgb(180, 60, 60), error);
        }
    });
}

pub(crate) fn control(app: &mut App, ui: &mut egui::Ui) {
    layout::section(ui, "Control", |ui| {
        layout::value_row(
            ui,
            "Enabled",
            if app.control.enabled { "On" } else { "Off" },
        );
        layout::toggle_row(ui, "Armed", &mut app.armed);
        layout::value_row(ui, "Hotkey listener", app.hotkey_status());
        layout::value_row(ui, "Control file", &app.control_file);
        if let Some(error) = &app.write_error {
            ui.colored_label(Color32::from_rgb(180, 60, 60), error);
        }
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Kill switch (write enabled=0)").clicked() {
                    app.set_enabled(false);
                }
            });
        });
    });
}
