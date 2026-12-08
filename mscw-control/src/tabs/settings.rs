use eframe::egui::{self, Color32};

use crate::App;
use crate::tabs::layout;

pub(crate) fn paths(app: &mut App, ui: &mut egui::Ui) {
    layout::section(ui, "Paths", |ui| {
        layout::field_row(ui, "Control file", |ui| {
            ui.add(egui::TextEdit::singleline(&mut app.control_file).desired_width(320.0));
        });
        layout::field_row(ui, "Log path", |ui| {
            ui.add(egui::TextEdit::singleline(&mut app.log_file).desired_width(320.0));
        });
        layout::field_row(ui, "GUI config path", |ui| {
            ui.add(egui::TextEdit::singleline(&mut app.gui_config_file).desired_width(320.0));
        });
    });
}

pub(crate) fn config(app: &mut App, ui: &mut egui::Ui) {
    layout::section(ui, "GUI config", |ui| {
        ui.horizontal(|ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Save GUI config").clicked() {
                    app.save_config();
                }
                if ui.button("Reset defaults").clicked() {
                    app.reset_defaults();
                }
            });
        });
        layout::caption(
            ui,
            "Stores armed, hotkey, mode, burst_seconds, control_file, log_file.",
        );
        if let Some(error) = &app.config_error {
            ui.colored_label(Color32::from_rgb(180, 60, 60), error);
        }
        if let Some(error) = &app.write_error {
            ui.colored_label(Color32::from_rgb(180, 60, 60), error);
        }
    });
}
