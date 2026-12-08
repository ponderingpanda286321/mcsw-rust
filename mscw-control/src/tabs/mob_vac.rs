use eframe::egui::{self};

use crate::App;
use crate::hotkeys::{HotKeyChoice, HotkeyMode};
use crate::tabs::layout;

pub(crate) fn mob_vac(app: &mut App, ui: &mut egui::Ui) {
    layout::section(ui, "Mob Vac", |ui| {
        if layout::toggle_row(ui, "Enabled", &mut app.control.enabled) {
            app.write_control();
        }
        if layout::field_row(ui, "Limit (0 = unlimited)", |ui| {
            ui.add(egui::DragValue::new(&mut app.control.limit).speed(1))
        })
        .changed()
        {
            app.write_control();
        }
        if layout::field_row(ui, "Speed", |ui| {
            ui.add(
                egui::DragValue::new(&mut app.control.speed)
                    .range(1.0..=5000.0)
                    .speed(1.0)
                    .suffix(" px/s"),
            )
        })
        .changed()
        {
            app.write_control();
        }

        ui.add_space(4.0);
        ui.label(egui::RichText::new("Targeting").strong());
        if layout::toggle_row(ui, "y", &mut app.control.hold_y) {
            app.write_control();
        }
        if layout::toggle_row(ui, "fh", &mut app.control.sync_foothold) {
            app.write_control();
        }
        if layout::toggle_row(ui, "same_foothold", &mut app.control.same_foothold) {
            app.write_control();
        }
        if layout::toggle_row(ui, "closest_only", &mut app.control.closest_only) {
            app.write_control();
        }
    });
}

pub(crate) fn activation(app: &mut App, ui: &mut egui::Ui) {
    layout::section(ui, "Activation", |ui| {
        ui.horizontal(|ui| {
            ui.label("Mode");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                for mode in HotkeyMode::ALL.iter().rev() {
                    ui.radio_value(&mut app.mode, *mode, mode.label());
                }
            });
        });
        layout::field_row(ui, "Hotkey", |ui| {
            egui::ComboBox::from_label("")
                .selected_text(app.hotkey.label())
                .show_ui(ui, |ui| {
                    for choice in HotKeyChoice::ALL {
                        ui.selectable_value(&mut app.hotkey, *choice, choice.label());
                    }
                });
        });
        layout::field_row(ui, "Burst seconds (Timed mode)", |ui| {
            ui.add(
                egui::DragValue::new(&mut app.burst_seconds)
                    .range(0.1..=120.0)
                    .speed(0.1)
                    .suffix(" s"),
            );
        });
    });
}
