use eframe::egui::{self};

use crate::App;
use crate::tabs::layout;

pub(crate) fn ui(app: &mut App, ui: &mut egui::Ui) {
    layout::section(ui, "Combat", |ui| {
        if layout::toggle_row(ui, "hp_to_max", &mut app.control.hp_to_max) {
            app.write_control();
        }
        if layout::toggle_row(ui, "attack_positions", &mut app.control.attack_positions) {
            app.write_control();
        }
        if layout::toggle_row(ui, "clone", &mut app.control.clone) {
            app.write_control();
        }
        if layout::toggle_row(ui, "godmode (MISS display)", &mut app.control.godmode) {
            app.write_control();
        }
        if layout::toggle_row(ui, "godmode_hp (MISS damage)", &mut app.control.godmode_hp) {
            app.write_control();
        }
    });
}
