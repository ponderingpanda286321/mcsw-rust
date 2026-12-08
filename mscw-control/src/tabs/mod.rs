pub mod combat;
pub mod diagnostics;
pub mod layout;
pub mod mob_vac;
pub mod overview;
pub mod settings;

use eframe::egui;

/// Top-level GUI tabs. Add a variant here and a match arm in `show` to add a tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tab {
    Control,
    Diagnostics,
    Settings,
}

impl Tab {
    pub const ALL: &'static [Self] = &[Self::Control, Self::Diagnostics, Self::Settings];

    pub fn label(self) -> &'static str {
        match self {
            Self::Control => "Control",
            Self::Diagnostics => "Diagnostics",
            Self::Settings => "Settings",
        }
    }
}

pub(crate) fn pane_height(tab: Tab) -> f32 {
    match tab {
        Tab::Control => 460.0,
        Tab::Diagnostics => 460.0,
        Tab::Settings => 240.0,
    }
}

pub(crate) fn show(app: &mut crate::App, ui: &mut egui::Ui) {
    layout::page(ui, |ui| match app.tab {
        Tab::Control => {
            overview::relay(app, ui);
            ui.add_space(2.0);
            layout::columns(ui, |columns| {
                mob_vac::mob_vac(app, &mut columns[0]);
                combat::ui(app, &mut columns[0]);
                overview::control(app, &mut columns[1]);
                mob_vac::activation(app, &mut columns[1]);
            });
        }
        Tab::Diagnostics => {
            layout::columns(ui, |columns| {
                diagnostics::checklist(app, &mut columns[0]);
                diagnostics::log(app, &mut columns[1]);
            });
            diagnostics::raw_control(app, ui);
        }
        Tab::Settings => {
            layout::columns(ui, |columns| {
                settings::paths(app, &mut columns[0]);
                settings::config(app, &mut columns[1]);
            });
        }
    });
}
