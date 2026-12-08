use eframe::egui;

const COLUMN_GAP: f32 = 18.0;

/// Fill the window with a compact, scrollable content area.
pub(crate) fn page(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui)) {
    egui::ScrollArea::vertical()
        .auto_shrink([false, true])
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 4.0;
            ui.set_width(ui.available_width());
            ui.add_space(2.0);
            add_contents(ui);
            ui.add_space(2.0);
        });
}

/// A section heading with a separator; no nested card frames.
pub(crate) fn section(ui: &mut egui::Ui, title: &str, add_contents: impl FnOnce(&mut egui::Ui)) {
    ui.label(egui::RichText::new(title).strong().size(15.0));
    ui.add_space(2.0);
    ui.separator();
    ui.add_space(4.0);
    add_contents(ui);
    ui.add_space(10.0);
}

/// Split the remaining width into two equal columns.
pub(crate) fn columns<R>(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut [egui::Ui]) -> R) -> R {
    ui.spacing_mut().item_spacing.x = COLUMN_GAP;
    ui.columns(2, add_contents)
}

pub(crate) fn caption(ui: &mut egui::Ui, text: impl Into<String>) {
    ui.label(
        egui::RichText::new(text.into())
            .small()
            .color(ui.visuals().weak_text_color()),
    );
}

/// Label on the left, value right-aligned on the right edge.
pub(crate) fn value_row(ui: &mut egui::Ui, label: &str, value: impl Into<String>) {
    ui.horizontal(|ui| {
        ui.label(label);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(egui::RichText::new(value.into()).color(ui.visuals().text_color()));
        });
    });
}

/// Label on the left, checkbox right-aligned on the right edge.
pub(crate) fn toggle_row(ui: &mut egui::Ui, label: &str, value: &mut bool) -> bool {
    ui.horizontal(|ui| {
        ui.label(label);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.checkbox(value, "").changed()
        })
        .inner
    })
    .inner
}

/// Label on the left, an interactive control right-aligned on the right edge.
pub(crate) fn field_row<R>(
    ui: &mut egui::Ui,
    label: &str,
    add: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    ui.horizontal(|ui| {
        ui.label(label);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            add(ui)
        })
        .inner
    })
    .inner
}
