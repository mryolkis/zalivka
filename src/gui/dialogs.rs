//! Settings and the confirmation bound to the selected DFU device.
use super::theme::{BLUE, RED};
use super::widgets::{caption, card, path_picker};
use super::{App, Confirmation, Picker, setup::Action, theme};
use eframe::egui::{self, Color32, RichText};
use zalivka::device::DeviceInfo;
use zalivka::localization::{format as trf, text as tr};

impl Confirmation {
    fn available(&self, target: Option<&DeviceInfo>) -> bool {
        target.is_some_and(|device| device.ecid == self.ecid && device.mode.can_restore())
    }

    pub(super) fn ready(&self, target: Option<&DeviceInfo>) -> bool {
        self.accepted && self.available(target)
    }
}

impl App {
    pub(super) fn confirmation(&mut self, ctx: &egui::Context) {
        let Some(mut pending) = self.confirmation.take() else {
            return;
        };
        let target = self.target();
        let (title, detail, consent, label, fill) = if pending.action == Action::Restore {
            (
                "Erase and restore this Mac?",
                "All data on this Mac will be erased.",
                "I agree to erase all data on this Mac",
                "Erase Mac",
                RED,
            )
        } else {
            (
                "Start Revive?",
                "Firmware and recoveryOS will be updated. The disk will not be erased.",
                "I agree to update firmware and recoveryOS",
                "Start Revive",
                BLUE,
            )
        };
        let bounds = ctx.content_rect().shrink(42.0);
        let response = egui::Modal::new(egui::Id::unique("confirm"))
            .frame(card(ctx).inner_margin(26))
            .show(ctx, |ui| {
                ui.set_width(bounds.width().clamp(0.0, 400.0));
                egui::ScrollArea::vertical()
                    .max_height(bounds.height().max(0.0))
                    .show(ui, |ui| {
                        ui.label(RichText::new(tr(title)).size(23.0).strong());
                        ui.add_space(9.0);
                        let ecid = trf("Mac, ECID {:016x}", &[&format!("{:016x}", pending.ecid)]);
                        ui.weak(RichText::new(ecid).monospace());
                        ui.add_space(12.0);
                        ui.label(tr(detail));
                        ui.add_space(12.0);
                        ui.checkbox(&mut pending.accepted, tr(consent));
                        if !pending.available(target) {
                            ui.colored_label(
                                ui.visuals().error_fg_color,
                                tr("The selected Mac is unavailable in DFU mode"),
                            );
                        }
                        ui.add_space(18.0);
                        ui.horizontal(|ui| {
                            if ui.button(tr("Cancel")).clicked() {
                                ui.close();
                            }
                            let label = RichText::new(tr(label)).color(Color32::WHITE);
                            ui.add_enabled(
                                pending.ready(target),
                                egui::Button::new(label).fill(fill),
                            )
                            .clicked()
                        })
                        .inner
                    })
                    .inner
            });
        if response.inner {
            self.start(pending.action, ctx);
        } else if !response.should_close() {
            self.confirmation = Some(pending);
        }
    }

    pub(super) fn settings(&mut self, ctx: &egui::Context) {
        if !self.settings_open {
            return;
        }
        let response = egui::Modal::new(egui::Id::unique("settings"))
            .frame(card(ctx).inner_margin(24))
            .show(ctx, |ui| {
                ui.set_width((ctx.content_rect().width() - 82.0).clamp(0.0, 540.0));
                ui.horizontal(|ui| {
                    ui.heading(tr("Settings"));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button(tr("Done")).clicked() {
                            ui.close();
                        }
                    });
                });
                ui.separator();
                ui.add_space(4.0);
                egui::ScrollArea::vertical()
                    .id_salt("settings-content")
                    .auto_shrink([false, true])
                    .max_height((ctx.content_rect().height() - 160.0).clamp(64.0, 520.0))
                    .show(ui, |ui| {
                        self.appearance_settings(ui);
                        ui.add_space(12.0);
                        ui.separator();
                        ui.add_space(10.0);
                        ui.add_enabled_ui(self.job.is_none() && !self.picking, |ui| {
                            self.firmware_settings(ui);
                            ui.add_space(12.0);
                            ui.separator();
                            ui.add_space(6.0);
                            if let Some(action) = usb_settings(ui) {
                                ui.close();
                                self.start(action, ctx);
                            }
                        });
                    });
            });
        self.settings_open = !response.should_close();
    }

    fn appearance_settings(&mut self, ui: &mut egui::Ui) {
        ui.strong(tr("Language"));
        let mut language = self.localization.preference().to_owned();
        egui::ComboBox::from_id_salt("language")
            .selected_text(if language == "system" {
                tr("System default")
            } else {
                self.localization.name().to_owned()
            })
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut language, "system".into(), tr("System default"));
                for (id, name) in self.localization.languages() {
                    ui.selectable_value(&mut language, id, name);
                }
            });
        if language != self.localization.preference() {
            self.localization.select(&language);
            if let Err(error) = self.localization.save_preference() {
                self.error("Language applied but not saved", error);
            }
            ui.ctx().request_repaint();
        }
        ui.add_space(12.0);
        ui.strong(tr("Appearance"));
        let mut preference = ui.ctx().options(|options| options.theme_preference);
        let previous = preference;
        ui.horizontal_wrapped(|ui| {
            for (value, label) in [
                (egui::ThemePreference::System, "System default"),
                (egui::ThemePreference::Light, "Light"),
                (egui::ThemePreference::Dark, "Dark"),
            ] {
                ui.radio_value(&mut preference, value, tr(label));
            }
        });
        if preference != previous {
            theme::apply_preference(ui.ctx(), preference);
            if let Err(error) = theme::save_preference(preference) {
                self.error("Theme applied but not saved", error);
            }
            ui.ctx().request_repaint();
        }
    }

    fn firmware_settings(&mut self, ui: &mut egui::Ui) {
        ui.strong(tr("Firmware folder"));
        if path_picker(ui, &mut self.setup.cache, "Default", "Browse") {
            self.pick(Picker::Cache, ui.ctx());
        }
        caption(ui, "Downloaded firmware is saved here.");
        ui.add_space(10.0);
        ui.collapsing(tr("Advanced options"), |ui| {
            ui.label(tr("Manual ECID"));
            ui.add_sized(
                egui::vec2(ui.available_width(), 34.0),
                egui::TextEdit::singleline(&mut self.setup.ecid),
            );
            ui.label(tr("WKMS tokens"));
            if path_picker(ui, &mut self.setup.tokens, ".plist file", "File") {
                self.pick(Picker::Tokens, ui.ctx());
            }
            ui.label(tr("AppleConnect DAWTKN"));
            if path_picker(ui, &mut self.setup.connect_data, "DAWTKN file", "File") {
                self.pick(Picker::Connect, ui.ctx());
            }
        });
    }
}

fn usb_settings(ui: &mut egui::Ui) -> Option<Action> {
    ui.strong(tr(if cfg!(windows) {
        "USB and drivers"
    } else if cfg!(target_os = "linux") {
        "USB access"
    } else {
        "Diagnostics"
    }));
    let mut selected = None;
    let mut button = |action, label: &str, description: &str| {
        if ui
            .add_sized(egui::vec2(ui.available_width(), 34.0), egui::Button::new(tr(label)))
            .clicked()
        {
            selected = Some(action);
        }
        if !description.is_empty() {
            caption(ui, description);
            ui.add_space(8.0);
        }
    };
    if cfg!(windows) {
        button(
            Action::PrepareWindows,
            "Set up Windows",
            "Install missing drivers and stop the Apple service.",
        );
        button(
            Action::ResetDrivers,
            "Reset Apple USB drivers",
            "Remove DFU / Recovery / Restore device records, including disconnected devices, reinstall the Apple driver, and rescan devices. Reconnect the Mac and enter DFU mode after the reset.",
        );
    } else if cfg!(target_os = "linux") {
        button(
            Action::InstallUdev,
            "Install USB access rules",
            "Allow your Linux user to access Apple USB devices. The system will request administrator access.",
        );
    }
    button(Action::Doctor, "USB diagnostics", "");
    selected
}
