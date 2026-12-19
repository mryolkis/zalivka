use anyhow::{Context, Result};
use eframe::egui::{self, Color32, Stroke, Vec2};
use std::path::{Path, PathBuf};

const BG: Color32 = Color32::from_rgb(245, 247, 250);
const INK: Color32 = Color32::from_rgb(24, 32, 48);
const MUTED: Color32 = Color32::from_rgb(101, 112, 130);
const LINE: Color32 = Color32::from_rgb(225, 230, 238);
pub(super) const BLUE: Color32 = Color32::from_rgb(43, 103, 224);
const GREEN: Color32 = Color32::from_rgb(24, 117, 88);
pub(super) const RED: Color32 = Color32::from_rgb(193, 58, 68);

pub(super) fn configure(ctx: &egui::Context) {
    apply_preference(ctx, preference_file().as_deref().map(read_preference).unwrap_or_default());
    ctx.style_mut_of(egui::Theme::Light, |style| {
        let v = &mut style.visuals;
        *v = egui::Visuals::light();
        v.panel_fill = BG;
        v.window_fill = Color32::WHITE;
        v.override_text_color = Some(INK);
        v.weak_text_color = Some(MUTED);
        v.error_fg_color = RED;

        let widgets = &mut v.widgets;
        widgets.inactive.bg_stroke = Stroke::new(1.0_f32, LINE);
        widgets.noninteractive.bg_stroke = widgets.inactive.bg_stroke;
        widgets.hovered.bg_stroke = Stroke::new(1.0_f32, BLUE);
        widgets.inactive.bg_fill = Color32::WHITE;
        widgets.hovered.bg_fill = Color32::from_rgb(237, 242, 253);
        widgets.active.bg_fill = Color32::from_rgb(225, 234, 253);
    });
    ctx.style_mut_of(egui::Theme::Dark, |style| {
        let v = &mut style.visuals;
        *v = egui::Visuals::dark();
        v.panel_fill = Color32::from_rgb(16, 22, 31);
        v.window_fill = Color32::from_rgb(24, 32, 44);
        v.extreme_bg_color = Color32::from_rgb(12, 17, 25);
        v.override_text_color = Some(Color32::from_rgb(230, 236, 246));
        v.weak_text_color = Some(Color32::from_rgb(166, 179, 199));
        v.error_fg_color = Color32::from_rgb(255, 136, 150);
        v.hyperlink_color = Color32::from_rgb(132, 179, 255);

        let widgets = &mut v.widgets;
        widgets.noninteractive.bg_fill = v.window_fill;
        widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(52, 65, 84));
        widgets.inactive.bg_fill = Color32::from_rgb(33, 44, 60);
        widgets.hovered.bg_fill = Color32::from_rgb(44, 62, 86);
        widgets.active.bg_fill = Color32::from_rgb(53, 78, 113);
        widgets.open.bg_fill = widgets.inactive.bg_fill;
        widgets.open.weak_bg_fill = widgets.open.bg_fill;
    });
    ctx.all_styles_mut(|style| {
        style.visuals.selection.bg_fill = BLUE;
        style.visuals.selection.stroke = Stroke::new(1.0_f32, Color32::WHITE);
        let widgets = &mut style.visuals.widgets;
        for widget in [&mut widgets.inactive, &mut widgets.hovered, &mut widgets.active] {
            widget.weak_bg_fill = widget.bg_fill;
            widget.corner_radius = 8.into();
        }
        widgets.noninteractive.corner_radius = 8.into();
        widgets.open.corner_radius = 8.into();
        style.spacing.item_spacing = Vec2::new(10.0, 8.0);
        style.spacing.button_padding = Vec2::new(15.0, 9.0);
        style.spacing.interact_size.y = 34.0;
        style.spacing.scroll = egui::style::ScrollStyle::solid();
        for (text, size) in [
            (egui::TextStyle::Body, 14.0),
            (egui::TextStyle::Button, 14.0),
            (egui::TextStyle::Heading, 25.0),
            (egui::TextStyle::Small, 12.0),
        ] {
            style.text_styles.insert(text, egui::FontId::proportional(size));
        }
    });
    #[cfg(windows)]
    if let Some(bytes) = zalivka::platform::system_font() {
        let mut fonts = egui::FontDefinitions::default();
        fonts
            .font_data
            .insert("system".into(), egui::FontData::from_owned(bytes).into());
        fonts
            .families
            .entry(egui::FontFamily::Proportional)
            .or_default()
            .insert(0, "system".into());
        ctx.set_fonts(fonts);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Tone {
    Neutral,
    Success,
    Error,
}
impl Tone {
    pub(super) fn color(self, visuals: &egui::Visuals) -> Color32 {
        match self {
            Self::Neutral => visuals.weak_text_color(),
            Self::Error => visuals.error_fg_color,
            Self::Success if visuals.dark_mode => Color32::from_rgb(98, 213, 165),
            Self::Success => GREEN,
        }
    }
}

fn preference_file() -> Option<PathBuf> {
    zalivka::storage::config_directory().ok().map(|root| root.join("theme"))
}

fn read_preference(path: &Path) -> egui::ThemePreference {
    match std::fs::read_to_string(path).unwrap_or_default().trim() {
        "dark" => egui::ThemePreference::Dark,
        "light" => egui::ThemePreference::Light,
        _ => egui::ThemePreference::System,
    }
}

pub(super) fn apply_preference(ctx: &egui::Context, preference: egui::ThemePreference) {
    ctx.set_theme(preference);
    ctx.send_viewport_cmd(egui::ViewportCommand::SetTheme(match preference {
        egui::ThemePreference::Dark => egui::SystemTheme::Dark,
        egui::ThemePreference::Light => egui::SystemTheme::Light,
        egui::ThemePreference::System => egui::SystemTheme::SystemDefault,
    }));
}

pub(super) fn save_preference(preference: egui::ThemePreference) -> Result<()> {
    let path = preference_file().context("Could not locate the settings folder")?;
    write_preference(&path, preference)
}

fn write_preference(path: &Path, preference: egui::ThemePreference) -> Result<()> {
    let value = match preference {
        egui::ThemePreference::Dark => "dark",
        egui::ThemePreference::Light => "light",
        egui::ThemePreference::System => "system",
    };
    zalivka::storage::write_atomic(path, value.as_bytes()).context("Could not save the theme")
}

#[cfg(test)]
#[path = "../../tests/unit/gui/theme.rs"]
mod tests;
