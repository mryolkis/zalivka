use super::{Action, App, Page, Picker, setup::is_ipsw};
use gpui::{
    App as GpuiApp, Bounds, Context, FocusHandle, Image, ImageFormat, KeyBinding, TitlebarOptions,
    Window, WindowBounds, WindowOptions, actions, prelude::*, px, size,
};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use zalivka::{mac_images::MacModel, storage};

actions!(zalivka, [Next, Previous, Back]);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Theme {
    System,
    Light,
    Dark,
}

fn preference_file() -> Option<PathBuf> {
    storage::config_directory().ok().map(|root| root.join("theme"))
}

fn read_preference(path: &Path) -> Theme {
    match std::fs::read_to_string(path).unwrap_or_default().trim() {
        "dark" => Theme::Dark,
        "light" => Theme::Light,
        _ => Theme::System,
    }
}

fn write_preference(path: &Path, preference: Theme) -> anyhow::Result<()> {
    let value = match preference {
        Theme::Dark => "dark",
        Theme::Light => "light",
        Theme::System => "system",
    };
    storage::write_atomic(path, value.as_bytes())
}

pub(super) struct Zalivka {
    pub(super) app: App,
    pub(super) mode: Action,
    pub(super) theme: Theme,
    pub(super) verification_open: bool,
    pub(super) focus: FocusHandle,
    pub(super) photo_model: Option<MacModel>,
    pub(super) photo: Option<Arc<gpui::RenderImage>>,
    pub(super) photo_task: Option<gpui::Task<()>>,
    pub(super) logo: Arc<Image>,
    pub(super) copied: Option<(Page, gpui::Task<()>)>,
}

impl Zalivka {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus = cx.focus_handle();
        window.focus(&focus, cx);
        cx.observe_window_appearance(window, |_, _, cx| cx.notify()).detach();
        let view = cx.weak_entity();
        window.on_window_should_close(cx, move |_, cx| {
            view.update(cx, |this, cx| {
                this.app.save_cache();
                let close = this.app.request_close();
                cx.notify();
                close
            })
            .unwrap_or(true)
        });
        Self {
            app: App::new(),
            mode: Action::Revive,
            theme: preference_file().map_or(Theme::System, |path| read_preference(&path)),
            verification_open: false,
            copied: None,
            photo_model: None,
            photo: None,
            photo_task: None,
            focus,
            logo: Arc::new(Image::from_bytes(
                ImageFormat::Png,
                include_bytes!("../../assets/logo.png").to_vec(),
            )),
        }
    }

    fn watch(cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            loop {
                let Ok(close) = this.update(cx, |this, cx| {
                    let _language = this.app.localization.enter();
                    if this.app.tick() {
                        cx.notify();
                    }
                    this.app.should_close
                }) else {
                    break;
                };
                if close {
                    cx.update(|cx| cx.quit());
                    break;
                }
                cx.background_executor().timer(Duration::from_millis(100)).await;
            }
        })
        .detach();
    }

    pub(super) fn set_theme(&mut self, theme: Theme, cx: &mut Context<Self>) {
        self.theme = theme;
        if let Some(path) = preference_file()
            && let Err(error) = write_preference(&path, theme)
        {
            self.app.error("Theme applied but not saved", error);
        }
        cx.notify();
    }

    pub(super) fn navigate(&mut self, page: Page, window: &mut Window, cx: &mut Context<Self>) {
        if self.app.page == Page::Settings {
            self.app.save_cache();
        }
        self.app.page = page;
        window.focus(&self.focus, cx);
        cx.notify();
    }

    pub(super) fn dropped(
        &mut self,
        paths: &gpui::ExternalPaths,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.app.job.is_some() || self.app.dialog_open() {
            return;
        }
        if let Some(file) = paths.paths().iter().find(|p| is_ipsw(p)) {
            self.app.setup.set_path(Picker::Firmware, file);
            self.navigate(Page::Restore, window, cx);
        }
    }

    pub(super) fn back(&mut self, _: &Back, window: &mut Window, cx: &mut Context<Self>) {
        if !self.app.picking {
            if self.app.page == Page::Restore
                && self.app.confirmation.is_none()
                && self.app.setup.plan.is_none()
            {
                self.verification_open = false;
            }
            self.app.confirmation = None;
            self.app.setup.plan = None;
            self.navigate(Page::Restore, window, cx);
        }
    }

    pub(super) fn refresh_photo(&mut self, cx: &mut Context<Self>) {
        let model = self.app.preview_model();
        if self.photo_model == model {
            return;
        }
        self.copied = None;
        self.photo_model = model;
        self.photo = None;
        self.photo_task = None;
        let Some(model) = model else { return };
        let fetch = cx.background_executor().spawn(async move {
            model.load_image(|png| {
                Image::from_bytes(ImageFormat::Png, png.to_vec())
                    .to_image_data(gpui::SvgRenderer::new(Arc::new(())))
                    .ok()
            })
        });
        self.photo_task = Some(cx.spawn(async move |this, cx| {
            let photo = fetch.await;
            let _ = this.update(cx, |app, cx| {
                if app.app.preview_model() == Some(model) {
                    app.photo = photo.ok();
                    app.photo_task = None;
                    cx.notify();
                }
            });
        }));
    }

    pub(super) fn copy(&mut self, value: String, cx: &mut Context<Self>) {
        cx.write_to_clipboard(gpui::ClipboardItem::new_string(value));
        let reset = cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_millis(1500)).await;
            let _ = this.update(cx, |this, cx| {
                this.copied = None;
                cx.notify();
            });
        });
        self.copied = Some((self.app.page, reset));
        cx.notify();
    }
}

pub(crate) fn run() {
    gpui_platform::application().run(|cx: &mut GpuiApp| {
        cx.bind_keys([
            KeyBinding::new("tab", Next, None),
            KeyBinding::new("shift-tab", Previous, None),
            KeyBinding::new("escape", Back, None),
        ]);
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();
        let mut initial = size(px(1080.), px(810.));
        if let Some(display) = cx.primary_display() {
            let screen = display.bounds().size;
            initial.width = initial.width.min(screen.width - px(36.));
            initial.height = initial.height.min(screen.height - px(88.));
        }
        let bounds = Bounds::centered(None, initial, cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(520.), px(440.))),
                titlebar: Some(TitlebarOptions {
                    title: Some("Zalivka".into()),
                    appears_transparent: cfg!(windows),
                    ..Default::default()
                }),
                ..Default::default()
            },
            |window, cx| {
                cx.new(|cx| {
                    Zalivka::watch(cx);
                    Zalivka::new(window, cx)
                })
            },
        )
        .detach_and_log_err(cx);
        cx.activate(true);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_config_environment_falls_back_to_the_user_directory() {
        const CHILD: &str = "ZALIVKA_TEST_THEME_DIRECTORY";
        if let Some(expected) = std::env::var_os(CHILD) {
            assert_eq!(preference_file(), Some(PathBuf::from(expected)));
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child.args([
            "--exact",
            "gui::desktop::tests::invalid_config_environment_falls_back_to_the_user_directory",
            "--nocapture",
        ]);
        let expected = if cfg!(windows) {
            child.env("LOCALAPPDATA", "relative").env("USERPROFILE", directory.path());
            directory
                .path()
                .join("AppData")
                .join("Local")
                .join("zalivka")
                .join("theme")
        } else {
            child.env("XDG_CONFIG_HOME", "relative").env("HOME", directory.path());
            directory.path().join(".config").join("zalivka").join("theme")
        };
        let output = child.env(CHILD, expected).output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stdout));
    }

    #[test]
    fn theme_preference_roundtrips_and_invalid_or_missing_values_follow_the_system() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("settings").join("theme");
        assert_eq!(read_preference(&path), Theme::System);
        for preference in [Theme::Light, Theme::Dark, Theme::System] {
            write_preference(&path, preference).unwrap();
            assert_eq!(read_preference(&path), preference);
        }
        std::fs::write(&path, "invalid").unwrap();
        assert_eq!(read_preference(&path), Theme::System);
    }
}
