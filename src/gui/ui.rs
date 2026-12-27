use super::{
    Action, Confirmation, Page, Picker,
    desktop::{Back, Next, Previous, Theme, Zalivka},
    icons::{icon, os_icon},
};
use gpui::{
    Animation, AnimationExt, Context, Div, FontWeight, Render, Role, Stateful, Window,
    WindowControlArea, div, img, linear_color_stop, linear_gradient, prelude::*, px, rgb, rgba,
};
use std::time::Duration;
use zalivka::{
    device::Mode,
    localization::{format as trf, text as tr},
};

#[derive(Clone, Copy)]
pub(super) struct Colors {
    pub(super) bg: u32,
    pub(super) rail: u32,
    pub(super) surface: u32,
    pub(super) edge: u32,
    pub(super) hover: u32,
    pub(super) text: u32,
    pub(super) muted: u32,
    pub(super) accent: u32,
    pub(super) selected: u32,
    pub(super) danger: u32,
    pub(super) warning: u32,
    pub(super) success: u32,
}

const DARK: Colors = Colors {
    bg: 0x141519,
    rail: 0x101115,
    surface: 0x1c1e24,
    edge: 0x31343d,
    hover: 0x272a33,
    text: 0xf3f4f8,
    muted: 0xa2a7b6,
    accent: 0x9caaff,
    selected: 0x242942,
    danger: 0xff969c,
    warning: 0x352025,
    success: 0x67dbaf,
};
const LIGHT: Colors = Colors {
    bg: 0xfafafd,
    rail: 0xf1f2f7,
    surface: 0xffffff,
    edge: 0xdcdfea,
    hover: 0xe9ebf4,
    text: 0x1a1d29,
    muted: 0x60677a,
    accent: 0x4757d1,
    selected: 0xe9ecff,
    danger: 0xb7283b,
    warning: 0xffeaed,
    success: 0x0c785b,
};
const BLUE: u32 = 0x5365e6;
const RED: u32 = 0xc23448;
const WHITE: u32 = 0xffffff;

pub(super) fn row(gap: f32) -> Div {
    div().flex().items_center().gap(px(gap))
}

pub(super) fn column(gap: f32) -> Div {
    div().flex().flex_col().gap(px(gap))
}

pub(super) fn text(label: impl Into<gpui::SharedString>, size: f32, color: u32) -> Div {
    div()
        .text_size(px(size))
        .line_height(px((size * 1.4).round()))
        .text_color(rgb(color))
        .child(label.into())
}

pub(super) fn heading(label: &'static str, size: f32, color: u32) -> Div {
    text(tr(label), size, color).font_weight(FontWeight::SEMIBOLD)
}

pub(super) fn control(label: &'static str, enabled: bool) -> Stateful<Div> {
    row(8.)
        .id(label)
        .role(Role::Button)
        .aria_label(tr(label))
        .justify_center()
        .rounded(px(9.))
        .flex_none()
        .border_1()
        .border_color(gpui::transparent_black())
        .when(enabled, |el| {
            el.focusable()
                .tab_stop(true)
                .cursor_pointer()
                .focus_visible(|el| el.border_color(rgb(0x779fff)))
                .active(|el| el.opacity(0.76))
        })
        .when(!enabled, |el| el.opacity(0.46))
}

pub(super) fn secondary(label: &'static str, symbol: &'static str, c: Colors) -> Stateful<Div> {
    control(label, true)
        .h(px(36.))
        .px(px(13.))
        .border_color(rgb(c.edge))
        .bg(rgb(c.surface))
        .hover(move |el| el.bg(rgb(c.hover)))
        .child(icon(symbol, 16., c.muted))
        .child(heading(label, 13., c.text))
}

pub(super) fn primary(label: &'static str, danger: bool, enabled: bool) -> Stateful<Div> {
    control(label, enabled)
        .h(px(44.))
        .gap(px(16.))
        .px(px(20.))
        .bg(rgb(if danger { RED } else { BLUE }))
        .when(enabled, |el| {
            el.hover(move |el| el.bg(rgb(if danger { 0xdc4256 } else { 0x6274fa })))
        })
        .child(heading(label, 14., WHITE))
        .child(icon("arrow", 17., WHITE))
}

fn titlebar(window: &Window, c: Colors) -> Div {
    use WindowControlArea::*;
    row(0.)
        .h(px(32.))
        .w_full()
        .flex_none()
        .child(div().h_full().flex_1().window_control_area(Drag))
        .children(
            [
                (Min, "min", "Minimize"),
                (
                    Max,
                    if window.is_maximized() {
                        "unmax"
                    } else {
                        "max"
                    },
                    "Resize window",
                ),
                (Close, "close", "Close"),
            ]
            .into_iter()
            .map(|(area, name, label)| {
                row(0.)
                    .id(label)
                    .aria_label(tr(label))
                    .window_control_area(area)
                    .h_full()
                    .w(px(46.))
                    .justify_center()
                    .hover(move |style| {
                        style.bg(rgb(if area == Close { 0xd73948 } else { c.hover }))
                    })
                    .child(icon(name, 16., c.text))
            }),
        )
}

pub(super) fn panel(c: Colors) -> Div {
    column(12.)
        .p(px(16.))
        .border_1()
        .border_color(rgb(c.edge))
        .bg(rgb(c.surface))
        .rounded(px(12.))
}

impl Zalivka {
    fn sidebar(&self, compact: bool, c: Colors, cx: &Context<Self>) -> Div {
        let locked = self.app.dialog_open();
        let nav = [
            (Page::Restore, "Restore", "restore"),
            (Page::Journal, "Journal", "journal"),
            (Page::Settings, "Settings", "settings"),
        ];
        column(5.)
            .w(px(if compact { 66. } else { 212. }))
            .flex_none()
            .h_full()
            .px(px(if compact { 10. } else { 14. }))
            .pb(px(18.))
            .bg(rgb(c.rail))
            .border_r_1()
            .border_color(rgb(c.edge))
            .child(
                row(9.)
                    .h(px(if compact { 67. } else { 98. }))
                    .flex_none()
                    .window_control_area(WindowControlArea::Drag)
                    .when(compact, |el| el.justify_center())
                    .when(!compact, |el| el.pl(px(10.)))
                    .child(img(self.logo.clone()).w(px(39.)).h(px(30.)))
                    .when(!compact, |el| el.child(heading("Zalivka", 21., c.text))),
            )
            .children(nav.into_iter().map(|(page, label, name)| {
                let active = self.app.page == page;
                let color = if active { c.accent } else { c.muted };

                let enabled = !locked && !(self.app.job.is_some() && page == Page::Settings);
                control(label, enabled)
                    .h(px(42.))
                    .gap(px(11.))
                    .aria_selected(active)
                    .when(active, |el| el.bg(rgb(c.selected)))
                    .when(!active && enabled, |el| el.hover(move |el| el.bg(rgb(c.hover))))
                    .child(icon(name, 19., color))
                    .when(!compact, |el| {
                        el.justify_start().pl(px(12.)).child(heading(label, 14., color))
                    })
                    .when(enabled, |el| {
                        el.on_click(cx.listener(move |this, _, w, cx| {
                            this.navigate(page, w, cx);
                        }))
                    })
            }))
            .when(!compact, |el| {
                el.child(div().flex_1()).child(
                    text(format!("Zalivka  {}", env!("CARGO_PKG_VERSION")), 12., c.muted)
                        .ml(px(12.)),
                )
            })
    }

    fn device(&self, width: f32, cx: &Context<Self>) -> Div {
        let app = &self.app;
        let device = app.preview_device();
        let h = (width / 3.8).clamp(176., 230.);
        let small = width < 565.;
        let copied = matches!(self.copied, Some((Page::Restore, _)));
        let model = self.photo_model;
        let photo = self.photo.as_ref();
        let side = h * 0.77;
        let center = width * if small { 0.23 } else { 0.26 };
        let picture_width = width * 0.42;
        let panel = column(0.)
            .relative()
            .w_full()
            .h(px(h))
            .flex_none()
            .bg(linear_gradient(
                105.,
                linear_color_stop(rgb(0x101324), 0.12),
                linear_color_stop(rgb(0x414d86), 1.),
            ))
            .rounded(px(15.))
            .overflow_hidden()
            .justify_center()
            .when_some(photo, |el, photo| {
                el.child(
                    img(photo.clone())
                        .absolute()
                        .right(px(center - picture_width / 2.))
                        .top(px((h - side) / 2.))
                        .w(px(picture_width))
                        .h(px(side))
                        .object_fit(gpui::ObjectFit::Contain),
                )
            })
            .when(photo.is_none() && (!small || device.is_some()), |el| {
                el.child(
                    icon("usb", 92., 0x8291cb)
                        .absolute()
                        .right(px(center - 46.))
                        .top(px((h - 92.) / 2.)),
                )
            });
        let mut info = column(0.).ml(px(if small { 20. } else { 28. })).items_start();
        let title_size = if small { 23. } else { 27. };

        if let Some(d) = device {
            let mode = match d.mode {
                Mode::Dfu => "DFU mode",
                Mode::PortDfu => "Port DFU mode",
                Mode::Recovery => "Recovery mode",
            };
            let name = model.map_or("Apple device", |mac| mac.name);
            let ecid = format!("0x{:016X}", d.ecid);
            let (chip, board) = d.hardware_ids();
            let detail = model.map_or_else(
                || format!("CPID {chip:04X}, BDID {board:02X}"),
                |mac| format!("{} ({})", mac.chip, mac.identifier),
            );
            let specs = match model.map(|m| m.identifier) {
                Some("Mac15,6") => Some("https://support.apple.com/117736"),
                Some("Mac16,10") => Some("https://support.apple.com/121555"),
                _ => None,
            };
            info = info
                .child(text(tr(mode), 13., 0xbfc8e6).mb(px(5.)))
                .child(heading(name, title_size, WHITE))
                .child(match specs {
                    Some(specs) => control("Apple specifications", true)
                        .mt(px(2.))
                        .h(px(26.))
                        .hover(|el| el.bg(rgba(0xffffff1a)))
                        .child(text(detail, 14., 0xd5dcfa))
                        .child(icon("up-right", 14., 0xd5dcfa))
                        .on_click(move |_, _, cx| cx.open_url(specs))
                        .into_any_element(),
                    None => text(detail, 14., 0xd5dcfa).mt(px(5.)).into_any_element(),
                })
                .child(
                    control("Copy ECID", true)
                        .mt(px(8.))
                        .h(px(26.))
                        .hover(|el| el.bg(rgba(0xffffff1a)))
                        .child(text(format!("ECID   {ecid}"), 13., 0xbfc8e6))
                        .child(if copied {
                            icon("check", 14., 0x54e6b2)
                        } else {
                            icon("copy", 14., 0xb6bfe0)
                        })
                        .on_click(cx.listener(move |this, _, _, cx| this.copy(ecid.clone(), cx))),
                );
        } else {
            let (title, detail) = if app.scan_error.is_some() {
                ("Could not check USB", "Check USB access and drivers.")
            } else if app.devices.is_empty() {
                ("Connect a Mac", "Connect your Mac via USB-C and put it in DFU mode.")
            } else {
                ("Select a Mac", "Select the Mac to restore below.")
            };
            info = info
                .child(heading(title, title_size, WHITE))
                .child(text(tr(detail), 14., 0xc2c8e3).mt(px(5.)));
        }
        panel.child(info)
    }

    fn devices(&self, width: f32, c: Colors, cx: &Context<Self>) -> Div {
        let app = &self.app;
        let mut section = column(10.).flex_none().child(self.device(width, cx));
        let selected = app.target().map(|device| device.ecid);
        if app.devices.len() > 1 || (!app.devices.is_empty() && selected.is_none()) {
            section = section.child(row(8.).flex_wrap().children(
                app.devices.iter().enumerate().map(|(index, d)| {
                    let ecid = d.ecid;
                    let active = selected == Some(ecid);
                    let name = zalivka::mac_images::identify(d).map_or("Mac", |mac| mac.name);
                    row(6.)
                        .id(("device", index))
                        .role(Role::Button)
                        .aria_label(format!("{name} {ecid:016X}"))
                        .cursor_pointer()
                        .focusable()
                        .tab_stop(true)
                        .rounded(px(9.))
                        .hover(move |el| el.bg(rgb(c.hover)))
                        .px(px(12.))
                        .py(px(8.))
                        .bg(rgb(if active { c.selected } else { c.surface }))
                        .child(text(
                            format!("{name}, ECID {ecid:016X}"),
                            13.,
                            if active { c.accent } else { c.text },
                        ))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.app.select_device(ecid);
                            cx.notify();
                        }))
                }),
            ));
        }
        if let Some(error) = &app.scan_error {
            section = section.child(text(error.clone(), 13., c.danger));
        }
        section
    }

    fn firmware(&self, small: bool, c: Colors, cx: &Context<Self>) -> Div {
        let app = &self.app;
        let local = app.setup.use_local_ipsw;
        let firmware = app.selected_firmware();
        let valid = app.setup.local_file().is_ok();
        let (name, details) = if local {
            (
                app.setup
                    .ipsw_path()
                    .file_name()
                    .map_or_else(|| tr("Local IPSW"), |n| n.to_string_lossy().into_owned()),
                if valid {
                    app.setup.ipsw.clone()
                } else {
                    tr("Select an IPSW file")
                },
            )
        } else {
            match firmware {
                Some(Ok(release)) => (
                    trf("Version {}, build {}", &[&release.version, &release.build]),
                    release.product_type.clone(),
                ),
                Some(Err(_)) => (
                    tr("Could not find compatible firmware"),
                    tr("Check your internet connection and try again"),
                ),
                None if app.target().is_some() => {
                    (tr("Finding firmware…"), tr("Checking the Apple catalog for the selected Mac"))
                }
                None => (
                    tr("Apple firmware catalog"),
                    tr(if app.devices.is_empty() {
                        "Connect a Mac to find compatible firmware"
                    } else {
                        "Select a Mac to find compatible firmware"
                    }),
                ),
            }
        };
        let open = control("Open folder", true)
            .px(px(6.))
            .py(px(2.))
            .child(icon("folder", 16., c.accent))
            .child(heading("Open folder", 13., c.accent))
            .on_click(cx.listener(|this, _, _, cx| {
                if let Err(e) = this.app.open_firmware_folder() {
                    this.app.error("Could not open the firmware folder", e);
                }
                cx.notify();
            }));
        let choose =
            secondary("Choose IPSW", "folder", c).on_click(cx.listener(|this, _, _, cx| {
                this.app.pick(Picker::Firmware);
                cx.notify();
            }));
        let body = panel(c)
            .child(
                row(14.)
                    .when(small, |el| el.flex_col().items_start())
                    .child(
                        row(13.)
                            .when(small, |el| el.w_full())
                            .when(!small, |el| el.flex_1().min_w_0())
                            .child(os_icon())
                            .child(
                                column(3.)
                                    .min_w_0()
                                    .flex_1()
                                    .child(
                                        text(name, 15., c.text)
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .truncate(),
                                    )
                                    .child(text(details, 13., c.muted).truncate()),
                            ),
                    )
                    .child(
                        row(8.)
                            .flex_wrap()
                            .when(local || valid, |el| {
                                let (label, glyph) = if local {
                                    ("Automatic", "download")
                                } else {
                                    ("Local IPSW", "file")
                                };
                                el.child(secondary(label, glyph, c).on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        this.app.set_local_ipsw(!local);
                                        cx.notify();
                                    },
                                )))
                            })
                            .child(choose),
                    ),
            )
            .when(local, |el| {
                el.child(
                    row(9.)
                        .flex_wrap()
                        .children(
                            [
                                (Action::Verify, "Verify", "shield"),
                                (Action::Inspect, "Plan…", "file"),
                            ]
                            .into_iter()
                            .map(|(action, label, glyph)| {
                                secondary(label, glyph, c).when(!valid, |el| el.opacity(0.45)).when(
                                    valid,
                                    |el| {
                                        el.on_click(cx.listener(move |this, _, _, cx| {
                                            this.app.start(action);
                                            cx.notify();
                                        }))
                                    },
                                )
                            }),
                        )
                        .child(
                            secondary(
                                "Verification options",
                                if self.verification_open {
                                    "chevron-up"
                                } else {
                                    "chevron-down"
                                },
                                c,
                            )
                            .aria_expanded(self.verification_open)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.verification_open = !this.verification_open;
                                cx.notify();
                            })),
                        ),
                )
                .when(self.verification_open, |el| el.child(self.verification_options(c, cx)))
            })
            .when(!local && firmware.is_some(), |el| {
                el.child(
                    row(8.)
                        .flex_wrap()
                        .child(
                            secondary(
                                if firmware.is_some_and(Result::is_err) {
                                    "Retry"
                                } else {
                                    "Refresh"
                                },
                                "restore",
                                c,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.app.refresh_firmware(true);
                                cx.notify();
                            })),
                        )
                        .when(firmware.is_some_and(Result::is_ok), |el| {
                            el.child(secondary("Download", "download", c).on_click(cx.listener(
                                |this, _, _, cx| {
                                    this.app.start(Action::Download);
                                    cx.notify();
                                },
                            )))
                        }),
                )
            });
        column(10.)
            .flex_none()
            .child(
                row(9.)
                    .justify_between()
                    .child(heading("Firmware", 17., c.text))
                    .child(open),
            )
            .child(body)
            .when(!local, |el| {
                el.when_some(firmware.and_then(|r| r.as_ref().err()), |el, error| {
                    el.child(text(error.clone(), 13., c.danger))
                })
            })
    }

    fn setup(&self, width: f32, c: Colors, cx: &Context<Self>) -> Div {
        let erase = self.mode == Action::Restore;
        let blocked = self.app.blocked_reason();
        let enabled = blocked.is_none() && !self.app.picking;
        let small = width < 585.;
        column(19.)
            .flex_none()
            .child(self.firmware(small, c, cx))
            .child(column(10.).child(heading("Restore method", 17., c.text)).child(
                row(14.).items_stretch().when(small, |el| el.flex_col()).children(
                    [Action::Revive, Action::Restore].into_iter().map(|mode| {
                        let selected = mode == self.mode;
                        let danger = mode == Action::Restore;
                        let label = if danger { "Full restore" } else { "Revive" };
                        let description = if danger {
                            "Erase all data and reinstall macOS."
                        } else {
                            "Update firmware and recoveryOS without erasing data."
                        };
                        let accent = if danger { c.danger } else { c.accent };
                        let border = if selected { accent } else { c.edge };
                        let fill = if !selected {
                            c.surface
                        } else if danger {
                            c.warning
                        } else {
                            c.selected
                        };
                        control(label, true)
                            .role(Role::RadioButton)
                            .aria_toggled(selected.into())
                            .when(!small, |el| el.flex_1().min_w_0())
                            .flex_col()
                            .items_start()
                            .justify_start()
                            .p(px(15.))
                            .rounded(px(13.))
                            .bg(rgb(fill))
                            .border_color(rgb(border))
                            .when(!selected, |el| el.hover(move |el| el.bg(rgb(c.hover))))
                            .child(
                                row(10.)
                                    .w_full()
                                    .child(icon(
                                        if danger { "erase" } else { "shield" },
                                        21.,
                                        if selected { accent } else { c.muted },
                                    ))
                                    .child(heading(label, 15., c.text).flex_1())
                                    .child(
                                        row(0.)
                                            .justify_center()
                                            .rounded_full()
                                            .size(px(17.))
                                            .border_1()
                                            .border_color(rgb(if selected {
                                                accent
                                            } else {
                                                c.muted
                                            }))
                                            .when(selected, |el| {
                                                el.child(
                                                    div()
                                                        .rounded_full()
                                                        .size(px(9.))
                                                        .bg(rgb(accent)),
                                                )
                                            }),
                                    ),
                            )
                            .child(text(tr(description), 14., c.muted).w_full())
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.mode = mode;
                                cx.notify();
                            }))
                    }),
                ),
            ))
            .child(
                row(12.)
                    .justify_end()
                    .when(small, |el| el.flex_col().items_start())
                    .border_t_1()
                    .border_color(rgb(c.edge))
                    .pt(px(20.))
                    .when_some(blocked, |el, reason| {
                        el.child(
                            row(8.)
                                .when(!small, |el| el.flex_1().min_w_0())
                                .child(icon("info", 16., c.muted))
                                .child(text(tr(reason), 13., c.muted).min_w_0().flex_1()),
                        )
                    })
                    .child(
                        primary(
                            if erase {
                                "Erase and restore"
                            } else {
                                "Start Revive"
                            },
                            erase,
                            enabled,
                        )
                        .when(enabled, |el| {
                            el.on_click(cx.listener(|this, _, window, cx| {
                                this.app.request_confirmation(this.mode);
                                window.focus(&this.focus, cx);
                                cx.notify();
                            }))
                        }),
                    ),
            )
    }

    fn review(&self, pending: &Confirmation, c: Colors, cx: &Context<Self>) -> Div {
        let app = &self.app;
        let erase = pending.action == Action::Restore;
        let blocked = app.blocked_reason();
        let ready = pending.ready(app.target()) && blocked.is_none();
        let color = if erase { c.danger } else { c.accent };
        let (question, warning, consent, label) = if erase {
            (
                "Erase and restore this Mac?",
                "All data on this Mac will be erased.",
                "I agree to erase all data on this Mac",
                "Erase Mac",
            )
        } else {
            (
                "Start Revive?",
                "Firmware and recoveryOS will be updated. The disk will not be erased.",
                "I agree to update firmware and recoveryOS",
                "Start Revive",
            )
        };
        let firmware = if app.setup.use_local_ipsw {
            app.setup.ipsw.clone()
        } else {
            app.selected_firmware()
                .and_then(|result| result.as_ref().ok())
                .map_or_else(
                    || tr("Apple firmware catalog"),
                    |r| trf("Version {}, build {}", &[&r.version, &r.build]),
                )
        };
        let model = self.photo_model.map_or("Mac", |m| m.name);
        column(19.)
            .flex_none()
            .child(
                panel(c)
                    .child(heading(question, 20., color))
                    .child(text(tr(warning), 15., c.text))
                    .child(text(format!("{model}, ECID {:016X}", pending.ecid), 14., c.text))
                    .child(text(firmware, 14., c.muted)),
            )
            .child(
                control(consent, true)
                    .role(Role::CheckBox)
                    .aria_toggled(pending.accepted.into())
                    .bg(rgb(if erase { c.warning } else { c.selected }))
                    .p(px(15.))
                    .justify_start()
                    .child(
                        row(0.)
                            .size(px(19.))
                            .justify_center()
                            .rounded(px(5.))
                            .border_1()
                            .border_color(rgb(color))
                            .when(pending.accepted, |el| el.child(icon("check", 16., color))),
                    )
                    .child(text(tr(consent), 14., c.text).min_w_0().flex_1())
                    .on_click(cx.listener(|this, _, _, cx| {
                        if let Some(pending) = this.app.confirmation.as_mut() {
                            pending.accepted = !pending.accepted;
                        }
                        cx.notify();
                    })),
            )
            .when_some(blocked, |el, reason| el.child(text(tr(reason), 14., c.danger)))
            .child(
                row(12.)
                    .justify_end()
                    .flex_wrap()
                    .child(
                        secondary("Cancel", "back", c)
                            .on_click(cx.listener(|this, _, w, cx| this.back(&Back, w, cx))),
                    )
                    .child(primary(label, erase, ready).when(ready, |el| {
                        el.on_click(cx.listener(|this, _, _, cx| {
                            this.app.confirm();
                            cx.notify();
                        }))
                    })),
            )
    }

    fn host(&self, c: Colors, cx: &Context<Self>) -> Option<Div> {
        let host = match &self.app.host {
            Ok(Some(host)) if host.needs_preparation() => host,
            Ok(_) => return None,
            Err(error) => {
                return Some(
                    panel(c)
                        .items_start()
                        .child(heading("Could not check Windows", 15., c.danger))
                        .child(text(error.clone(), 13., c.muted))
                        .child(secondary("Check again", "restore", c).on_click(cx.listener(
                            |this, _, _, cx| {
                                this.app.detect();
                                cx.notify();
                            },
                        ))),
                );
            }
        };
        let missing = !host.apple_driver_installed || !host.apple_kis_driver_installed;
        let mut info = panel(c).items_start().child(heading("Windows setup", 16., c.text));
        if missing {
            let msg = match (host.apple_driver_installed, host.apple_kis_driver_installed) {
                (false, false) => {
                    "The Apple USB and KIS drivers are missing. Both are included with Zalivka."
                }
                (false, _) => {
                    "The Apple USB driver is missing. Install the signed driver bundled with Zalivka; internet access and iTunes are not required."
                }
                _ => {
                    "The Apple KIS recovery driver is missing. Install the signed driver bundled with Zalivka."
                }
            };
            info = info.child(text(tr(msg), 14., c.muted));
        }
        if host.apple_service_running {
            info = info.child(text(
                tr("Setup will stop Apple Mobile Device Service to avoid USB conflicts."),
                14.,
                c.muted,
            ));
        }
        Some(
            info.child(
                row(12.)
                    .flex_wrap()
                    .child(
                        secondary(
                            if missing {
                                "Install missing drivers"
                            } else {
                                "Stop Apple service"
                            },
                            "usb",
                            c,
                        )
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.navigate(Page::Journal, window, cx);
                            this.app.start(Action::PrepareWindows);
                        })),
                    )
                    .child(text(tr("Windows will request administrator access."), 13., c.muted)),
            ),
        )
    }
}

impl Render for Zalivka {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let _language = self.app.localization.enter();
        self.refresh_photo(cx);
        let dark = match self.theme {
            Theme::Dark => true,
            Theme::Light => false,
            Theme::System => matches!(
                window.appearance(),
                gpui::WindowAppearance::Dark | gpui::WindowAppearance::VibrantDark
            ),
        };
        let c = if dark { DARK } else { LIGHT };
        let viewport = f32::from(window.viewport_size().width);
        let compact = viewport < 885.;
        let padding = if compact { 22. } else { 36. };
        let width = (viewport - if compact { 66. } else { 212. } - 2. * padding).min(890.);
        let app = &self.app;
        let (id, title, body) = if let Some(pending) = &app.confirmation {
            ("review", "Confirmation", self.review(pending, c, cx))
        } else if let Some(plan) = app.setup.plan.as_deref() {
            ("plan", "Restore plan", self.plan(plan, width, c, cx))
        } else {
            match app.page {
                Page::Settings if app.job.is_none() => {
                    ("settings", "Settings", self.settings(width, c, cx))
                }
                Page::Journal => ("journal", "Journal", self.journal(c, cx)),
                _ if app.job.is_some() => ("progress", "Operation in progress", div()),
                _ => {
                    let setup = column(18.)
                        .flex_none()
                        .child(self.devices(width, c, cx))
                        .children(self.host(c, cx))
                        .child(self.setup(width, c, cx));
                    ("setup", "Mac restore", setup)
                }
            }
        };
        let header = heading(title, if width < 500. { 21. } else { 26. }, c.text);
        let content = column(17.)
            .flex_none()
            .when_some(app.notice.as_ref(), |el, notice| el.child(self.notification(notice, c, cx)))
            .when_some(app.job.as_ref(), |el, job| el.child(Self::activity(job, width, c, cx)))
            .child(body);
        row(0.)
            .id("zalivka")
            .size_full()
            .bg(rgb(c.bg))
            .text_color(rgb(c.text))
            .when(cfg!(windows), |el| el.font_family("Segoe UI"))
            .track_focus(&self.focus)
            .on_action(cx.listener(|_, _: &Next, w, cx| w.focus_next(cx)))
            .on_action(cx.listener(|_, _: &Previous, w, cx| w.focus_prev(cx)))
            .on_action(cx.listener(Self::back))
            .on_drop(cx.listener(Self::dropped))
            .child(self.sidebar(compact, c, cx))
            .child(
                column(0.)
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .when(cfg!(windows), |el| el.child(titlebar(window, c)))
                    .child(
                        column(0.)
                            .id(id)
                            .flex_1()
                            .min_h_0()
                            .overflow_y_scroll()
                            .items_center()
                            .child(
                                column(21.)
                                    .flex_none()
                                    .w(px(width))
                                    .pt(px(if cfg!(windows) { 5. } else { 27. }))
                                    .pb(px(28.))
                                    .child(header)
                                    .child(content.with_animation(
                                        id,
                                        Animation::new(Duration::from_millis(170)),
                                        |el, delta| el.opacity(0.65 + 0.35 * delta),
                                    )),
                            ),
                    ),
            )
    }
}
