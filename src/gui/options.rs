//! Settings and offline IPSW planning for the desktop client.
use super::{
    Action, Page, Picker, Setup,
    desktop::{Back, Theme, Zalivka},
    icons::icon,
    setup::PlanSetup,
    ui::{Colors, column, control, heading, panel, primary, row, secondary, text},
};
use crate::cli::PlanTarget;
use gpui::{
    Context, Div, IntoElement, Role, Stateful, WeakEntity, Window, div, prelude::*, px, rgb,
};
use zalivka::{
    ipsw::{Behavior, IdentitySummary},
    localization::{format as trf, text as tr},
};

fn choice(label: &'static str, selected: bool, c: Colors) -> Stateful<Div> {
    control(label, true)
        .h(px(36.))
        .px(px(13.))
        .role(Role::RadioButton)
        .aria_toggled(selected.into())
        .bg(rgb(if selected { c.selected } else { c.bg }))
        .border_color(rgb(if selected { c.accent } else { c.edge }))
        .when(!selected, |el| el.hover(move |el| el.bg(rgb(c.hover))))
        .child(heading(label, 13., if selected { c.accent } else { c.text }))
}

fn radio_row(row: Stateful<Div>, label: String, selected: bool, c: Colors) -> Stateful<Div> {
    row.role(Role::RadioButton)
        .aria_label(label)
        .aria_toggled(selected.into())
        .border_1()
        .border_color(rgb(if selected { c.accent } else { c.edge }))
        .bg(rgb(if selected { c.selected } else { c.bg }))
        .focusable()
        .tab_stop(true)
        .cursor_pointer()
        .focus_visible(move |el| el.border_color(rgb(c.accent)))
        .when(!selected, |el| el.hover(move |el| el.bg(rgb(c.hover))))
}

pub(super) fn checkbox(label: &'static str, checked: bool, c: Colors) -> Stateful<Div> {
    control(label, true)
        .justify_start()
        .py(px(5.))
        .role(Role::CheckBox)
        .aria_toggled(checked.into())
        .child(
            row(0.)
                .flex_none()
                .size(px(19.))
                .justify_center()
                .rounded(px(5.))
                .border_1()
                .border_color(rgb(if checked { c.accent } else { c.muted }))
                .when(checked, |el| el.bg(rgb(c.selected)).child(icon("check", 14., c.accent))),
        )
        .child(text(tr(label), 14., c.text).flex_1().min_w_0())
}

// Each field owns only its focus and cursor. The controller remains the source
// of truth for paths chosen in file dialogs and values reset after an operation.
#[derive(Clone, Copy, PartialEq)]
enum Field {
    Cache,
    Checksum,
    ArchiveKey,
    PrivateKey,
    Search,
}

impl Field {
    fn value_mut(self, setup: &mut Setup) -> Option<&mut String> {
        Some(match self {
            Self::Cache => &mut setup.cache,
            Self::Checksum => &mut setup.verification.checksum,
            Self::ArchiveKey => &mut setup.verification.aea_key,
            Self::PrivateKey => &mut setup.verification.private_key,
            Self::Search => &mut setup.plan.as_mut()?.search,
        })
    }
}

#[derive(Default)]
struct Cursor {
    offset: Option<usize>,
    all: bool,
}

impl Cursor {
    fn edit(&mut self, value: &mut String, key: &str, input: Option<String>) -> bool {
        let at = value.floor_char_boundary(self.offset.unwrap_or(value.len()));
        let prev = value.floor_char_boundary(at.saturating_sub(1));
        let next = value.ceil_char_boundary(at + 1);
        let selected = if self.all { 0..value.len() } else { at..at };
        match key {
            "left" | "right" | "home" | "end" => {
                self.offset = match key {
                    "home" => Some(0),
                    "left" => Some(if self.all { 0 } else { prev }),
                    "right" if !self.all => Some(next),
                    _ => None,
                };
            }
            "backspace" | "delete" => {
                let range = if self.all {
                    selected
                } else if key == "backspace" {
                    prev..at
                } else {
                    at..next
                };
                self.offset = Some(range.start);
                value.replace_range(range, "");
            }
            _ => {
                let Some(mut insert) = input else {
                    return false;
                };
                insert.retain(|ch| !ch.is_control());
                if insert.is_empty() {
                    return false;
                }
                self.offset = Some(selected.start + insert.len());
                value.replace_range(selected, &insert);
            }
        }
        self.all = false;
        true
    }
}

#[derive(IntoElement)]
struct Input {
    owner: WeakEntity<Zalivka>,
    field: Field,
    label: &'static str,
    hint: String,
    value: String,
    c: Colors,
}

impl RenderOnce for Input {
    fn render(self, window: &mut Window, cx: &mut gpui::App) -> impl IntoElement {
        let Self { owner, field, label, hint, value, c } = self;
        let cursor = window
            .use_keyed_state((label, 0usize), cx, |_, cx| (cx.focus_handle(), Cursor::default()));
        let (focus, state) = cursor.read(cx);
        let focus = focus.clone();
        let active = focus.is_focused(window);
        let all = active && state.all;
        let at = value.floor_char_boundary(state.offset.unwrap_or(value.len()));
        let secret = field == Field::ArchiveKey;
        let visible = |s: &str| {
            if secret {
                "•".repeat(s.chars().count())
            } else {
                s.to_owned()
            }
        };
        row(1.)
            .id(label)
            .role(Role::TextInput)
            .aria_label(tr(label))
            .track_focus(&focus)
            .tab_stop(true)
            .cursor_text()
            .flex_1()
            .min_w_0()
            .h(px(37.))
            .px(px(10.))
            .rounded(px(8.))
            .bg(rgb(c.bg))
            .border_1()
            .border_color(rgb(c.edge))
            .focus(move |el| el.border_color(rgb(c.accent)))
            .when(!active || all, |el| {
                el.child(if value.is_empty() {
                    text(hint, 13., c.muted).truncate()
                } else {
                    text(visible(&value), 14., c.text)
                        .truncate()
                        .text_ellipsis_middle()
                        .when(all, |el| el.bg(rgb(c.selected)))
                })
            })
            .when(active && !all, |el| {
                el.child(
                    text(visible(&value[..at]), 14., c.text)
                        .min_w_0()
                        .truncate()
                        .text_ellipsis_start(),
                )
                .child(div().flex_none().w(px(1.)).h(px(18.)).bg(rgb(c.accent)))
                .child(text(visible(&value[at..]), 14., c.text).min_w_0().truncate())
            })
            .on_click({
                let cursor = cursor.clone();
                move |_, window, cx| {
                    window.focus(&focus, cx);
                    cursor.update(cx, |(_, state), cx| {
                        *state = Cursor::default();
                        cx.notify();
                    });
                }
            })
            .on_key_down(move |event, _, cx| {
                let _ = owner.update(cx, |view, cx| {
                    if view.app.job.is_some() || view.app.picking {
                        return;
                    }
                    let Some(value) = field.value_mut(&mut view.app.setup) else {
                        return;
                    };
                    cursor.update(cx, |(_, state), cx| {
                        let key = &event.keystroke;
                        let shortcut = key.modifiers.secondary(cx);
                        let handled = match key.key.as_str() {
                            "a" if shortcut => {
                                state.all = true;
                                true
                            }
                            "c" | "x" if shortcut && state.all && !secret => {
                                cx.write_to_clipboard(gpui::ClipboardItem::new_string(
                                    value.clone(),
                                ));
                                if key.key == "x" {
                                    state.edit(value, "delete", None);
                                }
                                true
                            }
                            "v" if shortcut => {
                                let input = cx.read_from_clipboard().and_then(|item| item.text());
                                state.edit(value, "paste", input)
                            }
                            _ if !shortcut && !key.modifiers.platform => {
                                state.edit(value, &key.key, key.key_char.clone())
                            }
                            _ => false,
                        };
                        if handled {
                            cx.stop_propagation();
                        }
                    });
                    cx.notify();
                });
            })
    }
}

impl Zalivka {
    fn option_field(&self, field: Field, c: Colors, cx: &Context<Self>) -> Div {
        let setup = &self.app.setup;
        let keys = &setup.verification;
        let (label, hint, value, picker) = match field {
            Field::Cache => {
                ("Firmware folder", "Default", setup.cache.as_str(), Some(Picker::Cache))
            }
            Field::Checksum => (
                "Trusted archive checksum",
                "SHA-1 or SHA-256 in hex",
                keys.checksum.as_str(),
                None,
            ),
            Field::ArchiveKey => {
                ("AEA archive key", "32 bytes in hex", keys.aea_key.as_str(), None)
            }
            Field::PrivateKey => (
                "AEA private key (PKCS#8 PEM)",
                ".pem",
                keys.private_key.as_str(),
                Some(Picker::AeaPrivateKey),
            ),
            Field::Search => (
                "Target",
                "Search by index, device class, CPID or BDID",
                setup.plan.as_ref().map_or("", |plan| &plan.search),
                None,
            ),
        };
        let enabled = match field {
            Field::ArchiveKey => keys.private_key.trim().is_empty(),
            Field::PrivateKey => keys.aea_key.trim().is_empty(),
            _ => true,
        };
        if !enabled {
            return heading(label, 14., c.muted);
        }
        let line = row(8.)
            .id(("option", field as usize))
            .child(Input {
                owner: cx.weak_entity(),
                field,
                label,
                hint: tr(hint),
                value: value.to_owned(),
                c,
            })
            .when(!value.is_empty(), |el| {
                el.child(
                    control("Clear", true)
                        .size(px(32.))
                        .hover(move |el| el.bg(rgb(c.hover)))
                        .child(icon("close", 15., c.muted))
                        .on_click(cx.listener(move |view, _, _, cx| {
                            if let Some(value) = field.value_mut(&mut view.app.setup) {
                                value.clear();
                                cx.notify();
                            }
                        })),
                )
            })
            .when_some(picker, |el, picker| {
                el.child(
                    secondary(
                        if field == Field::Cache {
                            "Browse"
                        } else {
                            "File"
                        },
                        "folder",
                        c,
                    )
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.app.pick(picker);
                        cx.notify();
                    })),
                )
            });
        column(6.).child(heading(label, 14., c.text)).child(line)
    }

    fn key_fields(&self, c: Colors, cx: &Context<Self>) -> Div {
        column(12.)
            .child(self.option_field(Field::ArchiveKey, c, cx))
            .child(self.option_field(Field::PrivateKey, c, cx))
    }

    pub(super) fn settings(&self, width: f32, c: Colors, cx: &Context<Self>) -> Div {
        let pref = self.app.localization.preference();
        let languages = std::iter::once(("system".to_string(), tr("System default")))
            .chain(self.app.localization.languages());
        let language =
            row(7.).flex_wrap().children(languages.enumerate().map(|(i, (id, name))| {
                let selected = id == pref;
                radio_row(row(0.).id(("language", i)), name.clone(), selected, c)
                    .h(px(36.))
                    .px(px(13.))
                    .rounded(px(9.))
                    .child(text(name, 13., if selected { c.accent } else { c.text }))
                    .on_click(cx.listener(move |view, _, _, cx| {
                        if id != view.app.localization.preference() {
                            view.app.localization.select(&id);
                            if let Err(error) = view.app.localization.save_preference() {
                                view.app.error("Language applied but not saved", error);
                            }
                            cx.notify();
                        }
                    }))
            }));
        let themes = row(7.).flex_wrap().children(
            [
                (Theme::System, "System default"),
                (Theme::Light, "Light"),
                (Theme::Dark, "Dark"),
            ]
            .into_iter()
            .map(|(theme, label)| {
                choice(label, self.theme == theme, c).on_click(cx.listener(
                    move |view, _, _, cx| {
                        view.set_theme(theme, cx);
                    },
                ))
            }),
        );
        let appearance = row(14.).items_start().when(width < 755., |el| el.flex_col()).children(
            [("Language", language), ("Appearance", themes)].map(|(label, choices)| {
                column(8.)
                    .min_w_0()
                    .when(width >= 755., |el| el.flex_1())
                    .when(width < 755., |el| el.w_full())
                    .child(heading(label, 15., c.text))
                    .child(choices)
            }),
        );
        column(16.)
            .flex_none()
            .child(panel(c).child(appearance))
            .child(panel(c).child(self.option_field(Field::Cache, c, cx)).child(text(
                tr("Downloaded firmware is saved here."),
                13.,
                c.muted,
            )))
            .child(self.usb_settings(width, c, cx))
    }

    pub(super) fn verification_options(&self, c: Colors, cx: &Context<Self>) -> Div {
        let online = checkbox(
            "Allow downloading public FCS keys from Apple",
            self.app.setup.verification.online,
            c,
        )
        .on_click(cx.listener(|view, _, _, cx| {
            let online = &mut view.app.setup.verification.online;
            *online = !*online;
            cx.notify();
        }));
        column(12.)
            .border_t_1()
            .border_color(rgb(c.edge))
            .pt(px(12.))
            .child(self.option_field(Field::Checksum, c, cx))
            .child(self.key_fields(c, cx))
            .child(online)
            .child(text(
                tr("Checksum and online access apply only to Verify. Local keys can also be used for a plan."),
                13., c.muted,
            ))
    }

    fn usb_settings(&self, width: f32, c: Colors, cx: &Context<Self>) -> Div {
        let title = if cfg!(windows) {
            "USB and drivers"
        } else if cfg!(target_os = "linux") {
            "USB access"
        } else {
            "Diagnostics"
        };
        let narrow = width < 555.;
        let entry = |symbol, title, detail: &'static str, button: Stateful<Div>| {
            let name = heading(title, 15., c.text);
            let detail = text(tr(detail), 13., c.muted).w_full();
            let content = if narrow {
                column(6.)
                    .child(row(10.).child(name.flex_1().min_w_0()).child(button))
                    .child(detail)
            } else {
                row(20.)
                    .child(column(4.).flex_1().min_w_0().child(name).child(detail))
                    .child(button)
            };
            row(12.)
                .items_start()
                .border_t_1()
                .border_color(rgb(c.edge))
                .pt(px(16.))
                .child(icon(symbol, 20., c.accent).mt(px(if narrow { 8. } else { 1. })))
                .child(content.flex_1().min_w_0())
        };
        let enabled = !self.app.picking;
        let button = |label, danger| {
            control(label, enabled)
                .min_w(px(122.))
                .h(px(36.))
                .px(px(12.))
                .bg(rgb(if danger { c.warning } else { c.surface }))
                .border_color(rgb(if danger { c.warning } else { c.edge }))
                .child(heading(label, 14., if danger { c.danger } else { c.text }))
                .when(enabled, |el| {
                    el.hover(move |el| {
                        if danger {
                            el.border_color(rgb(c.danger))
                        } else {
                            el.bg(rgb(c.hover))
                        }
                    })
                })
        };
        let command = |action: Action, symbol, label, description: &'static str| {
            let title = match action {
                Action::InstallUdev => "Install USB access rules",
                Action::EnterDfu => "Automatic DFU entry",
                _ => action.labels().title,
            };
            let button = button(label, action == Action::ResetDrivers)
                .aria_label(format!("{} — {}", tr(label), tr(title)))
                .when(enabled, |el| {
                    el.on_click(cx.listener(move |view, _, window, cx| {
                        view.navigate(Page::Journal, window, cx);
                        view.app.start(action);
                    }))
                });
            entry(symbol, title, description, button)
        };
        let mut section = panel(c).gap(px(16.)).child(heading(title, 17., c.text)).child(command(
            Action::Doctor,
            "pulse",
            "Check",
            "Checks USB access to Apple devices and shows the results in the journal.",
        ));
        if cfg!(windows) {
            section = section.child(command(
                Action::PrepareWindows,
                "download",
                "Set up",
                "Installs missing drivers and stops Apple Mobile Device Service.",
            ));
            if let Ok(Some(host)) = &self.app.host
                && host.apple_service_installed
            {
                let detail = if host.apple_service_running {
                    "The service is running. Stop it with Windows setup or uninstall Apple Mobile Device Support."
                } else {
                    "The service is stopped. If it restarts, uninstall Apple Mobile Device Support."
                };
                let apps = button("Apps", false)
                    .aria_label(tr("Open Windows apps to uninstall"))
                    .when(enabled, |el| {
                        el.on_click(cx.listener(|view, _, _, cx| {
                            if let Err(error) = zalivka::drivers::open_installed_apps() {
                                view.app.error("Could not open Windows apps", error);
                                cx.notify();
                            }
                        }))
                    });
                section =
                    section.child(entry("settings", "Apple Mobile Device Service", detail, apps));
            }
            section = section.child(command(
                Action::ResetDrivers, "restore", "Reset",
                "Removes DFU, Recovery and Restore records even for disconnected devices and reinstalls the drivers. Reconnect your Mac and enter DFU mode again.",
            ));
        } else if cfg!(target_os = "linux") {
            section = section.child(command(
                Action::InstallUdev, "shield", "Install",
                "Allow your Linux user to access Apple USB devices. The system will request administrator access.",
            ));
        } else if cfg!(all(target_os = "macos", target_arch = "aarch64"))
            && !self.app.devices.iter().any(|d| d.mode.can_restore())
        {
            section = section.child(command(
                Action::EnterDfu, "usb", "Enter DFU mode",
                "Connect an Apple silicon Mac directly to the DFU ports of both Macs. This restarts the connected Mac.",
            ));
        }
        section
    }

    pub(super) fn plan(&self, plan: &PlanSetup, width: f32, c: Colors, cx: &Context<Self>) -> Div {
        let connected = self.app.target().filter(|d| d.mode.can_restore()).map(|d| d.ecid);
        let blocked = plan.blocked_reason(connected);
        let ready = !self.app.picking && blocked.is_none();
        let version = trf(
            "Version {}, build {}",
            &[
                plan.firmware.version.as_deref().unwrap_or("?"),
                plan.firmware.build.as_deref().unwrap_or("?"),
            ],
        );
        let modes = row(8.).flex_wrap().children(
            [(Behavior::Update, "Revive"), (Behavior::Erase, "Full restore")]
                .into_iter()
                .map(|(mode, label)| {
                    choice(label, plan.behavior == mode, c).on_click(cx.listener(
                        move |view, _, _, cx| {
                            if let Some(plan) = &mut view.app.setup.plan
                                && plan.behavior != mode
                            {
                                plan.behavior = mode;
                                plan.search.clear();
                                if !matches!(plan.target, Some(PlanTarget::Device(_))) {
                                    plan.select_unique();
                                }
                                cx.notify();
                            }
                        },
                    ))
                }),
        );
        let mut targets = panel(c).child(modes);
        let ids = plan
            .identities
            .iter()
            .filter(|id| id.restore_behavior == plan.behavior.name());
        let count = ids.clone().count();
        if count > 5 {
            targets = targets.child(self.option_field(Field::Search, c, cx));
        } else {
            targets = targets.child(heading("Target", 14., c.text));
        }
        let choices = plan_choices(connected, ids, &plan.search);
        let mut list = column(4.).id("plan-targets").overflow_y_scroll().max_h(px(202.));
        let mut found = false;
        for (index, (target, label)) in choices.enumerate() {
            found = true;
            let active = plan.target == Some(target);
            list = list.child(
                radio_row(row(9.).id(("plan-identity", index)), label.clone(), active, c)
                    .flex_none()
                    .rounded(px(8.))
                    .py(px(9.))
                    .px(px(10.))
                    .child(
                        text(label, 13., if active { c.accent } else { c.text }).flex_1().min_w_0(),
                    )
                    .when(active, |el| el.child(icon("check", 16., c.accent)))
                    .on_click(cx.listener(move |view, _, _, cx| {
                        if let Some(plan) = &mut view.app.setup.plan {
                            plan.target = Some(target);
                            cx.notify();
                        }
                    })),
            );
        }
        targets = if found {
            targets.child(list)
        } else {
            targets.child(text(
                tr(if count == 0 {
                    "This IPSW has no build identity for this operation."
                } else {
                    "No matches"
                }),
                14.,
                c.muted,
            ))
        };
        if let Some(reason) = blocked {
            let color = if matches!(plan.target, Some(PlanTarget::Device(_))) {
                c.danger
            } else {
                c.muted
            };
            targets = targets.child(text(tr(reason), 13., color));
        } else if let Some(PlanTarget::Device(ecid)) = plan.target {
            let label = trf("Mac, ECID {:016x}", &[&format!("{ecid:016x}")]);
            targets = targets.child(text(label, 13., c.accent));
        } else if let Some(id) = plan.selected_identity() {
            targets = targets.child(text(
                format!(
                    "[{}] {}. {}",
                    id.index,
                    id.device_class,
                    tr("Manual selection skips the hardware check.")
                ),
                13.,
                c.muted,
            ));
        }
        let filesystems = checkbox("Also check OS and recoveryOS images", plan.filesystems, c)
            .on_click(cx.listener(|view, _, _, cx| {
                if let Some(plan) = &mut view.app.setup.plan {
                    plan.filesystems = !plan.filesystems;
                    cx.notify();
                }
            }));
        column(16.)
            .flex_none()
            .child(text(version, 15., c.text))
            .child(text(
                tr("Checks local files without contacting Apple or starting a restore."),
                14.,
                c.muted,
            ))
            .child(targets)
            .child(
                panel(c)
                    .child(filesystems)
                    .when(plan.filesystems, |el| el.child(self.key_fields(c, cx))),
            )
            .child(
                row(10.)
                    .justify_between()
                    .when(width < 530., |el| el.flex_wrap())
                    .child(secondary("Cancel", "back", c).when(!self.app.picking, |el| {
                        el.on_click(cx.listener(|view, _, window, cx| {
                            view.back(&Back, window, cx);
                        }))
                    }))
                    .child(primary("Check plan", false, ready).when(ready, |el| {
                        el.on_click(cx.listener(|view, _, window, cx| {
                            view.app.start(Action::Plan);
                            view.navigate(Page::Restore, window, cx);
                        }))
                    })),
            )
    }
}

fn plan_choices<'a>(
    connected: Option<u64>,
    ids: impl Iterator<Item = &'a IdentitySummary>,
    query: &str,
) -> impl Iterator<Item = (PlanTarget, String)> {
    let query = query.trim().to_ascii_lowercase();
    let device = connected.map(|ecid| {
        (PlanTarget::Device(ecid), trf("Mac, ECID {:016x}", &[&format!("{ecid:016x}")]))
    });
    let offline = ids.map(|id| {
        let label = format!(
            "[{}] {} (CPID {:04x}, BDID {:02x}), {}",
            id.index, id.device_class, id.chip_id, id.board_id, id.variant
        );
        (PlanTarget::Identity(id.index), label)
    });
    device
        .into_iter()
        .chain(offline)
        .filter(move |(_, label)| query.is_empty() || label.to_ascii_lowercase().contains(&query))
}

#[test]
fn field_accepts_a_full_key_and_deletes_complete_characters() {
    let mut field = String::new();
    let mut cursor = Cursor::default();
    let key = "0abc".repeat(16);
    assert!(cursor.edit(&mut field, "paste", Some(format!("{key}\r\n"))));
    assert_eq!(field, key);
    cursor.edit(&mut field, "backspace", None);
    assert_eq!(field.len(), 63);
    cursor.all = true;
    cursor.edit(&mut field, "delete", None);
    assert!(field.is_empty());
    cursor.edit(&mut field, "paste", Some("диск💿".into()));
    cursor.edit(&mut field, "left", None);
    cursor.edit(&mut field, "backspace", None);
    assert_eq!(field, "дис💿");
    cursor.edit(&mut field, "delete", None);
    assert_eq!(field, "дис");
}

#[test]
fn plan_search_preserves_manifest_index_and_device() {
    let id = IdentitySummary {
        index: 42,
        chip_id: 0x8103,
        board_id: 0x0a,
        device_class: "j313ap".into(),
        variant: "Customer Update Install (IPSW)".into(),
        restore_behavior: "Update".into(),
        macos_variant: None,
        components: 2,
    };
    let choices = |query: &str| {
        plan_choices(Some(0xdead), std::iter::once(&id), query)
            .map(|(target, _)| target)
            .collect::<Vec<_>>()
    };
    assert_eq!(choices(" "), [PlanTarget::Device(0xdead), PlanTarget::Identity(42)]);
    for query in ["  J313Ap ", "42", "CPID 8103", "BDID 0A"] {
        assert_eq!(choices(query), [PlanTarget::Identity(42)]);
    }
    assert_eq!(choices("DEAD"), [PlanTarget::Device(0xdead)]);
    assert!(choices("missing").is_empty());
}
