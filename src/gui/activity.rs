use super::{
    Action, Job, Notice, Outcome, Page, Tone,
    desktop::Zalivka,
    elapsed_text, human_bytes,
    icons::icon,
    options::checkbox,
    transfer_stage,
    ui::{Colors, column, control, heading, panel, primary, row, secondary, text},
};
use gpui::{
    Context, Div, FontWeight, ListHorizontalSizingBehavior, Stateful, div, prelude::*, px,
    relative, rgb, uniform_list,
};
use std::time::{Duration, Instant};
use zalivka::{
    localization::{format as trf, text as tr},
    logging::Level,
};

fn progress(stage: String, fraction: Option<f32>, c: Colors) -> Div {
    let stage = text(stage, 14., c.text).font_weight(FontWeight::MEDIUM);
    let Some(value) = fraction else {
        return column(3.)
            .child(stage)
            .child(text(tr("Percentage unavailable"), 12., c.muted));
    };
    column(7.)
        .child(row(10.).child(stage.flex_1().min_w_0()).child(
            text(format!("{:.0}%", value * 100.), 15., c.accent).font_weight(FontWeight::SEMIBOLD),
        ))
        .child(
            div().h(px(7.)).bg(rgb(c.edge)).rounded_full().child(
                div()
                    .h_full()
                    .w(relative(value.clamp(0., 1.)))
                    .bg(rgb(c.accent))
                    .rounded_full(),
            ),
        )
}

fn logs_folder(c: Colors, cx: &Context<Zalivka>) -> Stateful<Div> {
    secondary("Open logs folder", "folder", c).on_click(cx.listener(|this, _, _, cx| {
        this.app.open_logs_folder();
        cx.notify();
    }))
}

impl Zalivka {
    pub(super) fn activity(job: &Job, width: f32, c: Colors, cx: &Context<Self>) -> Div {
        let now = Instant::now();
        let idle = now.duration_since(job.last_activity);
        let elapsed = elapsed_text(now.duration_since(job.started).as_secs());
        let mut header = row(10.)
            .flex_wrap()
            .justify_between()
            .child(heading(job.action.labels().title, if width < 500. { 16. } else { 19. }, c.text))
            .child(
                row(6.)
                    .child(icon("clock", 16., c.muted))
                    .child(text(tr("Elapsed"), 13., c.muted))
                    .child(text(elapsed, 14., c.text).font_weight(FontWeight::SEMIBOLD)),
            );
        if job.can_stop() {
            if job.context.cancelled() {
                header = header.child(text(tr("Stopping and saving progress…"), 13., c.muted));
            } else {
                let enabled = job.completion.is_none();
                header = header.child(
                    control("Stop", enabled)
                        .h(px(34.))
                        .px(px(13.))
                        .border_color(rgb(c.edge))
                        .child(heading("Stop", 13., c.danger))
                        .when(enabled, |el| {
                            el.hover(move |el| el.bg(rgb(c.warning))).on_click(cx.listener(
                                |this, _, _, cx| {
                                    this.app.stop();
                                    cx.notify();
                                },
                            ))
                        }),
                );
            }
        }

        let mut body = panel(c).flex_none().child(header);
        let phase = job.phase();
        if job.action.writes_device() || job.overall_fraction.is_some() || job.transfers.is_empty()
        {
            body = body.child(progress(phase, job.overall_fraction, c));
        } else if !job.transfers.values().any(|t| transfer_stage(&t.update.stage) == phase) {
            body = body.child(text(phase, 14., c.text));
        }
        if job.action.requires_admin() {
            let hint = match job.action {
                Action::EnterDfu => "Wait for the DFU operation to finish.",
                Action::InstallUdev => "Wait for the Linux USB access rules to be installed.",
                _ => "Wait for driver installation and the Windows service check to finish.",
            };
            body = body.child(text(tr(hint), 13., c.muted));
        } else if job.action.writes_device() {
            body = body.child(
                row(8.).child(icon("shield", 17., c.accent)).child(
                    heading("Keep the Mac connected until the operation finishes.", 13., c.text)
                        .flex_1()
                        .min_w_0(),
                ),
            );
        }
        if idle > Duration::from_secs(5) {
            body = body.child(text(
                trf("Waiting for a response, {}", &[&elapsed_text(idle.as_secs())]),
                13.,
                c.muted,
            ));
        }
        for transfer in job.transfers.values() {
            let update = &transfer.update;
            let mut size = human_bytes(update.completed);
            if let Some(total) = update.total {
                size.push_str(&trf(" of {}", &[&human_bytes(total)]));
            }
            let speed = format!("{:.1}", transfer.speed(now) / 1_048_576.);
            let remaining = transfer.remaining(now).map(elapsed_text).unwrap_or_else(|| "—".into());
            body = body.child(
                column(9.)
                    .pt(px(12.))
                    .border_t_1()
                    .border_color(rgb(c.edge))
                    .child(progress(transfer_stage(&update.stage), update.fraction(), c))
                    .child(
                        row(10.)
                            .flex_wrap()
                            .justify_between()
                            .child(text(trf("Transferred: {size}", &[&size]), 13., c.muted))
                            .children(
                                [
                                    ("Speed", trf("{:.1} MiB/s", &[&speed])),
                                    ("Time remaining", remaining),
                                ]
                                .into_iter()
                                .map(|(label, value)| {
                                    row(6.)
                                        .child(text(tr(label), 13., c.muted))
                                        .child(text(value, 13., c.text))
                                }),
                            ),
                    ),
            );
        }
        body
    }

    pub(super) fn notification(&self, notice: &Notice, c: Colors, cx: &Context<Self>) -> Div {
        let (symbol, color) = match notice.tone {
            Tone::Success => ("check", c.success),
            Tone::Error => ("info", c.danger),
            Tone::Neutral => ("info", c.accent),
        };
        let detail = notice.detail_text();
        let mut body = column(8.)
            .flex_1()
            .min_w_0()
            .child(text(tr(&notice.title), 15., color).font_weight(FontWeight::SEMIBOLD))
            .when(!detail.is_empty(), |el| {
                el.child(
                    div()
                        .id("notification-detail")
                        .max_h(px(150.))
                        .overflow_y_scroll()
                        .child(text(detail, 13., c.text)),
                )
            });
        let unlocked = !self.app.dialog_open();
        if matches!(notice.outcome, Some(Outcome::Downloaded { .. })) {
            let enabled = unlocked && self.app.job.is_none();
            body =
                body.child(primary("Use this IPSW", false, enabled).h(px(36.)).self_start().when(
                    enabled,
                    |el| {
                        el.on_click(cx.listener(|this, _, window, cx| {
                            this.app.select_download();
                            this.navigate(Page::Restore, window, cx);
                        }))
                    },
                ));
        } else if self.app.page != Page::Journal
            && let Some(Some(_)) = notice.outcome.as_ref().and_then(Outcome::report)
        {
            body = body.child(logs_folder(c, cx).self_start());
        } else if (notice.tone == Tone::Error || notice.outcome.is_some())
            && !self.app.logs.is_empty()
            && self.app.page != Page::Journal
            && unlocked
        {
            body = body.child(secondary("Open journal", "journal", c).self_start().on_click(
                cx.listener(|this, _, window, cx| this.navigate(Page::Journal, window, cx)),
            ));
        }
        panel(c)
            .flex_none()
            .when(notice.tone == Tone::Error, |el| el.bg(rgb(c.warning)))
            .child(
                row(10.)
                    .id("notification")
                    .items_start()
                    .child(icon(symbol, 20., color))
                    .child(body)
                    .child(
                        control("Dismiss notification", true)
                            .size(px(28.))
                            .hover(move |el| el.bg(rgb(c.hover)))
                            .child(icon("close", 16., c.muted))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.app.notice = None;
                                cx.notify();
                            })),
                    ),
            )
    }

    pub(super) fn journal(&self, c: Colors, cx: &Context<Self>) -> Div {
        let details = self.app.log_details;
        let count = self.app.journal_records(details).count();
        let (copy, symbol) = if matches!(self.copied, Some((Page::Journal, _))) {
            ("Copied", "check")
        } else {
            ("Copy", "copy")
        };
        let can_clear = self.app.job.is_none() && !self.app.logs.is_empty();
        let toolbar = row(8.)
            .flex_wrap()
            .child(
                checkbox("Technical details", details, c)
                    .h(px(36.))
                    .px(px(10.))
                    .hover(move |el| el.bg(rgb(c.hover)))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.app.log_details = !this.app.log_details;
                        this.copied = None;
                        cx.notify();
                    })),
            )
            .child(div().flex_1())
            .child(logs_folder(c, cx))
            .child(
                control(copy, count > 0)
                    .h(px(36.))
                    .px(px(13.))
                    .bg(rgb(c.surface))
                    .border_color(rgb(c.edge))
                    .child(icon(symbol, 16., c.muted))
                    .child(heading(copy, 13., c.text))
                    .when(count > 0, |el| {
                        el.hover(move |el| el.bg(rgb(c.hover))).on_click(cx.listener(
                            |this, _, _, cx| {
                                this.copy(this.app.journal_text(this.app.log_details), cx);
                            },
                        ))
                    }),
            )
            .child(
                control("Clear", can_clear)
                    .h(px(36.))
                    .px(px(10.))
                    .child(heading("Clear", 13., c.muted))
                    .when(can_clear, |el| {
                        el.hover(move |el| el.bg(rgb(c.hover))).on_click(cx.listener(
                            |this, _, _, cx| {
                                this.app.logs.clear();
                                this.copied = None;
                                cx.notify();
                            },
                        ))
                    }),
            );
        let body = panel(c).flex_none().child(toolbar);
        if count == 0 {
            return body.child(
                column(9.)
                    .items_center()
                    .py(px(42.))
                    .child(icon("journal", 24., c.muted))
                    .child(text(tr("Operation progress will appear here."), 14., c.muted)),
            );
        }

        // Newest first keeps live updates visible without moving the scroll offset.
        let widest = self
            .app
            .journal_records(details)
            .rev()
            .enumerate()
            .max_by_key(|(_, r)| r.message.chars().count() + r.source.chars().count().max(12))
            .map(|(index, _)| index);
        let entity = cx.entity();
        let list = uniform_list("journal-records", count, move |range, _, cx| {
            entity
                .read(cx)
                .app
                .journal_records(details)
                .rev()
                .skip(range.start)
                .take(range.len())
                .map(|r| {
                    let color = match r.level {
                        Level::Error => c.danger,
                        Level::Warning => c.accent,
                        Level::Info => c.text,
                        Level::Debug | Level::Trace => c.muted,
                    };
                    text(r.to_string(), 12., color)
                        .whitespace_nowrap()
                        .font_family(if cfg!(windows) {
                            "Consolas"
                        } else if cfg!(target_os = "macos") {
                            "Menlo"
                        } else {
                            "monospace"
                        })
                        .h(px(25.))
                        .line_height(px(25.))
                        .px(px(12.))
                })
                .collect()
        })
        .with_width_from_item(widest)
        .with_horizontal_sizing_behavior(ListHorizontalSizingBehavior::Unconstrained)
        .w_full()
        .h(px((count as f32 * 25.).min(if self.app.job.is_some() { 275. } else { 450. })));
        body.child(
            div()
                .bg(rgb(c.bg))
                .rounded(px(8.))
                .overflow_hidden()
                .py(px(8.))
                .child(list),
        )
    }
}
