use gpui::{Image, ImageFormat, IntoElement, Styled, Svg, img, px, rgb, svg};
use std::sync::{Arc, LazyLock};

pub(super) fn icon(name: &'static str, size: f32, color: u32) -> Svg {
    let path = match name {
        "restore" => "M3 4v6h6M3.3 10a9 9 0 1 1 1.3 7",
        "journal" => "M5 4h14q2 0 2 2v12q0 2-2 2H5q-2 0-2-2V6q0-2 2-2ZM7 9l3 3-3 3m6 0h4",
        "chevron-up" => "M5 15l7-7 7 7",
        "chevron-down" => "M5 9l7 7 7-7",
        "usb" => "M9 3v5m6-5v5M5 8h14M6 8v3a6 6 0 0 0 12 0V8m-6 9v5",
        "pulse" => "M2 12h5l3-9 4 18 3-9h5",
        "settings" => {
            "M3 6h4m4 0h10M3 12h10m4 0h4M3 18h4m4 0h10M11 6a2 2 0 1 1-4 0 2 2 0 1 1 4 0M17 12a2 2 0 1 1-4 0 2 2 0 1 1 4 0M11 18a2 2 0 1 1-4 0 2 2 0 1 1 4 0"
        }
        "shield" => "M12 2q4 3 9 3c0 9-2 14-9 17C5 19 3 14 3 5q5 0 9-3ZM8 12l3 3 5-6",
        "erase" => "M8 20l-5-5q-1-1 0-2L13 3q1-1 2 0l6 6q1 1 0 2l-9 9H8Zm-1-11 8 8m-3 3h10",
        "check" => "M4 12l5 5L20 6",
        "arrow" => "M3 12h18m-7-7 7 7-7 7",
        "back" => "M21 12H3m7-7-7 7 7 7",
        "up-right" => "M5 19 19 5M6 5h13v13",
        "folder" => "M2 7q0-2 2-2h5l3 3h8q2 0 2 2v8q0 2-2 2H4q-2 0-2-2Z",
        "download" => "M12 3v12m-5-5 5 5 5-5M3 15v4q0 2 2 2h14q2 0 2-2v-4",
        "copy" => {
            "M10 9h9q2 0 2 2v9q0 2-2 2h-9q-2 0-2-2v-9q0-2 2-2ZM4 15q-2 0-2-2V4q0-2 2-2h9q2 0 2 2v1"
        }
        "file" => "M13 2H6q-2 0-2 2v16q0 2 2 2h12q2 0 2-2V9l-7-7v7h7M8 13h8m-8 4h6",
        "info" => "M21.5 12a9.5 9.5 0 1 1-19 0 9.5 9.5 0 0 1 19 0ZM12 8v.1m0 3.4v5",
        "close" => "M5 5l14 14m0-14L5 19",
        "min" => "M4 12h16",
        "max" => "M5 5h14v14H5Z",
        "unmax" => "M4 8h12v12H4ZM8 8V4h12v12h-4",
        "clock" => "M21.5 12a9.5 9.5 0 1 1-19 0 9.5 9.5 0 0 1 19 0ZM12 6v6l4 2.5",
        _ => unreachable!("unknown icon {name}"),
    };
    let data = format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24"><path d="{path}" fill="none" stroke="black" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"/></svg>"#
    );
    svg()
        .data(data.as_bytes())
        .size(px(size))
        .flex_none()
        .text_color(rgb(color))
}

pub(super) fn os_icon() -> impl IntoElement {
    // The Svg element is a monochrome mask. Decode the artwork in color at 3x.
    static OS: LazyLock<Arc<Image>> = LazyLock::new(|| {
        let art = br##"<svg xmlns="http://www.w3.org/2000/svg" width="132" height="132" viewBox="0 0 44 44">
        <defs>
          <linearGradient id="sky" x2="0.8" y2="1">
            <stop stop-color="#F1ACFC"/><stop offset=".46" stop-color="#876AFF"/><stop offset="1" stop-color="#002589"/>
          </linearGradient>
          <linearGradient id="wave" x2=".28" y2="1">
            <stop stop-color="#BCFAFF"/><stop offset=".3" stop-color="#30DFFF"/><stop offset="1" stop-color="#0856EB"/>
          </linearGradient>
          <linearGradient id="sea" x2=".35" y2="1">
            <stop stop-color="#808CFF"/><stop offset=".54" stop-color="#2151DB"/><stop offset="1" stop-color="#102084"/>
          </linearGradient>
          <clipPath id="frame"><rect width="44" height="44" rx="11"/></clipPath>
        </defs>
        <g clip-path="url(#frame)">
          <rect width="44" height="44" fill="url(#sky)"/>
          <path d="M0 10C15 9 23 38 44 9V44H0Z" fill="url(#sea)"/>
          <path d="M0 37C27 37 25 6 44 7V44H0Z" fill="url(#wave)"/>
          <path d="M0 15C13 13 14 44 44 23V44H0Z" fill="url(#sea)"/>
          <path d="M0 39C20 29 30 47 44 25V44H0Z" fill="url(#wave)"/>
        </g></svg>"##;
        Arc::new(Image::from_bytes(ImageFormat::Svg, art.to_vec()))
    });
    img(OS.clone()).size(px(44.)).flex_none()
}
