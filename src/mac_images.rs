//! AppleDB model metadata for display only. Never used for firmware selection.
use crate::{device::DeviceInfo, net, storage};
use anyhow::{Context, Result, ensure};
use std::{fs::File, io::Read, path::Path, time::Duration};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacModel {
    pub identifier: &'static str,
    pub name: &'static str,
    pub chip: &'static str,
    image_path: &'static str,
}

impl MacModel {
    /// Run off the UI thread. Only the public catalog path goes to AppleDB.
    pub fn load_image<T>(self, decode: impl Fn(&[u8]) -> Option<T>) -> Result<T> {
        let path = storage::app_directory()
            .ok()
            .map(|dir| dir.join("mac-images").join(self.image_path));
        cached_image(
            path.as_deref(),
            || {
                let agent = net::agent();
                let url = format!("https://img.appledb.dev/device@256/{}", self.image_path);
                let request = agent
                    .configure_request(ureq::http::Request::get(url).body(Vec::new())?)
                    .timeout_global(Some(Duration::from_secs(8)))
                    .build();
                let mut response = net::send_http(&agent, &request)?;
                ensure!(response.status() == 200, "AppleDB returned {}", response.status());
                read_png(response.body_mut().as_reader())
            },
            decode,
        )
    }
}

fn read_png(reader: impl Read) -> Result<Vec<u8>> {
    let bytes = storage::read_limited(reader, 512 * 1024, "Mac image exceeds 512 KiB")?;
    // Check IHDR before the decoder allocates a pixel buffer.
    ensure!(
        bytes.starts_with(b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR") && bytes.len() >= 24,
        "invalid PNG header"
    );
    for &dimension in bytes[16..24].as_chunks::<4>().0 {
        ensure!((1..=256).contains(&u32::from_be_bytes(dimension)), "invalid PNG dimensions");
    }
    Ok(bytes)
}

fn cached_image<T>(
    path: Option<&Path>,
    fetch: impl FnOnce() -> Result<Vec<u8>>,
    decode: impl Fn(&[u8]) -> Option<T>,
) -> Result<T> {
    if let Some(path) = path
        && let Ok(file) = File::open(path)
        && let Ok(bytes) = read_png(file)
        && let Some(image) = decode(&bytes)
    {
        return Ok(image);
    }
    let bytes = fetch()?;
    let image = decode(&bytes).context("invalid Mac image")?;
    if let Some(path) = path {
        let _ = storage::write_atomic(path, &bytes);
    }
    Ok(image)
}

/// Match both hardware IDs, including the SoC encoded in a Port DFU board word.
/// T2 Macs use their iBridge IDs. See assets/mac-images/README.md for sources.
pub fn identify(device: &DeviceInfo) -> Option<MacModel> {
    by_hardware_ids(device.hardware_ids())
}

#[rustfmt::skip]
pub fn by_hardware_ids(ids: (u32, u32)) -> Option<MacModel> {
    let (identifier, name, chip, image_path) = match ids {
        (0x6000, 0x08) => ("MacBookPro18,3", "MacBook Pro 14″", "M1 Pro", "MacBookPro18,3/Space%20Gray.png"),
        (0x6000, 0x0a) => ("MacBookPro18,1", "MacBook Pro 16″", "M1 Pro", "MacBookPro18,1/Space%20Gray.png"),
        (0x6001, 0x04) => ("Mac13,1", "Mac Studio", "M1 Max", "Mac13,1/Silver.png"),
        (0x6001, 0x08) => ("MacBookPro18,4", "MacBook Pro 14″", "M1 Max", "MacBookPro18,3/Space%20Gray.png"),
        (0x6001, 0x0a) => ("MacBookPro18,2", "MacBook Pro 16″", "M1 Max", "MacBookPro18,1/Space%20Gray.png"),
        (0x6002, 0x0c) => ("Mac13,2", "Mac Studio", "M1 Ultra", "Mac13,1/Silver.png"),
        (0x6020, 0x02) => ("Mac14,12", "Mac mini", "M2 Pro", "Macmini9,1/Silver.png"),
        (0x6020, 0x04) => ("Mac14,9", "MacBook Pro 14″", "M2 Pro", "Mac14,5/Space%20Gray.png"),
        (0x6020, 0x06) => ("Mac14,10", "MacBook Pro 16″", "M2 Pro", "Mac14,6/Space%20Gray.png"),
        (0x6021, 0x04) => ("Mac14,5", "MacBook Pro 14″", "M2 Max", "Mac14,5/Space%20Gray.png"),
        (0x6021, 0x06) => ("Mac14,6", "MacBook Pro 16″", "M2 Max", "Mac14,6/Space%20Gray.png"),
        (0x6021, 0x0a) => ("Mac14,13", "Mac Studio", "M2 Max", "Mac13,1/Silver.png"),
        (0x6022, 0x08) => ("Mac14,8", "Mac Pro", "M2 Ultra", "MacPro7,1/Silver.png"),
        (0x6022, 0x0a) => ("Mac14,14", "Mac Studio", "M2 Ultra", "Mac13,1/Silver.png"),
        (0x6030, 0x04) => ("Mac15,6", "MacBook Pro 14″", "M3 Pro", "Mac15,6/Space%20Black.png"),
        (0x6030, 0x06) => ("Mac15,7", "MacBook Pro 16″", "M3 Pro", "Mac15,7/Space%20Black.png"),
        (0x6031, 0x44) => ("Mac15,8", "MacBook Pro 14″", "M3 Max", "Mac15,6/Space%20Black.png"),
        (0x6031, 0x46) => ("Mac15,9", "MacBook Pro 16″", "M3 Max", "Mac15,7/Space%20Black.png"),
        (0x6032, 0x44) => ("Mac15,14", "Mac Studio", "M3 Ultra", "Mac13,1/Silver.png"),
        (0x6034, 0x44) => ("Mac15,10", "MacBook Pro 14″", "M3 Max", "Mac15,6/Space%20Black.png"),
        (0x6034, 0x46) => ("Mac15,11", "MacBook Pro 16″", "M3 Max", "Mac15,7/Space%20Black.png"),
        (0x6040, 0x02) => ("Mac16,11", "Mac mini", "M4 Pro", "Mac16,10/Silver.png"),
        (0x6040, 0x04) => ("Mac16,8", "MacBook Pro 14″", "M4 Pro", "Mac15,6/Space%20Black.png"),
        (0x6040, 0x06) => ("Mac16,7", "MacBook Pro 16″", "M4 Pro", "Mac15,7/Space%20Black.png"),
        (0x6041, 0x02) => ("Mac16,9", "Mac Studio", "M4 Max", "Mac13,1/Silver.png"),
        (0x6041, 0x04) => ("Mac16,6", "MacBook Pro 14″", "M4 Max", "Mac15,6/Space%20Black.png"),
        (0x6041, 0x06) => ("Mac16,5", "MacBook Pro 16″", "M4 Max", "Mac15,7/Space%20Black.png"),
        (0x6050, 0x02) => ("Mac17,16", "Mac mini", "M5 Pro", "Mac16,10/Silver.png"),
        (0x6050, 0x04) => ("Mac17,11", "MacBook Pro 14″", "M5 Max", "Mac17,11/Space%20Black.png"),
        (0x6050, 0x06) => ("Mac17,10", "MacBook Pro 16″", "M5 Max", "Mac17,10/Space%20Black.png"),
        (0x6050, 0x08) => ("Mac17,9", "MacBook Pro 14″", "M5 Pro", "Mac15,6/Space%20Black.png"),
        (0x6050, 0x0a) => ("Mac17,7", "MacBook Pro 14″", "M5 Max", "Mac15,6/Space%20Black.png"),
        (0x6050, 0x0c) => ("Mac17,8", "MacBook Pro 16″", "M5 Pro", "Mac15,7/Space%20Black.png"),
        (0x6050, 0x0e) => ("Mac17,6", "MacBook Pro 16″", "M5 Max", "Mac15,7/Space%20Black.png"),
        (0x6050, 0x10) => ("Mac17,14", "Mac Studio", "M5 Max", "Mac13,1/Silver.png"),
        (0x6050, 0x12) => ("Mac17,15", "Mac Studio", "M5 Ultra", "Mac13,1/Silver.png"),
        (0x6050, 0x14) => ("Mac17,13", "MacBook Pro 14″", "M5 Pro", "Mac17,11/Space%20Black.png"),
        (0x6050, 0x16) => ("Mac17,12", "MacBook Pro 16″", "M5 Pro", "Mac17,10/Space%20Black.png"),
        (0x8012, 0x07) => ("MacBookPro15,3", "MacBook Pro 15″", "T2", "MacBookPro15,3-2018/Space%20Gray.png"),
        (0x8012, 0x0a) => ("iMacPro1,1", "iMac Pro 27″", "T2", "iMacPro1,1/Space%20Gray.png"),
        (0x8012, 0x0b) => ("MacBookPro15,1", "MacBook Pro 15″", "T2", "MacBookPro15,1-2018/Space%20Gray.png"),
        (0x8012, 0x0c) => ("MacBookPro15,2", "MacBook Pro 13″", "T2", "MacBookPro15,2-2018/Space%20Gray.png"),
        (0x8012, 0x0e) => ("Macmini8,1", "Mac mini", "T2", "Macmini8,1/Space%20Gray.png"),
        (0x8012, 0x0f) => ("MacPro7,1", "Mac Pro", "T2", "MacPro7,1/Silver.png"),
        (0x8012, 0x17) => ("MacBookAir8,1", "MacBook Air 13″", "T2", "MacBookAir8,1/Space%20Gray.png"),
        (0x8012, 0x18) => ("MacBookPro15,4", "MacBook Pro 13″", "T2", "MacBookPro15,4/Space%20Gray.png"),
        (0x8012, 0x22) => ("iMac20,1", "iMac 27″", "T2", "iMac20,1/Silver.png"),
        (0x8012, 0x23) => ("iMac20,2", "iMac 27″", "T2", "iMac20,1/Silver.png"),
        (0x8012, 0x37) => ("MacBookAir8,2", "MacBook Air 13″", "T2", "MacBookAir8,2/Space%20Gray.png"),
        (0x8012, 0x38) => ("MacBookPro16,4", "MacBook Pro 16″", "T2", "MacBookPro16,1/Space%20Gray.png"),
        (0x8012, 0x3a) => ("MacBookPro16,1", "MacBook Pro 16″", "T2", "MacBookPro16,1/Space%20Gray.png"),
        (0x8012, 0x3b) => ("MacBookPro16,3", "MacBook Pro 13″", "T2", "MacBookPro16,2/Space%20Gray.png"),
        (0x8012, 0x3e) => ("MacBookPro16,2", "MacBook Pro 13″", "T2", "MacBookPro16,2/Space%20Gray.png"),
        (0x8012, 0x3f) => ("MacBookAir9,1", "MacBook Air 13″", "T2", "MacBookAir9,1/Space%20Gray.png"),
        (0x8027, 0x42) => ("ADP3,2", "Developer Transition Kit", "A12Z", "Macmini8,1/Space%20Gray.png"),
        (0x8103, 0x22) => ("Macmini9,1", "Mac mini", "M1", "Macmini9,1/Silver.png"),
        (0x8103, 0x24) => ("MacBookPro17,1", "MacBook Pro 13″", "M1", "MacBookPro17,1/Space%20Gray.png"),
        (0x8103, 0x26) => ("MacBookAir10,1", "MacBook Air 13″", "M1", "MacBookAir10,1/Space%20Gray.png"),
        (0x8103, 0x28) => ("iMac21,1", "iMac 24″", "M1", "iMac21,1/Silver.png"),
        (0x8103, 0x2a) => ("iMac21,2", "iMac 24″", "M1", "iMac21,2/Silver.png"),
        (0x8112, 0x24) => ("Mac14,3", "Mac mini", "M2", "Macmini9,1/Silver.png"),
        (0x8112, 0x28) => ("Mac14,2", "MacBook Air 13″", "M2", "Mac14,2/Space%20Gray.png"),
        (0x8112, 0x2a) => ("Mac14,7", "MacBook Pro 13″", "M2", "Mac14,7/Space%20Gray.png"),
        (0x8112, 0x2e) => ("Mac14,15", "MacBook Air 15″", "M2", "Mac14,15/Space%20Gray.png"),
        (0x8122, 0x22) => ("Mac15,3", "MacBook Pro 14″", "M3", "Mac15,3/Space%20Gray.png"),
        (0x8122, 0x28) => ("Mac15,4", "iMac 24″", "M3", "Mac15,4/Silver.png"),
        (0x8122, 0x2a) => ("Mac15,5", "iMac 24″", "M3", "Mac15,5/Silver.png"),
        (0x8122, 0x30) => ("Mac15,12", "MacBook Air 13″", "M3", "Mac15,12/Space%20Gray.png"),
        (0x8122, 0x32) => ("Mac15,13", "MacBook Air 15″", "M3", "Mac14,15/Space%20Gray.png"),
        (0x8132, 0x22) => ("Mac16,1", "MacBook Pro 14″", "M4", "Mac15,6/Space%20Black.png"),
        (0x8132, 0x24) => ("Mac16,2", "iMac 24″", "M4", "Mac16,2/Silver.png"),
        (0x8132, 0x26) => ("Mac16,3", "iMac 24″", "M4", "Mac16,3/Silver.png"),
        (0x8132, 0x2a) => ("Mac16,10", "Mac mini", "M4", "Mac16,10/Silver.png"),
        (0x8132, 0x2c) => ("Mac16,12", "MacBook Air 13″", "M4", "Mac16,12/Silver.png"),
        (0x8132, 0x2e) => ("Mac16,13", "MacBook Air 15″", "M4", "Mac16,13/Silver.png"),
        (0x8140, 0x64) => ("Mac17,5", "MacBook Neo", "A18 Pro", "Mac17,5/Silver.png"),
        (0x8142, 0x22) => ("Mac17,2", "MacBook Pro 14″", "M5", "Mac15,6/Space%20Black.png"),
        (0x8142, 0x24) => ("Mac17,3", "MacBook Air 13″", "M5", "Mac16,12/Silver.png"),
        (0x8142, 0x26) => ("Mac17,4", "MacBook Air 15″", "M5", "Mac16,13/Silver.png"),
        _ => return None,
    };
    Some(MacModel { identifier, name, chip, image_path })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::Mode;

    fn model(serial: &str, mode: Mode) -> Option<MacModel> {
        identify(&DeviceInfo::parse(&format!("ECID:123 {serial}"), mode).unwrap())
    }

    #[test]
    fn image_cache_recovers_and_works_offline() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("photo.png");
        let png = include_bytes!("../assets/logo.png");
        let decode = |bytes: &[u8]| (bytes == png).then_some(bytes.len());
        std::fs::write(&file, &png[..30]).unwrap();
        assert!(cached_image(Some(&file), || anyhow::bail!("offline"), decode).is_err());
        let loaded = cached_image(Some(&file), || read_png(&png[..]), decode).unwrap();
        assert_eq!(loaded, png.len());
        assert_eq!(cached_image(Some(&file), || panic!("cache miss"), decode).unwrap(), loaded);
    }

    #[test]
    fn invalid_or_oversized_images_are_never_cached() {
        assert!(read_png(&b"<html>404</html>"[..]).is_err());
        let mut bytes = include_bytes!("../assets/logo.png").to_vec();
        bytes[16..20].copy_from_slice(&257u32.to_be_bytes());
        assert!(read_png(&bytes[..]).is_err());
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("photo.png");
        assert!(cached_image(Some(&path), || Ok(vec![]), |_| None::<()>).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn port_dfu_and_soc_identify_the_same_mac() {
        let port = model("CPID:0022 BDID:04603000", Mode::PortDfu).unwrap();
        let soc = model("CPID:6030 BDID:04", Mode::Dfu).unwrap();
        assert_eq!(port.identifier, "Mac15,6");
        assert_eq!(port.identifier, soc.identifier);
        assert_eq!(port.image_path, "Mac15,6/Space%20Black.png");
        assert_eq!(model("CPID:6030 BDID:06", Mode::Recovery).unwrap().identifier, "Mac15,7");
        assert!(model("CPID:6030 BDID:ff", Mode::Dfu).is_none());
    }

    #[test]
    fn t2_uses_ibridge_board() {
        let mac = model("CPID:8012 BDID:0c", Mode::Dfu).unwrap();
        assert_eq!(mac.identifier, "MacBookPro15,2");
        assert_eq!(mac.chip, "T2");
        assert_eq!(mac.image_path, "MacBookPro15,2-2018/Space%20Gray.png");
    }

    #[test]
    fn hardware_ids_match_apple_manifest() {
        let manifest: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/m4-m5-metadata.json")).unwrap();
        for row in manifest["models"].as_array().unwrap() {
            let identity = &row["identities"][0];
            let serial = format!(
                "CPID:{} BDID:{}",
                identity["ApChipID"].as_str().unwrap(),
                identity["ApBoardID"].as_str().unwrap()
            );
            assert_eq!(
                model(&serial, Mode::Dfu).unwrap().identifier,
                row["product_type"].as_str().unwrap(),
                "{serial}"
            );
        }
    }
}
