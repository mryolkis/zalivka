//! Data builders and assertions shared by protocol and unit tests.
use crate::{img4, ipsw::Identity, wire};
use anyhow::Result;
use plist::Value;
use sha2::{Digest, Sha384};
use std::io::{self, Cursor, Read, Write};

/// Model a bidirectional stream, optionally limiting each read to one fragment.
pub(crate) struct Duplex {
    input: Cursor<Vec<u8>>,
    pub output: Vec<u8>,
    fragment: usize,
}

impl Duplex {
    pub(crate) fn new(input: impl Into<Vec<u8>>) -> Self {
        Self {
            input: Cursor::new(input.into()),
            output: Vec::new(),
            fragment: usize::MAX,
        }
    }

    pub(crate) fn fragmented(input: Vec<u8>, fragment: usize) -> Self {
        Self { fragment, ..Self::new(input) }
    }
}

impl Read for Duplex {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = out.len().min(self.fragment);
        self.input.read(&mut out[..n])
    }
}

impl Write for Duplex {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.output.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn dictionary_field_mut<'a>(
    value: &'a mut Value,
    key: &str,
) -> &'a mut plist::Dictionary {
    value.as_dictionary_mut().unwrap()[key].as_dictionary_mut().unwrap()
}

pub(crate) fn manifest_mut(id: &mut crate::ipsw::Identity) -> &mut plist::Dictionary {
    dictionary_field_mut(&mut id.value, "Manifest")
}

pub(crate) fn info_mut(value: &mut Value) -> &mut plist::Dictionary {
    dictionary_field_mut(value, "Info")
}

pub(crate) const UPDATER_NAMES: [&str; 8] = [
    "SE",
    "AppleTCON",
    "PS190",
    "Rose",
    "T200",
    "Centauri",
    "Cryptex1",
    "FutureController",
];

#[track_caller]
pub(crate) fn data_field<'a>(value: &'a Value, path: &[&str]) -> &'a [u8] {
    wire::get(value, path).unwrap().as_data().expect("expected plist data")
}

#[track_caller]
pub(crate) fn number_field(value: &Value, path: &[&str]) -> u64 {
    wire::number(wire::get(value, path).unwrap()).unwrap()
}

pub(crate) fn boolean(value: &Value, path: &[&str]) -> bool {
    wire::get(value, path).ok().and_then(Value::as_boolean).unwrap_or(false)
}

pub(crate) fn ftab(kind: &[u8; 4], entries: &[([u8; 4], &[u8], u32)]) -> Vec<u8> {
    let mut output = vec![0; 48 + entries.len() * 16];
    output[32..36].copy_from_slice(kind);
    output[36..40].copy_from_slice(b"ftab");
    output[40..44].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    for (i, (tag, data, padding)) in entries.iter().enumerate() {
        let offset = u32::try_from(output.len()).unwrap();
        let size = u32::try_from(data.len()).unwrap();
        let position = 48 + i * 16;
        output[position..position + 4].copy_from_slice(tag);
        output[position + 4..position + 8].copy_from_slice(&offset.to_le_bytes());
        output[position + 8..position + 12].copy_from_slice(&size.to_le_bytes());
        output[position + 12..position + 16].copy_from_slice(&padding.to_le_bytes());
        output.extend_from_slice(data);
    }
    output
}

pub(crate) fn uarp(version: u32, offset: usize, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; offset + payload.len()];
    bytes[..4].copy_from_slice(&version.to_be_bytes());
    bytes[4..8].copy_from_slice(&44u32.to_be_bytes());
    bytes[36..40].copy_from_slice(&44u32.to_be_bytes());
    bytes[40..44].copy_from_slice(&40u32.to_be_bytes());
    bytes[44..48].copy_from_slice(&40u32.to_be_bytes());
    bytes[76..80].copy_from_slice(&(offset as u32).to_be_bytes());
    bytes[80..84].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    bytes[offset..].copy_from_slice(payload);
    bytes
}

/// A normal IPSW fixture; malformed XML, ZIP64 and directory tests build their
/// own archives when they need to violate these defaults.
pub(crate) fn ipsw(
    manifest: &Value,
    files: &[(&str, &[u8])],
    compression: zip::CompressionMethod,
) -> tempfile::NamedTempFile {
    use std::io::Write;
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut zip = zip::ZipWriter::new(file.reopen().unwrap());
    let options = zip::write::SimpleFileOptions::default().compression_method(compression);
    zip.start_file("BuildManifest.plist", options).unwrap();
    manifest.to_writer_xml(&mut zip).unwrap();
    for (name, data) in files {
        zip.start_file(*name, options).unwrap();
        zip.write_all(data).unwrap();
    }
    zip.finish().unwrap();
    file
}

/// Locate the exact central-directory name for deliberate metadata corruption.
pub(crate) fn zip_entry_offset(bytes: &[u8], name: &str) -> usize {
    bytes
        .windows(4)
        .enumerate()
        .find_map(|(offset, signature)| {
            (signature == b"PK\x01\x02"
                && bytes.get(offset + 28..offset + 30) == Some(&(name.len() as u16).to_le_bytes())
                && bytes.get(offset + 46..offset + 46 + name.len()) == Some(name.as_bytes()))
            .then_some(offset)
        })
        .expect("fixture ZIP entry missing")
}

pub(crate) fn corrupt_crc(path: &std::path::Path, name: &str) {
    let mut bytes = std::fs::read(path).unwrap();
    let offset = zip_entry_offset(&bytes, name);
    bytes[offset + 16] ^= 1;
    std::fs::write(path, bytes).unwrap();
}

pub(crate) type PacketLog = std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>;

/// A finite packet script: an unexpected read fails instead of hanging a test.
pub(crate) struct Scripted {
    pub input: std::collections::VecDeque<Vec<u8>>,
    pub output: PacketLog,
}

impl crate::mux::PacketTransport for Scripted {
    fn write_packet(&mut self, bytes: &[u8]) -> Result<()> {
        self.output.lock().unwrap().push(bytes.to_vec());
        Ok(())
    }

    fn read_packet(&mut self) -> Result<Vec<u8>> {
        self.input
            .pop_front()
            .ok_or_else(|| anyhow::anyhow!("unexpected mux read"))
    }
}

pub(crate) fn scripted(packets: Vec<Vec<u8>>) -> (Scripted, PacketLog) {
    let output = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    (
        Scripted {
            input: packets.into(),
            output: output.clone(),
        },
        output,
    )
}

pub(crate) fn payloads(output: &PacketLog, port: u16) -> Vec<u8> {
    let mut data = Vec::new();
    for bytes in output.lock().unwrap().iter() {
        if u32::from_be_bytes(bytes[..4].try_into().unwrap()) != 6 {
            continue;
        }
        let packet = crate::mux::decode_packet(bytes, 2).unwrap();
        let header = packet.payload;
        if u16::from_be_bytes(header[2..4].try_into().unwrap()) == port {
            data.extend_from_slice(&header[usize::from(header[12] >> 4) * 4..]);
        }
    }
    data
}

pub(crate) fn catalog_fixture(key: &str, product: &str, checksum: &str, url: &str) -> Value {
    wire::dict([
        (
            "MobileDeviceProductTypes",
            wire::dict([
                ("DFU", wire::dict([(key, product.into())])),
                ("Recovery", wire::dict([(key, product.into())])),
            ]),
        ),
        (
            "MobileDeviceSoftwareVersionsByVersion",
            wire::dict([(
                "1",
                wire::dict([(
                    "MobileDeviceSoftwareVersions",
                    wire::dict([(
                        product,
                        wire::dict([
                            (
                                "Unknown",
                                wire::dict([(
                                    "Universal",
                                    wire::dict([(
                                        "Restore",
                                        wire::dict([
                                            ("BuildVersion", "26A434".into()),
                                            ("ProductVersion", "27.0.1".into()),
                                            ("FirmwareURL", url.into()),
                                            ("FirmwareSHA1", checksum.into()),
                                        ]),
                                    )]),
                                )]),
                            ),
                            (
                                "99Z9999",
                                wire::dict([(
                                    "Restore",
                                    wire::dict([(
                                        "FirmwareURL",
                                        "https://updates.cdn-apple.com/older.ipsw".into(),
                                    )]),
                                )]),
                            ),
                        ]),
                    )]),
                )]),
            )]),
        ),
    ])
}

pub(crate) fn im4p(kind: &[u8]) -> Vec<u8> {
    let mut fields = img4::element(0x16, b"IM4P");
    fields.extend(img4::element(0x16, kind));
    fields.extend(img4::element(0x16, b"test"));
    fields.extend(img4::element(4, b"firmware payload"));
    img4::element(0x30, &fields)
}

pub(crate) const FIXTURE_COMPONENTS: [&str; 6] = [
    "iBSS",
    "iBEC",
    "RestoreRamDisk",
    "RestoreDeviceTree",
    "RestoreKernelCache",
    "OS",
];

pub(crate) fn identity() -> Identity {
    let mut manifest = plist::Dictionary::new();
    let bytes = im4p(b"test");
    for name in FIXTURE_COMPONENTS {
        manifest.insert(
            name.into(),
            wire::dict([
                ("Trusted", true.into()),
                ("Digest", Value::Data(Sha384::digest(&bytes).to_vec())),
                (
                    "Info",
                    wire::dict([
                        ("Path", format!("Firmware/{name}").into()),
                        ("Personalize", true.into()),
                        (
                            "Img4PayloadType",
                            match name {
                                "iBSS" => "ibss",
                                "iBEC" => "ibec",
                                "RestoreRamDisk" => "rdsk",
                                "RestoreDeviceTree" => "rdtr",
                                "RestoreKernelCache" => "rkrn",
                                _ => "test",
                            }
                            .into(),
                        ),
                        (
                            "RestoreRequestRules",
                            Value::Array(vec![wire::dict([
                                ("Conditions", wire::dict([] as [(&str, Value); 0])),
                                (
                                    "Actions",
                                    wire::dict([("EPRO", true.into()), ("ESEC", true.into())]),
                                ),
                            ])]),
                        ),
                    ]),
                ),
            ]),
        );
    }
    Identity::new(
        0,
        wire::dict([
            ("ApChipID", "0x8103".into()),
            ("ApBoardID", "0x0a".into()),
            ("ApSecurityDomain", "0x01".into()),
            ("UniqueBuildID", Value::Data(vec![1; 20])),
            ("Manifest", Value::Dictionary(manifest)),
            (
                "Info",
                wire::dict([
                    ("DeviceClass", "j313ap".into()),
                    ("RestoreBehavior", "Erase".into()),
                    ("Variant", "Customer Erase Install (IPSW)".into()),
                    ("MacOSVariant", "macOS Customer".into()),
                ]),
            ),
        ]),
    )
}

pub(crate) fn measurement_property(name: &[u8; 4], value: &[u8]) -> Vec<u8> {
    use asn1_rs::{Class, Header, Length, Tag, ToDer};
    let mut body = img4::element(0x16, name);
    body.extend_from_slice(value);
    let body = img4::element(0x30, &body);
    let header = Header::new(
        Class::Private,
        true,
        Tag(u32::from_be_bytes(*name)),
        Length::Definite(body.len()),
    );
    let mut encoded = Vec::new();
    header.write_der_header(&mut encoded).unwrap();
    encoded.extend(body);
    encoded
}

pub(crate) fn measurement_ticket(objects: &[u8]) -> Value {
    let mut fields = img4::element(0x16, b"IM4M");
    fields.extend(img4::element(0x02, &[0]));
    fields
        .extend(img4::element(0x31, &measurement_property(b"MANB", &img4::element(0x31, objects))));
    fields.extend(img4::element(0x04, b"synthetic-signature"));
    fields.extend(img4::element(0x30, &[]));
    wire::dict([("ApImg4Ticket", Value::Data(img4::element(0x30, &fields)))])
}
