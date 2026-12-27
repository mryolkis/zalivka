use super::*;
use crate::{
    img4,
    test_support::{ftab, uarp},
};
use sha2::{Digest, Sha256, Sha384};
use std::io::{self, Cursor};

struct Fragmented<'a> {
    data: Cursor<&'a [u8]>,
    interrupted: bool,
}

#[test]
fn bundle_digests_survive_fragmented_streaming_and_reject_corrupted_payloads() {
    let digest = Sha256::digest(b"firmware").to_vec();
    let bundle = wire::dict([
        ("Payload", plist::Value::Data(b"firmware".to_vec())),
        ("Digest", plist::Value::Data(digest.clone())),
    ]);
    let requirements = EntryDigests {
        components: HashSet::from([ComponentDigest { tag: None, expected: digest }]),
        ..Default::default()
    };
    for corrupt in [false, true] {
        let mut value = bundle.clone();
        if corrupt {
            value
                .as_dictionary_mut()
                .unwrap()
                .insert("Payload".into(), plist::Value::Data(b"modified".to_vec()));
        }
        let bytes = wire::xml(&value).unwrap();
        let mut reader = Fragmented {
            data: Cursor::new(bytes.as_slice()),
            interrupted: false,
        };
        let result = requirements.verify(
            &mut reader,
            "arbitrary.plist",
            bytes.len() as u64,
            &mut [0; 64],
            &mut aea::Options::default().keys(),
            None,
        );
        assert_eq!(result.is_ok(), !corrupt);
    }
}

#[test]
fn a_valid_outer_digest_does_not_hide_a_corrupt_bundle_payload() {
    for corrupt in [false, true] {
        let value = wire::dict([
            ("Payload", plist::Value::Data(b"firmware".to_vec())),
            (
                "Digest",
                plist::Value::Data(
                    Sha256::digest(if corrupt { b"modified" } else { b"firmware" }).to_vec(),
                ),
            ),
        ]);
        let bytes = wire::xml(&value).unwrap();
        let expected = Sha256::digest(&bytes).to_vec();
        let requirements = EntryDigests {
            components: HashSet::from([ComponentDigest { tag: None, expected }]),
            ..Default::default()
        };
        let result = requirements.verify(
            &mut bytes.as_slice(),
            "bundle.plist",
            bytes.len() as u64,
            &mut [0; 64],
            &mut aea::Options::default().keys(),
            None,
        );
        let prepared = firmware::verify_plist_bundle(&bytes);
        assert_eq!(result.is_ok(), prepared.is_ok(), "corrupt={corrupt}");
        assert_eq!(result.is_ok(), !corrupt);
    }
}

impl Read for Fragmented<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.interrupted = !self.interrupted;
        if self.interrupted {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let length = out.len().min(7);
        self.data.read(&mut out[..length])
    }
}

impl Seek for Fragmented<'_> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.data.seek(position)
    }
}

#[test]
fn fragmented_reads_and_interrupts_preserve_container_and_retagged_digests() {
    let payload = vec![0x35; 8193];
    let ftab = ftab(b"rkos", &[(*b"rkos", &payload, 0)]);
    let mut fields = img4::element(0x16, b"IM4P");
    fields.extend(img4::element(0x16, b"krnl"));
    fields.extend(img4::element(0x16, b"test"));
    fields.extend(img4::element(4, &payload));
    let kernel = img4::element(0x30, &fields);
    let actual = img4::payload_type(&kernel);
    assert_eq!(DigestInput::file_inputs(actual, actual).count(), 1);
    assert_eq!(DigestInput::file_inputs(actual, Some(*b"rkrn")).count(), 2);
    let mut retagged = kernel.clone();
    let offset = img4::type_offset(&kernel).unwrap();
    retagged[offset..offset + 4].copy_from_slice(b"rkrn");

    for (bytes, tag, digest) in [
        (&ftab, None, Sha256::digest(&payload).to_vec()),
        (&kernel, Some(*b"rkrn"), Sha256::digest(&retagged).to_vec()),
    ] {
        let requirements = EntryDigests {
            components: HashSet::from([
                ComponentDigest { tag, expected: digest },
                ComponentDigest {
                    tag: None,
                    expected: Sha384::digest(bytes).to_vec(),
                },
            ]),
            ..Default::default()
        };
        let mut reader = Fragmented {
            data: Cursor::new(bytes.as_slice()),
            interrupted: false,
        };
        let result = requirements
            .verify(
                &mut reader,
                "image",
                bytes.len() as u64,
                &mut [0; 1024],
                &mut aea::Options::default().keys(),
                None,
            )
            .unwrap();
        assert_eq!(reader.data.position(), bytes.len() as u64);
        assert_eq!(result.digests, 2);
        assert!(result.aea.is_none());
    }
}

#[test]
fn truncated_entries_and_read_failures_keep_the_entry_name_and_io_cause() {
    let requirements = EntryDigests::default();
    let mut overlong = Cursor::new([1u8; 1024]);
    assert!(
        requirements
            .verify(
                &mut overlong,
                "too-long.dmg",
                10,
                &mut [0; 64],
                &mut aea::Options::default().keys(),
                None
            )
            .is_err()
    );
    assert_eq!(overlong.position(), 11);
    let error = requirements
        .verify(
            &mut b"short".as_slice(),
            "missing.dmg",
            10,
            &mut [0; 64],
            &mut aea::Options::default().keys(),
            None,
        )
        .err()
        .unwrap();
    assert!(error.to_string().contains("truncated ZIP entry missing.dmg"));

    struct Failed;
    impl Read for Failed {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "read denied"))
        }
    }
    let error = requirements
        .verify(
            &mut Failed,
            "blocked.dmg",
            10,
            &mut [0; 64],
            &mut aea::Options::default().keys(),
            None,
        )
        .err()
        .unwrap();
    assert!(error.to_string().contains("blocked.dmg"));
    assert_eq!(error.downcast_ref::<io::Error>().unwrap().kind(), io::ErrorKind::PermissionDenied);
}

#[test]
fn outer_digest_cannot_hide_a_late_or_partial_nested_header() {
    let mut invalid = ftab(b"rkos", &[(*b"rkos", b"firmware", 0)]);
    invalid[52..56].copy_from_slice(&u32::MAX.to_le_bytes());
    for offset in [84, 100, 128, 180] {
        let bytes = uarp(3, offset, &invalid);
        assert!(firmware::single_payload(&bytes[..128], bytes.len() as u64).is_none());
        let requirements = EntryDigests {
            components: HashSet::from([ComponentDigest {
                tag: None,
                expected: Sha256::digest(&bytes).to_vec(),
            }]),
            ..Default::default()
        };
        let error = requirements
            .verify(
                &mut bytes.as_slice(),
                "nested.uarp",
                bytes.len() as u64,
                &mut [0; 128],
                &mut aea::Options::default().keys(),
                None,
            )
            .err()
            .unwrap();
        assert!(error.to_string().contains("FTAB entry"), "{error:#}");
    }
}

#[test]
fn streamed_verification_matches_full_verification_for_nested_late_ftab() {
    let payload = vec![0x35; 1024];
    let inner = ftab(&[0; 4], &[(*b"rkos", &payload, 0)]);
    let padding = vec![7; 3 * 1024 * 1024];
    let bytes = ftab(&[0; 4], &[(*b"PAD0", &padding, 0), (*b"FIRM", &inner, 0)]);
    let uarp = uarp(3, 84 + padding.len(), &inner);
    for bytes in [bytes, uarp] {
        let mut index = Fragmented {
            data: Cursor::new(bytes.as_slice()),
            interrupted: false,
        };
        assert_eq!(
            firmware::payloads_from(&mut index, bytes.len() as u64)
                .unwrap()
                .into_iter()
                .map(|p| p.range)
                .collect::<Vec<_>>(),
            firmware::payload_ranges(&bytes, bytes.len() as u64).unwrap()
        );
        let expected = Sha256::digest(&payload).to_vec();
        assert!(crate::ipsw::digest::matches_component(&bytes, None, &expected).unwrap());
        let requirements = EntryDigests {
            components: HashSet::from([
                ComponentDigest { tag: None, expected },
                ComponentDigest {
                    tag: None,
                    expected: Sha384::digest(&payload).to_vec(),
                },
                ComponentDigest {
                    tag: None,
                    expected: Sha256::digest(&inner).to_vec(),
                },
            ]),
            ..Default::default()
        };
        let report = requirements
            .verify(
                &mut bytes.as_slice(),
                "valid-nested.ftab",
                bytes.len() as u64,
                &mut vec![0; 2 * 1024 * 1024],
                &mut aea::Options::default().keys(),
                None,
            )
            .unwrap();
        assert_eq!(report.digests, 3);
    }
}
