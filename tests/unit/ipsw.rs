use super::{Identity, Ipsw, STREAM_CHUNK, copy_prefetched};
use std::{
    io::{self, Cursor, Read, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::Duration,
};

#[test]
fn prefetch_preserves_short_reads_interruptions_and_final_partial_blocks() {
    struct Fragmented<'a> {
        bytes: &'a [u8],
        interrupt: bool,
    }
    impl Read for Fragmented<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            self.interrupt = !self.interrupt;
            if self.interrupt {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let n = out.len().min(777);
            self.bytes.read(&mut out[..n])
        }
    }
    for size in [0, 1, STREAM_CHUNK, 3 * STREAM_CHUNK + 123] {
        let expected: Vec<_> = (0..size).map(|i| (i % 251) as u8).collect();
        let mut output = Vec::new();
        let input = Fragmented { bytes: &expected, interrupt: false };
        assert_eq!(copy_prefetched(input, &mut output).unwrap(), expected.len() as u64);
        assert_eq!(output, expected);
    }
}

#[test]
fn prefetch_overlaps_reads_with_writes_bounds_read_ahead_and_joins_on_output_failure() {
    struct AheadReader {
        reads: usize,
        notify: mpsc::Sender<usize>,
        dropped: Arc<AtomicBool>,
    }
    impl Read for AheadReader {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            self.reads += 1;
            out.fill(self.reads as u8);
            self.notify.send(self.reads).unwrap();
            Ok(out.len())
        }
    }
    impl Drop for AheadReader {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::Release);
        }
    }
    struct PartialWriter {
        calls: usize,
        reads: mpsc::Receiver<usize>,
    }
    impl Write for PartialWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.calls == 1 {
                // While this write is blocked, the next block is queued and
                // one more can be read. A fourth read must wait for output.
                for expected in 1..=3 {
                    assert_eq!(self.reads.recv_timeout(Duration::from_secs(5)).unwrap(), expected);
                }
                assert!(matches!(self.reads.try_recv(), Err(mpsc::TryRecvError::Empty)));
                assert_eq!(bytes, vec![1; STREAM_CHUNK]);
                return Ok(17);
            }
            assert_eq!(bytes.len(), STREAM_CHUNK - 17);
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "original output failure"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let (notify, reads) = mpsc::channel();
    let dropped = Arc::new(AtomicBool::new(false));
    let input = AheadReader {
        reads: 0,
        notify,
        dropped: dropped.clone(),
    };
    let mut output = PartialWriter { calls: 0, reads };
    let error = copy_prefetched(input, &mut output).unwrap_err();
    assert_eq!(output.calls, 2);
    assert_eq!(error.to_string(), "original output failure");
    assert_eq!(error.downcast_ref::<io::Error>().unwrap().kind(), io::ErrorKind::PermissionDenied);
    assert!(dropped.load(Ordering::Acquire));
}

#[test]
fn prefetch_propagates_input_failure_after_queued_data() {
    struct BrokenReader(Cursor<Vec<u8>>);
    impl Read for BrokenReader {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            match self.0.read(out)? {
                0 => Err(io::Error::new(io::ErrorKind::InvalidData, "input failed")),
                n => Ok(n),
            }
        }
    }
    let mut output = Vec::new();
    let error =
        copy_prefetched(BrokenReader(Cursor::new(vec![7; STREAM_CHUNK + 123])), &mut output)
            .unwrap_err();
    assert_eq!(error.to_string(), "input failed");
    assert_eq!(output, vec![7; STREAM_CHUNK]);
}

#[test]
fn prefetch_returns_a_worker_panic_as_an_error() {
    struct PanickingReader;
    impl Read for PanickingReader {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("simulated decoder panic");
        }
    }
    let error = copy_prefetched(PanickingReader, &mut Vec::new()).unwrap_err();
    assert_eq!(error.to_string(), "IPSW reader panicked");
}

#[test]
fn prefetch_inherits_cancellation_and_joins_after_the_output_stops_it() {
    struct CancelWriter {
        context: crate::progress::Context,
        bytes: Vec<u8>,
    }
    impl Write for CancelWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.bytes.extend_from_slice(bytes);
            self.context.cancel();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let context = crate::progress::Context::new(|_| {});
    let expected = vec![0x35; 8 * STREAM_CHUNK];
    let mut output = CancelWriter {
        context: context.clone(),
        bytes: Vec::new(),
    };
    let error = context
        .run(|| copy_prefetched(expected.as_slice(), &mut output))
        .unwrap_err();
    assert_eq!(error.to_string(), "Operation stopped");
    assert!(!output.bytes.is_empty());
    assert!(output.bytes.len() <= 3 * STREAM_CHUNK);
    assert!(expected.starts_with(&output.bytes));

    let mut output = Vec::new();
    let error = context
        .run(|| copy_prefetched(expected.as_slice(), &mut output))
        .unwrap_err();
    assert_eq!(error.to_string(), "Operation stopped");
    assert!(output.is_empty());
}

#[test]
#[ignore = "local IPSW read benchmark; 64 MiB temporary images, no USB or network"]
fn image_streaming_throughput() {
    use std::time::Instant;
    struct Checksum {
        crc: crc32fast::Hasher,
        bytes: u64,
        largest_write: usize,
    }
    impl Write for Checksum {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.crc.update(bytes);
            self.bytes += bytes.len() as u64;
            self.largest_write = self.largest_write.max(bytes.len());
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let bytes: Vec<_> = (0..64 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    let expected = crc32fast::hash(&bytes);
    for compression in [zip::CompressionMethod::Stored, zip::CompressionMethod::Deflated] {
        let manifest = crate::wire::dict([
            (
                "BuildIdentities",
                plist::Value::Array(vec![plist::Value::Dictionary(Default::default())]),
            ),
            ("SupportedProductTypes", plist::Value::Array(vec!["MacBookAir10,1".into()])),
        ]);
        let file = crate::test_support::ipsw(&manifest, &[("OS.dmg", &bytes)], compression);
        for baseline in [true, false] {
            let start = Instant::now();
            for _ in 0..3 {
                let mut output = Checksum {
                    crc: crc32fast::Hasher::new(),
                    bytes: 0,
                    largest_write: 0,
                };
                if baseline {
                    let mut zip = zip::ZipArchive::new(std::io::BufReader::with_capacity(
                        128 * 1024,
                        file.reopen().unwrap(),
                    ))
                    .unwrap();
                    std::io::copy(&mut zip.by_name("OS.dmg").unwrap(), &mut output).unwrap();
                } else {
                    Ipsw::open(file.path()).unwrap().stream("OS.dmg", &mut output).unwrap();
                }
                assert_eq!(output.bytes, bytes.len() as u64);
                assert_eq!(output.crc.finalize(), expected);
                assert!(output.largest_write <= STREAM_CHUNK);
            }
            eprintln!(
                "{compression:?}; baseline={baseline}: {:.1} MiB/s; 192 MiB, output CRC verified",
                192.0 / start.elapsed().as_secs_f64()
            );
        }
    }
}

fn filesystem_fixture(
    compression: zip::CompressionMethod,
    corrupt: bool,
) -> (tempfile::NamedTempFile, Identity, Vec<u8>) {
    filesystem_fixture_of_size(compression, corrupt, 128 * 1024 + 17)
}

fn filesystem_fixture_of_size(
    compression: zip::CompressionMethod,
    corrupt: bool,
    size: usize,
) -> (tempfile::NamedTempFile, Identity, Vec<u8>) {
    let image = vec![0x35; size];
    let identity = Identity::new(
        0,
        crate::wire::dict([(
            "Manifest",
            crate::wire::dict([(
                "OS",
                crate::wire::dict([("Info", crate::wire::dict([("Path", "OS.dmg".into())]))]),
            )]),
        )]),
    );
    let file = crate::test_support::ipsw(
        &crate::wire::dict([
            ("BuildIdentities", plist::Value::Array(vec![identity.value.clone()])),
            ("SupportedProductTypes", plist::Value::Array(vec!["MacBookAir10,1".into()])),
        ]),
        &[("OS.dmg", &image)],
        compression,
    );
    if corrupt {
        crate::test_support::corrupt_crc(file.path(), "OS.dmg");
    }
    (file, identity, image)
}

#[test]
fn large_verified_stream_joins_both_workers_on_late_device_and_zip_errors() {
    use sha2::{Digest, Sha384};
    struct Sink(usize);
    impl Write for Sink {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            if self.0 >= 6 * STREAM_CHUNK {
                return Err(io::Error::other("device stopped receiving"));
            }
            self.0 += data.len();
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    for corrupt in [false, true] {
        let (file, mut id, image) = filesystem_fixture_of_size(
            zip::CompressionMethod::Deflated,
            corrupt,
            16 * STREAM_CHUNK + 97,
        );
        crate::test_support::manifest_mut(&mut id)["OS"]
            .as_dictionary_mut()
            .unwrap()
            .insert("Digest".into(), plist::Value::Data(Sha384::digest(&image).to_vec()));
        let mut ipsw = Ipsw::open(file.path()).unwrap();
        let mut sink = Sink(0);
        let failure = ipsw.stream_component(&id, "OS", &mut sink).unwrap_err();
        assert_eq!(failure.to_string(), "device stopped receiving");
        assert_eq!(sink.0, 6 * STREAM_CHUNK);
        let mut received = Vec::new();
        let result = ipsw.stream_component(&id, "OS", &mut received);
        if corrupt {
            let failure = format!("{:#}", result.unwrap_err());
            assert!(failure.contains("Invalid checksum"), "{failure}");
            assert!(image.starts_with(&received));
        } else {
            result.unwrap();
            assert_eq!(received, image);
        }
    }
}

#[test]
fn filesystem_plans_reject_online_options_before_processing_an_image() {
    let (archive, id, _) = filesystem_fixture(zip::CompressionMethod::Deflated, true);
    let mut ipsw = Ipsw::open(archive.path()).unwrap();
    let options = crate::aea::Options { online: true, ..Default::default() };
    let error = ipsw.check_filesystems_with_options(&id, &options).unwrap_err();
    assert!(error.to_string().contains("requires offline AEA options"));
    assert!(ipsw.prepared_images.is_empty());
}

#[test]
fn filesystem_verification_checks_shared_digests_before_caching() {
    use crate::test_support::manifest_mut;
    use sha2::{Digest, Sha256, Sha384};

    for compression in [zip::CompressionMethod::Stored, zip::CompressionMethod::Deflated] {
        let (archive, mut restore, bytes) = filesystem_fixture(compression, false);
        let mut recovery = restore.clone();
        let set_digest = |id: &mut Identity, digest| {
            manifest_mut(id)["OS"]
                .as_dictionary_mut()
                .unwrap()
                .insert("Digest".into(), plist::Value::Data(digest));
        };
        let mut ipsw = Ipsw::open(archive.path()).unwrap();
        set_digest(&mut restore, Sha256::digest(&bytes).to_vec());
        set_digest(&mut recovery, Sha384::digest(b"wrong image").to_vec());
        let error = ipsw.prepare_filesystems(&restore, Some(&recovery)).unwrap_err();
        assert!(format!("{error:#}").contains("manifest digest mismatch: OS.dmg"));
        assert!(ipsw.prepared_images.is_empty());
        set_digest(&mut recovery, Sha384::digest(&bytes).to_vec());
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let output = events.clone();
        crate::progress::Context::new(move |event| {
            if let crate::progress::Event::Transfer(update) = event
                && update.finished
            {
                output.lock().unwrap().push(update.completed);
            }
        })
        .run(|| ipsw.prepare_filesystems(&restore, Some(&recovery)))
        .unwrap();
        assert_eq!(*events.lock().unwrap(), [bytes.len() as u64]);
        set_digest(&mut restore, vec![0; 32]);
        assert!(ipsw.prepare_filesystem(&restore).is_err());
    }
}

#[test]
fn encrypted_filesystem_keeps_its_original_bytes_and_reports_skipped_plaintext() {
    use crate::test_support::manifest_mut;
    use base64::{Engine, engine::general_purpose::STANDARD};
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../fixtures/aea-verification.json")).unwrap();
    let encrypted = STANDARD
        .decode(vectors["vectors"][0]["archive"].as_str().unwrap())
        .unwrap();
    let (_, mut id, _) = filesystem_fixture(zip::CompressionMethod::Stored, false);
    manifest_mut(&mut id)["OS"]
        .as_dictionary_mut()
        .unwrap()
        .insert("Digest".into(), plist::Value::Data(vec![0; 32]));
    let file = crate::test_support::ipsw(
        &crate::wire::dict([
            ("BuildIdentities", plist::Value::Array(vec![id.value.clone()])),
            ("SupportedProductTypes", plist::Value::Array(vec!["Mac".into()])),
        ]),
        &[("OS.dmg", &encrypted)],
        zip::CompressionMethod::Deflated,
    );
    let mut ipsw = Ipsw::open(file.path()).unwrap();
    let skipped = Arc::new(AtomicBool::new(false));
    let observed = skipped.clone();
    crate::progress::Context::new(move |event| {
        if let crate::progress::Event::Log(record) = event
            && record.level == crate::logging::Level::Warning
            && record.message.contains("ZIP CRC only")
        {
            observed.store(true, Ordering::Release);
        }
    })
    .run(|| ipsw.prepare_filesystem(&id))
    .unwrap();
    assert!(skipped.load(Ordering::Acquire));
    let mut actual = Vec::new();
    ipsw.stream("OS.dmg", &mut actual).unwrap();
    assert_eq!(actual, encrypted);
}

#[test]
fn prepared_filesystems_are_reused_with_independent_worker_cursors_and_cleaned_up() {
    let (archive, identity, expected) = filesystem_fixture(zip::CompressionMethod::Deflated, false);
    let mut ipsw = Ipsw::open(archive.path()).unwrap();
    ipsw.prepare_filesystem(&identity).unwrap();
    let temporary = ipsw.prepared_images["OS.dmg"].path().to_path_buf();
    ipsw.prepare_filesystem(&identity).unwrap();
    assert_eq!(ipsw.prepared_images["OS.dmg"].path(), temporary);
    let mut worker = ipsw.reopen().unwrap();
    let mut first = ipsw.image("OS.dmg").unwrap();
    let mut second = worker.image("OS.dmg").unwrap();
    first.read_exact(&mut [0; 7]).unwrap();
    let mut streamed = Vec::new();
    assert_eq!(ipsw.stream("OS.dmg", &mut streamed).unwrap(), expected.len() as u64);
    assert_eq!(streamed, expected);
    let mut bytes = Vec::new();
    second.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, expected);
    drop(first);
    drop(second);
    drop(ipsw);
    assert!(temporary.exists());
    drop(worker);
    assert!(!temporary.exists());
}

#[test]
fn filesystem_preparation_rejects_storage_and_crc_failures_before_caching_an_image() {
    let (archive, identity, _) = filesystem_fixture(zip::CompressionMethod::Deflated, false);
    let mut ipsw = Ipsw::open(archive.path()).unwrap();
    let not_a_directory = tempfile::NamedTempFile::new().unwrap();
    assert!(
        ipsw.process_filesystem(&identity, None, Some(not_a_directory.path()), &Default::default())
            .is_err()
    );
    assert!(ipsw.prepared_images.is_empty());
    let (archive, identity, _) = filesystem_fixture(zip::CompressionMethod::Deflated, true);
    let mut ipsw = Ipsw::open(archive.path()).unwrap();
    assert!(ipsw.prepare_filesystem(&identity).is_err());
    assert!(ipsw.prepared_images.is_empty());
}

#[test]
fn stored_and_prepared_images_have_the_same_bounds_and_independent_cursors() {
    use std::io::{Seek, SeekFrom};

    for compression in [zip::CompressionMethod::Stored, zip::CompressionMethod::Deflated] {
        let (archive, identity, expected) = filesystem_fixture(compression, false);
        let mut ipsw = Ipsw::open(archive.path()).unwrap();
        if compression == zip::CompressionMethod::Deflated {
            assert!(ipsw.image("OS.dmg").err().unwrap().to_string().contains("not prepared"));
        }
        ipsw.prepare_filesystem(&identity).unwrap();
        let mut first = ipsw.image("OS.dmg").unwrap();
        let mut worker = ipsw.reopen().unwrap();
        let mut second = worker.image("OS.dmg").unwrap();
        assert_eq!(first.size(), expected.len() as u64);
        assert_eq!(second.size(), first.size());
        assert!(first.seek(SeekFrom::Start(first.size() + 1)).is_err());
        assert!(first.seek(SeekFrom::Current(-1)).is_err());
        assert!(first.seek(SeekFrom::End(-((first.size() + 1) as i64))).is_err());
        first.seek(SeekFrom::End(-7)).unwrap();
        let mut tail = Vec::new();
        first.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, expected[expected.len() - 7..]);
        assert_eq!(first.read(&mut [0; 1]).unwrap(), 0);
        first.seek(SeekFrom::Start(0)).unwrap();
        for image in [&mut first, &mut second] {
            let mut bytes = Vec::new();
            image.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, expected);
        }
    }
}

#[test]
fn prepared_images_detect_changed_bytes_after_validation_seeks_and_truncated_storage() {
    use std::io::{Seek, SeekFrom};

    for truncated in [false, true] {
        let (archive, identity, _) = filesystem_fixture(zip::CompressionMethod::Deflated, false);
        let mut ipsw = Ipsw::open(archive.path()).unwrap();
        ipsw.prepare_filesystem(&identity).unwrap();
        let mut image = ipsw.image("OS.dmg").unwrap();
        image.seek(SeekFrom::Start(10)).unwrap();
        image.read_exact(&mut [0; 7]).unwrap();
        let mut backing = std::fs::OpenOptions::new()
            .write(true)
            .open(ipsw.prepared_images["OS.dmg"].path())
            .unwrap();
        if truncated {
            backing.set_len(0).unwrap();
        } else {
            backing.seek(SeekFrom::Start(20)).unwrap();
            backing.write_all(&[0xff]).unwrap();
            backing.flush().unwrap();
        }
        image.seek(SeekFrom::Start(0)).unwrap();
        assert_eq!(
            image.read_to_end(&mut Vec::new()).unwrap_err().kind(),
            if truncated {
                io::ErrorKind::UnexpectedEof
            } else {
                io::ErrorKind::InvalidData
            }
        );
        assert!(ipsw.stream("OS.dmg", &mut Vec::new()).is_err());
    }
}
