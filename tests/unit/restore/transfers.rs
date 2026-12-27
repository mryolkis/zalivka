use super::*;
use crate::restore::{
    file_data::{FILE_DATA_BATCH, FileDataWriter, send_file_data},
    keys::{ImagePrefix, key_exchange},
};

#[test]
fn late_aea_key_requests_resume_a_blocked_image_without_replaying_file_bytes() {
    struct LateKeyUsb {
        input: VecDeque<Vec<u8>>,
        output: Arc<Mutex<Vec<Vec<u8>>>>,
        request: Option<Vec<u8>>,
        remote_seq: u32,
        host_ack: u32,
        bytes: usize,
        key_replied: bool,
    }
    impl PacketTransport for LateKeyUsb {
        fn write_packet(&mut self, bytes: &[u8]) -> Result<()> {
            self.output.lock().unwrap().push(bytes.to_vec());
            if u32::from_be_bytes(bytes[..4].try_into()?) != 6 {
                return Ok(());
            }
            let packet = mux::decode_packet(bytes, 2)?;
            let header = packet.payload;
            let local = u16::from_be_bytes(header[..2].try_into()?);
            let port = u16::from_be_bytes(header[2..4].try_into()?);
            let seq = u32::from_be_bytes(header[4..8].try_into()?);
            if header[13] == 2 {
                let mut reply = syn_ack(port, local);
                reply[30..32].copy_from_slice(&256u16.to_be_bytes());
                self.input.push_back(reply);
            } else if header.len() > 20 && port == 1234 {
                self.bytes += header.len() - 20;
                self.host_ack = seq.wrapping_add((header.len() - 20) as u32);
                if self.bytes > 10000
                    && let Some(request) = self.request.take()
                {
                    let mut reply = tcp_on(port, local, 1, 0x10, &request);
                    self.remote_seq += request.len() as u32;
                    reply[24..28].copy_from_slice(&self.host_ack.to_be_bytes());
                    reply[30..32].copy_from_slice(&0u16.to_be_bytes());
                    self.input.push_back(reply);
                } else if self.key_replied {
                    let mut reply = tcp_on(port, local, self.remote_seq, 0x10, &[]);
                    reply[24..28].copy_from_slice(&self.host_ack.to_be_bytes());
                    self.input.push_back(reply);
                }
            } else if header.len() > 20 && port == 23456 {
                let response = wire::receive(&mut &header[20..])?;
                ensure!(
                    wire::string(&response, &["KeySource"])? == "LocalUnwrapped",
                    "wrong key source"
                );
                self.key_replied = true;
                let mut reply = tcp_on(1234, 1, self.remote_seq, 0x10, &[]);
                reply[24..28].copy_from_slice(&self.host_ack.to_be_bytes());
                self.input.push_back(reply);
            }
            Ok(())
        }
        fn read_packet(&mut self) -> Result<Vec<u8>> {
            Ok(self.input.pop_front().unwrap_or_default())
        }
    }
    let mut request = Vec::new();
    wire::send(
        &mut request,
        &wire::dict([
            ("MsgType", "AsyncDataRequestMsg".into()),
            ("DataType", "StreamedImageDecryptionKey".into()),
            ("DataPort", 23456u64.into()),
            (
                "Arguments",
                wire::dict([
                    ("ArchiveIdentifier", "image".into()),
                    ("RequestMethod", "POST".into()),
                ]),
            ),
        ]),
    )
    .unwrap();
    let output = Arc::new(Mutex::new(Vec::new()));
    let session = Session::new(LateKeyUsb {
        input: vec![version_packet()].into(),
        output: output.clone(),
        request: Some(request),
        remote_seq: 1,
        host_ack: 1,
        bytes: 0,
        key_replied: false,
    })
    .unwrap();
    let worker_session = session.clone();
    let (done, completed) = std::sync::mpsc::channel();
    let worker = thread::spawn(move || {
        let result = (|| -> Result<()> {
            let mut stream = worker_session.connect(1234)?;
            let assets = net::AssetClient::default();
            let mut writer = FileDataWriter::new(
                &mut stream,
                &worker_session,
                &assets,
                "test",
                None,
                128 * 1024,
            );
            writer.write_all(b"AE")?;
            let (prefix, key) = public_fcs_fixture();
            let crate::aea::Prefix::Public(fcs) = crate::aea::PublicFcs::from_prefix(&prefix)?
            else {
                panic!()
            };
            writer.prefix = ImagePrefix::Public { fcs, key: Some(key) };
            writer.write_all(&vec![7; 512 * 1024])?;
            writer.finish()
        })();
        let _ = done.send(result);
    });
    let result = completed.recv_timeout(Duration::from_secs(5));
    session.cancel();
    worker.join().unwrap();
    result.expect("late key request stalled the image writer").unwrap();
    assert_eq!(
        verify_file_data(&output, &[b"AE".as_slice(), &vec![7; 512 * 1024]].concat(), 128 * 1024),
        5
    );
    let key = wire::receive(&mut bytes_on(&output, 23456).as_slice()).unwrap();
    let (_, expected_key) = public_fcs_fixture();
    assert_eq!(data_field(&key, &["KeyData"]), expected_key);
}

#[test]
fn inline_key_replies_follow_the_complete_pending_file_frame() {
    let mut frame = Vec::new();
    wire::send(
        &mut frame,
        &wire::dict([
            ("DataType", "StreamedImageDecryptionKey".into()),
            ("MsgType", "DataRequestMsg".into()),
        ]),
    )
    .unwrap();
    let (usb, output) = crate::test_support::scripted(vec![
        version_packet(),
        tcp(0, 0x12, &[]),
        tcp(1, 0x10, &frame),
    ]);
    let session = Session::new(usb).unwrap();
    let mut stream = session.connect(1234).unwrap();
    let mut data = Vec::new();
    wire::send_binary(&mut data, &wire::dict([("FileData", Value::Data(vec![7; 123]))])).unwrap();
    stream.write_all(&data[..17]).unwrap();
    key_exchange(
        &mut stream,
        &session,
        &mut 0,
        |stream| {
            stream.write_all(&data[17..])?;
            Ok(())
        },
        |_| Ok(wire::dict([("KeyData", Value::Data(vec![1, 2, 3]))])),
    )
    .unwrap();
    let mut replies = Cursor::new(bytes_on(&output, 1234));
    assert_eq!(
        wire::get(&wire::receive(&mut replies).unwrap(), &["FileData"])
            .unwrap()
            .as_data()
            .unwrap(),
        vec![7; 123]
    );
    assert_eq!(
        wire::get(&wire::receive(&mut replies).unwrap(), &["KeyData"])
            .unwrap()
            .as_data()
            .unwrap(),
        [1, 2, 3]
    );
}

struct FileDataUsb {
    input: VecDeque<Vec<u8>>,
    output: Arc<Mutex<Vec<Vec<u8>>>>,
    delay: Duration,
    fail_at: Option<usize>,
    data_packets: usize,
}

impl PacketTransport for FileDataUsb {
    fn write_packet(&mut self, bytes: &[u8]) -> Result<()> {
        self.output.lock().unwrap().push(bytes.to_vec());
        if u32::from_be_bytes(bytes[..4].try_into()?) != 6 {
            return Ok(());
        }
        let packet = mux::decode_packet(bytes, 2)?;
        let tcp = packet.payload;
        let local = u16::from_be_bytes(tcp[..2].try_into()?);
        let port = u16::from_be_bytes(tcp[2..4].try_into()?);
        let seq = u32::from_be_bytes(tcp[4..8].try_into()?);
        if tcp[13] == 2 {
            self.input.push_back(syn_ack(port, local));
        } else if tcp.len() > 20 {
            self.data_packets += 1;
            ensure!(self.fail_at != Some(self.data_packets), "simulated USB failure");
            if !self.delay.is_zero() {
                thread::sleep(self.delay);
            }
            let mut ack = tcp_on(port, local, 1, 0x10, &[]);
            ack[24..28].copy_from_slice(&seq.wrapping_add((tcp.len() - 20) as u32).to_be_bytes());
            self.input.push_back(ack);
        }
        Ok(())
    }

    fn read_packet(&mut self) -> Result<Vec<u8>> {
        Ok(self.input.pop_front().unwrap_or_default())
    }
}

fn file_data_session(
    delay: Duration,
    fail_at: Option<usize>,
) -> (Session, Arc<Mutex<Vec<Vec<u8>>>>) {
    let output = Arc::new(Mutex::new(vec![]));
    let session = Session::new(FileDataUsb {
        input: vec![version_packet()].into(),
        output: output.clone(),
        delay,
        fail_at,
        data_packets: 0,
    })
    .unwrap();
    (session, output)
}

fn verify_file_data(output: &Arc<Mutex<Vec<Vec<u8>>>>, image: &[u8], max_chunk: usize) -> usize {
    let bytes = bytes_on(output, 1234);
    let mut input = Cursor::new(&bytes);
    let mut offset = 0;
    let mut frames = 0;
    loop {
        let message = wire::receive(&mut input).unwrap();
        if boolean(&message, &["FileDataDone"]) {
            break;
        }
        let data = data_field(&message, &["FileData"]);
        assert!(!data.is_empty() && data.len() <= max_chunk);
        assert_eq!(data, &image[offset..offset + data.len()]);
        offset += data.len();
        frames += 1;
    }
    assert_eq!(offset, image.len());
    assert_eq!(input.position(), bytes.len() as u64);
    frames
}

#[test]
fn large_aea_stream_does_not_wait_for_an_absent_key_request() {
    let (mut image, _) = public_fcs_fixture();
    image.resize(4 * FILE_DATA_BATCH + 1, 0x55);
    let (session, output) = file_data_session(Duration::ZERO, None);
    let mut stream = session.connect(1234).unwrap();
    let reads = Arc::new(Mutex::new(Vec::new()));
    let recorded = reads.clone();
    let context = crate::progress::Context::new(move |event| {
        if let crate::progress::Event::Log(log) = event
            && log.source == "usbmux:io"
            && log.message.contains("read timeout=")
        {
            recorded.lock().unwrap().push(log.message);
        }
    });
    let start = Instant::now();
    context
        .run(|| {
            let assets = net::AssetClient::default();
            let mut writer = FileDataWriter::new(
                &mut stream,
                &session,
                &assets,
                "test",
                Some(image.len() as u64),
                128 * 1024,
            );
            writer.write_all(&image[..2])?;
            writer.write_all(&image[2..])?;
            writer.finish()
        })
        .unwrap();
    eprintln!("AEA without a key request: {:?}", start.elapsed());
    let bytes = bytes_on(&output, 1234);
    let mut input = Cursor::new(bytes);
    for expected in [2, 8192, 128 * 1024] {
        let frame = wire::receive(&mut input).unwrap();
        assert_eq!(data_field(&frame, &["FileData"]).len(), expected);
    }
    verify_file_data(&output, &image, 128 * 1024);
    assert!(reads.lock().unwrap().is_empty(), "unexpected key negotiation timeout");
}

#[test]
fn file_data_batches_preserve_frames_flush_tails_and_finish_once() {
    for size in [0, 3, 8192, 256 * 1024 + 123] {
        let image: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let (session, output) = file_data_session(Duration::ZERO, None);
        let mut stream = session.connect(1234).unwrap();
        let assets = net::AssetClient::default();
        let mut writer =
            FileDataWriter::new(&mut stream, &session, &assets, "test", Some(size as u64), 0);
        if size != 0 {
            let first = size.min(3);
            writer.write_all(&image[..first]).unwrap();
            assert!(!bytes_on(&output, 1234).is_empty());
            writer.write_all(&image[first..]).unwrap();
        }
        writer.flush().unwrap();
        assert!(writer.pending.is_empty());
        let before = bytes_on(&output, 1234);
        writer.flush().unwrap();
        assert_eq!(bytes_on(&output, 1234), before);
        writer.finish().unwrap();
        verify_file_data(&output, &image, 8192);
    }
}

#[test]
fn file_data_coalesces_batch_tails_without_changing_frames_or_progress_total() {
    let image: Vec<u8> = (0..2 * 1024 * 1024 + 123).map(|i| (i % 251) as u8).collect();
    let (session, output) = file_data_session(Duration::ZERO, None);
    let mut stream = session.connect(1234).unwrap();
    let assets = net::AssetClient::default();
    let mut writer =
        FileDataWriter::new(&mut stream, &session, &assets, "test", Some(image.len() as u64), 0);
    writer.write_all(&image).unwrap();
    assert!(!writer.pending.is_empty());
    assert!(writer.pending.len() < FILE_DATA_BATCH);
    assert_eq!(writer.progress.completed() + writer.pending_payload, image.len() as u64);
    assert!(writer.pending_payload <= writer.pending.len() as u64);
    writer.flush().unwrap();
    assert!(writer.pending.is_empty());
    assert_eq!(writer.progress.completed(), image.len() as u64);
    writer.finish().unwrap();
    verify_file_data(&output, &image, 8192);

    let packets: Vec<_> = output
        .lock()
        .unwrap()
        .iter()
        .skip(2)
        .filter_map(|bytes| {
            let packet = mux::decode_packet(bytes, 2).unwrap();
            (packet.protocol == 6 && packet.payload.len() > 20).then_some(packet.payload.len() - 20)
        })
        .collect();
    // Full frames terminate with a short USB packet at all supported endpoint
    // sizes, instead of issuing an additional zero-length OUT request.
    for packet_size in [64, 512, 1024] {
        assert!(
            packets[1..packets.len() - 2]
                .iter()
                .all(|&n| !(n + 36).is_multiple_of(packet_size))
        );
    }
    // Only the immediately delivered prefix, the final tail and FileDataDone
    // may be short. Intermediate buffer boundaries create no extra USB calls.
    assert_eq!(packets.iter().filter(|&&n| n < crate::mux::MAX_PAYLOAD).count(), 3);
    assert!(packets[1..packets.len() - 2].iter().all(|&n| n == crate::mux::MAX_PAYLOAD));
}

fn queued_aea_request(message: Value) -> (Session, Arc<Mutex<Vec<Vec<u8>>>>) {
    let mut request = Vec::new();
    wire::send(&mut request, &message).unwrap();
    let mut handshake = tcp(0, 0x12, &[]);
    let mut request_packet = tcp(1, 0x10, &request);
    // Leave enough receive window to inspect flushing a retained partial frame
    // without needing a separate simulated ACK producer.
    handshake[30..32].copy_from_slice(&u16::MAX.to_be_bytes());
    request_packet[30..32].copy_from_slice(&u16::MAX.to_be_bytes());
    let output = Arc::new(Mutex::new(Vec::new()));
    let session = Session::new(Usb {
        input: vec![version_packet(), handshake, request_packet, syn_ack(23456, 2), vec![], vec![]]
            .into(),
        output: output.clone(),
    })
    .unwrap();
    (session, output)
}

#[test]
fn invalid_aea_request_does_not_send_pending_bytes_or_done() {
    let (session, output) = queued_aea_request(wire::dict([("MsgType", "StatusMsg".into())]));
    let mut stream = session.connect(1234).unwrap();
    let assets = net::AssetClient::default();
    let mut writer = FileDataWriter::new(&mut stream, &session, &assets, "test", None, 0);
    let image = vec![0x5a; 320 * 1024];
    writer.write_all(&image).unwrap();
    assert!(!writer.pending.is_empty());
    // Another service pumps a late request into this channel. Treat the AEA
    // prefix as already negotiated; no actual key client/network is involved.
    writer.prefix = ImagePrefix::Aea;
    let _other = session.connect(23456).unwrap();
    assert!(writer.stream.has_pending_input().unwrap());
    let sent = bytes_on(&output, 1234);
    let completed = writer.progress.completed();
    let error = writer.write_all(b"tail").unwrap_err();
    assert!(error.to_string().contains("unexpected AEA data type StatusMsg"));
    assert_eq!(writer.progress.completed(), completed);
    assert_eq!(bytes_on(&output, 1234), sent);
    let count = output.lock().unwrap().len();
    assert!(writer.write_all(b"retry").is_err());
    assert!(writer.flush().is_err());
    assert!(writer.finish().is_err());
    assert_eq!(output.lock().unwrap().len(), count);
}

#[test]
fn inline_aea_key_completes_only_the_partial_frame_then_resumes_once() {
    let (session, output) = queued_aea_request(wire::dict([
        ("MsgType", "DataRequestMsg".into()),
        ("DataType", "StreamedImageDecryptionKey".into()),
        (
            "Arguments",
            wire::dict([("ArchiveIdentifier", "image".into()), ("RequestMethod", "POST".into())]),
        ),
    ]));
    let mut stream = session.connect(1234).unwrap();
    let assets = net::AssetClient::default();
    let mut writer = FileDataWriter::new(&mut stream, &session, &assets, "test", None, 0);
    let mut image: Vec<_> = (0..320 * 1024).map(|i| (i % 251) as u8).collect();
    writer.write_all(&image).unwrap();
    let before = bytes_on(&output, 1234).len() as u64;
    let (prefix, key) = public_fcs_fixture();
    let crate::aea::Prefix::Public(fcs) = crate::aea::PublicFcs::from_prefix(&prefix).unwrap()
    else {
        panic!("missing public FCS")
    };
    writer.prefix = ImagePrefix::Public { fcs, key: Some(key) };
    let _other = session.connect(23456).unwrap();
    writer.write_all(b"tail").unwrap();
    assert_eq!(writer.key_requests, 1);
    writer.finish().unwrap();
    image.extend_from_slice(b"tail");
    let mut input = Cursor::new(bytes_on(&output, 1234));
    let mut offset = 0;
    while input.position() < before {
        let frame = wire::receive(&mut input).unwrap();
        let data = data_field(&frame, &["FileData"]);
        assert_eq!(data, &image[offset..offset + data.len()]);
        offset += data.len();
    }
    assert!(input.position() > before, "the mux batch must end inside a frame");
    let reply = wire::receive(&mut input).unwrap();
    assert_eq!(data_field(&reply, &["KeyData"]), key);
    assert_eq!(wire::string(&reply, &["KeySource"]).unwrap(), "LocalUnwrapped");
    while offset < image.len() {
        let frame = wire::receive(&mut input).unwrap();
        let data = data_field(&frame, &["FileData"]);
        assert_eq!(data, &image[offset..offset + data.len()]);
        offset += data.len();
    }
    assert!(boolean(&wire::receive(&mut input).unwrap(), &["FileDataDone"]));
    assert_eq!(input.position(), input.get_ref().len() as u64);
}

#[test]
fn file_data_failed_batch_is_not_replayed_or_followed_by_done() {
    // Cover both a failed first frame and a partially written batch. The first
    // failure does not cancel the mux session, so the writer must prevent Done.
    for fail_at in [1, 3] {
        let (session, output) = file_data_session(Duration::ZERO, Some(fail_at));
        let mut stream = session.connect(1234).unwrap();
        let assets = net::AssetClient::default();
        let mut writer = FileDataWriter::new(&mut stream, &session, &assets, "test", None, 0);
        assert!(writer.write_all(&[0; FILE_DATA_BATCH + 8192]).is_err());
        assert!(writer.pending.is_empty());
        let count = output.lock().unwrap().len();
        assert!(writer.write_all(b"retry").is_err());
        assert!(writer.flush().is_err());
        assert!(writer.finish().is_err());
        assert_eq!(output.lock().unwrap().len(), count);
        let bytes = bytes_on(&output, 1234);
        assert!(!bytes.windows(b"FileDataDone".len()).any(|part| part == b"FileDataDone"));
    }
}

#[test]
#[ignore = "synthetic FileData benchmark; does not access physical USB or network"]
fn file_data_throughput() {
    let image: Vec<u8> = (0..8 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    for readers in [0, 2] {
        let (session, output) = file_data_session(Duration::from_micros(250), None);
        let mut stream = session.connect(1234).unwrap();
        let assets = net::AssetClient::default();
        let mut threads = vec![];
        for port in [62078, 1082].into_iter().take(readers) {
            let mut idle = session.connect(port).unwrap();
            threads.push(thread::spawn(move || {
                let mut byte = [0];
                while idle.read(&mut byte).is_ok() {}
            }));
        }
        let started = Instant::now();
        send_file_data(&mut stream, &session, &assets, "benchmark", &image, 0).unwrap();
        let elapsed = started.elapsed().as_secs_f64();
        session.cancel();
        for thread in threads {
            thread.join().unwrap();
        }
        let frames = verify_file_data(&output, &image, 8192);
        let packets = output
            .lock()
            .unwrap()
            .iter()
            .filter(|bytes| {
                if u32::from_be_bytes(bytes[..4].try_into().unwrap()) != 6 {
                    return false;
                }
                let packet = mux::decode_packet(bytes, 2).unwrap();
                packet.protocol == 6
                    && packet.payload.len() > 20
                    && u16::from_be_bytes(packet.payload[2..4].try_into().unwrap()) == 1234
            })
            .count();
        let zlp = output
            .lock()
            .unwrap()
            .iter()
            .skip(2)
            .filter(|bytes| {
                u32::from_be_bytes(bytes[..4].try_into().unwrap()) == 6
                    && bytes.len() > 36
                    && bytes.len().is_multiple_of(512)
            })
            .count();
        println!(
            "FILEDATA_BENCH {}",
            serde_json::json!({
                "idle_readers": readers, "write_delay_microseconds": 250,
                "image_bytes": image.len(), "seconds": elapsed,
                "MiB_per_second": image.len() as f64 / 1048576.0 / elapsed,
                "mux_data_packets": packets, "file_data_frames": frames,
                "modeled_usb_writes": packets + zlp, "modeled_zlp_writes": zlp,
                "modeled_endpoint_packet_size": 512,
                "delays_include_zlp": false,
                "payload_and_frames_verified": true, "real_usb": false,
            })
        );
    }
}

fn public_fcs_fixture() -> (Vec<u8>, [u8; 32]) {
    use base64::Engine;
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../fixtures/fcs-synthetic.json")).unwrap();
    let prefix = base64::engine::general_purpose::STANDARD
        .decode(fixture["prefix"].as_str().unwrap())
        .unwrap();
    let key: [u8; 32] = crate::device::decode_hex(fixture["archive_key"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    (prefix, key)
}

#[test]
fn aea_fragmented_prefix_collects_metadata_before_caching_a_key() {
    let (prefix, _) = public_fcs_fixture();
    let (session, output) = file_data_session(Duration::ZERO, None);
    let mut stream = session.connect(1234).unwrap();
    let assets = net::AssetClient::default();
    let mut writer = FileDataWriter::new(&mut stream, &session, &assets, "test", None, 0);
    writer.write_all(&prefix[..2]).unwrap();
    assert!(matches!(&writer.prefix, ImagePrefix::Collecting(bytes) if bytes == &prefix[..2]));
    for chunk in prefix[2..].chunks(7) {
        writer.write_all(chunk).unwrap();
    }
    assert!(matches!(writer.prefix, ImagePrefix::Public { key: None, .. }));
    assert_eq!(writer.key_requests, 0);
    writer.finish().unwrap();
    verify_file_data(&output, &prefix, 8192);
}

#[test]
fn aea_public_key_reply_is_bound_to_one_image_transfer() {
    let (prefix, key) = public_fcs_fixture();
    let mut frames = vec![];
    for index in 0..2 {
        let mut request = wire::dict([
            (
                "MsgType",
                if index == 0 {
                    "DataRequestMsg"
                } else {
                    "AsyncDataRequestMsg"
                }
                .into(),
            ),
            ("DataType", "StreamedImageDecryptionKey".into()),
            (
                "Arguments",
                wire::dict([
                    ("ArchiveIdentifier", "ab".repeat(32).into()),
                    ("RequestMethod", "POST".into()),
                    ("RequestURL", "https://wkms.sd.apple.com/key".into()),
                ]),
            ),
        ]);
        if index == 1 {
            request
                .as_dictionary_mut()
                .unwrap()
                .insert("DataPort".into(), 23456u64.into());
        }
        wire::send(&mut frames, &request).unwrap();
    }
    let output = Arc::new(Mutex::new(vec![]));
    let usb = Usb {
        input: vec![
            version_packet(),
            tcp(0, 0x12, &[]),
            tcp(1, 0x10, &frames),
            syn_ack(23457, 2),
            syn_ack(23456, 3),
            vec![],
            vec![],
        ]
        .into(),
        output: output.clone(),
    };
    let session = Session::new(usb).unwrap();
    let mut stream = session.connect(1234).unwrap();
    let assets = net::AssetClient::default();
    let mut writer = FileDataWriter::new(&mut stream, &session, &assets, "test", None, 0);
    writer.write_all(&prefix[..2]).unwrap();
    assert!(matches!(&writer.prefix, ImagePrefix::Collecting(bytes) if bytes == &prefix[..2]));
    // Simulate already authenticated metadata and its key. A key can only be
    // cached together with this image's public FCS metadata, never on its own.
    let crate::aea::Prefix::Public(fcs) = crate::aea::PublicFcs::from_prefix(&prefix).unwrap()
    else {
        panic!("fixture has no public FCS metadata")
    };
    writer.prefix = ImagePrefix::Public { fcs, key: Some(key) };
    // A second channel receives the queued requests while the file continues.
    let _other = session.connect(23457).unwrap();
    writer.write_all(&prefix[2..]).unwrap();
    assert_eq!(writer.key_requests, 2);
    assert!(matches!(writer.prefix, ImagePrefix::Public { key: Some(_), .. }));
    writer.finish().unwrap();
    let mut input = Cursor::new(bytes_on(&output, 1234));
    assert_eq!(
        wire::get(&wire::receive(&mut input).unwrap(), &["FileData"])
            .unwrap()
            .as_data()
            .unwrap(),
        &prefix[..2]
    );
    let mut service = Cursor::new(bytes_on(&output, 23456));
    for input in [&mut input, &mut service] {
        let reply = wire::receive(&mut *input).unwrap();
        assert_eq!(wire::string(&reply, &["KeySource"]).unwrap(), "LocalUnwrapped");
        assert_eq!(data_field(&reply, &["KeyData"]), key);
    }
    assert_eq!(service.position(), service.get_ref().len() as u64);
    assert_eq!(data_field(&wire::receive(&mut input).unwrap(), &["FileData"]), &prefix[2..]);
    assert!(boolean(&wire::receive(&mut input).unwrap(), &["FileDataDone"]));
    assert_eq!(input.position(), input.get_ref().len() as u64);
    let next_image = FileDataWriter::new(&mut stream, &session, &assets, "test", None, 0);
    assert!(matches!(next_image.prefix, ImagePrefix::Collecting(_)));
}

#[test]
fn aea_async_asset_replies_use_the_requested_ports_and_image_transfer_continues() {
    let mut frames = Vec::new();
    for (kind, port) in [("URLAsset", 23456u64), ("StreamedImageDecryptionKey", 23457)] {
        wire::send_binary(
            &mut frames,
            &wire::dict([
                ("MsgType", "AsyncDataRequestMsg".into()),
                ("DataType", kind.into()),
                ("DataPort", port.into()),
            ]),
        )
        .unwrap();
    }
    let output = Arc::new(Mutex::new(Vec::new()));
    let session = Session::new(Usb {
        input: vec![
            version_packet(),
            tcp(0, 0x12, &[]),
            tcp(1, 0x10, &frames),
            syn_ack(23456, 2),
            syn_ack(23457, 3),
            vec![],
            vec![],
        ]
        .into(),
        output: output.clone(),
    })
    .unwrap();
    let mut stream = session.connect(1234).unwrap();
    let assets = net::AssetClient::default();
    let mut writer = FileDataWriter::new(&mut stream, &session, &assets, "test", None, 0);
    // The AEA prefix has already been sent when these requests arrive.
    let prefix = b"AEA1already transferred prefix";
    wire::send_binary(writer.stream, &wire::dict([("FileData", Value::Data(prefix.to_vec()))]))
        .unwrap();
    writer.prefix = ImagePrefix::Aea;
    writer.progress.advance(prefix.len() as u64);
    let responses = [
        wire::dict([
            ("ResponseStatus", 200u64.into()),
            ("ResponseBody", Value::Data(vec![1, 2, 3])),
        ]),
        wire::dict([("KeySource", "Remote".into()), ("KeyData", Value::Data(vec![4, 5, 6]))]),
    ];
    let mut count = 0;
    key_exchange(
        writer.stream,
        &session,
        &mut writer.key_requests,
        |_| Ok(()),
        |request| {
            assert_eq!(
                wire::string(request, &["DataType"])?,
                if count == 0 {
                    "URLAsset"
                } else {
                    "StreamedImageDecryptionKey"
                }
            );
            let reply = responses[count].clone();
            count += 1;
            Ok(reply)
        },
    )
    .unwrap();
    assert_eq!(count, 2);
    writer.write_all(b"remaining archive bytes").unwrap();
    writer.finish().unwrap();
    for (port, expected) in [23456, 23457].into_iter().zip(responses) {
        let bytes = bytes_on(&output, port);
        assert_eq!(&bytes[4..12], b"bplist00");
        let mut input = Cursor::new(bytes);
        assert_eq!(wire::receive(&mut input).unwrap(), expected);
        assert_eq!(input.position(), input.get_ref().len() as u64);
    }
    let mut input = Cursor::new(bytes_on(&output, 1234));
    for expected in [prefix.as_slice(), b"remaining archive bytes"] {
        let message = wire::receive(&mut input).unwrap();
        assert_eq!(data_field(&message, &["FileData"]), expected);
    }
    assert!(boolean(&wire::receive(&mut input).unwrap(), &["FileDataDone"]));
    assert_eq!(input.position(), input.get_ref().len() as u64);
}

#[test]
fn aea_rejects_unrelated_or_invalid_async_requests_before_replying() {
    for (kind, port) in [
        ("KernelCache", Some(23456u64.into())),
        ("URLAsset", None),
        ("URLAsset", Some(0u64.into())),
        ("URLAsset", Some(u64::from(RESTORED_PORT).into())),
        ("StreamedImageDecryptionKey", Some(65536u64.into())),
        ("StreamedImageDecryptionKey", Some(true.into())),
    ] {
        let mut request =
            wire::dict([("MsgType", "AsyncDataRequestMsg".into()), ("DataType", kind.into())]);
        if let Some(port) = port {
            request.as_dictionary_mut().unwrap().insert("DataPort".into(), port);
        }
        let mut frame = Vec::new();
        wire::send(&mut frame, &request).unwrap();
        let output = Arc::new(Mutex::new(Vec::new()));
        let session = Session::new(Usb {
            input: vec![version_packet(), tcp(0, 0x12, &[]), tcp(1, 0x10, &frame)].into(),
            output: output.clone(),
        })
        .unwrap();
        let mut stream = session.connect(1234).unwrap();
        let error = key_exchange(
            &mut stream,
            &session,
            &mut 0,
            |_| Ok(()),
            |_| panic!("invalid request must not call the asset client"),
        )
        .unwrap_err();
        let error = format!("{error:#}");
        assert!(
            error.contains(if kind == "KernelCache" {
                "KernelCache"
            } else {
                "DataPort"
            }),
            "{error}"
        );
        assert!(bytes_on(&output, 1234).is_empty());
        let opened = output
            .lock()
            .unwrap()
            .iter()
            .skip(2)
            .filter(|packet| {
                let packet = mux::decode_packet(packet, 2).unwrap();
                packet.protocol == 6 && packet.payload.len() >= 20 && packet.payload[13] & 2 != 0
            })
            .count();
        assert_eq!(opened, 1); // Only the existing image connection.
    }
}

#[test]
fn aea_handles_multiple_key_requests_and_rejects_unrelated_messages() {
    for kind in ["URLAsset", "StreamedImageDecryptionKey", "StatusMsg"] {
        let mut frames = vec![];
        for index in 0..2u64 {
            wire::send(
                &mut frames,
                &wire::dict([("MsgType", kind.into()), ("index", index.into())]),
            )
            .unwrap();
        }
        let output = Arc::new(Mutex::new(vec![]));
        let usb = Usb {
            input: vec![version_packet(), tcp(0, 0x12, &[]), tcp(1, 0x10, &frames)].into(),
            output: output.clone(),
        };
        let session = Session::new(usb).unwrap();
        let mut stream = session.connect(1234).unwrap();
        let mut count = 0u64;
        let result = key_exchange(
            &mut stream,
            &session,
            &mut 0,
            |_| Ok(()),
            |request| {
                assert_eq!(wire::number(wire::get(request, &["index"])?)?, count);
                count += 1;
                Ok(wire::dict([("ResponseStatus", 200u64.into())]))
            },
        );
        if kind == "StatusMsg" {
            assert!(result.is_err());
            assert_eq!(count, 0);
        } else {
            result.unwrap();
            assert_eq!(count, 2);
            let mut replies = Cursor::new(bytes_on(&output, 1234));
            for _ in 0..2 {
                assert_eq!(
                    wire::number(
                        wire::get(&wire::receive(&mut replies).unwrap(), &["ResponseStatus"])
                            .unwrap()
                    )
                    .unwrap(),
                    200
                );
            }
        }
    }
}
