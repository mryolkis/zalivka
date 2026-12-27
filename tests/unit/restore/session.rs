//! Complete restored/FDR/request lifecycle over a reactive device-side mux.
use super::*;
use crate::progress::{Context as Progress, Event};
use crate::restore::attestation::Attestation;
use std::fs::File;

#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    Close,
    RemoveOnReply,
    RemoveOnWindowUpdate,
    FailStart,
    FailFdr,
    FailAck,
    FailClose,
    RemoveAfterAck,
    FailDiagnostic,
}

struct Attempt {
    messages: Vec<Value>,
    resumed: bool,
    end: End,
    version: u64,
    service: &'static str,
    hardware: Value,
}

impl Attempt {
    fn new(messages: Vec<Value>, end: End) -> Self {
        Self {
            messages,
            resumed: false,
            end,
            version: 17,
            service: "com.apple.mobile.restored",
            hardware: wire::dict([
                ("UniqueChipID", 0x0001_2345_6789_abcdu64.into()),
                ("ChipID", 0x8103u64.into()),
                ("BoardID", 0x26u64.into()),
            ]),
        }
    }

    fn connect(
        self,
        output: &mut Vec<crate::test_support::PacketLog>,
        expected: &DeviceInfo,
    ) -> Result<(Session, crate::mux::MuxStream, u64)> {
        let packets = Arc::new(Mutex::new(Vec::new()));
        output.push(packets.clone());
        let session = Session::new(Device {
            attempt: self,
            input: VecDeque::new(),
            output: packets,
            main_local: 0,
            main_seq: 1,
            main_frame: Vec::new(),
            acknowledged: false,
            removed: false,
            close_failed: false,
            deadline: Instant::now() + Duration::from_secs(5),
        })?;
        crate::restore::connection::open_service(session, expected.ecid, Some(expected))
    }

    fn resumed(mut self) -> Self {
        self.resumed = true;
        self
    }
}

struct Device {
    attempt: Attempt,
    input: VecDeque<Vec<u8>>,
    output: Arc<Mutex<Vec<Vec<u8>>>>,
    main_local: u16,
    main_seq: u32,
    main_frame: Vec<u8>,
    acknowledged: bool,
    removed: bool,
    close_failed: bool,
    deadline: Instant,
}

impl Device {
    fn reply(&mut self, message: Value) -> Result<()> {
        let mut bytes = Vec::new();
        wire::send(&mut bytes, &message)?;
        self.input
            .push_back(tcp_on(RESTORED_PORT, self.main_local, self.main_seq, 0x10, &bytes));
        self.main_seq += bytes.len() as u32;
        Ok(())
    }

    fn messages(&mut self) -> Result<()> {
        let mut bytes = Vec::new();
        for message in self.attempt.messages.drain(..) {
            wire::send(&mut bytes, &message)?;
        }
        if !bytes.is_empty() {
            self.input.push_back(tcp_on(
                RESTORED_PORT,
                self.main_local,
                self.main_seq,
                0x10,
                &bytes,
            ));
            self.main_seq += bytes.len() as u32;
        }
        Ok(())
    }

    fn disconnect<T>(&mut self) -> Result<T> {
        self.removed = true;
        Err(nusb::transfer::TransferError::Disconnected.into())
    }
}

impl PacketTransport for Device {
    fn write_packet(&mut self, bytes: &[u8]) -> Result<()> {
        self.output.lock().unwrap().push(bytes.to_vec());
        match u32::from_be_bytes(bytes[..4].try_into()?) {
            0 => {
                self.input.push_back(version_packet());
                return Ok(());
            }
            6 => {}
            _ => return Ok(()),
        }
        let packet = mux::decode_packet(bytes, 2)?;
        let header = packet.payload;
        let local = u16::from_be_bytes(header[..2].try_into()?);
        let port = u16::from_be_bytes(header[2..4].try_into()?);
        if self.attempt.end == End::RemoveOnWindowUpdate
            && port == RESTORED_PORT
            && self.main_seq > 16384
            && header.len() == 20
            && header[13] == 0x10
        {
            // First ACK accepts the packet. The receive-window update follows
            // only after the control thread has read the complete message.
            if self.acknowledged {
                return self.disconnect();
            }
            self.acknowledged = true;
        }
        if header[13] == 2 {
            if port == RESTORED_PORT {
                self.main_local = local;
            }
            self.input.push_back(syn_ack(port, local));
            if port == 12346 {
                let mut commands = wire::xml(&wire::dict([
                    ("Command", "Initiate".into()),
                    ("Checksum Chunks", true.into()),
                ]))?;
                commands.extend(wire::xml(&wire::dict([
                    ("Command", "OOBData".into()),
                    ("OOB Offset", 3u64.into()),
                    ("OOB Length", 7u64.into()),
                ]))?);
                commands.extend(wire::xml(&wire::dict([("Command", "Payload".into())]))?);
                self.input.push_back(tcp_on(port, local, 1, 0x10, &commands));
            }
        }
        let data = &header[20..];
        if port == 1082 && data == b"BeginCtrl\0" {
            if self.attempt.end == End::FailFdr {
                return self.disconnect();
            }
            let mut response = Vec::new();
            wire::send_binary_le(&mut response, &wire::dict([("ConnPort", 45678u64.into())]))?;
            self.input.push_back(tcp_on(port, local, 1, 0x10, &response));
            if self.attempt.resumed {
                self.messages()?;
            }
        }
        if port != RESTORED_PORT || data.is_empty() {
            return Ok(());
        }
        self.main_frame.extend_from_slice(data);
        while self.main_frame.len() >= 4 {
            let length = u32::from_be_bytes(self.main_frame[..4].try_into()?) as usize + 4;
            if self.main_frame.len() < length {
                break;
            }
            let message = wire::receive(&mut &self.main_frame[..length])?;
            self.main_frame.drain(..length);
            let request = wire::string(&message, &["Request"]).ok();
            if request == Some("QueryType") {
                self.reply(wire::dict([
                    ("Type", self.attempt.service.into()),
                    ("RestoreProtocolVersion", self.attempt.version.into()),
                ]))?;
            } else if request == Some("QueryValue") {
                let key = wire::string(&message, &["QueryKey"])?;
                if key == "HardwareInfo" {
                    self.reply(wire::dict([(key, self.attempt.hardware.clone())]))?;
                } else if self.attempt.end == End::FailDiagnostic {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "diagnostic query timed out",
                    )
                    .into());
                } else {
                    self.reply(wire::dict([(key, wire::dict([] as [(&str, Value); 0]))]))?;
                }
            } else if request == Some("StartRestore") {
                // USB can report removal after StartRestore reached the device.
                // The host must not replay it on the next connection.
                if self.attempt.end == End::FailStart {
                    return self.disconnect();
                }
                self.messages()?;
            } else if wire::string(&message, &["MsgType"]).ok() == Some("ReceivedFinalStatusMsg") {
                match self.attempt.end {
                    End::FailAck => return self.disconnect(),
                    End::FailClose => self.close_failed = true,
                    End::RemoveAfterAck => self.removed = true,
                    _ => self.input.push_back(tcp_on(port, local, self.main_seq, 0x11, &[])),
                }
            } else if self.attempt.end == End::RemoveOnReply {
                // A data reply proves earlier checkpoints were processed before
                // another thread can observe removal on the shared USB link.
                self.removed = true;
            }
        }
        Ok(())
    }

    fn read_packet(&mut self) -> Result<Vec<u8>> {
        if let Some(packet) = self.input.pop_front() {
            return Ok(packet);
        }
        if self.removed {
            return self.disconnect();
        }
        ensure!(!self.close_failed, "synthetic channel closure failure");
        ensure!(Instant::now() < self.deadline, "synthetic device stalled");
        Ok(Vec::new())
    }
}

struct Run {
    result: Result<()>,
    output: Vec<Arc<Mutex<Vec<Vec<u8>>>>>,
    events: Arc<Mutex<Vec<Event>>>,
}

fn run(attempts: Vec<Attempt>, attestation_mode: u64, log: Option<File>) -> Run {
    let mut identity = j313_identity();
    crate::test_support::info_mut(&mut identity.value)
        .insert("RestoreAttestationMode".into(), attestation_mode.into());
    let device =
        DeviceInfo::parse("CPID:8103 BDID:26 ECID:000123456789abcd SDOM:01 CPFM:03", Mode::Dfu)
            .unwrap();
    let ticket = wire::dict([("ApImg4Ticket", Value::Data(b"synthetic restore ticket".to_vec()))]);
    let attestation = Attestation::new(&identity, &device, &ticket).unwrap();
    let archive = crate::test_support::ipsw(
        &wire::dict([
            ("BuildIdentities", Value::Array(vec![identity.value.clone()])),
            ("SupportedProductTypes", Value::Array(vec!["MacBookAir10,1".into()])),
        ]),
        &[],
        zip::CompressionMethod::Stored,
    );
    let mut state = RestoreSession {
        ipsw: Ipsw::open(archive.path()).unwrap(),
        context: Arc::new(RestoreContext {
            restore: SignedIdentity { identity, ticket },
            recovery: None,
            device,
            assets: net::AssetClient::default(),
        }),
    };
    let events = Arc::new(Mutex::new(Vec::new()));
    let captured = events.clone();
    let progress = Progress::new(move |event| captured.lock().unwrap().push(event));
    let mut attempts = attempts.into_iter();
    let mut output = Vec::new();
    let result = progress.run(|| {
        crate::restore::session::run(
            &mut state,
            None,
            log,
            crate::restore::diagnostics::Diagnostics::new(None),
            attestation,
            |expected| {
                let attempt = attempts.next().context("unexpected extra reconnection")?;
                attempt.connect(&mut output, expected)
            },
        )
    });
    // No background request may retain the archive context after the loop exits.
    assert_eq!(Arc::strong_count(&state.context), 1);
    // The transport belongs to the mux shared by FDR and request threads.
    // Releasing it proves those threads also released every connection attempt.
    for packets in &output {
        assert_eq!(Arc::strong_count(packets), 1);
    }
    Run { result, output, events }
}

fn status(code: i64) -> Value {
    wire::dict([("MsgType", "StatusMsg".into()), ("Status", code.into())])
}

fn request(asynchronous: bool, kind: &str) -> Value {
    let mut message = wire::dict([
        (
            "MsgType",
            if asynchronous {
                "AsyncDataRequestMsg"
            } else {
                "DataRequestMsg"
            }
            .into(),
        ),
        ("DataType", kind.into()),
    ]);
    if asynchronous {
        message
            .as_dictionary_mut()
            .unwrap()
            .insert("DataPort".into(), 23456u64.into());
    }
    message
}

fn replies(run: &Run, attempt: usize, port: u16) -> Vec<Value> {
    all_replies(run, attempt, port)
        .into_iter()
        .filter(|v| wire::string(v, &["Request"]).ok() != Some("QueryValue"))
        .collect()
}

fn all_replies(run: &Run, attempt: usize, port: u16) -> Vec<Value> {
    let bytes = bytes_on(&run.output[attempt], port);
    let mut input = bytes.as_slice();
    let mut messages = Vec::new();
    while !input.is_empty() {
        messages.push(wire::receive(&mut input).unwrap());
    }
    if port == RESTORED_PORT {
        assert_eq!(wire::string(&messages[0], &["Request"]).unwrap(), "QueryType");
        assert_eq!(wire::string(&messages[1], &["QueryKey"]).unwrap(), "HardwareInfo");
        messages.drain(..2);
    }
    messages
}

fn has_success(run: &Run) -> bool {
    run.events.lock().unwrap().iter().any(|event| {
        matches!(event,
        Event::Log(record) if record.source == "restore" && record.message.starts_with("Session complete;"))
    })
}

#[test]
fn service_and_hardware_must_match_before_logs_fdr_or_restore_on_every_connection() {
    for (field, cause) in [
        ("Type", "not the restored service"),
        ("RestoreProtocolVersion", "invalid restored protocol version"),
        ("UniqueChipID", "ECID mismatch"),
        ("ChipID", "chip mismatch"),
        ("BoardID", "board mismatch"),
    ] {
        for resumed in [false, true] {
            let mut bad = Attempt::new(vec![status(0)], End::Close);
            match field {
                "Type" => bad.service = "com.apple.mobile.lockdown",
                "RestoreProtocolVersion" => bad.version = 0,
                key => bad.hardware.as_dictionary_mut().unwrap()[key] = 0u64.into(),
            }
            let attempts = if resumed {
                vec![Attempt::new(vec![], End::FailStart), bad.resumed()]
            } else {
                vec![bad]
            };
            let run = run(attempts, 0, None);
            let error = format!("{:#}", run.result.as_ref().unwrap_err());
            assert!(error.contains(cause), "{error}");
            assert!(!has_success(&run));
            let output = &run.output[usize::from(resumed)];
            assert!(bytes_on(output, 1082).is_empty());
            let bytes = bytes_on(output, RESTORED_PORT);
            let mut input = bytes.as_slice();
            let query = wire::receive(&mut input).unwrap();
            assert_eq!(wire::string(&query, &["Request"]).unwrap(), "QueryType");
            if !matches!(field, "Type" | "RestoreProtocolVersion") {
                let query = wire::receive(&mut input).unwrap();
                assert_eq!(wire::string(&query, &["QueryKey"]).unwrap(), "HardwareInfo");
            }
            assert!(input.is_empty(), "unexpected work on an unverified target");
        }
    }
}

#[test]
fn service_lifecycle_serves_requests_joins_workers_and_records_every_message() {
    let messages = vec![
        wire::dict([
            ("MsgType", "RestoreProtocol".into()),
            ("Arguments", wire::dict([("RestoreProtocol", "MuxSocket".into())])),
        ]),
        wire::dict([
            ("MsgType", "ProgressMsg".into()),
            ("Operation", 14u64.into()),
            ("Progress", (-1i64).into()),
        ]),
        request(false, "RootTicket"),
        request(true, "RootTicket"),
        status(0),
    ];
    let transcript = tempfile::NamedTempFile::new().unwrap();
    let run = run(
        vec![Attempt::new(messages.clone(), End::Close)],
        0,
        Some(transcript.reopen().unwrap()),
    );
    run.result.as_ref().unwrap();
    let sent = replies(&run, 0, RESTORED_PORT);
    assert_eq!(wire::string(&sent[0], &["Request"]).unwrap(), "StartRestore");
    assert_eq!(
        wire::number(wire::get(&sent[0], &["RestoreProtocolVersion"]).unwrap()).unwrap(),
        17
    );
    assert_eq!(
        wire::get(&sent[0], &["RestoreOptions"]).unwrap(),
        &options(&j313_identity()).unwrap()
    );
    assert_eq!(
        wire::get(&sent[1], &["RootTicketData"]).unwrap().as_data(),
        Some(b"synthetic restore ticket".as_slice())
    );
    assert_eq!(wire::string(&sent[2], &["MsgType"]).unwrap(), "ReceivedFinalStatusMsg");
    assert_eq!(replies(&run, 0, 23456), vec![sent[1].clone()]);
    let recorded: Vec<Value> = std::fs::read_to_string(transcript.path())
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let mut expected = vec![
        wire::dict([("SavedDebugInfo", wire::dict([] as [(&str, Value); 0]))]),
        wire::dict([("Logs", wire::dict([] as [(&str, Value); 0]))]),
    ];
    expected.extend(messages);
    assert_eq!(recorded, expected);
    assert!(has_success(&run));
    let stages: Vec<_> = run
        .events
        .lock()
        .unwrap()
        .iter()
        .filter_map(|event| match event {
            Event::RestoreStage(stage) => Some(*stage),
            _ => None,
        })
        .collect();
    assert_eq!(
        stages,
        [
            "Waiting for the Mac restore service",
            "Reading previous restore logs",
            "Connecting to restore services",
            "Waiting for restore progress from the Mac",
            "Checking the final restore status",
            "Waiting for the Mac to close the restore session",
        ]
    );
}

#[test]
fn diagnostic_timeout_reconnects_before_start_and_never_repeats_queries() {
    let run = run(
        vec![
            Attempt::new(vec![], End::FailDiagnostic),
            Attempt::new(vec![status(0)], End::Close),
        ],
        0,
        None,
    );
    run.result.as_ref().unwrap();
    let first = all_replies(&run, 0, RESTORED_PORT);
    assert_eq!(first.len(), 1);
    assert_eq!(wire::string(&first[0], &["QueryKey"]).unwrap(), "SavedDebugInfo");
    assert!(bytes_on(&run.output[0], 1082).is_empty());
    let second = all_replies(&run, 1, RESTORED_PORT);
    assert_eq!(wire::string(&second[0], &["Request"]).unwrap(), "StartRestore");
    assert_eq!(
        second
            .iter()
            .filter(|m| wire::string(m, &["Request"]).ok() == Some("StartRestore"))
            .count(),
        1
    );
    assert!(has_success(&run));
}

#[test]
fn saved_logs_are_queried_before_start_and_crash_reports_keep_their_content() {
    let crash = wire::dict([
        ("MsgType", "RestoredCrash".into()),
        (
            "Backtrace",
            "panic backtrace frame that must survive beyond a short preview"
                .repeat(10)
                .into(),
        ),
    ]);
    let run = run(vec![Attempt::new(vec![crash], End::Close)], 0, None);
    assert!(format!("{:#}", run.result.as_ref().unwrap_err()).contains("restored crashed"));
    let sent = all_replies(&run, 0, RESTORED_PORT);
    for (message, key) in sent.iter().take(2).zip(["SavedDebugInfo", "Logs"]) {
        assert_eq!(wire::string(message, &["QueryKey"]).unwrap(), key);
    }
    assert_eq!(wire::string(&sent[2], &["Request"]).unwrap(), "StartRestore");
    assert!(!has_success(&run));
    let events = run.events.lock().unwrap();
    assert!(events.iter().any(|e| matches!(e, Event::Log(r) if r.message.contains("RestoredCrash.Backtrace") && r.message.contains("short previewpanic backtrace"))));
}

#[test]
fn disconnection_after_reading_a_message_cannot_hide_a_terminal_failure() {
    for (mut message, cause) in [
        (wire::dict([("MsgType", "RestoredCrash".into())]), "restored crashed"),
        (request(false, "UnknownData"), "unsupported restored DataType"),
        (
            wire::dict([
                ("MsgType", "RestoreAttestation".into()),
                ("RestoreAttestationState", "AttestationIssued".into()),
            ]),
            "unsolicited or repeated attestation",
        ),
        (status(6), "restored failed: Status=6"),
    ] {
        message
            .as_dictionary_mut()
            .unwrap()
            .insert("Padding".into(), "x".repeat(17000).into());
        let run = run(
            vec![
                Attempt::new(vec![message], End::RemoveOnWindowUpdate),
                Attempt::new(vec![status(0)], End::Close).resumed(),
            ],
            0,
            None,
        );
        let failure = format!("{:#}", run.result.as_ref().unwrap_err());
        assert!(failure.contains(cause), "{failure}");
        assert_eq!(run.output.len(), 1);
        assert!(!has_success(&run));
    }
}

#[test]
fn physical_reconnection_keeps_provisioning_warnings_and_does_not_restart_restore() {
    let mut messages: Vec<Value> =
        include_str!("../../fixtures/restored-ucrt-offline-26B123.jsonl")
            .lines()
            .take(2)
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
    messages.push(request(false, "DeviceRestoreInfoPreflight"));
    let run = run(
        vec![
            Attempt::new(messages, End::RemoveOnReply),
            Attempt::new(vec![status(0)], End::Close).resumed(),
        ],
        0,
        None,
    );
    run.result.as_ref().unwrap();
    assert_eq!(run.output.len(), 2);
    assert_eq!(replies(&run, 0, RESTORED_PORT).len(), 2); // StartRestore, data reply
    let sent = replies(&run, 1, RESTORED_PORT);
    assert_eq!(sent.len(), 1);
    assert_eq!(wire::string(&sent[0], &["MsgType"]).unwrap(), "ReceivedFinalStatusMsg");
    assert_eq!(
        run.events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| matches!(event, Event::ProvisioningWarning { .. }))
            .count(),
        1
    );
}

#[test]
fn uncertain_start_write_is_not_replayed_but_fdr_failure_before_start_can_retry() {
    for end in [End::FailStart, End::FailFdr] {
        let second = Attempt::new(vec![status(0)], End::Close);
        let second = if end == End::FailStart {
            second.resumed()
        } else {
            second
        };
        let run = run(vec![Attempt::new(vec![], end), second], 0, None);
        run.result.as_ref().unwrap();
        let first = replies(&run, 0, RESTORED_PORT);
        assert_eq!(first.is_empty(), end == End::FailFdr);
        let sent = replies(&run, 1, RESTORED_PORT);
        assert_eq!(sent.len(), if end == End::FailFdr { 2 } else { 1 });
        assert_eq!(
            wire::string(sent.last().unwrap(), &["MsgType"]).unwrap(),
            "ReceivedFinalStatusMsg"
        );
    }
}

#[test]
fn protocol_changes_and_four_physical_failures_end_reconnection() {
    let mut changed = Attempt::new(vec![], End::FailFdr);
    changed.version = 18;
    let run = run(vec![Attempt::new(vec![], End::FailFdr), changed], 0, None);
    assert!(run.result.as_ref().unwrap_err().to_string().contains("protocol changed"));
    assert_eq!(run.output.len(), 2);
    assert!(bytes_on(&run.output[1], 1082).is_empty());
    let run = self::run((0..5).map(|_| Attempt::new(vec![], End::FailFdr)).collect(), 0, None);
    assert!(run.result.is_err());
    assert_eq!(run.output.len(), 4);
}

#[test]
fn contradictory_or_invalid_success_flag_is_acknowledged_but_never_accepted() {
    let captured: Value =
        serde_json::from_str(include_str!("../../fixtures/restored-final-status-26A434.json"))
            .unwrap();
    for flag in [false.into(), 1u64.into(), "true".into()] {
        let mut message = captured.clone();
        message.as_dictionary_mut().unwrap().insert("Successful".into(), flag);
        let run = run(vec![Attempt::new(vec![message], End::Close)], 0, None);
        let error = format!("{:#}", run.result.as_ref().unwrap_err());
        assert!(error.contains("Successful"), "{error}");
        assert!(!has_success(&run));
        let sent = replies(&run, 0, RESTORED_PORT);
        assert_eq!(sent.len(), 2);
        assert_eq!(wire::string(&sent[1], &["MsgType"]).unwrap(), "ReceivedFinalStatusMsg");
    }
}

#[test]
fn final_status_failures_acknowledge_once_and_never_reconnect_or_report_success() {
    for (code, mode, end, expected) in [
        (10, 0, End::FailAck, "Status=10"),
        (0, 0, End::FailAck, "acknowledging final restore status"),
        (0, 0, End::FailClose, "waiting for device to close"),
        (0, 6, End::RemoveAfterAck, "without a verified attestation"),
    ] {
        let run = run(vec![Attempt::new(vec![status(code)], end)], mode, None);
        let error = format!("{:#}", run.result.as_ref().unwrap_err());
        assert!(error.contains(expected), "{error}");
        assert_eq!(run.output.len(), 1);
        let sent = replies(&run, 0, RESTORED_PORT);
        assert_eq!(sent.len(), 2);
        assert_eq!(wire::string(&sent[1], &["MsgType"]).unwrap(), "ReceivedFinalStatusMsg");
        assert!(!has_success(&run));
    }
    let run = run(vec![Attempt::new(vec![status(0)], End::RemoveAfterAck)], 0, None);
    run.result.as_ref().unwrap();
    assert!(has_success(&run));
}

#[test]
fn worker_error_wakes_blocked_main_read_with_original_cause_and_joins_workers() {
    let mut message = request(true, "SourceBootObjectV5");
    message
        .as_dictionary_mut()
        .unwrap()
        .insert("Arguments".into(), wire::dict([("ImageName", "MissingComponent".into())]));
    let run = run(vec![Attempt::new(vec![message], End::Close)], 0, None);
    let error = format!("{:#}", run.result.as_ref().unwrap_err());
    assert!(error.contains("asynchronous SourceBootObjectV5 on DataPort 23456 failed"), "{error}");
    assert!(error.contains("MissingComponent"), "{error}");
    assert_eq!(run.output.len(), 1);
    assert!(!has_success(&run));
}

#[test]
fn unwritable_transcript_does_not_interrupt_restore_protocol() {
    let transcript = tempfile::NamedTempFile::new().unwrap();
    let run = run(
        vec![Attempt::new(vec![status(0)], End::Close)],
        0,
        Some(File::open(transcript.path()).unwrap()),
    );
    run.result.as_ref().unwrap();
    assert!(has_success(&run));
    assert_eq!(run.events.lock().unwrap().iter().filter(|event| matches!(event,
        Event::Log(record) if record.source == "transcript" && record.message.starts_with("Transcript stopped;"))).count(), 1);
}

#[path = "flow.rs"]
mod flow;
