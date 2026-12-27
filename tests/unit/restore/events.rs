use super::*;
use crate::restore::events::{log_checkpoint, log_progress, operation_weights, record_message};

#[test]
fn transcript_buffers_json_tokens_and_flushes_each_message() {
    #[derive(Default)]
    struct Sink {
        bytes: Vec<u8>,
        writes: usize,
        flushes: usize,
    }
    impl Write for Sink {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.writes += 1;
            self.bytes.write(data)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.flushes += 1;
            Ok(())
        }
    }
    let message = wire::dict([("PanicLog", Value::Data(vec![123; 32 * 1024]))]);
    let mut log = Some(Sink::default());
    for i in 1..=2 {
        assert!(record_message(&mut log, &message).is_none());
        let output = log.as_ref().unwrap();
        assert_eq!(output.flushes, i);
        assert!(output.writes < 20 * i);
        assert_eq!(
            output.bytes,
            (serde_json::to_string(&message).unwrap() + "\n").repeat(i).as_bytes()
        );
    }
}

#[test]
fn transcript_write_or_flush_failure_does_not_block_final_status_acknowledgement() {
    struct BrokenLog {
        on_flush: bool,
    }
    impl Write for BrokenLog {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.on_flush {
                Ok(bytes.len())
            } else {
                Err(std::io::Error::other("disk write failed"))
            }
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::other("disk flush failed"))
        }
    }
    let status = wire::dict([("MsgType", "StatusMsg".into()), ("Status", 0u64.into())]);
    for on_flush in [false, true] {
        let mut log = Some(BrokenLog { on_flush });
        let warning = record_message(&mut log, &status).unwrap();
        assert_eq!(warning.level, crate::logging::Level::Warning);
        assert!(warning.message.contains(if on_flush {
            "disk flush failed"
        } else {
            "disk write failed"
        }));
        assert!(log.is_none());
        assert!(record_message(&mut log, &status).is_none());
        let mut output = Vec::new();
        finish_final_status(&mut output, &status, || Ok(())).unwrap();
        let ack = wire::receive(&mut output.as_slice()).unwrap();
        assert_eq!(wire::string(&ack, &["MsgType"]).unwrap(), "ReceivedFinalStatusMsg");
    }
    let mut log = Some(Vec::new());
    for _ in 0..2 {
        assert!(record_message(&mut log, &status).is_none());
    }
    let text = String::from_utf8(log.unwrap()).unwrap();
    assert_eq!(text.lines().count(), 2);
    for line in text.lines() {
        assert_eq!(serde_json::from_str::<Value>(line).unwrap(), status);
    }
}

fn round_trip(message: &Value, binary: bool) -> Value {
    let mut framed = Vec::new();
    if binary {
        wire::send_binary(&mut framed, message).unwrap();
    } else {
        wire::send(&mut framed, message).unwrap();
    }
    wire::receive(&mut framed.as_slice()).unwrap()
}

#[test]
fn signed_progress_survives_xml_and_binary_plist_framing() {
    for progress in [-1i64, 0, 50, 100] {
        let message = wire::dict([
            ("MsgType", "ProgressMsg".into()),
            ("Operation", 28u64.into()),
            ("Progress", progress.into()),
        ]);
        for binary in [false, true] {
            let received = round_trip(&message, binary);
            let mut output = Vec::new();
            let event = log_progress(&received, |record| output.push(record)).unwrap();
            assert_eq!(output.len(), 1);
            assert_eq!(output[0].level, crate::logging::Level::Debug);
            assert!(output[0].message.contains("28"));
            assert_eq!(
                event,
                crate::progress::Event::OperationProgress { operation: 28, progress }
            );
            assert!(validate_final_status(&received).is_err());
        }
    }
    // Device IDs still reject negative integers.
    assert!(wire::number(&(-1i64).into()).is_err());
}

#[test]
fn malformed_progress_reports_the_field_without_inventing_a_percentage() {
    let message = wire::dict([("Operation", 28u64.into()), ("Progress", (-1i64).into())]);
    for key in ["Operation", "Progress"] {
        for value in [None, Some(true.into()), Some(0.5f64.into())] {
            let mut malformed = message.clone();
            let dict = malformed.as_dictionary_mut().unwrap();
            if let Some(value) = value {
                dict.insert(key.into(), value);
            } else {
                dict.remove(key);
            }
            let mut output = Vec::new();
            let error = log_progress(&malformed, |record| output.push(record)).unwrap_err();
            assert!(format!("{error:#}").contains(key), "{error:#}");
            assert!(output.is_empty());
        }
    }
}

#[test]
fn optional_operation_weights_preserve_the_device_ids_without_blocking_restore() {
    let message: Value =
        serde_json::from_str(include_str!("../../fixtures/restored-operation-weights.json"))
            .unwrap();
    for binary in [false, true] {
        let received = round_trip(&message, binary);
        assert_eq!(
            operation_weights(&received).unwrap(),
            crate::progress::Event::OperationWeights {
                weights: vec![
                    (12, 300),
                    (13, 1800),
                    (14, 10),
                    (15, 100),
                    (18, 200),
                    (55, 1000),
                    (81, 225),
                ],
                progresses: vec![],
            }
        );
    }
    let mut missing = message.clone();
    missing.as_dictionary_mut().unwrap().remove("OperationWeights");
    assert!(operation_weights(&missing).is_none());
    assert!(log_progress(&missing, |_| {}).is_ok());
    for invalid in [true.into(), (-1i64).into(), "invalid".into()] {
        let mut malformed = message.clone();
        crate::test_support::dictionary_field_mut(&mut malformed, "OperationWeights")
            .get_mut("operation_weights")
            .unwrap()
            .as_dictionary_mut()
            .unwrap()
            .insert("id_13".into(), invalid);
        assert!(operation_weights(&malformed).is_none());
        assert!(log_progress(&malformed, |_| {}).is_ok());
    }
}

#[test]
fn operation_weight_snapshots_preserve_completed_units_and_cap_them_to_the_weight() {
    let mut message: Value =
        serde_json::from_str(include_str!("../../fixtures/restored-operation-weights.json"))
            .unwrap();
    crate::test_support::dictionary_field_mut(&mut message, "OperationWeights").insert(
        "operation_progresses".into(),
        wire::dict([("id_13", 450u64.into()), ("id_18", 999u64.into())]),
    );
    for binary in [false, true] {
        let received = round_trip(&message, binary);
        let Some(crate::progress::Event::OperationWeights { progresses, .. }) =
            operation_weights(&received)
        else {
            panic!("missing progress snapshot");
        };
        assert_eq!(progresses, vec![(13, 450), (18, 200)]);
    }
    for value in [
        true.into(),
        wire::dict([("id_13", (-1i64).into())]),
        wire::dict([("unknown_id", 1u64.into())]),
    ] {
        let mut malformed = message.clone();
        crate::test_support::dictionary_field_mut(&mut malformed, "OperationWeights")
            .insert("operation_progresses".into(), value);
        assert!(operation_weights(&malformed).is_none());
        assert!(log_progress(&malformed, |_| {}).is_ok());
    }
}

#[test]
fn malformed_checkpoint_completion_is_rejected_before_emitting_progress() {
    let message = wire::dict([
        ("CHECKPOINT_ID", 1u64.into()),
        ("CHECKPOINT_RESULT", 0i64.into()),
        ("CHECKPOINT_COMPLETE", "false".into()),
    ]);
    let mut records = Vec::new();
    let error = log_checkpoint(&message, |record| records.push(record)).unwrap_err();
    assert!(error.to_string().contains("CHECKPOINT_COMPLETE"));
    assert!(records.is_empty());
}

#[test]
fn checkpoint_results_do_not_replace_final_restore_status() {
    for complete in [false, true] {
        for result in [0i64, 10, -1] {
            let checkpoint = wire::dict([
                ("MsgType", "CheckpointMsg".into()),
                ("CHECKPOINT_ID", 0x123u64.into()),
                ("CHECKPOINT_RESULT", result.into()),
                ("CHECKPOINT_COMPLETE", complete.into()),
            ]);
            let mut output = Vec::new();
            let (event, _) = log_checkpoint(&checkpoint, |record| output.push(record)).unwrap();
            assert_eq!(
                event,
                crate::progress::Event::Checkpoint { name: "unknown".into(), complete }
            );
            let output = output.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n");
            assert!(output.contains(if complete { "completed" } else { "started" }));
            assert!(output.contains(&format!("result={result}")));
            assert!(validate_final_status(&checkpoint).is_err());
        }
    }
    let status =
        |code| wire::dict([("MsgType", "StatusMsg".into()), ("Status", Value::Integer(code))]);
    validate_final_status(&status(0u64.into())).unwrap();
    assert!(validate_final_status(&status(10u64.into())).is_err());
}

#[test]
fn checkpoint_log_preserves_step_and_device_diagnostics() {
    let checkpoint = wire::dict([
        ("CHECKPOINT_ID", 0x123u64.into()),
        ("CHECKPOINT_NAME", "test_step".into()),
        ("CHECKPOINT_RESULT", 10i64.into()),
        ("CHECKPOINT_COMPLETE", true.into()),
        ("CHECKPOINT_WARNING", "test warning".into()),
        ("CHECKPOINT_ERROR", "test error details".into()),
    ]);
    let mut output = Vec::new();
    log_checkpoint(&checkpoint, |record| output.push(record)).unwrap();
    assert_eq!(
        output.iter().map(|record| record.level).collect::<Vec<_>>(),
        vec![
            crate::logging::Level::Warning,
            crate::logging::Level::Warning,
            crate::logging::Level::Error
        ]
    );
    let output = output.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n");
    for expected in [
        "test_step: completed; id=0x123, result=10",
        "test_step (0x123): test warning",
        "test_step (0x123): test error details",
    ] {
        assert!(output.contains(expected), "{output}");
    }
}

#[test]
fn device_warnings_keep_their_text_and_level_for_every_checkpoint() {
    use crate::logging::Level;
    let checkpoint = wire::dict([
        ("CHECKPOINT_ID", 0x1504u64.into()),
        ("CHECKPOINT_NAME", "update_fdr_ean".into()),
        ("CHECKPOINT_RESULT", 0i64.into()),
        ("CHECKPOINT_COMPLETE", true.into()),
        ("CHECKPOINT_WARNING", "update_fdr_ean missing data for eCfg.".into()),
    ]);
    let mut output = Vec::new();
    log_checkpoint(&checkpoint, |record| output.push(record)).unwrap();
    assert_eq!(output[1].level, Level::Warning);
    assert_eq!(output[1].message, "update_fdr_ean (0x1504): update_fdr_ean missing data for eCfg.");

    for (key, value) in [
        ("CHECKPOINT_ID", 0x131au64.into()),
        ("CHECKPOINT_NAME", "another_step".into()),
        ("CHECKPOINT_RESULT", (-1i64).into()),
        ("CHECKPOINT_COMPLETE", false.into()),
        ("CHECKPOINT_ERROR", "FDR validation failed".into()),
        ("CHECKPOINT_WARNING", "update_fdr_ean missing data for trst.".into()),
        ("CHECKPOINT_WARNING", "unrecognized FDR warning".into()),
    ] {
        let mut message = checkpoint.clone();
        message.as_dictionary_mut().unwrap().insert(key.into(), value);
        let mut output = Vec::new();
        log_checkpoint(&message, |record| output.push(record)).unwrap();
        assert_eq!(output[1].level, Level::Warning, "{message:?}");
        assert_eq!(
            output[1].message,
            format!(
                "{} (0x{:x}): {}",
                wire::string(&message, &["CHECKPOINT_NAME"]).unwrap(),
                number_field(&message, &["CHECKPOINT_ID"]),
                wire::string(&message, &["CHECKPOINT_WARNING"]).unwrap(),
            )
        );
        if key == "CHECKPOINT_ERROR" {
            assert_eq!(output[2].level, Level::Error);
        }
    }
}

#[test]
fn offline_ucrt_warns_even_when_checkpoints_and_final_status_report_success() {
    let messages: Vec<Value> = include_str!("../../fixtures/restored-ucrt-offline-26B123.jsonl")
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    for checkpoint in &messages[..2] {
        assert!(log_checkpoint(checkpoint, |_| {}).unwrap().1);
        assert_eq!(
            wire::get(checkpoint, &["CHECKPOINT_RESULT"]).unwrap().as_signed_integer(),
            Some(0)
        );
    }
    let status = &messages[2];
    let mut output = Vec::new();
    finish_final_status(&mut output, status, || Ok(())).unwrap();
    assert_eq!(
        wire::string(&wire::receive(&mut output.as_slice()).unwrap(), &["MsgType"]).unwrap(),
        "ReceivedFinalStatusMsg"
    );

    let original = &messages[0];
    for (key, value, expected) in [
        ("CHECKPOINT_NAME", "other_step".into(), false),
        ("CHECKPOINT_COMPLETE", false.into(), false),
        ("CHECKPOINT_ERROR", " ".into(), false),
        ("CHECKPOINT_RESULT", (-1i64).into(), true),
    ] {
        let mut checkpoint = original.clone();
        checkpoint.as_dictionary_mut().unwrap().insert(key.into(), value);
        assert_eq!(log_checkpoint(&checkpoint, |_| {}).unwrap().1, expected, "{checkpoint:?}");
    }
    let healthy = wire::dict([
        ("CHECKPOINT_ID", 1u64.into()),
        ("CHECKPOINT_NAME", "create_production_dcrt".into()),
        ("CHECKPOINT_COMPLETE", true.into()),
        ("CHECKPOINT_RESULT", 0i64.into()),
    ]);
    assert!(!log_checkpoint(&healthy, |_| {}).unwrap().1);
    let mut failed = healthy;
    failed
        .as_dictionary_mut()
        .unwrap()
        .insert("CHECKPOINT_RESULT".into(), (-1i64).into());
    assert!(log_checkpoint(&failed, |_| {}).unwrap().1);
}

#[test]
fn malformed_checkpoints_are_still_rejected() {
    let checkpoint =
        wire::dict([("CHECKPOINT_ID", 0x123u64.into()), ("CHECKPOINT_RESULT", 10i64.into())]);
    for key in ["CHECKPOINT_ID", "CHECKPOINT_RESULT"] {
        let mut missing = checkpoint.clone();
        missing.as_dictionary_mut().unwrap().remove(key);
        assert!(log_checkpoint(&missing, |_| {}).is_err());
        let mut malformed = checkpoint.clone();
        malformed.as_dictionary_mut().unwrap().insert(key.into(), true.into());
        assert!(log_checkpoint(&malformed, |_| {}).is_err());
    }
}
