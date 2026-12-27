use super::*;
use std::path::PathBuf;

fn download_paths() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let destination = dir.path().join("restore.ipsw");
    let part = dir.path().join("restore.ipsw.part");
    (dir, destination, part)
}

// Keep the declared length independent of the body to simulate disconnects.
fn full(length: u64, body: &str) -> String {
    format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}")
}

fn partial(range: &str, length: u64, body: &str) -> String {
    format!(
        "HTTP/1.1 206 Partial Content\r\nContent-Length: {length}\r\nContent-Range: {range}\r\nConnection: close\r\n\r\n{body}"
    )
}

const RANGE_REJECTED: &str =
    "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

const UNAVAILABLE: &str =
    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

#[test]
fn verified_partial_is_published_without_replacing_another_file() {
    let (_dir, destination, partial) = download_paths();
    std::fs::write(&partial, b"firmware").unwrap();
    let mut verified = download_from(&destination, &Sha256::digest(b"firmware"), 0, |_| {
        panic!("verified partial needs no network")
    })
    .unwrap();
    assert_eq!(std::fs::read(&destination).unwrap(), b"firmware");
    assert!(!partial.exists());
    std::fs::remove_file(&destination).unwrap();
    let mut original = Vec::new();
    verified.read_to_end(&mut original).unwrap();
    assert_eq!(original, b"firmware");
    drop(verified);
    let result = download_from(&destination, &Sha256::digest(b"firmware"), 0, |_| {
        std::fs::write(&destination, b"other file")?;
        Ok(Response::builder()
            .status(200)
            .header("Content-Length", "8")
            .body(ureq::Body::builder().data(b"firmware".to_vec()))?)
    });
    assert!(result.is_err());
    assert_eq!(std::fs::read(&destination).unwrap(), b"other file");
    assert_eq!(std::fs::read(&partial).unwrap(), b"firmware");
}

#[test]
fn publication_rejects_replaced_partial_paths_even_after_successful_verification() {
    let (dir, destination, partial) = download_paths();
    let original = dir.path().join("original");
    let result = download_from(&destination, &Sha256::digest(b"firmware"), 0, |_| {
        std::fs::rename(&partial, &original)?;
        std::fs::write(&partial, b"unrelated")?;
        Ok(Response::builder()
            .status(200)
            .header("Content-Length", "8")
            .body(ureq::Body::builder().data(b"firmware".to_vec()))?)
    });
    assert!(result.unwrap_err().to_string().contains("replaced"));
    assert!(!destination.exists());
    assert_eq!(std::fs::read(original).unwrap(), b"firmware");
    assert_eq!(std::fs::read(partial).unwrap(), b"unrelated");
}

#[test]
fn interrupted_body_read_retries_without_an_http_retry_or_losing_bytes() {
    struct InterruptedOnce {
        interrupted: bool,
        input: std::io::Cursor<Vec<u8>>,
    }
    impl Read for InterruptedOnce {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            self.input.read(out)
        }
    }
    let (_dir, destination, _) = download_paths();
    let mut calls = 0;
    download_from(&destination, &Sha256::digest(b"abc"), 0, |offset| {
        calls += 1;
        assert_eq!(offset, 0);
        Ok(Response::builder().status(200).header("Content-Length", "3").body(
            ureq::Body::builder().reader(InterruptedOnce {
                interrupted: false,
                input: std::io::Cursor::new(b"abc".to_vec()),
            }),
        )?)
    })
    .unwrap();
    assert_eq!(calls, 1);
    assert_eq!(std::fs::read(destination).unwrap(), b"abc");
}

fn firmware_server(responses: Vec<String>) -> (String, thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut requests = vec![];
        for response in responses {
            let mut stream = accept(&listener);
            requests.push(read_header(&mut stream).to_ascii_lowercase());
            stream.write_all(response.as_bytes()).unwrap();
        }
        requests
    });
    (format!("http://{address}/firmware"), server)
}

fn test_download(url: &str, destination: &Path, expected: &[u8], retries: u8) -> Result<()> {
    let agent = agent_with_body_timeout(None);
    // Production uses fetch(), which enforces Apple's HTTPS host allowlist.
    // These fixtures use the same downloader and request with a local server.
    download_from(destination, expected, retries, |offset| {
        send_http(&agent, &firmware_request(url, offset)?)
    })
    .map(drop)
}

#[test]
fn automatic_retry_survives_http_and_body_failures_in_one_invocation() {
    let (_dir, destination, _) = download_paths();
    let expected = Sha256::digest(b"firmware payload");
    let (url, server) = firmware_server(vec![
        UNAVAILABLE.into(),
        full(16, "firmware"),
        partial("bytes 8-15/16", 8, " payload"),
    ]);
    test_download(&url, &destination, &expected, 5).unwrap();
    assert_eq!(std::fs::read(destination).unwrap(), b"firmware payload");
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 3);
    assert!(requests[2].contains("range: bytes=8-\r\n"));
    assert!(!retryable_download(&anyhow::anyhow!("checksum mismatch")));
    assert!(!retryable_download(&ureq::Error::StatusCode(403).into()));
}

#[test]
fn retry_budget_is_shared_by_http_errors_and_interrupted_bodies() {
    let (_dir, destination, part) = download_paths();
    std::fs::write(&part, b"firmware").unwrap();
    let (url, server) = firmware_server(vec![UNAVAILABLE.into(), partial("bytes 8-15/16", 8, "")]);
    let agent = agent_with_body_timeout(None);
    let result = download_from(&destination, &Sha256::digest(b"firmware payload"), 1, |offset| {
        let mut response = send_http(&agent, &firmware_request(&url, offset)?)?;
        if response.status() == StatusCode::SERVICE_UNAVAILABLE {
            // A transient status takes precedence over unusable body metadata.
            response.headers_mut().insert("content-length", "invalid".parse()?);
        }
        Ok(response)
    });
    assert!(result.is_err());
    assert!(!destination.exists());
    assert_eq!(std::fs::read(part).unwrap(), b"firmware");
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(requests.iter().all(|r| r.contains("range: bytes=8-\r\n")));
}

#[test]
fn firmware_download_resumes_after_disconnect_and_verifies_the_entire_file() {
    for expected in [
        sha1::Sha1::digest(b"firmware payload").to_vec(),
        Sha256::digest(b"firmware payload").to_vec(),
    ] {
        let (_dir, destination, part) = download_paths();
        let (url, server) =
            firmware_server(vec![full(16, "firmware"), partial("bytes 8-15/16", 8, " payload")]);
        assert!(test_download(&url, &destination, &expected, 0).is_err());
        assert!(!destination.exists());
        assert_eq!(std::fs::read(&part).unwrap(), b"firmware");
        test_download(&url, &destination, &expected, 0).unwrap();
        assert_eq!(std::fs::read(&destination).unwrap(), b"firmware payload");
        assert!(!part.exists());
        let requests = server.join().unwrap();
        assert!(!requests[0].contains("range:"));
        assert!(requests[1].contains("range: bytes=8-\r\n"));
        assert!(requests.iter().all(|r| r.contains("accept-encoding: identity\r\n")));
        // Publication never replaces an existing user file.
        assert!(
            download_from(&destination, &expected, 0, |_| panic!("unexpected request")).is_err()
        );
    }
}

#[test]
fn firmware_resume_restarts_when_range_is_ignored_or_unsatisfiable() {
    for rejected in [false, true] {
        let (_dir, destination, part) = download_paths();
        std::fs::write(part, b"stale prefix").unwrap();
        let mut responses = vec![];
        if rejected {
            responses.push(RANGE_REJECTED.into());
        } else {
            // Observed on an Apple distribution server: 200, original
            // Content-Length, but only the requested suffix in the body.
            responses.push(full(5, "sh"));
        }
        responses.push(full(5, "fresh"));
        let (url, server) = firmware_server(responses);
        test_download(&url, &destination, &Sha256::digest(b"fresh"), 0).unwrap();
        assert_eq!(std::fs::read(&destination).unwrap(), b"fresh");
        let requests = server.join().unwrap();
        assert!(requests[0].contains("range: bytes=12-\r\n"));
        assert!(!requests[1].contains("range:"));
    }
}

#[test]
fn rejected_range_keeps_the_partial_until_a_valid_replacement_body_arrives() {
    for rejected in [RANGE_REJECTED.to_owned(), full(5, "sh")] {
        for replacement in [
            UNAVAILABLE.to_owned(),
            full(5, ""),
            full(0, ""),
            partial("bytes 1-4/5", 4, "resh"),
        ] {
            let (_dir, destination, part) = download_paths();
            std::fs::write(&part, b"saved prefix").unwrap();
            let (url, server) = firmware_server(vec![rejected.clone(), replacement]);
            assert!(test_download(&url, &destination, &Sha256::digest(b"fresh"), 0).is_err());
            assert_eq!(std::fs::read(part).unwrap(), b"saved prefix");
            assert!(!destination.exists());
            let requests = server.join().unwrap();
            assert!(requests[0].contains("range: bytes=12-"));
            assert!(!requests[1].contains("range:"));
        }
    }
}

#[test]
fn duplicate_range_or_length_headers_do_not_modify_the_partial() {
    for (field, value) in [("Content-Range", "bytes 0-1/3"), ("Content-Length", "3")] {
        let (_dir, destination, part) = download_paths();
        std::fs::write(&part, b"a").unwrap();
        let error = download_from(&destination, &Sha256::digest(b"abc"), 0, |offset| {
            assert_eq!(offset, 1);
            Ok(Response::builder()
                .status(206)
                .header("Content-Range", "bytes 1-2/3")
                .header("Content-Length", "2")
                .header(field, value)
                .body(ureq::Body::builder().data(b"bc".to_vec()))?)
        })
        .unwrap_err();
        assert!(error.to_string().contains(field), "{error:#}");
        assert_eq!(std::fs::read(part).unwrap(), b"a");
        assert!(!destination.exists());
    }
}

#[test]
fn malformed_full_response_preserves_the_partial_download() {
    let (_dir, destination, part) = download_paths();
    std::fs::write(&part, b"stale prefix").unwrap();
    let (url, server) = firmware_server(vec![full(5, "fresh")]);
    let agent = agent();
    let result = download_from(&destination, &Sha256::digest(b"fresh"), 0, |offset| {
        assert_eq!(offset, 12);
        let mut response = send_http(&agent, &firmware_request(&url, offset)?)?;
        response.headers_mut().insert("content-length", "invalid".parse()?);
        Ok(response)
    });
    assert!(result.is_err());
    assert!(!destination.exists());
    assert_eq!(std::fs::read(part).unwrap(), b"stale prefix");
    assert_eq!(server.join().unwrap().len(), 1);
}

#[test]
fn firmware_resume_handles_server_limited_ranges_without_skipping_bytes() {
    let (_dir, destination, part) = download_paths();
    std::fs::write(part, b"a").unwrap();
    let (url, server) =
        firmware_server(vec![partial("bytes 1-2/5", 2, "bc"), partial("bytes 3-4/5", 2, "de")]);
    let (tx, rx) = std::sync::mpsc::channel();
    crate::progress::Context::new(move |event| {
        if let crate::progress::Event::Transfer(update) = event
            && update.stage == "IPSW download"
        {
            tx.send(update).unwrap();
        }
    })
    .run(|| test_download(&url, &destination, &Sha256::digest(b"abcde"), 0))
    .unwrap();
    let updates: Vec<_> = rx.try_iter().collect();
    assert_eq!(updates[0].completed, 1);
    assert!(updates.iter().all(|u| u.id == updates[0].id && u.total == Some(5)));
    assert_eq!(updates.iter().filter(|u| u.finished).count(), 1);
    assert_eq!(updates.last().unwrap().completed, 5);
    assert_eq!(std::fs::read(&destination).unwrap(), b"abcde");
    let requests = server.join().unwrap();
    assert!(requests[0].contains("range: bytes=1-\r\n"));
    assert!(requests[1].contains("range: bytes=3-\r\n"));
}

#[test]
fn firmware_flushes_full_blocks_and_the_tail_before_a_resume() {
    let (_dir, destination, part) = download_paths();
    let data: Vec<u8> = (0..=250).cycle().take(4 * 1024 * 1024 + 271).collect();
    let end = data.len();
    let split = end - 17;
    download_from(&destination, &Sha256::digest(&data), 0, |offset| {
        let start = offset as usize;
        let stop = if start == 0 { split } else { end };
        if start > 0 {
            assert_eq!(start, split);
            // Windows protects the active partial against a second reader.
            assert_eq!(std::fs::metadata(&part)?.len(), split as u64);
        }
        Ok(Response::builder()
            .status(206)
            .header("Content-Range", format!("bytes {start}-{}/{end}", stop - 1))
            .body(ureq::Body::builder().data(data[start..stop].to_vec()))?)
    })
    .unwrap();
    assert_eq!(std::fs::read(destination).unwrap(), data);
}

#[test]
fn firmware_resume_rejects_bad_ranges_and_resets_checksum_mismatches() {
    for range in [
        "bytes 0-2/3",
        "bytes 2-1/3",
        "bytes 1-3/3",
        "bytes 1-2/*",
        "items 1-2/3",
        "bytes 1-18446744073709551615/3",
        "bytes 1-1/3",
    ] {
        assert_rejected_range(range);
    }
    let (_dir, destination, part) = download_paths();
    std::fs::write(&part, b"x").unwrap();
    let (url, server) = firmware_server(vec![partial("bytes 1-2/3", 2, "bc")]);
    assert!(
        test_download(&url, &destination, &Sha256::digest(b"abc"), 0)
            .unwrap_err()
            .to_string()
            .contains("checksum mismatch")
    );
    assert!(!destination.exists());
    assert_eq!(std::fs::metadata(part).unwrap().len(), 0);
    server.join().unwrap();
}

#[test]
fn firmware_partial_is_locked_and_a_complete_partial_is_published_without_network() {
    let (_dir, destination, part) = download_paths();
    std::fs::write(&part, b"abc").unwrap();
    let lock = std::fs::File::options().read(true).write(true).open(&part).unwrap();
    lock.try_lock().unwrap();
    let hash = Sha256::digest(b"abc");
    assert!(
        download_from(&destination, &hash, 0, |_| panic!("locked file used"))
            .unwrap_err()
            .to_string()
            .contains("locked")
    );
    lock.unlock().unwrap();
    drop(lock);
    download_from(&destination, &hash, 0, |_| panic!("already complete")).unwrap();
    assert_eq!(std::fs::read(destination).unwrap(), b"abc");
    assert!(!part.exists());
}

#[test]
fn firmware_body_streaming_is_not_limited_by_the_metadata_body_deadline() {
    for (limit, succeeds) in [(Some(Duration::from_millis(30)), false), (None, true)] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            read_header(&mut stream);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\na")
                .unwrap();
            thread::sleep(Duration::from_millis(150));
            let _ = stream.write_all(b"b");
        });
        let request = Request::get(format!("http://{address}/firmware"))
            .body(Vec::new())
            .unwrap();
        let mut response = send_http(&agent_with_body_timeout(limit), &request).unwrap();
        let mut bytes = Vec::new();
        let result = response.body_mut().as_reader().read_to_end(&mut bytes);
        server.join().unwrap();
        assert_eq!(result.is_ok(), succeeds);
        if succeeds {
            assert_eq!(bytes, b"ab");
        }
    }
}

#[test]
fn encoded_responses_and_changing_range_totals_preserve_the_verified_prefix() {
    for encoding in [false, true] {
        let (_dir, destination, part) = download_paths();
        std::fs::write(&part, b"a").unwrap();
        let responses = if encoding {
            vec!["HTTP/1.1 206 Partial Content\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\nContent-Range: bytes 1-2/3\r\nConnection: close\r\n\r\nbc".into()]
        } else {
            vec![partial("bytes 1-1/4", 1, "b"), partial("bytes 2-4/5", 3, "cde")]
        };
        let (url, server) = firmware_server(responses);
        let error = test_download(&url, &destination, &Sha256::digest(b"abcde"), 0).unwrap_err();
        assert!(
            error.to_string().contains(if encoding {
                "Content-Encoding"
            } else {
                "total length changed"
            }),
            "{error:#}"
        );
        assert_eq!(std::fs::read(&part).unwrap(), if encoding { b"a".as_slice() } else { b"ab" });
        assert!(!destination.exists());
        server.join().unwrap();
    }
}
#[test]
fn repeated_resume_rejections_stop_instead_of_restarting_forever() {
    let (_dir, destination, part) = download_paths();
    std::fs::write(&part, b"stale").unwrap();
    let (url, server) = firmware_server(vec![
        RANGE_REJECTED.into(),
        partial("bytes 0-0/2", 1, "a"),
        RANGE_REJECTED.into(),
    ]);
    let error = test_download(&url, &destination, &Sha256::digest(b"ab"), 0).unwrap_err();
    assert!(error.to_string().contains("repeatedly rejected resume"), "{error:#}");
    assert!(!destination.exists());
    assert_eq!(std::fs::read(part).unwrap(), b"a");
    assert_eq!(server.join().unwrap().len(), 3);
}

#[test]
fn contradictory_full_response_metadata_preserves_partial_bytes() {
    for (header, value) in [("content-range", "bytes 1-2/3"), ("content-length", "+2")] {
        let (_dir, destination, part) = download_paths();
        std::fs::write(&part, b"a").unwrap();
        let (url, server) = firmware_server(vec![full(2, "bc")]);
        let result = download_from(&destination, &Sha256::digest(b"abc"), 0, |offset| {
            let mut response = send_http(&agent(), &firmware_request(&url, offset)?)?;
            response.headers_mut().insert(header, value.parse()?);
            Ok(response)
        });
        assert!(result.is_err());
        assert_eq!(std::fs::read(part).unwrap(), b"a");
        server.join().unwrap();
    }
}

fn assert_rejected_range(range: &str) {
    let (_dir, destination, part) = download_paths();
    std::fs::write(&part, b"a").unwrap();
    let (url, server) = firmware_server(vec![partial(range, 2, "bc")]);
    assert!(test_download(&url, &destination, &Sha256::digest(b"abc"), 0).is_err(), "{range}");
    assert!(!destination.exists());
    assert_eq!(std::fs::read(&part).unwrap(), b"a");
    server.join().unwrap();
}

#[test]
fn range_numbers_cannot_contain_signs() {
    for range in ["bytes +1-2/3", "bytes 1-+2/3", "bytes 1-2/+3"] {
        assert_rejected_range(range);
    }
}

#[cfg(unix)]
#[test]
fn a_partial_symlink_cannot_truncate_an_unrelated_file() {
    let directory = tempfile::tempdir().unwrap();
    let original = directory.path().join("original");
    std::fs::write(&original, b"preserve me").unwrap();
    let destination = directory.path().join("restore.ipsw");
    std::os::unix::fs::symlink(&original, directory.path().join("restore.ipsw.part")).unwrap();
    assert!(
        download_from(&destination, &Sha256::digest(b"abc"), 0, |_| panic!("symlink used"))
            .is_err()
    );
    assert_eq!(std::fs::read(original).unwrap(), b"preserve me");
}

#[test]
fn new_download_bytes_restore_the_retry_budget_for_ranges_and_interrupted_bodies() {
    for limited_range in [false, true] {
        let (_dir, destination, _) = download_paths();
        let first = if limited_range {
            partial("bytes 0-0/3", 1, "a")
        } else {
            full(3, "a")
        };
        let (url, server) = firmware_server(vec![
            UNAVAILABLE.into(),
            first,
            partial("bytes 1-2/3", 2, "b"),
            partial("bytes 2-2/3", 1, "c"),
        ]);
        test_download(&url, &destination, &Sha256::digest(b"abc"), 1).unwrap();
        assert_eq!(std::fs::read(destination).unwrap(), b"abc");
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 4);
        assert!(requests[2].contains("range: bytes=1-\r\n"));
        assert!(requests[3].contains("range: bytes=2-\r\n"));
    }
}
