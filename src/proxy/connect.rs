//! HTTP CONNECT authentication shared by HTTP and FDR tunnels.
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, prelude::BASE64_STANDARD};
use std::{
    io::{Read, Write},
    time::{Duration, Instant},
};
use ureq::Proxy;

use crate::platform::proxy::Negotiate;

const MAX_AUTH_BODY: usize = 1024 * 1024;

pub(super) trait Connection: Read + Write {
    fn timeout(&mut self, remaining: Duration) -> Result<()>;
}

pub(super) fn connect<S: Connection>(
    stream: &mut S,
    target: (&str, u16),
    proxy: &Proxy,
    timeout: Duration,
    reconnect: impl FnMut(Duration) -> Result<S>,
) -> Result<()> {
    let mut auth: Option<Negotiate> = None;
    let final_token = handshake(stream, target, proxy, timeout, reconnect, |scheme, challenge| {
        let auth = match &mut auth {
            Some(auth) => auth,
            None => auth.insert(Negotiate::new(scheme, proxy.host())?),
        };
        auth.step(challenge)
    })?;
    // Some CONNECT proxies accept the client's ticket without returning an
    // AP-REP/SPNEGO final token. Mutual authentication is optional for this
    // transport; TLS still authenticates the destination (and HTTPS proxy).
    // When a final token is supplied, it must complete GSSAPI successfully.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if final_token && let Some(auth) = &auth {
        auth.finish()?;
    }
    if auth.is_some() {
        crate::log!(
            Info,
            "proxy:auth",
            "{}:{}: CONNECT authenticated; server token={final_token}",
            proxy.host(),
            proxy.port()
        );
    }
    Ok(())
}

fn remaining(deadline: Instant) -> Result<Duration> {
    let duration = deadline.saturating_duration_since(Instant::now());
    ensure!(!duration.is_zero(), "HTTP proxy CONNECT timed out");
    Ok(duration)
}

// Stop exactly at the delimiter. Any following bytes may already belong to
// the tunneled protocol, and the connection has no pushback buffer.
fn read_until(
    stream: &mut impl Connection,
    deadline: Instant,
    delimiter: &[u8],
    limit: usize,
    too_long: &str,
) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    while !bytes.ends_with(delimiter) {
        ensure!(bytes.len() < limit, "{too_long}");
        stream.timeout(remaining(deadline)?)?;
        let mut byte = [0];
        stream.read_exact(&mut byte).context("reading HTTP proxy response")?;
        bytes.push(byte[0]);
    }
    Ok(bytes)
}

// Split combined challenges without mistaking a quoted Basic realm for a scheme.
fn challenges(value: &str) -> Vec<(&str, Option<&str>)> {
    let mut quoted = false;
    let mut escaped = false;
    let mut start = 0;
    let mut values = Vec::new();
    for (index, byte) in value.bytes().chain(Some(b',')).enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if quoted && byte == b'\\' {
            escaped = true;
            continue;
        }
        if byte == b'"' {
            quoted = !quoted;
        }
        if byte == b',' && !quoted {
            let part = value[start..index].trim();
            let (scheme, token) = part.split_once(char::is_whitespace).unwrap_or((part, ""));
            values.push((scheme, (!token.trim().is_empty()).then_some(token.trim())));
            start = index + 1;
        }
    }
    values
}

fn discard(stream: &mut impl Connection, mut length: usize, deadline: Instant) -> Result<()> {
    ensure!(length <= MAX_AUTH_BODY, "proxy authentication response body exceeds 1 MiB");
    let mut buffer = [0; 8192];
    while length > 0 {
        stream.timeout(remaining(deadline)?)?;
        let size = length.min(buffer.len());
        stream
            .read_exact(&mut buffer[..size])
            .context("reading proxy authentication response body")?;
        length -= size;
    }
    Ok(())
}

fn line(stream: &mut impl Connection, deadline: Instant) -> Result<Vec<u8>> {
    read_until(stream, deadline, b"\r\n", 8192, "proxy chunk/trailer line exceeds 8 KiB")
}

fn discard_chunked(stream: &mut impl Connection, deadline: Instant) -> Result<()> {
    let mut total = 0usize;
    loop {
        let bytes = line(stream, deadline)?;
        let text = std::str::from_utf8(&bytes)?;
        let size = usize::from_str_radix(text.trim().split(';').next().unwrap_or(""), 16)
            .context("invalid proxy chunk length")?;
        total = total.checked_add(size).context("proxy chunk length overflow")?;
        ensure!(total <= MAX_AUTH_BODY, "proxy authentication body exceeds 1 MiB");
        if size == 0 {
            for _ in 0..64 {
                if line(stream, deadline)? == b"\r\n" {
                    return Ok(());
                }
            }
            bail!("too many proxy response trailers");
        }
        discard(stream, size, deadline)?;
        ensure!(line(stream, deadline)? == b"\r\n", "invalid proxy chunk terminator");
    }
}

fn send_connect(
    stream: &mut impl Connection,
    target: (&str, u16),
    authorization: Option<&str>,
    deadline: Instant,
) -> Result<()> {
    stream.timeout(remaining(deadline)?)?;
    let (host, port) = target;
    write!(
        stream,
        "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\nProxy-Connection: Keep-Alive\r\n"
    )?;
    if let Some(authorization) = authorization {
        write!(stream, "Proxy-Authorization: {authorization}\r\n")?;
    }
    stream.write_all(b"\r\n")?;
    stream.flush()?;
    Ok(())
}

/// Consume a framed 407 response before reusing the socket. Without a body
/// boundary or a persistent connection, a new socket is required.
fn drain_for_reuse(
    stream: &mut impl Connection,
    response: &httparse::Response<'_, '_>,
    deadline: Instant,
) -> Result<bool> {
    let mut close = false;
    let mut keep_alive = false;
    let mut length = None;
    let mut chunked = false;
    for header in response.headers.iter() {
        let name = header.name;
        if name.eq_ignore_ascii_case("connection") || name.eq_ignore_ascii_case("proxy-connection")
        {
            for token in header.value.split(|&byte| byte == b',').map(<[u8]>::trim_ascii) {
                close |= token.eq_ignore_ascii_case(b"close");
                keep_alive |= token.eq_ignore_ascii_case(b"keep-alive");
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            let value = std::str::from_utf8(header.value)?.trim().parse::<usize>()?;
            ensure!(
                length.is_none_or(|old| old == value),
                "conflicting proxy Content-Length values"
            );
            length = Some(value);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            ensure!(
                !chunked && header.value.eq_ignore_ascii_case(b"chunked"),
                "unsupported proxy authentication body framing"
            );
            chunked = true;
        }
    }
    ensure!(!chunked || length.is_none(), "unsupported proxy authentication body framing");
    close |= response.version == Some(0) && !keep_alive;
    if close || (length.is_none() && !chunked) {
        crate::log!(
            Trace,
            "proxy:connect",
            "Reconnecting; close={close}, length={length:?}, chunked={chunked}"
        );
        return Ok(false);
    }
    if chunked {
        discard_chunked(stream, deadline)?;
    } else if let Some(length) = length {
        discard(stream, length, deadline)?;
    }
    Ok(true)
}

fn select_challenge<'a>(
    selected: Option<&'static str>,
    offered: &[(&str, Option<&'a str>)],
) -> Result<(&'static str, Option<&'a str>)> {
    let scheme = selected
        .or_else(|| {
            ["Negotiate", "NTLM"].into_iter().find(|scheme| {
                offered.iter().any(|(name, _)| name.eq_ignore_ascii_case(scheme))
            })
        })
        .context("HTTP 407: proxy does not offer Negotiate or NTLM; current-user authentication is unavailable")?;
    let (_, challenge) = offered
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(scheme))
        .context("HTTP 407: proxy changed its authentication scheme")?;
    if selected.is_some() {
        ensure!(
            challenge.is_some(),
            "HTTP 407: proxy rejected current-user {scheme} authentication"
        );
    }
    Ok((scheme, *challenge))
}

fn handshake<S: Connection>(
    stream: &mut S,
    target: (&str, u16),
    proxy: &Proxy,
    timeout: Duration,
    mut reconnect: impl FnMut(Duration) -> Result<S>,
    mut authenticate: impl FnMut(&str, Option<&str>) -> Result<String>,
) -> Result<bool> {
    let deadline = Instant::now() + timeout;
    let mut authorization = super::credentials(proxy).map(|(user, password)| {
        let token = BASE64_STANDARD.encode(format!("{user}:{password}"));
        format!("Basic {token}")
    });
    let explicit = authorization.is_some();
    let mut selected = None;
    for round in 1..=8 {
        crate::log!(
            Trace,
            "proxy:connect",
            "{}:{} -> {}:{}: round={round}; auth={}",
            proxy.host(),
            proxy.port(),
            target.0,
            target.1,
            selected.unwrap_or(if explicit { "Basic" } else { "none" })
        );
        send_connect(stream, target, authorization.as_deref(), deadline)?;
        let bytes = read_until(
            stream,
            deadline,
            b"\r\n\r\n",
            128 * 1024,
            "proxy response header exceeds 128 KiB",
        )?;
        let mut fields =
            vec![httparse::EMPTY_HEADER; bytes.iter().filter(|b| **b == b'\n').count() - 2];
        let mut response = httparse::Response::new(&mut fields);
        ensure!(
            matches!(response.parse(&bytes)?, httparse::Status::Complete(end) if end == bytes.len())
                && matches!(response.version, Some(0 | 1)),
            "invalid HTTP proxy response"
        );
        let code = response.code.context("missing proxy status")?;
        crate::log!(
            Trace,
            "proxy:connect",
            "{}:{}: HTTP {code}; header={} B",
            proxy.host(),
            proxy.port(),
            bytes.len()
        );
        let offered: Vec<_> = response
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("proxy-authenticate"))
            .map(|h| String::from_utf8_lossy(h.value))
            .collect();
        let offered: Vec<_> = offered.iter().flat_map(|value| challenges(value)).collect();
        if (200..300).contains(&code) {
            if let Some(scheme) = selected
                && let Some((_, Some(token))) = offered
                    .iter()
                    .find(|(name, token)| name.eq_ignore_ascii_case(scheme) && token.is_some())
            {
                ensure!(
                    authenticate(scheme, Some(token))?.is_empty(),
                    "proxy authentication requires another exchange after CONNECT success"
                );
                return Ok(true);
            }
            return Ok(false);
        }
        let schemes: Vec<_> = offered.iter().map(|(name, _)| *name).collect();
        ensure!(
            code == 407 && !explicit,
            "proxy refused CONNECT (HTTP {code}; schemes={schemes:?}); direct fallback is disabled"
        );
        let (scheme, challenge) = select_challenge(selected, &offered)?;
        crate::log!(
            Info,
            "proxy",
            "Proxy {}:{}: HTTP 407; scheme={scheme}",
            proxy.host(),
            proxy.port()
        );
        if !drain_for_reuse(stream, &response, deadline)? {
            ensure!(
                selected.is_none(),
                "HTTP 407: proxy closed the connection during {scheme}; persistent connections are required"
            );
            *stream = reconnect(remaining(deadline)?)?;
        }
        let token = authenticate(scheme, challenge)?;
        crate::log!(
            Trace,
            "proxy:auth",
            "{scheme}: round={round}; challenge={} chars, response={} chars",
            challenge.map_or(0, str::len),
            token.len()
        );
        ensure!(
            !token.is_empty()
                && token.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b)),
            "invalid proxy authentication output token"
        );
        authorization = Some(format!("{scheme} {token}"));
        selected = Some(scheme);
    }
    bail!("HTTP 407: proxy authentication exceeded 8 exchanges; direct fallback is disabled")
}

#[cfg(test)]
#[path = "../../tests/unit/proxy/connect.rs"]
mod tests;
