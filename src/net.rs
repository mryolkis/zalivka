mod assets;
mod download;
mod request;
pub(crate) mod tls;
pub use assets::AssetClient;
pub(crate) use assets::wrapped_key_request;
pub use download::{download, download_verified, verify_file};
pub(crate) use download::{downloaded_file, verified_file};

use anyhow::{Context, Result, ensure};
use std::{sync::Arc, time::Duration};
use ureq::http::{Method, Request, Response, StatusCode, Uri};

const MAX_REDIRECTS: usize = 5;
const HTTP_TIMEOUT: Duration = Duration::from_secs(120);

fn is_redirect(status: StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

/// Resolve relative references without decoding escaped path segments.
/// PAC and Apple requests validate the resulting destination separately.
fn resolve_location(base: &str, location: &str) -> Result<String> {
    let base = oxiri::Iri::parse(base).context("invalid redirect base URI")?;
    let reference = oxiri::IriRef::parse(location.split('#').next().unwrap_or(""))
        .context("invalid redirect Location")?;
    Ok(base
        .resolve(&reference)
        .context("resolving redirect Location")?
        .into_inner())
}

pub fn agent() -> ureq::Agent {
    agent_with_body_timeout(Some(HTTP_TIMEOUT))
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn pac_url(address: &str) -> Result<Uri> {
    let uri: Uri = address.parse().context("invalid PAC URL")?;
    ensure!(
        matches!(uri.scheme_str(), Some("http" | "https"))
            && uri.host().is_some()
            && !uri.authority().is_some_and(|a| a.as_str().contains('@')),
        "PAC requires an HTTP(S) URL without embedded credentials"
    );
    Ok(uri)
}

/// Load PAC directly, without recursively consulting the PAC being loaded.
/// Keep the configured scheme: CFNetwork's URL loader may upgrade HTTP PAC
/// to HTTPS even when that server only supports cleartext HTTP.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn proxy_script(address: &str) -> Result<String> {
    let agent = agent();
    let mut address = address.to_owned();
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    for redirects in 0..=MAX_REDIRECTS {
        crate::progress::check_cancelled()?;
        let uri = pac_url(&address)?;
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        ensure!(!remaining.is_zero(), "PAC download timed out");
        let mut response = agent
            .get(uri.clone())
            .config()
            .timeout_global(Some(remaining))
            .build()
            .call()
            .context("downloading proxy auto-configuration script")?;
        if is_redirect(response.status()) {
            ensure!(redirects < MAX_REDIRECTS, "too many PAC redirects");
            let location = response
                .headers()
                .get("location")
                .context("PAC redirect without Location")?
                .to_str()?;
            let next = resolve_location(&address, location)?;
            ensure!(
                uri.scheme_str() != Some("https") || next.starts_with("https://"),
                "PAC redirect downgrades HTTPS"
            );
            address = next;
            continue;
        }
        ensure!(response.status().is_success(), "PAC download returned {}", response.status());
        let bytes = crate::storage::read_limited(
            response.body_mut().as_reader(),
            1024 * 1024,
            "PAC script exceeds 1 MiB",
        )?;
        let script = String::from_utf8(bytes).context("PAC script is not UTF-8")?;
        return Ok(script.trim_start_matches('\u{feff}').to_owned());
    }
    unreachable!()
}

pub(crate) use crate::platform::tls::public_roots;

/// gs.apple.com uses Apple's private PKI, absent from Mozilla's public roots.
/// Keep this additional trust anchor scoped to TSS, alongside system trust.
pub(crate) fn tss_agent() -> ureq::Agent {
    let config = agent_config(Some(HTTP_TIMEOUT), public_roots());
    let connector = crate::proxy::HttpConnector::for_tss(config.clone());
    configured_agent(config, connector)
}

pub(crate) fn tls_config(roots: ureq::tls::RootCerts) -> ureq::tls::TlsConfig {
    ureq::tls::TlsConfig::builder()
        .root_certs(roots)
        .unversioned_rustls_crypto_provider(Arc::new(rustls_rustcrypto::provider()))
        .build()
}

fn agent_with_body_timeout(body_timeout: Option<Duration>) -> ureq::Agent {
    let config = agent_config(body_timeout, public_roots());
    let connector = crate::proxy::HttpConnector::new(config.clone());
    configured_agent(config, connector)
}

fn configured_agent(
    config: ureq::config::Config,
    connector: crate::proxy::HttpConnector,
) -> ureq::Agent {
    let agent = ureq::Agent::with_parts(
        config,
        connector,
        ureq::unversioned::resolver::DefaultResolver::default(),
    );
    let cancellation = agent.clone();
    crate::progress::on_cancel(move || cancellation.shutdown());
    agent
}

fn agent_config(
    body_timeout: Option<Duration>,
    roots: ureq::tls::RootCerts,
) -> ureq::config::Config {
    ureq::Agent::config_builder()
        .proxy(None)
        .tls_config(tls_config(roots))
        .timeout_connect(Some(Duration::from_secs(30)))
        .timeout_recv_response(Some(HTTP_TIMEOUT))
        .timeout_recv_body(body_timeout)
        .timeout_per_read(Some(HTTP_TIMEOUT))
        .timeout_per_write(Some(HTTP_TIMEOUT))
        .max_redirects(0)
        .user_agent(concat!("zalivka/", env!("CARGO_PKG_VERSION")))
        .build()
}

/// Limit firmware/asset downloads to Apple's public HTTPS distribution hosts.
pub fn validate_apple_url(url: &str) -> Result<()> {
    apple_url(url).map(|_| ())
}

pub(crate) fn is_apple_host(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
        && (host == "apple.com" || host.ends_with(".apple.com") || host.ends_with(".cdn-apple.com"))
}

/// Return the validated URI so callers can use it without parsing again.
pub(crate) fn apple_url(url: &str) -> Result<Uri> {
    ensure!(!url.contains('#'), "Apple URL contains a fragment");
    let uri: Uri = url.parse().context("invalid URL")?;
    validate_apple_uri(&uri)?;
    Ok(uri)
}

fn matches_https_authority(authority: &str, host: &str) -> bool {
    authority.eq_ignore_ascii_case(host)
        || authority
            .strip_suffix(":443")
            .is_some_and(|name| name.eq_ignore_ascii_case(host))
}

pub(crate) fn validate_apple_uri(uri: &Uri) -> Result<()> {
    ensure!(uri.scheme_str() == Some("https"), "only HTTPS Apple URLs are accepted");
    let host = uri.host().context("URL has no host")?.to_ascii_lowercase();
    ensure!(is_apple_host(&host), "URL host is not an Apple distribution host: {host}");
    ensure!(
        !uri.authority().is_some_and(|a| a.as_str().contains('@')),
        "URL credentials are not allowed"
    );
    ensure!(
        uri.authority().is_some_and(|a| matches_https_authority(a.as_str(), &host)),
        "only HTTPS port 443 is accepted"
    );
    Ok(())
}

pub fn get(url: &str) -> Result<ureq::http::Response<ureq::Body>> {
    get_with_agent(url, &agent())
}

pub(crate) fn get_with_agent(url: &str, agent: &ureq::Agent) -> Result<Response<ureq::Body>> {
    let response = fetch(Request::get(url).body(Vec::new())?, agent)?;
    ensure!(response.status().is_success(), "Apple HTTPS request returned {}", response.status());
    Ok(response)
}

fn fetch(mut request: Request<Vec<u8>>, agent: &ureq::Agent) -> Result<Response<ureq::Body>> {
    for redirects in 0..=MAX_REDIRECTS {
        validate_apple_uri(request.uri())?;
        let response = send_http(agent, &request)?;
        if !is_redirect(response.status()) {
            return Ok(response);
        }
        ensure!(redirects < MAX_REDIRECTS, "too many Apple HTTP redirects");
        let location = response
            .headers()
            .get("location")
            .context("redirect without Location")?
            .to_str()?;
        redirect_request(&mut request, response.status(), location)?;
    }
    unreachable!()
}

pub(crate) fn send_http(
    agent: &ureq::Agent,
    request: &Request<Vec<u8>>,
) -> Result<Response<ureq::Body>> {
    crate::proxy::try_routes(crate::proxy::for_url(request.uri())?, |proxy| {
        send_http_via(agent, request, proxy)
    })
}

// Signed asset URLs can contain access tokens in their query string.
fn log_target(uri: &Uri) -> String {
    format!("{}{}", uri.host().unwrap_or_default(), uri.path())
}

pub(crate) fn send_http_via(
    agent: &ureq::Agent,
    request: &Request<Vec<u8>>,
    proxy: Option<ureq::Proxy>,
) -> Result<Response<ureq::Body>> {
    crate::log!(
        Trace,
        "http",
        "{} {}; body={} B",
        request.method(),
        log_target(request.uri()),
        request.body().len()
    );
    // A redirect or a failed connection may need the request again. Borrow the
    // POST body instead of duplicating large serialized asset and TSS payloads.
    let mut outgoing = Request::new(request.body().as_slice());
    *outgoing.method_mut() = request.method().clone();
    *outgoing.uri_mut() = request.uri().clone();
    *outgoing.version_mut() = request.version();
    *outgoing.headers_mut() = request.headers().clone();
    *outgoing.extensions_mut() = request.extensions().clone();
    let request = agent
        .configure_request(outgoing)
        .proxy(proxy)
        .http_status_as_error(false)
        .build();
    let response = if request.method() == Method::GET {
        agent.run(request.map(|_| ()))
    } else {
        agent.run(request)
    };
    let response = response
        .map_err(|error| match error {
            // ureq's Error does not expose Other through Error::source.
            // Unwrap it so the connector's pre-request marker survives.
            ureq::Error::Other(error) => match error.downcast::<crate::proxy::ConnectFailure>() {
                Ok(error) => anyhow::Error::new(*error),
                Err(error) => anyhow::Error::from_boxed(error),
            },
            ureq::Error::HostNotFound
            | ureq::Error::Timeout(ureq::Timeout::Resolve | ureq::Timeout::Connect) => {
                anyhow::Error::new(crate::proxy::ConnectFailure(error.into()))
            }
            error => error.into(),
        })
        .context("Apple HTTPS request failed")?;
    crate::log!(
        Trace,
        "http",
        "HTTP {}; headers={}; length={}",
        response.status(),
        response.headers().len(),
        response
            .body()
            .content_length()
            .map(|length| format!("{length} B"))
            .unwrap_or_else(|| "unknown".into())
    );
    Ok(response)
}

fn redirect_request(
    request: &mut Request<Vec<u8>>,
    status: StatusCode,
    location: &str,
) -> Result<()> {
    let next = redirect_url(&request.uri().to_string(), location)?;
    crate::log!(
        Trace,
        "http",
        "Redirect {status}: {} -> {}",
        log_target(request.uri()),
        log_target(&next)
    );
    // redirect_url has already validated both origins as HTTPS on port 443.
    let same_origin = next
        .host()
        .zip(request.uri().host())
        .is_some_and(|(next, current)| next.eq_ignore_ascii_case(current));
    if !same_origin {
        for name in ["authorization", "cookie", "proxy-authorization"] {
            request.headers_mut().remove(name);
        }
    }
    if status == StatusCode::SEE_OTHER
        || (request.method() == Method::POST && matches!(status.as_u16(), 301 | 302))
    {
        *request.method_mut() = Method::GET;
        request.body_mut().clear();
        for name in [
            "content-type",
            "content-length",
            "content-encoding",
            "transfer-encoding",
            "trailer",
            "expect",
        ] {
            request.headers_mut().remove(name);
        }
    }
    *request.uri_mut() = next;
    Ok(())
}

/// Validate both the current URL and the destination before following a redirect.
fn redirect_url(base: &str, location: &str) -> Result<Uri> {
    apple_url(base)?;
    apple_url(&resolve_location(base, location)?)
}

#[cfg(test)]
#[path = "../tests/unit/net/mod.rs"]
mod tests;
