//! Blocking TCP tunnels for FDR, including HTTP, HTTPS and SOCKS proxies.
use anyhow::{Context, Result, bail, ensure};
use rustls::{ClientConfig, ClientConnection, StreamOwned, pki_types::ServerName};
use std::{
    io::{self, Read, Write},
    net::{IpAddr, TcpStream, ToSocketAddrs},
    sync::Arc,
    time::{Duration, Instant},
};
use ureq::{Proxy, ProxyProtocol};

pub(crate) struct Socket {
    tcp: TcpStream,
    deadline: Option<Instant>,
}

pub(crate) enum Stream {
    Tcp(Socket),
    Tls(Box<StreamOwned<ClientConnection, Socket>>),
}

fn remaining_budget(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|time| !time.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "upstream connection timed out"))
}

impl Socket {
    fn set_timeout(&self, timeout: Duration) -> io::Result<()> {
        self.tcp.set_read_timeout(Some(timeout))?;
        self.tcp.set_write_timeout(Some(timeout))
    }

    fn limit_handshake(&self) -> io::Result<()> {
        if let Some(deadline) = self.deadline {
            self.set_timeout(remaining_budget(deadline)?)?;
        }
        Ok(())
    }
}

impl Read for Socket {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        self.limit_handshake()?;
        self.tcp.read(out)
    }
}

impl Write for Socket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.limit_handshake()?;
        self.tcp.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.limit_handshake()?;
        self.tcp.flush()
    }
}

impl Stream {
    fn socket(&mut self) -> &mut Socket {
        match self {
            Self::Tcp(s) => s,
            Self::Tls(s) => &mut s.sock,
        }
    }
}

impl Read for Stream {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        match self {
            Self::Tcp(s) => s.read(out),
            Self::Tls(s) => s.read(out),
        }
        .map_err(|error| {
            // Unix reports an expired SO_RCVTIMEO as WouldBlock. Keep the
            // blocking tunnel's read timeout consistent across platforms.
            if error.kind() == io::ErrorKind::WouldBlock {
                io::Error::new(io::ErrorKind::TimedOut, error)
            } else {
                error
            }
        })
    }
}

impl Write for Stream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.write(bytes),
            Self::Tls(s) => s.write(bytes),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

fn socket_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host)
}

fn tcp_connect(host: &str, port: u16, deadline: Instant) -> Result<Socket> {
    let host = socket_host(host);
    let addresses = (host, port)
        .to_socket_addrs()
        .context("resolving upstream proxy or destination")?;
    let mut error = None;
    for address in addresses {
        let timeout = remaining_budget(deadline)?.min(Duration::from_secs(3));
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(tcp) => {
                tcp.set_nodelay(true)?;
                return Ok(Socket { tcp, deadline: Some(deadline) });
            }
            Err(e) => error = Some(e),
        }
    }
    Err(error.context("upstream host resolved to no addresses")?.into())
}

pub(crate) fn connect_blocking(host: &str, port: u16, proxy: Option<Proxy>) -> Result<Stream> {
    open(host, port, proxy, Duration::from_secs(30))
}

fn open(host: &str, port: u16, proxy: Option<Proxy>, timeout: Duration) -> Result<Stream> {
    let deadline = Instant::now() + timeout;
    let mut stream = if let Some(proxy) = proxy {
        crate::log!(
            Debug,
            "proxy:connect",
            "{host}:{port} via {:?} {}:{}",
            proxy.protocol(),
            proxy.host(),
            proxy.port()
        );
        let mut stream = proxy_stream(&proxy, deadline)?;
        match proxy.protocol() {
            ProxyProtocol::Http | ProxyProtocol::Https => {
                http_connect(&mut stream, host, port, &proxy, deadline)?
            }
            ProxyProtocol::Socks4
            | ProxyProtocol::Socks4A
            | ProxyProtocol::Socks5
            | ProxyProtocol::Socks5h => socks_connect(&mut stream, host, port, &proxy)?,
            _ => bail!("unsupported proxy protocol"),
        }
        stream
    } else {
        crate::log!(Debug, "proxy:connect", "{host}:{port} direct");
        Stream::Tcp(tcp_connect(host, port, deadline)?)
    };
    stream.flush()?;
    // The deadline covers connection setup only. Established FDR tunnels use
    // their regular read polling and write inactivity timeouts.
    let socket = stream.socket();
    socket.deadline = None;
    socket.tcp.set_read_timeout(Some(Duration::from_millis(100)))?;
    socket.tcp.set_write_timeout(Some(timeout))?;
    Ok(stream)
}

fn proxy_stream(proxy: &Proxy, deadline: Instant) -> Result<Stream> {
    let socket =
        tcp_connect(proxy.host(), proxy.port(), deadline).context("connecting configured proxy")?;
    if proxy.protocol() == ProxyProtocol::Https {
        tls_transport(socket, proxy.host(), crate::net::tls::config(None)?)
    } else {
        Ok(Stream::Tcp(socket))
    }
}

impl super::connect::Connection for Stream {
    fn timeout(&mut self, remaining: Duration) -> Result<()> {
        Ok(self.socket().set_timeout(remaining)?)
    }
}

fn tls_transport(socket: Socket, host: &str, config: Arc<ClientConfig>) -> Result<Stream> {
    let host = socket_host(host);
    let name = ServerName::try_from(host.to_owned()).context("invalid HTTPS proxy hostname")?;
    let mut tls = StreamOwned::new(ClientConnection::new(config, name)?, socket);
    while tls.conn.is_handshaking() {
        tls.conn.complete_io(&mut tls.sock)?;
    }
    Ok(Stream::Tls(Box::new(tls)))
}

fn http_connect(
    stream: &mut Stream,
    host: &str,
    port: u16,
    proxy: &Proxy,
    deadline: Instant,
) -> Result<()> {
    super::connect::connect(stream, (host, port), proxy, remaining_budget(deadline)?, |_| {
        proxy_stream(proxy, deadline)
    })
}

fn socks_connect(stream: &mut Stream, host: &str, port: u16, proxy: &Proxy) -> Result<()> {
    let host = socket_host(host);
    let target = if proxy.resolve_target() {
        Some(
            (host, port)
                .to_socket_addrs()?
                .find(|a| proxy.protocol() != ProxyProtocol::Socks4 || a.is_ipv4())
                .context("no address for SOCKS target")?
                .ip(),
        )
    } else {
        host.parse::<IpAddr>().ok()
    };
    if matches!(proxy.protocol(), ProxyProtocol::Socks4 | ProxyProtocol::Socks4A) {
        return socks4_connect(stream, host, port, target, proxy.username().unwrap_or(""));
    }
    socks5_authenticate(stream, proxy)?;
    socks5_connect(stream, host, port, target)
}

fn socks4_connect(
    stream: &mut Stream,
    host: &str,
    port: u16,
    target: Option<IpAddr>,
    username: &str,
) -> Result<()> {
    ensure!(!username.contains('\0'), "invalid SOCKS4 user ID");
    let mut request = vec![4, 1];
    request.extend(port.to_be_bytes());
    match target {
        Some(IpAddr::V4(ip)) => request.extend(ip.octets()),
        Some(IpAddr::V6(_)) => bail!("SOCKS4 cannot connect to IPv6"),
        None => request.extend([0, 0, 0, 1]),
    }
    request.extend(username.bytes());
    request.push(0);
    if target.is_none() {
        request.extend(host.bytes());
        request.push(0);
    }
    stream.write_all(&request)?;
    let mut reply = [0; 8];
    stream.read_exact(&mut reply)?;
    ensure!(reply[0] == 0 && reply[1] == 90, "SOCKS4 proxy refused connection");
    Ok(())
}

fn socks5_authenticate(stream: &mut Stream, proxy: &Proxy) -> Result<()> {
    let credentials = super::credentials(proxy);
    let method = if credentials.is_some() { 2 } else { 0 };
    stream.write_all(&[5, 1, method])?;
    let mut reply = [0; 2];
    stream.read_exact(&mut reply)?;
    ensure!(reply == [5, method], "SOCKS5 proxy rejected authentication method");
    if let Some((user, pass)) = credentials {
        let (user, pass) = (user.as_bytes(), pass.as_bytes());
        ensure!(user.len() <= 255 && pass.len() <= 255, "SOCKS5 credentials exceed 255 bytes");
        let mut auth = vec![1, user.len() as u8];
        auth.extend(user);
        auth.push(pass.len() as u8);
        auth.extend(pass);
        stream.write_all(&auth)?;
        stream.read_exact(&mut reply)?;
        ensure!(reply == [1, 0], "SOCKS5 proxy authentication failed");
    }
    Ok(())
}

fn socks5_connect(
    stream: &mut Stream,
    host: &str,
    port: u16,
    target: Option<IpAddr>,
) -> Result<()> {
    let mut request = vec![5, 1, 0];
    match target {
        Some(IpAddr::V4(ip)) => {
            request.push(1);
            request.extend(ip.octets());
        }
        Some(IpAddr::V6(ip)) => {
            request.push(4);
            request.extend(ip.octets());
        }
        None => {
            ensure!(host.len() <= 255, "SOCKS hostname exceeds 255 bytes");
            request.extend([3, host.len() as u8]);
            request.extend(host.bytes());
        }
    }
    request.extend(port.to_be_bytes());
    stream.write_all(&request)?;
    let mut reply = [0; 4];
    stream.read_exact(&mut reply)?;
    ensure!(reply[..3] == [5, 0, 0], "SOCKS5 proxy refused connection");
    let length = match reply[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut n = [0];
            stream.read_exact(&mut n)?;
            n[0] as usize
        }
        _ => bail!("invalid SOCKS5 reply address"),
    };
    let mut address = vec![0; length + 2];
    stream.read_exact(&mut address)?;
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/unit/proxy/socket.rs"]
mod tests;
