//! Plist usbmuxd protocol v1 over the system Unix socket.
//! Wire reference: libimobiledevice/libusbmuxd, usbmuxd-proto.h.
use crate::wire;
use anyhow::{Context, Result, ensure};
use plist::Value;
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::Errno,
    net::{RecvFlags, recv},
};
use std::{
    io::{self, Cursor, Read, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

const SOCKET: &str = "/var/run/usbmuxd";
const MAX_MESSAGE: usize = 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Clone)]
pub(crate) struct Session(Arc<Shared>);

struct Shared {
    path: PathBuf,
    device_id: u32,
    cancelled: AtomicBool,
}

pub(crate) fn candidates() -> Result<Vec<Session>> {
    candidates_at(Path::new(SOCKET))
}

/// Read the daemon's inventory without connecting to or claiming a device.
pub(crate) fn diagnostic_devices() -> Result<Value> {
    Ok(Value::Array(list_devices(Path::new(SOCKET))?))
}

fn candidates_at(path: &Path) -> Result<Vec<Session>> {
    Ok(device_ids(path)?
        .into_iter()
        .map(|device_id| Session::new(path, device_id))
        .collect())
}

fn list_devices(path: &Path) -> Result<Vec<Value>> {
    let mut stream = Stream::open(Session::new(path, 0), Instant::now() + Duration::from_secs(10))?;
    let devices = request(&mut stream, "ListDevices", [])?
        .into_dictionary()
        .context("invalid usbmuxd ListDevices response")?
        .remove("DeviceList")
        .context("missing plist key DeviceList")?
        .into_array()
        .context("usbmuxd DeviceList is not an array")?;
    // Apple's daemon can also advertise paired network devices.
    let mut usb = Vec::new();
    for device in devices {
        if wire::string(&device, &["Properties", "ConnectionType"])? == "USB" {
            usb.push(device);
        }
    }
    Ok(usb)
}

fn device_ids(path: &Path) -> Result<Vec<u32>> {
    list_devices(path)?
        .iter()
        .map(|device| Ok(u32::try_from(wire::number_at(device, &["DeviceID"])?)?))
        .collect()
}

pub(crate) fn check_device(info: &nusb::DeviceInfo) -> Result<()> {
    let devices = list_devices(Path::new(SOCKET))?;
    let present = devices.iter().any(|device| {
        wire::number_at(device, &["Properties", "ProductID"]).ok()
            == Some(u64::from(info.product_id()))
            && info.serial_number().is_none_or(|serial| {
                wire::string(device, &["Properties", "SerialNumber"]).is_ok_and(|s| {
                    s.replace('-', "").eq_ignore_ascii_case(&serial.replace('-', ""))
                })
            })
    });
    ensure!(
        present,
        "USB device is not registered with system usbmuxd; check the service and update Zalivka's udev rules"
    );
    Ok(())
}

impl Session {
    fn new(path: &Path, device_id: u32) -> Self {
        Self(Arc::new(Shared {
            path: path.to_owned(),
            device_id,
            cancelled: AtomicBool::new(false),
        }))
    }

    pub(crate) fn connect(&self, destination: u16, deadline: Instant) -> Result<Stream> {
        ensure!(destination != 0, "zero service port");
        let mut stream = Stream::open(self.clone(), deadline)?;
        let response = request(
            &mut stream,
            "Connect",
            [
                ("DeviceID", Value::from(self.0.device_id)),
                // The plist integer contains the port in network byte order.
                ("PortNumber", Value::from(destination.to_be())),
            ],
        )?;
        ensure!(
            wire::string(&response, &["MessageType"])? == "Result",
            "invalid usbmuxd Connect response"
        );
        let code = wire::number_at(&response, &["Number"])?;
        if code != 0 {
            return Err(io::Error::new(
                match code {
                    2 => io::ErrorKind::NotFound,
                    3 => io::ErrorKind::ConnectionRefused,
                    _ => io::ErrorKind::Other,
                },
                format!(
                    "usbmuxd Connect to device {}, port {destination} failed: result {code}",
                    self.0.device_id
                ),
            )
            .into());
        }
        // After Result=0, the very next byte belongs to the service. Do not
        // buffer ahead while parsing the daemon's response.
        stream.deadline = None;
        stream.destination = destination;
        crate::log!(Debug, "usbmuxd", "Device {}: connected port {destination}", self.0.device_id);
        Ok(stream)
    }

    pub(crate) fn cancel(&self) {
        self.0.cancelled.store(true, Ordering::Release);
    }

    pub(crate) fn disconnected(&self) -> bool {
        // A service EOF, failed plist or daemon outage is not proof of removal.
        device_ids(&self.0.path).is_ok_and(|ids| !ids.contains(&self.0.device_id))
    }
}

fn request<const N: usize>(
    stream: &mut Stream,
    kind: &str,
    fields: [(&str, Value); N],
) -> Result<Value> {
    let message = wire::dict(
        [
            ("MessageType", kind.into()),
            ("ClientVersionString", format!("zalivka-{}", env!("CARGO_PKG_VERSION")).into()),
            ("ProgName", "zalivka".into()),
            ("kLibUSBMuxVersion", 3u64.into()),
        ]
        .into_iter()
        .chain(fields),
    );
    let mut packet = vec![0; 16];
    message.to_writer_xml(&mut packet)?;
    let request_header = [u32::try_from(packet.len())?, 1, 8, 1].map(u32::to_le_bytes);
    packet[..16].copy_from_slice(request_header.as_flattened());
    stream.write_all(&packet).context("sending usbmuxd request")?;
    let mut header = [[0; 4]; 4];
    stream
        .read_exact(header.as_flattened_mut())
        .context("reading usbmuxd header")?;
    let [length, version, message, tag] = header.map(u32::from_le_bytes);
    ensure!(
        (16..=MAX_MESSAGE).contains(&(length as usize)),
        "invalid usbmuxd message length {length}"
    );
    ensure!(version == 1 && message == 8 && tag == 1, "invalid usbmuxd response header");
    let mut payload = vec![0; length as usize - 16];
    stream.read_exact(&mut payload).context("reading usbmuxd plist")?;
    Value::from_reader(Cursor::new(payload)).context("decoding usbmuxd plist")
}

pub(crate) struct Stream {
    socket: UnixStream,
    shared: Arc<Shared>,
    read_timeout: Duration,
    deadline: Option<Instant>,
    destination: u16,
    writes: WriteStats,
}

#[derive(Default)]
struct WriteStats {
    bytes: u64,
    calls: u64,
    waits: u64,
    wait_time: Duration,
}

impl Stream {
    fn open(Session(shared): Session, deadline: Instant) -> Result<Self> {
        check(&shared, deadline)?;
        let socket = UnixStream::connect(&shared.path)
            .map_err(|error| {
                // connect_retry retries a device's Result=3, not a stopped daemon.
                if error.kind() == io::ErrorKind::ConnectionRefused {
                    io::Error::new(io::ErrorKind::NotConnected, error)
                } else {
                    error
                }
            })
            .with_context(|| {
                format!(
                    "connecting to system usbmuxd at {}; check service and USB rules",
                    shared.path.display()
                )
            })?;
        socket.set_nonblocking(true)?;
        crate::log!(
            Debug,
            "usbmuxd",
            "Socket buffers: send={:?}, receive={:?}",
            rustix::net::sockopt::socket_send_buffer_size(&socket),
            rustix::net::sockopt::socket_recv_buffer_size(&socket)
        );
        Ok(Self {
            socket,
            shared,
            read_timeout: TIMEOUT,
            deadline: Some(deadline),
            destination: 0,
            writes: WriteStats::default(),
        })
    }

    fn wait(&self, events: PollFlags, deadline: Instant) -> io::Result<()> {
        loop {
            check(&self.shared, deadline)?;
            // Wake as soon as the socket is ready. A fixed sleep on each full
            // buffer caps throughput, especially with macOS's small buffers.
            // Bound idle waits so session cancellation remains responsive.
            let timeout = Timespec::try_from(
                deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(50)),
            )
            .unwrap();
            let mut fds = [PollFd::new(&self.socket, events)];
            match poll(&mut fds, Some(&timeout)) {
                Ok(0) | Err(Errno::INTR) => continue,
                Ok(_) => return Ok(()),
                Err(error) => return Err(error.into()),
            }
        }
    }

    pub(crate) fn has_pending_input(&self) -> Result<bool> {
        self.poll_input().map_err(Into::into)
    }

    fn poll_input(&self) -> io::Result<bool> {
        check(&self.shared, Instant::now() + TIMEOUT)?;
        // Probe one byte without taking it from the service stream. EOF is also
        // readable, but cannot satisfy an image writer waiting for a key.
        match recv(&self.socket, &mut [0u8; 1], RecvFlags::PEEK) {
            Ok((_, 0)) => {
                Err(io::Error::new(io::ErrorKind::UnexpectedEof, "usbmuxd service closed"))
            }
            Ok(_) => Ok(true),
            Err(Errno::AGAIN | Errno::INTR) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    pub(crate) fn set_read_timeout(&mut self, timeout: Duration) {
        self.read_timeout = timeout;
    }
    pub(crate) fn read_timeout(&self) -> Duration {
        self.read_timeout
    }

    fn write_data(&mut self, data: &[u8], stop_on_input: bool) -> io::Result<Option<usize>> {
        self.try_write(data, stop_on_input)
            .inspect_err(|_| self.shared.cancelled.store(true, Ordering::Release))
    }

    fn try_write(&mut self, data: &[u8], stop_on_input: bool) -> io::Result<Option<usize>> {
        if data.is_empty() {
            return Ok(Some(0));
        }
        self.writes.calls += 1;
        let deadline = self.deadline.unwrap_or_else(|| Instant::now() + TIMEOUT);
        loop {
            check(&self.shared, deadline)?;
            if stop_on_input && self.poll_input()? {
                return Ok(None);
            }
            match self.socket.write(&data[..data.len().min(256 * 1024)]) {
                Ok(0) => {
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "usbmuxd socket closed"));
                }
                Ok(n) => {
                    self.writes.bytes += n as u64;
                    return Ok(Some(n));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    let events = if stop_on_input {
                        PollFlags::OUT | PollFlags::IN
                    } else {
                        PollFlags::OUT
                    };
                    let started = Instant::now();
                    let waited = self.wait(events, deadline);
                    self.writes.waits += 1;
                    self.writes.wait_time += started.elapsed();
                    waited?;
                }
                Err(error) => return Err(error),
            }
        }
    }

    pub(crate) fn write_until_input(&mut self, data: &[u8]) -> io::Result<Option<usize>> {
        self.write_data(data, true)
    }
}

fn check(shared: &Shared, deadline: Instant) -> io::Result<()> {
    if shared.cancelled.load(Ordering::Acquire) {
        return Err(io::Error::other("USB mux session cancelled"));
    }
    if Instant::now() >= deadline {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "usbmuxd I/O timed out"));
    }
    Ok(())
}

impl Read for Stream {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let deadline = self.deadline.unwrap_or_else(|| Instant::now() + self.read_timeout);
        loop {
            check(&self.shared, deadline)?;
            match self.socket.read(out) {
                Ok(n) => return Ok(n),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.wait(PollFlags::IN, deadline)?;
                }
                Err(error) => return Err(error),
            }
        }
    }
}

impl Write for Stream {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.write_data(data, false).map(Option::unwrap_or_default)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        if self.writes.bytes >= 1024 * 1024 {
            let stats = &self.writes;
            crate::log!(
                Debug,
                "usbmuxd:stats",
                "Device {}, port {}: bytes={}, writes={}, waits={}, wait={:.3}s",
                self.shared.device_id,
                self.destination,
                stats.bytes,
                stats.calls,
                stats.waits,
                stats.wait_time.as_secs_f64()
            );
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/platform/unix/mux.rs"]
mod tests;
