//! FDR control v2 and the TCP proxy used by restoreOS to recover device factory data.
mod protocol;
use crate::mux::{MuxStream, Session};
use anyhow::{Context, Result, bail, ensure};
pub use protocol::validate_proxy_target;
use protocol::{
    HANDSHAKE_TIMEOUT, IDLE_TIMEOUT, control_handshake, open_connection, ping, proxy_handshake,
    read_exact_idle,
};
use std::{
    io::{Read, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

pub struct Fdr {
    session: Session,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    errors: mpsc::Receiver<anyhow::Error>,
}

impl Fdr {
    pub fn start(session: &Session) -> Result<Self> {
        let (mut control, port, version) = match control_handshake(session, 2) {
            Ok((control, port)) => (control, port, 2),
            Err(error) if session.disconnected() => return Err(error),
            Err(error) => {
                crate::log!(Debug, "fdr:control", "v2: {error:#}; falling back to v1");
                let (control, port) = control_handshake(session, 1)?;
                (control, port, 1)
            }
        };
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = stop.clone();
        let worker_session = session.clone();
        let (tx, errors) = mpsc::channel();
        let worker =
            thread::Builder::new()
                .name("zalivka-fdr".into())
                .spawn(crate::progress::inherit(move || {
                    let mut children: Vec<JoinHandle<()>> = Vec::new();
                    let result = control_loop(
                        &mut control,
                        port,
                        version,
                        &worker_session,
                        &worker_stop,
                        &mut children,
                    );
                    if let Err(e) = result
                        && !worker_stop.load(Ordering::Relaxed)
                    {
                        crate::log!(Error, "fdr:control", "{e:#}");
                        let _ = tx.send(e.context("FDR control failed"));
                        worker_session.cancel();
                    }
                    // EOF on control also ends its proxy children. Otherwise idle
                    // children can keep this worker blocked in join indefinitely.
                    worker_stop.store(true, Ordering::Relaxed);
                    for child in children {
                        let _ = child.join();
                    }
                    crate::log!(Trace, "fdr:control", "Stopped");
                }))?;
        Ok(Self {
            session: session.clone(),
            stop,
            worker: Some(worker),
            errors,
        })
    }

    pub fn check(&self) -> Result<()> {
        if let Ok(error) = self.errors.try_recv() {
            return Err(error);
        }
        Ok(())
    }

    /// Final restore status ends FDR work. Suppress teardown errors without
    /// cancelling the shared session while its main channel acknowledges status.
    pub fn stop(&self) {
        crate::log!(Trace, "fdr:control", "Stopping");
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn control_loop(
    control: &mut MuxStream,
    port: u16,
    version: u8,
    session: &Session,
    stop: &Arc<AtomicBool>,
    children: &mut Vec<JoinHandle<()>>,
) -> Result<()> {
    let mut sync_id = 0u64;
    let mut cmd = [0; 2];
    while read_exact_idle(control, &mut cmd, stop)? {
        let command = u16::from_le_bytes(cmd);
        crate::log!(Trace, "fdr:control", "Command={command:#06x}");
        match command {
            1 => {
                if !read_exact_idle(control, &mut cmd, stop)? {
                    ensure!(stop.load(Ordering::Relaxed), "FDR sync command truncated");
                    break;
                }
                for child in children.extract_if(.., |child| child.is_finished()) {
                    child.join().map_err(|_| anyhow::anyhow!("FDR worker panicked"))?;
                }
                ensure!(children.len() < 64, "too many active FDR connections");
                sync_id += 1;
                crate::log!(Debug, "fdr:conn", "Sync {sync_id}: port={port}");
                // Match the reference Sync ordering: complete HelloConn
                // before accepting another Sync. Only proxy handling is
                // concurrent; parallel connects could reorder requests.
                let connection = match open_connection(session, port, version) {
                    Ok(connection) => connection,
                    Err(error) => {
                        if !stop.load(Ordering::Relaxed) {
                            crate::log!(Warning, "fdr:conn", "Sync {sync_id}: {error:#}");
                        }
                        continue;
                    }
                };
                crate::log!(Debug, "fdr:conn", "Sync {sync_id}: HelloConn complete");
                let child_stop = Arc::clone(stop);
                children.push(thread::Builder::new().name("zalivka-fdr-connection".into()).spawn(
                    crate::progress::inherit(move || {
                        let result =
                            handle_connection(connection, &child_stop, crate::proxy::connect);
                        // FDR connections have independent lifetimes. The
                        // device can close one or request a replacement;
                        // restored's final status decides restore success.
                        if child_stop.load(Ordering::Relaxed) {
                            return;
                        }
                        if let Err(e) = result {
                            crate::log!(Warning, "fdr:conn", "Sync {sync_id}, port {port}: {e:#}");
                        } else {
                            crate::log!(Debug, "fdr:conn", "Sync {sync_id}: closed");
                        }
                    }),
                )?);
            }
            0xbbaa => ping(control)?,
            n => bail!("unsupported FDR control command {n:#x}"),
        }
    }
    Ok(())
}

impl Drop for Fdr {
    fn drop(&mut self) {
        self.stop();
        self.session.cancel();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

pub(crate) fn handle_connection<S: Read + Write>(
    mut stream: MuxStream,
    stop: &AtomicBool,
    connect: impl FnOnce(&str, u16) -> Result<S>,
) -> Result<()> {
    stream.set_read_timeout(IDLE_TIMEOUT);
    let mut cmd = [0; 2];
    while read_exact_idle(&mut stream, &mut cmd, stop).context("reading FDR connection command")? {
        let command = u16::from_le_bytes(cmd);
        crate::log!(Trace, "fdr:conn", "Command={command:#06x}");
        match command {
            0xbbaa => {
                crate::log!(Trace, "fdr:conn", "Ping");
                stream.set_read_timeout(HANDSHAKE_TIMEOUT);
                ping(&mut stream)?;
                stream.set_read_timeout(IDLE_TIMEOUT);
            }
            _ if cmd[0] == 5 && cmd[1] != 0 => {
                stream.set_read_timeout(HANDSHAKE_TIMEOUT);
                let (host, port, socket) = proxy_handshake(&mut stream, cmd[1], connect)?;
                return relay(&mut stream, socket, stop, &host, port);
            }
            n => bail!("unsupported FDR connection command {n:#x}"),
        }
    }
    Ok(())
}

fn relay(
    stream: &mut MuxStream,
    mut socket: impl Read + Write,
    stop: &AtomicBool,
    host: &str,
    port: u16,
) -> Result<()> {
    stream.set_read_timeout(Duration::from_millis(100));
    let mut buffer = vec![0; 32768];
    let relaying = Instant::now();
    let mut from_mac = 0u64;
    let mut from_upstream = 0u64;
    let result = (|| -> Result<&str> {
        while !stop.load(Ordering::Relaxed) {
            match stream.read(&mut buffer) {
                Ok(0) => return Ok("EOF from Mac"),
                Ok(n) => {
                    from_mac += n as u64;
                    socket
                        .write_all(&buffer[..n])
                        .context("writing FDR payload to proxy/Apple")?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {}
                Err(e) => return Err(e).context("reading FDR payload from Mac"),
            }
            match socket.read(&mut buffer) {
                Ok(0) => return Ok("EOF from proxy/Apple"),
                Ok(n) => {
                    from_upstream += n as u64;
                    stream.write_all(&buffer[..n]).context("writing FDR payload to Mac")?;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) => {}
                Err(e) => {
                    return Err(e).context("reading FDR payload from proxy/Apple");
                }
            }
        }
        Ok("FDR stopped")
    })();
    let reason = match &result {
        Ok(reason) => (*reason).to_owned(),
        Err(error) => format!("{error:#}"),
    };
    crate::log!(
        Debug,
        "fdr:proxy",
        "{host}:{port}: {reason}; TX={from_mac} B, RX={from_upstream} B; {:.3} s",
        relaying.elapsed().as_secs_f64()
    );
    result.map(|_| ())
}
