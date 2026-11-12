//! `download` feature: fetch missing v2 artifacts over HTTPS (ureq, blocking).
//!
//! Only call these from an explicit user action (e.g. a "download circuits"
//! prompt) — this crate never fetches on its own. Run them off the UI thread.

use std::io::{ErrorKind, Read};
use std::ops::ControlFlow;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

use super::{ArtifactSource, Circuit, CircuitStore};
use crate::error::{Error, Result};

/// How long a download may go without receiving a single byte before it
/// fails with [`Error::Download`]. A server (or a dropped connection) that
/// stops sending mid-body would otherwise block forever: HTTP clients time
/// out connecting and waiting for headers, not between body reads.
pub const STALL_TIMEOUT: Duration = Duration::from_secs(60);

/// How often `on_progress` is called while no bytes arrive, so a cancel is
/// seen without waiting for the network.
const PROGRESS_TICK: Duration = Duration::from_millis(250);

/// Upper bound on one file's body in [`CircuitStore::download`]'s own agent.
/// [`STALL_TIMEOUT`] is what ends a dead transfer for the caller; this only
/// makes sure the blocked socket behind it is closed eventually.
const BODY_BUDGET: Duration = Duration::from_secs(6 * 60 * 60);

/// Download progress, reported after every received block and, while nothing
/// arrives, a few times a second with unchanged counts.
#[derive(Clone, Copy, Debug)]
pub struct DownloadProgress<'a> {
    /// The file being fetched.
    pub source: &'a ArtifactSource,
    /// Bytes of `source` received so far.
    pub file_done: u64,
    /// Bytes received across the whole batch.
    pub done: u64,
    /// Total bytes in the batch.
    pub total: u64,
}

impl CircuitStore {
    /// Download everything `circuits` are [`missing`](Self::missing), one file
    /// at a time, verifying each against its pinned sha256. Pass
    /// [`Circuit::all()`] for the full set (~984 MB beyond the bundled three).
    ///
    /// `on_progress` returning `Break` cancels with [`Error::Cancelled`];
    /// files completed before that stay installed. A transfer that receives
    /// nothing for [`STALL_TIMEOUT`] fails with [`Error::Download`].
    pub fn download(
        &self,
        circuits: impl IntoIterator<Item = Circuit>,
        on_progress: impl FnMut(&DownloadProgress) -> ControlFlow<()>,
    ) -> Result<()> {
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .timeout_connect(Some(Duration::from_secs(30)))
                .timeout_recv_response(Some(Duration::from_secs(60)))
                .timeout_recv_body(Some(BODY_BUDGET))
                .build(),
        );
        self.download_with(&agent, &self.missing(circuits)?, on_progress)
    }

    /// Download `sources` with a caller-configured `agent` (proxy, Tor
    /// connector, timeouts, …).
    ///
    /// Whatever the agent's timeouts, a body that delivers nothing for
    /// [`STALL_TIMEOUT`] fails with [`Error::Download`], and `on_progress` is
    /// polled a few times a second even then, so `Break` cancels promptly.
    /// The body is read on a helper thread; after a stall or a cancel that
    /// thread stays blocked on the socket until the agent's own timeouts end
    /// the read, so give the agent a `timeout_recv_body` (or a global
    /// timeout) to bound it.
    pub fn download_with(
        &self,
        agent: &ureq::Agent,
        sources: &[ArtifactSource],
        on_progress: impl FnMut(&DownloadProgress) -> ControlFlow<()>,
    ) -> Result<()> {
        self.download_with_stall_timeout(agent, sources, STALL_TIMEOUT, on_progress)
    }

    /// [`download_with`](Self::download_with) with `stall_timeout` in place of
    /// [`STALL_TIMEOUT`] (a slow transport may want longer).
    pub fn download_with_stall_timeout(
        &self,
        agent: &ureq::Agent,
        sources: &[ArtifactSource],
        stall_timeout: Duration,
        mut on_progress: impl FnMut(&DownloadProgress) -> ControlFlow<()>,
    ) -> Result<()> {
        let total = sources.iter().map(|s| s.bytes).sum();
        let mut done = 0;
        for source in sources {
            let url = source.url.as_deref().ok_or_else(|| {
                Error::Download(format!(
                    "{} is not hosted; build with `partial-bundled-v2` or stage it with \
                     `cargo xtask pull-circuits-v2`",
                    source.file
                ))
            })?;
            let response = agent
                .get(url)
                .call()
                .map_err(|e| Error::Download(format!("GET {url}: {e}")))?;
            let mut reader = response.into_body().into_reader();

            // The body is read on its own thread so this one can watch the
            // clock: a blocking read cannot be interrupted, timed or
            // cancelled from here. The channel is bounded (back-pressure),
            // and a send to a dropped receiver ends the thread.
            let (tx, rx) = mpsc::sync_channel::<std::io::Result<Vec<u8>>>(4);
            std::thread::Builder::new()
                .name("privacy-pools-v2-download".into())
                .spawn(move || loop {
                    let mut buf = vec![0u8; 1 << 16];
                    let chunk = match reader.read(&mut buf) {
                        Ok(0) => return,
                        Ok(n) => {
                            buf.truncate(n);
                            Ok(buf)
                        }
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e) => Err(e),
                    };
                    let failed = chunk.is_err();
                    if tx.send(chunk).is_err() || failed {
                        return;
                    }
                })
                .map_err(Error::Io)?;

            let mut part = self.begin_install(source)?;
            let mut file_done = 0;
            let mut last_bytes = Instant::now();
            loop {
                match rx.recv_timeout(PROGRESS_TICK.min(stall_timeout)) {
                    Ok(Ok(chunk)) => {
                        file_done = part.write(&chunk)?;
                        last_bytes = Instant::now();
                    }
                    Ok(Err(e)) => {
                        return Err(Error::Download(format!("GET {url}: reading the body: {e}")))
                    }
                    // The reader thread finished: end of the body.
                    Err(RecvTimeoutError::Disconnected) => break,
                    Err(RecvTimeoutError::Timeout) => {
                        if last_bytes.elapsed() >= stall_timeout {
                            return Err(Error::Download(format!(
                                "GET {url}: no data for {} s after {file_done} of {} bytes",
                                stall_timeout.as_secs(),
                                source.bytes
                            )));
                        }
                    }
                }
                let progress = DownloadProgress {
                    source,
                    file_done,
                    done: done + file_done,
                    total,
                };
                if on_progress(&progress).is_break() {
                    return Err(Error::Cancelled);
                }
            }
            part.commit()?;
            done += source.bytes;
        }
        Ok(())
    }
}
