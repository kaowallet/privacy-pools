//! `v2::CircuitStore`: the embedded catalog, what counts as missing, verified
//! installs, self-healing of corrupt files, and (with `download`) the HTTP path
//! against a local server. No network access.

use std::fs;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use privacy_pools::v2::{self, ArtifactKind, ArtifactSource, CircuitStore};
use privacy_pools::Error;
use serde_json::Value;

const COMMIT: &str = "1ee57b03a7a6a26a4bb70e9b3b49a4ca7fe2f6da";

fn artifacts() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("artifacts/v2")
}

/// A fresh, empty store directory per test.
fn empty_store(name: &str) -> CircuitStore {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("v2-store-tests")
        .join(name);
    let _ = fs::remove_dir_all(&dir);
    CircuitStore::new(dir)
}

fn transact(inputs: u8, outputs: u8) -> v2::Circuit {
    v2::Circuit::Transact { inputs, outputs }
}

fn zkey_source(circuit: v2::Circuit) -> ArtifactSource {
    let [_, _, zkey] = ArtifactSource::all_for(circuit).unwrap();
    zkey
}

fn dir_entries(store: &CircuitStore) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(store.dir())
        .map(|it| {
            it.map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

#[test]
fn catalog_covers_all_27_with_pinned_github_sources() {
    let manifest: Value =
        serde_json::from_slice(&fs::read(artifacts().join("manifest.json")).unwrap()).unwrap();
    let all: Vec<v2::Circuit> = v2::Circuit::all().collect();
    assert_eq!(all.len(), 27);
    assert_eq!(all.iter().filter(|c| c.is_bundled()).count(), 3);

    for c in all {
        let name = c.name();
        assert_eq!(v2::Circuit::from_name(&name), Some(c));
        let entry = &manifest["circuits"][&name];
        let signals: Vec<String> = serde_json::from_value(entry["public_signals"].clone()).unwrap();
        assert_eq!(c.public_signal_names(), signals, "{name}");
        assert_eq!(c.num_public(), signals.len(), "{name}");
        assert_eq!(entry["zkey"]["bundled"], c.is_bundled(), "{name}");

        let [graph, vkey, zkey] = ArtifactSource::all_for(c).unwrap();
        assert_eq!(
            (graph.kind, vkey.kind, zkey.kind),
            (ArtifactKind::Graph, ArtifactKind::Vkey, ArtifactKind::Zkey)
        );
        assert_eq!(graph.url, None, "graphs are ours; nobody hosts them");
        assert_eq!(
            zkey.url.as_deref(),
            Some(
                format!(
                    "https://media.githubusercontent.com/media/0xbow-io/privacy-pools-v2-monorepo/\
                     {COMMIT}/packages/circuits/build/{name}/groth16_pkey.zkey"
                )
                .as_str()
            )
        );
        assert_eq!(
            vkey.url.as_deref(),
            Some(
                format!(
                    "https://raw.githubusercontent.com/0xbow-io/privacy-pools-v2-monorepo/\
                     {COMMIT}/packages/circuits/build/{name}/groth16_vkey.json"
                )
                .as_str()
            )
        );
    }

    // Spot-check against upstream CEREMONY.md.
    let z = zkey_source(transact(3, 3));
    assert_eq!(
        z.sha256,
        "e1d7ce07915fad1d8d6562ef166a2fce981bdf211827a81f2ba3e029f7b01268"
    );
    assert_eq!(z.bytes, 41_469_005);
}

#[test]
fn unpublished_shapes_are_rejected() {
    let store = empty_store("unpublished");
    for (n, m) in [(0, 1), (6, 1), (1, 6)] {
        assert!(matches!(
            store.missing([transact(n, m)]),
            Err(Error::Input(_))
        ));
        assert!(matches!(store.prover(transact(n, m)), Err(Error::Input(_))));
        assert!(matches!(
            store.verifier(transact(n, m)),
            Err(Error::Input(_))
        ));
    }
}

#[test]
fn missing_lists_only_what_is_not_embedded_or_installed() {
    let store = empty_store("missing");
    let bundled: Vec<v2::Circuit> = v2::Circuit::all().filter(|c| c.is_bundled()).collect();
    let missing = store.missing([transact(3, 3), transact(3, 3)]).unwrap();

    if cfg!(feature = "partial-bundled-v2") {
        // Graphs + vkeys of all 27 and the bundled zkeys are embedded.
        assert!(store.missing(bundled.iter().copied()).unwrap().is_empty());
        assert_eq!(missing, vec![zkey_source(transact(3, 3))]);
        let all = store.missing(v2::Circuit::all()).unwrap();
        assert_eq!(all.len(), 24);
        assert!(all.iter().all(|s| s.kind == ArtifactKind::Zkey));
        assert_eq!(all.iter().map(|s| s.bytes).sum::<u64>(), 1_031_235_590);
        assert!(store.verifier(transact(5, 5)).is_ok(), "vkeys are embedded");
    } else {
        assert_eq!(
            missing,
            ArtifactSource::all_for(transact(3, 3)).unwrap().to_vec()
        );
        assert_eq!(store.missing(bundled).unwrap().len(), 9);
    }
    assert!(!store.is_available(transact(3, 3)).unwrap());
    assert!(matches!(
        store.prover(transact(3, 3)),
        Err(Error::CircuitNotDownloaded(name)) if name == "transact_3x3"
    ));
}

#[test]
fn install_verifies_size_and_sha256() {
    let store = empty_store("install");
    let source = zkey_source(v2::Circuit::Deposit);
    let bytes = fs::read(artifacts().join(&source.file)).unwrap();

    let mut tampered = bytes.clone();
    tampered[1000] ^= 1;
    assert!(matches!(
        store.install(&source, &tampered),
        Err(Error::Artifact(_))
    ));
    assert!(matches!(
        store.install(&source, &bytes[..bytes.len() - 1]),
        Err(Error::Artifact(_))
    ));
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(matches!(
        store.install(&source, &longer),
        Err(Error::Artifact(_))
    ));
    assert!(
        dir_entries(&store).is_empty(),
        "failed installs leave nothing"
    );

    store.install(&source, &bytes).unwrap();
    assert_eq!(dir_entries(&store), ["deposit.zkey"]);
    assert_eq!(fs::read(store.dir().join("deposit.zkey")).unwrap(), bytes);
}

#[test]
fn install_reports_progress_and_can_be_cancelled() {
    let store = empty_store("cancel");
    let source = zkey_source(v2::Circuit::Deposit);
    let bytes = fs::read(artifacts().join(&source.file)).unwrap();

    let mut seen = Vec::new();
    store
        .install_from_reader(&source, bytes.as_slice(), |n| {
            seen.push(n);
            ControlFlow::Continue(())
        })
        .unwrap();
    assert!(seen.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(seen.last(), Some(&source.bytes));

    let store = empty_store("cancel-2");
    let result = store.install_from_reader(&source, bytes.as_slice(), |n| {
        if n > 100_000 {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    });
    assert!(matches!(result, Err(Error::Cancelled)));
    assert!(dir_entries(&store).is_empty());
}

/// A same-size corrupt file passes the cheap `missing` check, but `prover`
/// rejects it, deletes it, and it is reported missing again.
#[test]
fn corrupt_installed_file_is_rejected_and_removed() {
    let store = empty_store("corrupt");
    let first = store.missing([transact(3, 3)]).unwrap().remove(0);
    fs::create_dir_all(store.dir()).unwrap();
    fs::write(
        store.dir().join(&first.file),
        vec![0xAB; first.bytes as usize],
    )
    .unwrap();
    assert!(!store.missing([transact(3, 3)]).unwrap().contains(&first));

    assert!(matches!(
        store.prover(transact(3, 3)),
        Err(Error::Artifact(_))
    ));
    assert!(!store.dir().join(&first.file).exists());
    assert!(store.missing([transact(3, 3)]).unwrap().contains(&first));
}

// --- download (local HTTP server) -----------------------------------------------

/// Serve `body` with `status` for every request, until the test exits.
#[cfg(feature = "download")]
fn serve(status: u16, body: Vec<u8>) -> String {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut request = Vec::new();
            let mut buf = [0u8; 1024];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => request.extend_from_slice(&buf[..n]),
                }
            }
            let head = format!(
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&body);
        }
    });
    format!("http://{addr}/groth16_pkey.zkey")
}

#[cfg(feature = "download")]
fn with_url(mut source: ArtifactSource, url: String) -> ArtifactSource {
    source.url = Some(url);
    source
}

#[cfg(feature = "download")]
#[test]
fn download_streams_verifies_and_reports_progress() {
    let store = empty_store("download");
    let source = zkey_source(v2::Circuit::Deposit);
    let bytes = fs::read(artifacts().join(&source.file)).unwrap();
    let local = with_url(source.clone(), serve(200, bytes.clone()));
    let agent = privacy_pools::ureq::Agent::new_with_defaults();

    let mut progress = Vec::new();
    store
        .download_with(&agent, std::slice::from_ref(&local), |p| {
            progress.push((p.file_done, p.done, p.total));
            ControlFlow::Continue(())
        })
        .unwrap();
    assert_eq!(fs::read(store.dir().join(&source.file)).unwrap(), bytes);
    assert!(progress.windows(2).all(|w| w[0].1 < w[1].1));
    assert_eq!(
        progress.last(),
        Some(&(source.bytes, source.bytes, source.bytes))
    );
}

#[cfg(feature = "download")]
#[test]
fn download_rejects_tampered_bytes_bad_status_and_cancel() {
    let store = empty_store("download-bad");
    let source = zkey_source(v2::Circuit::Deposit);
    let bytes = fs::read(artifacts().join(&source.file)).unwrap();
    let agent = privacy_pools::ureq::Agent::new_with_defaults();
    let go = |_: &v2::DownloadProgress| ControlFlow::Continue(());

    let mut tampered = bytes.clone();
    tampered[4242] ^= 0xff;
    let bad = with_url(source.clone(), serve(200, tampered));
    assert!(matches!(
        store.download_with(&agent, &[bad], go),
        Err(Error::Artifact(_))
    ));

    let not_found = with_url(source.clone(), serve(404, Vec::new()));
    assert!(matches!(
        store.download_with(&agent, &[not_found], go),
        Err(Error::Download(_))
    ));

    let ok = with_url(source.clone(), serve(200, bytes));
    assert!(matches!(
        store.download_with(&agent, &[ok], |_| ControlFlow::Break(())),
        Err(Error::Cancelled)
    ));

    let mut graph = ArtifactSource::all_for(transact(3, 3)).unwrap()[0].clone();
    graph.url = None;
    assert!(matches!(
        store.download_with(&agent, &[graph], go),
        Err(Error::Download(_))
    ));
    assert!(dir_entries(&store).is_empty());
}

/// A reader that hands out `data` in `chunk`-sized reads and, before read
/// number `pause_at`, signals `reached` and waits for `resume`.
struct Gated {
    data: Vec<u8>,
    pos: usize,
    chunk: usize,
    reads: usize,
    pause_at: usize,
    reached: std::sync::mpsc::Sender<()>,
    resume: std::sync::mpsc::Receiver<()>,
}

impl std::io::Read for Gated {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.reads == self.pause_at {
            let _ = self.reached.send(());
            let _ = self.resume.recv();
        }
        self.reads += 1;
        let n = self.chunk.min(self.data.len() - self.pos).min(buf.len());
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Audit finding: two installs of one artifact shared `<file>.part`; the
/// second truncated the first's file, the first's stream hash still passed,
/// and it renamed a mix of both streams into place while returning `Ok`.
/// Each install now writes its own temporary file.
#[test]
fn concurrent_installs_of_one_artifact_do_not_mix() {
    use std::sync::mpsc;
    use std::thread;

    let store = empty_store("concurrent");
    let source = zkey_source(v2::Circuit::Deposit);
    let good = fs::read(artifacts().join(&source.file)).unwrap();
    let half = good.len() / 2;

    // A: the correct bytes, paused after the first half.
    let (a_reached_tx, a_reached) = mpsc::channel();
    let (a_resume, a_resume_rx) = mpsc::channel();
    let a = {
        let (store, source, data) = (store.clone(), source.clone(), good.clone());
        thread::spawn(move || {
            let reader = Gated {
                data,
                pos: 0,
                chunk: half,
                reads: 0,
                pause_at: 1,
                reached: a_reached_tx,
                resume: a_resume_rx,
            };
            store.install_from_reader(&source, reader, |_| ControlFlow::Continue(()))
        })
    };
    a_reached.recv().unwrap();

    // B: a second install of the same artifact with other bytes (a second
    // window, a retry, a stream someone tampered with), paused after writing.
    let (b_reached_tx, b_reached) = mpsc::channel();
    let (b_resume, b_resume_rx) = mpsc::channel();
    let b = {
        let (store, source, len) = (store.clone(), source.clone(), good.len());
        thread::spawn(move || {
            let reader = Gated {
                data: vec![0xEE; len],
                pos: 0,
                chunk: 4096,
                reads: 0,
                pause_at: 1,
                reached: b_reached_tx,
                resume: b_resume_rx,
            };
            store.install_from_reader(&source, reader, |_| ControlFlow::Continue(()))
        })
    };
    b_reached.recv().unwrap();

    // Both are mid-install, each in its own temporary file.
    let parts: Vec<String> = dir_entries(&store)
        .into_iter()
        .filter(|n| n.ends_with(".part"))
        .collect();
    assert_eq!(parts.len(), 2, "{parts:?}");
    assert!(
        parts.iter().all(|n| n.starts_with(&source.file)),
        "{parts:?}"
    );

    // A finishes: what it reports installed is exactly what it verified.
    a_resume.send(()).unwrap();
    a.join().unwrap().unwrap();
    assert_eq!(fs::read(store.dir().join(&source.file)).unwrap(), good);

    // B fails its own check and takes nothing with it.
    b_resume.send(()).unwrap();
    assert!(matches!(b.join().unwrap(), Err(Error::Artifact(_))));
    assert_eq!(fs::read(store.dir().join(&source.file)).unwrap(), good);
    assert_eq!(dir_entries(&store), vec![source.file.clone()]);
}

/// A temporary file is created exclusively: a link planted at a guessable
/// name is neither followed nor overwritten, and a leftover from the old
/// fixed name is left alone until it is stale.
#[cfg(unix)]
#[test]
fn install_never_writes_through_a_planted_link() {
    let store = empty_store("planted-link");
    let source = zkey_source(v2::Circuit::Deposit);
    let good = fs::read(artifacts().join(&source.file)).unwrap();
    fs::create_dir_all(store.dir()).unwrap();
    let victim = store.dir().join("victim.db");
    fs::write(&victim, b"wallet data").unwrap();
    std::os::unix::fs::symlink(&victim, store.dir().join(format!("{}.part", source.file))).unwrap();

    store.install(&source, &good).unwrap();
    assert_eq!(fs::read(&victim).unwrap(), b"wallet data");
    assert_eq!(fs::read(store.dir().join(&source.file)).unwrap(), good);
}

/// A server that sends the headers and `sent` of `declared` body bytes, then
/// goes silent with the connection open.
#[cfg(feature = "download")]
fn serve_stalling(declared: u64, sent: Vec<u8>) -> String {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        let mut open = Vec::new();
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {declared}\r\n\r\n");
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&sent);
            let _ = stream.flush();
            open.push(stream); // never closed
        }
    });
    format!("http://{addr}/groth16_pkey.zkey")
}

/// Audit finding: a body that stopped arriving blocked `download_with`
/// forever (no body timeout), and the cancel callback, only called after a
/// read, was never reached.
#[cfg(feature = "download")]
#[test]
fn a_stalled_download_times_out_and_can_be_cancelled() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc};
    use std::thread;
    use std::time::{Duration, Instant};

    let source = zkey_source(v2::Circuit::Deposit);
    let bytes = fs::read(artifacts().join(&source.file)).unwrap();
    let prefix = bytes[..1000].to_vec();
    // Only connect and header timeouts, as `download` set before the fix.
    let agent = || {
        privacy_pools::ureq::Agent::new_with_config(
            privacy_pools::ureq::Agent::config_builder()
                .timeout_connect(Some(Duration::from_secs(5)))
                .timeout_recv_response(Some(Duration::from_secs(5)))
                .build(),
        )
    };

    // No data for the stall timeout: an error, nothing installed.
    let store = empty_store("download-stall");
    let local = with_url(source.clone(), serve_stalling(source.bytes, prefix.clone()));
    let started = Instant::now();
    let mut seen = Vec::new();
    let e = store
        .download_with_stall_timeout(
            &agent(),
            std::slice::from_ref(&local),
            Duration::from_secs(1),
            |p| {
                seen.push(p.file_done);
                ControlFlow::Continue(())
            },
        )
        .unwrap_err();
    assert!(
        matches!(&e, Error::Download(m) if m.contains("no data for 1 s after 1000 of")),
        "{e}"
    );
    assert!(started.elapsed() < Duration::from_secs(10));
    // Progress kept being reported while nothing arrived.
    assert!(seen.iter().filter(|&&d| d == 1000).count() >= 2, "{seen:?}");
    assert!(dir_entries(&store).is_empty());

    // A cancel during the stall is seen within a tick, long before the
    // (default, 60 s) stall timeout.
    assert_eq!(v2::STALL_TIMEOUT, Duration::from_secs(60));
    let store = empty_store("download-stall-cancel");
    let local = with_url(source.clone(), serve_stalling(source.bytes, prefix));
    let cancel = Arc::new(AtomicBool::new(false));
    let (done_tx, done) = mpsc::channel();
    {
        let (store, cancel, agent) = (store.clone(), cancel.clone(), agent());
        thread::spawn(move || {
            let r = store.download_with(&agent, std::slice::from_ref(&local), |_| {
                if cancel.load(Ordering::SeqCst) {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            });
            let _ = done_tx.send(r);
        });
    }
    thread::sleep(Duration::from_secs(1));
    cancel.store(true, Ordering::SeqCst);
    let r = done
        .recv_timeout(Duration::from_secs(5))
        .expect("download_with returns soon after a cancel during a stall");
    assert!(matches!(r, Err(Error::Cancelled)), "{r:?}");
    assert!(dir_entries(&store).is_empty());
}
