#![forbid(unsafe_code)]

use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use serde::{Deserialize, Serialize};
use std::env;
use std::error::Error;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;
const CERT: &str = "identity.cert.der";
const KEY: &str = "identity.key.der";
const PEER: &str = "peer.cert.der";
const CACHE: &str = "last-seen";
const NAME: &str = "ownrelay.local";
const PROTO: &[u8] = b"ownrelay-status/1";
const CHECK: u8 = 1;
const DEADLINE: Duration = Duration::from_secs(5);
const CERT_BYTES: usize = 8192;
const NOTE_BYTES: usize = 512;
const FRAME_BYTES: usize = 4096;
const MAX_CLIENTS: usize = 8;
const DEFAULT_ADDR: &str = "127.0.0.1:48726";

const USAGE: &str = "OwnRelay: reachability checks for your own paired devices

  ownrelay init DIR
  ownrelay fingerprint PUBLIC_CERT.der
  ownrelay pair DIR PEER_PUBLIC_CERT.der VERIFIED_SHA256
  ownrelay serve DIR [--bind IP:PORT] [--note-file PATH]
  ownrelay check DIR [--address IP:PORT]
  ownrelay unpair DIR

Only exchange identity.cert.der. Verify all 64 fingerprint digits in person
or via an already trusted channel. Never share identity.key.der.";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    version: u8,
    note: Option<String>,
}

fn fail<T>(message: impl Into<String>) -> Result<T> {
    Err(message.into().into())
}

fn read_bounded(path: &Path, cap: usize) -> Result<Vec<u8>> {
    if !fs::metadata(path)?.is_file() {
        return fail("not a regular file");
    }
    let f = File::open(path)?;
    let m = f.metadata()?;
    if !m.is_file() || m.len() > cap as u64 {
        return fail("not a regular file within the size limit");
    }
    let mut buf = Vec::new();
    f.take((cap + 1) as u64).read_to_end(&mut buf)?;
    if buf.len() > cap {
        return fail("file exceeds size limit");
    }
    Ok(buf)
}

fn new_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    if let Err(e) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(path);
        return Err(e.into());
    }
    Ok(())
}

fn verify_dir(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() {
        return fail("state must be a real directory, not a symlink");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return fail("state directory is not private; set its permissions to 0700");
        }
    }
    Ok(())
}

fn identity(dir: &Path) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    let cert = CertificateDer::from(read_bounded(&dir.join(CERT), CERT_BYTES)?);
    let key_path = dir.join(KEY);
    let meta = fs::symlink_metadata(&key_path)?;
    if !meta.is_file() {
        return fail("private key is not a regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return fail("private key is not private; set its permissions to 0600");
        }
    }
    let key = read_bounded(&key_path, CERT_BYTES)?;
    Ok((cert, PrivatePkcs8KeyDer::from(key).into()))
}

fn fingerprint(cert: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, cert);
    digest
        .as_ref()
        .iter()
        .fold(String::with_capacity(64), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

fn init(dir: &Path) -> Result<()> {
    let params = CertificateParams::new(vec![NAME.to_string()])?;
    let key = KeyPair::generate_for(&PKCS_ED25519)?;
    let certificate = params.self_signed(&key)?;
    let builder = DirBuilder::new();
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = builder;
        builder.mode(0o700);
        builder
    };
    builder.create(dir)?;
    if let Err(e) = new_private_file(&dir.join(KEY), &key.serialize_der())
        .and_then(|_| new_private_file(&dir.join(CERT), certificate.der().as_ref()))
    {
        let _ = fs::remove_file(dir.join(KEY));
        let _ = fs::remove_file(dir.join(CERT));
        let _ = fs::remove_dir(dir);
        return Err(e);
    }
    println!("Public certificate: {}", dir.join(CERT).display());
    println!("SHA-256: {}", fingerprint(certificate.der().as_ref()));
    println!("Keep {} private.", dir.join(KEY).display());
    Ok(())
}

fn roots(cert: &[u8]) -> Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    store.add(CertificateDer::from(cert.to_vec()))?;
    Ok(store)
}

fn pair(dir: &Path, path: &Path, expected: &str) -> Result<()> {
    let cert = read_bounded(path, CERT_BYTES)?;
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return fail("expected fingerprint must contain all 64 hexadecimal digits");
    }
    if !fingerprint(&cert).eq_ignore_ascii_case(expected) {
        return fail("fingerprint mismatch: no trust was saved");
    }
    if cert == read_bounded(&dir.join(CERT), CERT_BYTES)? {
        return fail("cannot pair this identity with itself");
    }
    roots(&cert)?;
    new_private_file(&dir.join(PEER), &cert)
        .map_err(|e| format!("could not save peer; run unpair before replacing a pairing: {e}"))?;
    println!("Peer paired. Pair the other device with this device's public certificate too.");
    Ok(())
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

fn unpair(dir: &Path) -> Result<()> {
    remove_if_present(&dir.join(PEER))?;
    remove_if_present(&dir.join(CACHE))?;
    println!("Pairing and last-seen history removed.");
    Ok(())
}

struct TimedSocket {
    socket: TcpStream,
    until: Instant,
}
impl TimedSocket {
    fn new(socket: TcpStream) -> Self {
        Self {
            socket,
            until: Instant::now() + DEADLINE,
        }
    }
    fn remaining(&self) -> io::Result<Duration> {
        self.until
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}
impl Read for TimedSocket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(self.remaining()?))?;
        self.socket.read(buf)
    }
}
impl Write for TimedSocket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(Some(self.remaining()?))?;
        self.socket.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

fn validate_note(note: &str) -> Result<()> {
    // Keep arbitrary terminal escape/control sequences out of both terminals.
    if note.len() > NOTE_BYTES
        || note
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\r' && c != '\t')
    {
        return fail(
            "note exceeds 512 UTF-8 bytes or contains a forbidden terminal control character",
        );
    }
    Ok(())
}

fn exact_peer(certs: Option<&[CertificateDer<'_>]>, pin: &[u8], alpn: Option<&[u8]>) -> Result<()> {
    if alpn != Some(PROTO)
        || certs
            .and_then(|cs| cs.first())
            .is_none_or(|c| c.as_ref() != pin)
    {
        return fail("peer certificate or protocol does not match the saved pairing");
    }
    Ok(())
}

fn serve_client(dir: &Path, sock: TcpStream, note: Option<&str>) -> Result<()> {
    let pin = read_bounded(&dir.join(PEER), CERT_BYTES)?;
    let (cert, key) = identity(dir)?;
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots(&pin)?)).build()?;
    let mut cfg = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![cert], key)?;
    cfg.alpn_protocols = vec![PROTO.to_vec()];
    cfg.send_tls13_tickets = 0;
    cfg.max_early_data_size = 0;
    let mut tls = ServerConnection::new(Arc::new(cfg))?;
    let mut socket = TimedSocket::new(sock);
    while tls.is_handshaking() {
        tls.complete_io(&mut socket)?;
    }
    exact_peer(tls.peer_certificates(), &pin, tls.alpn_protocol())?;
    let mut stream = StreamOwned::new(tls, socket);
    let mut request = [0; 1];
    stream.read_exact(&mut request)?;
    if request != [CHECK] {
        return fail("unknown status request");
    }
    if read_bounded(&dir.join(PEER), CERT_BYTES)? != pin {
        return fail("pairing changed before the response");
    }
    let bytes = serde_json::to_vec(&Reply {
        version: 1,
        note: note.map(str::to_owned),
    })?;
    if bytes.len() > FRAME_BYTES {
        return fail("response exceeds limit");
    }
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(&bytes)?;
    stream.flush()?;
    Ok(())
}

struct Slot(Arc<AtomicUsize>);
impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn serve(dir: &Path, address: SocketAddr, note: Option<PathBuf>) -> Result<()> {
    if address.ip().is_unspecified() || address.ip().is_multicast() {
        return fail("choose one exact local interface, not a wildcard or multicast address");
    }
    identity(dir)?;
    roots(&read_bounded(&dir.join(PEER), CERT_BYTES)?)
        .map_err(|_| "pair this device before serving")?;
    let note = note
        .map(|path| -> Result<String> {
            let value = String::from_utf8(read_bounded(&path, NOTE_BYTES)?)?;
            validate_note(&value)?;
            Ok(value)
        })
        .transpose()?
        .map(Arc::new);
    let listener = TcpListener::bind(address)?;
    println!(
        "OwnRelay listening on {} (foreground; Ctrl+C stops it).",
        listener.local_addr()?
    );
    io::stdout().flush()?;
    let workers = Arc::new(AtomicUsize::new(0));
    for accepted in listener.incoming() {
        let socket = accepted?;
        if workers
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < MAX_CLIENTS).then_some(count + 1)
            })
            .is_err()
        {
            continue;
        }
        let dir = dir.to_owned();
        let note = note.clone();
        let slot = Slot(workers.clone());
        let _ = thread::Builder::new().spawn(move || {
            let _slot = slot;
            // Do not collect IP addresses, note contents, or failed-handshake telemetry.
            let _ = serve_client(&dir, socket, note.as_deref().map(String::as_str));
        });
    }
    Ok(())
}

fn remote_check(dir: &Path, address: SocketAddr, pin: &[u8]) -> Result<Reply> {
    let (cert, key) = identity(dir)?;
    let mut cfg = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots(pin)?)
        .with_client_auth_cert(vec![cert], key)?;
    cfg.alpn_protocols = vec![PROTO.to_vec()];
    cfg.resumption = rustls::client::Resumption::disabled();
    cfg.enable_early_data = false;
    let mut tls = ClientConnection::new(Arc::new(cfg), ServerName::try_from(NAME)?)?;
    let mut socket = TimedSocket::new(TcpStream::connect_timeout(&address, DEADLINE)?);
    while tls.is_handshaking() {
        tls.complete_io(&mut socket)?;
    }
    exact_peer(tls.peer_certificates(), pin, tls.alpn_protocol())?;
    let mut stream = StreamOwned::new(tls, socket);
    stream.write_all(&[CHECK])?;
    stream.flush()?;
    let mut len = [0; 4];
    stream.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if !(1..=FRAME_BYTES).contains(&len) {
        return fail("invalid response length");
    }
    let mut buf = vec![0; len];
    stream.read_exact(&mut buf)?;
    let reply: Reply = serde_json::from_slice(&buf)?;
    if reply.version != 1 {
        return fail("unsupported response version");
    }
    if let Some(note) = &reply.note {
        validate_note(note)?;
    }
    Ok(reply)
}

fn remember(dir: &Path, pin: &[u8], now: u64) -> Result<()> {
    let tmp = dir.join(format!("last-seen.{}.tmp", std::process::id()));
    new_private_file(&tmp, format!("{} {now}\n", fingerprint(pin)).as_bytes())?;
    if let Err(e) = fs::rename(&tmp, dir.join(CACHE)) {
        let _ = fs::remove_file(tmp);
        return Err(e.into());
    }
    Ok(())
}

fn last_seen(dir: &Path, pin: &[u8]) -> Option<u64> {
    let bytes = read_bounded(&dir.join(CACHE), 100).ok()?;
    let (saved, timestamp) = std::str::from_utf8(&bytes)
        .ok()?
        .trim_end()
        .split_once(' ')?;
    (saved == fingerprint(pin))
        .then(|| timestamp.parse().ok())
        .flatten()
}

fn check(dir: &Path, address: SocketAddr) -> Result<bool> {
    let pin = read_bounded(&dir.join(PEER), CERT_BYTES)
        .map_err(|_| "no readable paired peer; pair first")?;
    match remote_check(dir, address, &pin) {
        Ok(reply) => {
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            println!("REACHABLE: received an authenticated reply now. Unix time: {now}");
            if let Some(note) = reply.note {
                println!("Owner note: {note:?}");
            }
            if read_bounded(&dir.join(PEER), CERT_BYTES).is_ok_and(|cert| cert == pin)
                && let Err(e) = remember(dir, &pin, now)
            {
                eprintln!("Last-seen history was not saved: {e}");
            }
            Ok(true)
        }
        Err(e) => {
            println!("NO VERIFIED REPLY: device status is unknown. ({e})");
            match last_seen(dir, &pin) {
                Some(ts) => {
                    let age = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .ok()
                        .and_then(|now| now.as_secs().checked_sub(ts));
                    let detail = match age {
                        Some(seconds) if seconds < 60 => format!("{seconds} seconds ago"),
                        Some(seconds) if seconds < 3600 => format!("{} minutes ago", seconds / 60),
                        Some(seconds) if seconds < 86400 => format!("{} hours ago", seconds / 3600),
                        Some(seconds) => format!("{} days ago", seconds / 86400),
                        None => "controller clock does not match the saved time".to_string(),
                    };
                    println!(
                        "STALE: last authenticated reply {detail} (controller Unix time: {ts})."
                    );
                }
                None => println!("No previous authenticated reply stored on this computer."),
            }
            Ok(false)
        }
    }
}

fn is(arg: &OsString, value: &str) -> bool {
    arg == value
}
fn argument(arg: &OsString) -> Result<&str> {
    arg.to_str()
        .ok_or_else(|| "expected a UTF-8 command value".into())
}
fn command() -> Result<u8> {
    let a: Vec<_> = env::args_os().skip(1).collect();
    if a.is_empty() || (a.len() == 1 && (is(&a[0], "--help") || is(&a[0], "-h"))) {
        println!("{USAGE}");
        return Ok(0);
    }
    if a.len() == 1 && is(&a[0], "--version") {
        println!("OwnRelay {}", env!("CARGO_PKG_VERSION"));
        return Ok(0);
    }
    let [verb, path, rest @ ..] = a.as_slice() else {
        return fail("missing command or path; see --help");
    };
    let path = Path::new(path);
    match argument(verb)? {
        "init" if rest.is_empty() => init(path)?,
        "fingerprint" if rest.is_empty() => {
            let bytes = read_bounded(path, CERT_BYTES)?;
            roots(&bytes)?;
            println!("{}", fingerprint(&bytes));
        }
        v @ ("pair" | "unpair" | "serve" | "check") => {
            verify_dir(path)?;
            match (v, rest) {
                ("pair", [cert, expected]) => pair(path, Path::new(cert), argument(expected)?)?,
                ("unpair", []) => unpair(path)?,
                ("check", []) => {
                    return Ok(if check(path, DEFAULT_ADDR.parse()?)? {
                        0
                    } else {
                        2
                    });
                }
                ("check", [flag, value]) if is(flag, "--address") => {
                    return Ok(if check(path, argument(value)?.parse()?)? {
                        0
                    } else {
                        2
                    });
                }
                ("serve", args) => {
                    let mut address = None;
                    let mut note = None;
                    for pair in args.chunks(2) {
                        match pair {
                            [flag, value] if is(flag, "--bind") && address.is_none() => {
                                address = Some(argument(value)?.parse()?);
                            }
                            [flag, value] if is(flag, "--note-file") && note.is_none() => {
                                note = Some(PathBuf::from(value));
                            }
                            _ => return fail("invalid serve option; see --help"),
                        }
                    }
                    serve(path, address.unwrap_or(DEFAULT_ADDR.parse()?), note)?;
                }
                _ => return fail("invalid arguments; see --help"),
            }
        }
        _ => return fail("unknown command or invalid arguments; see --help"),
    }
    Ok(0)
}

fn main() -> ExitCode {
    match command() {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("OwnRelay: {e}");
            ExitCode::FAILURE
        }
    }
}
