use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const BIN: &str = env!("CARGO_BIN_EXE_ownrelay");

struct Lab(PathBuf);
impl Lab {
    fn new() -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("ownrelay-test-{}-{now}", std::process::id()));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Daemon(Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).to_string()
}

fn success(out: Output) -> String {
    assert!(
        out.status.success(),
        "{}; {}",
        text(&out.stdout),
        text(&out.stderr)
    );
    text(&out.stdout)
}

fn cli(command: &str, p: &Path) -> Command {
    let mut c = Command::new(BIN);
    c.arg(command).arg(p);
    c
}
fn run(command: &str, p: &Path) -> Output {
    cli(command, p).output().unwrap()
}
fn cert(p: &Path) -> PathBuf {
    p.join("identity.cert.der")
}
fn pair_with(a: &Path, b: &Path) -> Output {
    let public = cert(b);
    let fingerprint = success(run("fingerprint", &public));
    cli("pair", a)
        .arg(public)
        .arg(fingerprint.trim())
        .output()
        .unwrap()
}
fn serve(path: &Path, note: Option<&Path>) -> (Daemon, String) {
    let mut cmd = cli("serve", path);
    cmd.args(["--bind", "127.0.0.1:0"]).stdout(Stdio::piped());
    if let Some(note) = note {
        cmd.arg("--note-file").arg(note);
    }
    let mut child = Daemon(cmd.spawn().unwrap());
    let stdout = child.0.stdout.take().unwrap();
    let mut line = String::new();
    BufReader::new(stdout).read_line(&mut line).unwrap();
    let address = line
        .strip_prefix("OwnRelay listening on ")
        .unwrap_or_else(|| panic!("{line}"))
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned();
    (child, address)
}
fn check(a: &Path, addr: &str) -> Output {
    cli("check", a).args(["--address", addr]).output().unwrap()
}

#[test]
fn authenticated_reachability_revocation_and_stale_state() {
    let lab = Lab::new();
    let device = lab.0.join("device");
    let owner = lab.0.join("owner");
    let stranger = lab.0.join("stranger");
    for s in [&device, &owner, &stranger] {
        success(run("init", s));
    }
    // Initializing an existing state never clobbers its identity.
    let before = fs::read(cert(&device)).unwrap();
    assert!(!run("init", &device).status.success());
    assert_eq!(fs::read(cert(&device)).unwrap(), before);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&device).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(device.join("identity.key.der"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    assert!(
        !cli("pair", &owner)
            .arg(cert(&device))
            .arg("0".repeat(64))
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(!owner.join("peer.cert.der").exists());
    assert!(!pair_with(&owner, &owner).status.success());
    success(pair_with(&owner, &device));
    success(pair_with(&device, &owner));
    success(pair_with(&stranger, &device));
    assert!(!pair_with(&owner, &stranger).status.success());
    let note = lab.0.join("note.txt");
    fs::write(&note, "الجهاز لصاحبه\nOwNeR-test-note").unwrap();
    let (listener, addr) = serve(&device, Some(&note));

    // A TCP client without mutual TLS cannot read the note; an idle connection
    // does not block the other permitted owner check.
    let _idle = TcpStream::connect(&addr).unwrap();
    let mut plain = TcpStream::connect(&addr).unwrap();
    plain
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    let _ = plain.write_all(b"GET / HTTP/1.1\r\n\r\n");
    let mut response = [0_u8; 32];
    let out = std::io::Read::read(&mut plain, &mut response);
    if let Ok(n) = out {
        assert!(!text(&response[..n]).contains("OwNeR"));
    }
    let unknown = check(&stranger, &addr);
    assert_eq!(unknown.status.code(), Some(2), "{}", text(&unknown.stderr));
    assert!(!text(&unknown.stdout).contains("OwNeR"));
    assert!(!stranger.join("last-seen").exists());

    let fresh = success(check(&owner, &addr));
    assert!(fresh.contains("REACHABLE"));
    assert!(fresh.contains("الجهاز لصاحبه"));
    assert!(fresh.contains("OwNeR-test-note"));
    let cached = fs::read(owner.join("last-seen")).unwrap();

    // A server with the same protocol/name, but a different certificate, is not
    // accepted (even though it has been configured to trust the controller).
    success(run("unpair", &stranger));
    success(pair_with(&stranger, &owner));
    let (_fake, fake_addr) = serve(&stranger, None);
    let fake = check(&owner, &fake_addr);
    assert_eq!(fake.status.code(), Some(2));
    assert!(text(&fake.stdout).contains("STALE"));
    assert_eq!(fs::read(owner.join("last-seen")).unwrap(), cached);

    // Revocation takes effect for new requests without restarting the listener.
    success(run("unpair", &device));
    let denied = check(&owner, &addr);
    assert_eq!(denied.status.code(), Some(2));
    assert!(text(&denied.stdout).contains("STALE"));
    assert!(!text(&denied.stdout).contains("OwNeR"));
    assert_eq!(fs::read(owner.join("last-seen")).unwrap(), cached);
    drop(listener);

    // Re-pairing can restore service; omitted note remains omitted.
    success(pair_with(&device, &owner));
    let (listener, addr) = serve(&device, None);
    let fresh = success(check(&owner, &addr));
    assert!(!fresh.contains("Owner note"));
    // Moving from a healthy active listener to offline returns stale, not fresh.
    drop(listener);
    let offline = check(&owner, &addr);
    assert_eq!(offline.status.code(), Some(2));
    assert!(text(&offline.stdout).contains("STALE"));
    success(run("unpair", &owner));
    assert!(!owner.join("last-seen").exists());
    assert!(!owner.join("peer.cert.der").exists());
}

#[test]
fn unsafe_bind_and_oversized_note_fail_before_serving() {
    let lab = Lab::new();
    let device = lab.0.join("device");
    let owner = lab.0.join("owner");
    success(run("init", &device));
    success(run("init", &owner));
    success(pair_with(&device, &owner));
    let note = lab.0.join("long.txt");
    fs::write(&note, "x".repeat(513)).unwrap();
    let refused = cli("serve", &device)
        .arg("--note-file")
        .arg(&note)
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(!text(&refused.stdout).contains("listening"));
    for addr in ["0.0.0.0:0", "[::]:0", "224.0.0.1:0"] {
        let refused = cli("serve", &device)
            .args(["--bind", addr])
            .output()
            .unwrap();
        assert!(!refused.status.success());
        assert!(!text(&refused.stdout).contains("listening"));
    }
}
