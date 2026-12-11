# OwnRelay

OwnRelay answers a small, practical question: **can my other device still
answer me?** It is a foreground Rust command for devices you own. Set it up
before you lose the device. It gives an authenticated reply or shows the last
reply your controller actually received, clearly marked stale. You can
optionally attach a short owner-authored note.

Two devices connect directly using mutually authenticated TLS 1.3. There is no
OwnRelay account, hosted server, public discovery, relay, or telemetry.
An existing owner-operated WireGuard mesh can carry the connection, but
OwnRelay is **not a VPN** and does not create one.

## What the preview does

| Works when configured | Not promised |
|---|---|
| Authenticated live reply from the explicitly paired device | Finding an address you do not already know |
| Last authenticated reply cached on the controller | Background checks, notifications, GPS, or location tracking |
| Optional note shown only to the paired controller | A lock-screen message or a way to contact a finder |
| Unpairing stops new authorized checks | Persistence after uninstall, shutdown, loss of network or factory reset |

Keep Apple Find My, Google Find Hub or your platform's built-in recovery
enabled. OwnRelay complements these tools; it cannot replace their privileged
access or crowdsourced offline networks. A failed check does **not** mean
the device was stolen, powered down, or changed address.

## Try on one computer first

Build with Rust 1.93 or later and the usual platform linker:

```sh
cargo build --locked --release
./target/release/ownrelay --help
```

On Windows use `target\release\ownrelay.exe`. The examples below use
`ownrelay` for the built executable; add it to your PATH or replace the
command with its full path.

1. Create two separate private state folders. They must not already exist:

   ```sh
   ownrelay init device-state
   ownrelay init controller-state
   ```

2. Read each SHA-256 line at initialization, or use
   `ownrelay fingerprint device-state/identity.cert.der`. Pair in both
   directions using those exact 64-character fingerprints:

   ```text
   ownrelay pair device-state controller-state/identity.cert.der CONTROLLER_FINGERPRINT
   ownrelay pair controller-state device-state/identity.cert.der DEVICE_FINGERPRINT
   ```

   Replace both placeholders. On two computers, transfer **only**
   `identity.cert.der`, then compare its entire fingerprint via an
   independently trusted channel (for example, read the fingerprint from
   the other device in person). Do not trust a fingerprint supplied with a
   certificate over the same untrusted channel. **Never share
   `identity.key.der` or the whole state directory.**

3. Start the device in one terminal and check it in another:

   ```sh
   ownrelay serve device-state
   ownrelay check controller-state
   ```

   Stop the first command with Ctrl+C, then check again. The second result will
   say **NO VERIFIED REPLY** and label stored history **STALE**. Exit codes:
   0 for a verified reply, 2 for an attempted check without a verified reply,
   and 1 for command or setup errors. Last-seen is the controller's clock at
   receipt, not a device time or verified position.

4. Run `ownrelay unpair device-state` to revoke new requests on the device;
   run `ownrelay unpair controller-state` to clear that side and its saved
   last-seen time. Re-pair both directions if either identity changes. A new
   identity requires a new directory. Do not copy a private key to other
   devices.

## Try across two devices

Use the same trusted LAN or an existing owner-operated mesh with known
addresses and reachability. Run the listener on the protected device's
**specific** interface address and point the controller there:

```text
ownrelay serve device-state --bind DEVICE_VPN_IP:48726
ownrelay check controller-state --address DEVICE_VPN_IP:48726
```

Substitute the actual IPv4 address (use `[address]:port` for IPv6). Do not
open the service to the public internet or enable router port forwarding for
this preview. Restrict the firewall rule to the paired controller's trusted
network/interface and remove it when finished. If your mesh is down, both
peers are unreachable behind restrictive NAT, or the app is stopped,
OwnRelay cannot route around that by itself. Test reachability before you
need it. The default bind is loopback; wildcard binds are refused.

Optionally add `--note-file PATH` to `serve` for UTF-8 text up to 512 bytes
read when starting the process. It is only returned to the paired controller,
not displayed on the lost device's lock screen. Do not put passwords, location
data or sensitive details in a note. Notes do not enter the last-seen cache.

## Privacy and security boundaries

- One peer per state directory. The paired certificate is the only trust
  anchor, and the exact peer certificate is checked after each full TLS
  handshake. TLS 1.3 resumption and early data are disabled. There is no
  incoming command execution and no remote state change.
- Eight simultaneous requests maximum, bounded frames and per-connection I/O
  deadlines. These limit resource use but do not guarantee availability under
  network abuse.
- The listener reads local pairing on every new connection and rechecks it
  before sending a response. Unpairing blocks future authorization, not replies
  that have already been sent. A peer with a copied private key can imitate
  that identity until you unpair it.
- Unix state folders/keys must be private. Use a directory protected by your
  OS login on Windows. Keys are local, not hardware-backed. An attacker with
  access to your account, device administrator privileges, or the ability to
  tamper with your clock can undermine the result. Keep disk encryption and
  screen lock enabled.
- No access to location, camera, microphone, files other than local configured
  state and the optional note, or device administration. No wake, tracking,
  auto-start, remote lock or wipe. No Android/iOS app in this preview.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo build --locked --release
```

The integration tests start separate real loopback listener and controller
processes, and check positive pairing, wrong fingerprints, untrusted peers,
wrong servers, live revocation, stale history and unsupported binds. This
does not prove reachability across real-world NATs, mobile behavior, or
resistance to a device owner or administrator. The release profile opts for
small binaries with LTO and symbol stripping. MIT licensed.

## Further reading

- [What existing anti-theft tools do and where OwnRelay fits](docs/research.md)
- [Verified platforms and limits](VERIFIED.md)
