# OwnRelay 0.1.0 preview: verification

- Linux x86-64: Rust 1.93, locked dependencies, formatting and Clippy with warnings denied. Real loopback process tests exercised pairing, wrong fingerprints and peers, optional Arabic notes, revocation, and stale history. A separate smoke test against the optimized binary also obtained an authenticated response, revoked pairing while the listener was running, and confirmed the stale result after the next check.
- Optimized Linux binary: 1,505,680 bytes before compression, dynamically linked (highest observed glibc symbol version: 2.34). SHA-256: `8df9dcdc000705cd2a0a10fdcd120cf58fc8f48817c2d193ab77191082e311c5`.
- Windows x64 and macOS arm64: CI defined, not yet verified. No Android or iOS build.
- LAN or a user-operated WireGuard network is a supported configuration concept, not a tested physical two-device or carrier-network deployment. No offline finding, actual theft exercise, formal security audit, or privileged OS controls.
- Project Pages layout was checked in desktop (1440px) and mobile-width (390px) Chromium. Local rendered markup does not prove a live Pages deployment or published downloads.

## December 11, 2026: desktop CI on main

[Run 48781296384](https://github.com/husseinahmad7/ownrelay/actions/runs/48781296384)
passed Linux x64, Windows x64 and Apple Silicon jobs at
`500471b0163933698289886b3aafd144c522ee92`. The native paired-peer tests
run on loopback; the optimized builds are separate CI artifacts. No physical
cross-network test, signed installer, or Windows/macOS package is implied.
The downloadable v0.1.0 Linux archive above is a distinct, unchanged release.
