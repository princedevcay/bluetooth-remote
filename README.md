# Bluetooth Remote

Status: DEVELOPMENT (project gate approved 2026-11-29; security baseline 0.1.0 APPROVED for development on owner devices only)  
Owner: Caleb (princecaleb.dev)  
Last reviewed: 2026-11-29

## Overview

A native phone app (Android and iPhone) that controls Caleb's Mac and Windows laptops: media, volume, slides, lock, battery status, touchpad, typing, brightness, sleep, shut down, opening apps and sending files. A small companion program in the laptop's menu bar (Mac) or tray (Windows) receives the commands. It talks over Bluetooth Low Energy and falls back to the same Wi-Fi network.

Problem it solves: simple things on the laptop (pause, volume, slides, lock) currently need a walk back to it.

Non-goals: no cloud server, accounts, store listing, analytics, or use by anyone other than the owner. No shell commands or scripts from the phone, ever.

## Project records

- [Client brief and checklist](client/README.md)
- [Design (project gate)](.opskeep/project-gate/DESIGN.md)
- [Architecture](ARCHITECTURE.md)
- [Interface handoff](GUI.md)
- [Security](SECURITY.md)
- [Canonical security baseline](security-baseline.yaml)

## Setup and operation

Built so far: the shared Rust core (protocol, encryption, typed-code pairing), and the Mac companion, tested with a stand-in client. The phone app, Bluetooth, the menu bar and Windows are NOT BUILT yet. Releases and daily use are locked until a later approval.

Prerequisites: Rust (pinned in `rust-toolchain.toml`), macOS for the companion.

Run the tests (includes the GATE-003 protocol security suite):

```bash
cargo test --workspace --release --features btremote-companion-mac/dev
```

Try it locally with the dev build (loopback only). Open a pairing window, type the code shown into the stand-in client from a second terminal, then start the companion and send commands:

```bash
cargo build --workspace --features btremote-companion-mac/dev
```

```bash
target/debug/btremote-companion pair
```

```bash
target/debug/btremote-devclient pair 123456
```

(Use the code the companion shows. One attempt per window; a wrong code closes it.)

```bash
target/debug/btremote-companion run
```

```bash
target/debug/btremote-devclient send status.get media.play_pause
```

Media, volume, slide and lock keys need macOS permission to post input events (`btremote-companion request-permission`). Without it they answer `permission_missing`. The audit log is at `~/Library/Logs/BluetoothRemote/audit-dev.log`.

Design checks:

```bash
python3 ~/.claude/skills/opskeep-project-gate/scripts/gate.py verify
```

```bash
python3 ~/.claude/skills/opskeep-elliot-design/scripts/validate_baseline.py security-baseline.yaml
```

## Repository map

- `core/`: protocol, Noise sessions, allow-list and rate limits (shared by every platform).
- `companion-mac/`: macOS companion.
- `devclient/`: development stand-in for the phone app.
- `docs/`: change proposals (`pairing-change.md`).
- `tools/elliot/`: vendored baseline validator (part of the trust base).
- `client/`: brief and references, never edited.
- `.opskeep/project-gate/`: sealed design decisions and tokens.
- `security-baseline.yaml`, `SECURITY.md`, `ARCHITECTURE.md`, `GUI.md`: security and build records.

## Support and change process

Maintainer: Caleb. Any change to pairing, encryption, the command list, Wi-Fi exposure, file handling, or adding AI is a material change: update the baseline, add a `CHG-*` record and get re-approval before building it. Design changes go through `gate.py reopen`.
