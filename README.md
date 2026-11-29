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

NOT BUILT. No code exists yet. Development is unlocked for the owner's own devices; releases and daily use are locked until a later approval. The stack is open (DEC-002).

Checks that already work:

```bash
python3 ~/.claude/skills/opskeep-project-gate/scripts/gate.py verify
```

```bash
python3 ~/.claude/skills/opskeep-elliot-design/scripts/validate_baseline.py security-baseline.yaml
```

## Repository map

- `client/`: brief and references, never edited.
- `.opskeep/project-gate/`: sealed design decisions and tokens.
- `security-baseline.yaml`, `SECURITY.md`, `ARCHITECTURE.md`, `GUI.md`: security and build records.

## Support and change process

Maintainer: Caleb. Any change to pairing, encryption, the command list, Wi-Fi exposure, file handling, or adding AI is a material change: update the baseline, add a `CHG-*` record and get re-approval before building it. Design changes go through `gate.py reopen`.
