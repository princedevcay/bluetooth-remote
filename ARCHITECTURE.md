# Architecture

Status: DRAFT (for review with baseline 0.1.0)  
Owner: Caleb  
Version: 0.1.0  
Last reviewed: 2026-11-29

## Context and goals

One owner, one or two phones, two laptops (Intel MacBook, Windows PC). Goal: fire short commands at the laptop from anywhere in the room. Quality attributes in order: only the paired phone can ever control the laptop; commands feel instant; the link recovers by itself. Non-goals: internet access, multiple users, store distribution.

## System context

```
 Phone app (CMP-001)                         Laptop companion (CMP-002 Mac / CMP-003 Windows)
 +-------------------+   BLE GATT (CMP-004)   +---------------------------------------------+
 | UI, device key in |<====== TB-001 ========>| BLE peripheral | LAN listener (Wi-Fi only    |
 | OS keystore       |   Wi-Fi TCP (CMP-005)  |  (always)      |  when paired + trusted net) |
 |                   |<====== TB-002 ========>|----------------+-----------------------------|
 +-------------------+   same Noise channel   | Rust core: handshake, schema, allow-list,   |
                         over both links      | rate limits, audit log                       |
                                              |---------------- TB-003 ---------------------|
                                              | OS adapters: media keys, input injection,   |
                                              | lock/sleep/shut down, app launch, inbox     |
                                              +---------------------------------------------+
```

Neither radio link is trusted. Security comes from the application-layer channel (CTL-CRY-001), not from Bluetooth pairing.

## Components and ownership

| Component | Responsibility | Runtime/owner | Exposure | Data handled | Dependencies |
|---|---|---|---|---|---|
| CMP-001 Phone app | UI, pairing, sending commands, phone unlock check | Android / iOS, Caleb | PRIVATE | Device key, typed text in transit | BLE module, Noise/crypto library |
| CMP-002 Mac companion | BLE peripheral, LAN listener, command dispatch, menu bar | macOS user session, Caleb | PRIVATE | Pinned phone keys, audit log, inbox files | CoreBluetooth, Accessibility API |
| CMP-003 Windows companion | Same as Mac | Windows user session, Caleb | PRIVATE | Same as Mac | WinRT GATT server, SendInput |
| CMP-004 BLE link | Transport | Radio | INTERNAL | Ciphertext only | None |
| CMP-005 Wi-Fi link | Fallback transport | Local network | INTERNAL | Ciphertext only | None |
| CMP-006 Source repo | Code, checks | GitHub | THIRD_PARTY | Source, no secrets | DEC-001 |
| CMP-007 Build machines | Builds and signing | MacBook, Windows PC | PRIVATE | Signing keys | Local toolchains |

## Data flows and deployment

| Flow | Path | Protection | Stored | On failure |
|---|---|---|---|---|
| FLW-001 Pairing | Phone to companion | Noise XX + 6-digit code check, 2-minute window | Pinned public keys until unpair | Pairing aborted, nothing stored |
| FLW-002 Commands | Phone to OS | Noise KK session, counters, allow-list, enabled groups | Event type only, 30 days | Session closed, command dropped |
| FLW-003 Pointer and typing | Phone to OS | Same session, key-combination allow-list | Never | Dropped |
| FLW-004 Files | Phone to inbox folder | Same session, size limits, safe names, quarantine mark | Until owner deletes | Partial file removed |
| FLW-005 Status | Companion to phone | Same session | Never | Shown as unknown |

Deployment: installed only on the owner's devices from release-command artifacts. Windows builds on the Windows PC. Rollback: reinstall the previous release (two kept per platform). No backups needed: no user data, pairing is redone.

## Interfaces and integrations

The only interface is the phone-to-companion protocol: versioned binary messages inside the Noise channel, max 4 KB per command message, files in chunks. The schema will live in `protocol/` once built and is owned by the companion core. No third-party services.

## Decisions and change triggers

| Decision ID | Decision | Rationale | Alternatives | Security impact | Status |
|---|---|---|---|---|---|
| DEC-001 | Public repo (Caleb, 2026-11-29): github.com/princedevcay/bluetooth-remote | Caleb decides visibility per project | Private | Branch protection and GitHub Actions are free, so SLSA source L2/L3 and hosted builds become possible; baseline record update waits for 0.2.0 | ANSWERED, baseline update pending |
| DEC-002 | Stack (Caleb, 2026-11-29: "Go ahead" with the recommendation): Rust core shared by all platforms; Mac companion in Rust using AppKit/CoreGraphics bindings; React Native phone app calling the same Rust core | One protocol implementation everywhere | Flutter; Electron; separate native code per platform | Memory-safe, one crypto implementation | ANSWERED, baseline update pending |
| DEC-003 | Signing for daily use | Free signing vs paid Apple Developer membership | Ad-hoc only | Accessibility permission stability, update trust | OPEN |
| DEC-004 | Trusted Wi-Fi networks | Home only at first | All private networks | Exposure of LAN listener | OPEN |
| (gate) | Own encryption over BLE and Wi-Fi | iPhone cannot control BLE bonding | Trust BLE pairing | Core protection | Proposed in baseline |
| (gate) | Fixed command allow-list, no shell | Removes remote code execution | Free-form commands | Core protection | Proposed in baseline |

CHG-001 (proposed): pairing by QR code with Noise IKpsk2 instead of a 6-digit matching code; see `docs/pairing-change.md`.

Reassess this document and the baseline when: adding a command group, changing pairing or crypto, exposing anything beyond the local network, adding a second user or distributing the app, adding AI, or changing how releases are built.
