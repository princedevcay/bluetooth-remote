# GUI: interface handoff

Status: DRAFT (for review with baseline 0.1.0)  
Owner: Caleb  
Last reviewed: 2026-11-29  
Applies to: phone app (Android and iPhone) and laptop companion menu (Mac menu bar, Windows tray)

This document specifies user-visible behaviour and the protocol it consumes. It is framework-neutral. Visual decisions come from the sealed project gate: `.opskeep/project-gate/DESIGN.md`, `screens.md`, `components.md` and `tokens.json`.

## Experience intent

Owner only, used while moving around a room, often during slides or media. One-handed, big targets, a haptic tap and a toast for every command, and connection status that's always visible. Direction "Friendly Remote": light and dark themes following the phone, soft raised cards, blue accent. Non-goals: onboarding for strangers, accounts, settings that change security from the phone.

## Capability matrix

| Capability | Surface | Roles | Protocol contract | Status | States covered | Evidence | Limitation/next step |
|---|---|---|---|---|---|---|---|
| Pair phone and laptop | Settings sheet + companion pairing window | Owner | Pairing handshake (FLW-001) | PARTIAL | waiting, code entry, mismatch, timeout, paired | NOT_YET_BUILT | Needs CTL-AUTH-001 |
| Connection status pill | All remote tabs | Paired phone | Session state | NOT BUILT | connected BLE, connected Wi-Fi, reconnecting, not paired | NOT_YET_BUILT | |
| Media controls | Media tab | Paired phone | `media.*` commands | PARTIAL | default, sending, disabled, error | NOT_YET_BUILT | |
| Volume and mute | Media tab | Paired phone | `volume.*` | PARTIAL | same | NOT_YET_BUILT | |
| Slides next/back/black | Slides tab | Paired phone | `slides.*` | PARTIAL | same | NOT_YET_BUILT | |
| Touchpad and clicks | Mouse tab | Paired phone, group enabled | `pointer.*` stream | NOT BUILT | same + group-off notice + permission-missing notice | NOT_YET_BUILT | Group off by default |
| Typing | Mouse tab keyboard | Paired phone, group enabled | `keys.text`, `keys.special` | NOT BUILT | same + blocked-combination toast | NOT_YET_BUILT | Group off by default |
| Lock | System tab | Paired phone | `lock.screen` | PARTIAL | same | NOT_YET_BUILT | |
| Brightness | System tab | Paired phone | `display.brightness` | NOT BUILT | same + unsupported display | NOT_YET_BUILT | |
| Sleep, shut down | System tab, hold-to-confirm | Paired phone, group enabled, phone unlocked | `power.sleep`, `power.shutdown` | NOT BUILT | idle, holding, released early, sent, refused | NOT_YET_BUILT | Group off by default |
| Open app or link | System tab | Paired phone, group enabled | `apps.open(id)`, `link.open(https)` | NOT BUILT | list empty, sent, refused | NOT_YET_BUILT | App list chosen on laptop |
| Battery and status | System tab | Paired phone | `status.get` | PARTIAL | loading, unknown, populated | NOT_YET_BUILT | |
| Send file | Files tab | Paired phone, group enabled | `file.*` chunks | NOT BUILT | empty, sending, done, too large, failed with retry | NOT_YET_BUILT | Bluetooth limit 5 MB |
| Companion menu | Menu bar / tray | Owner | Local only | NOT BUILT | waiting, connected, paused | NOT_YET_BUILT | |

PARTIAL means: the Mac companion and protocol handle it and the GATE-003 tests pass. Pairing (typed code, SPAKE2 + Noise XXpsk3) works end to end with the stand-in client and `btremote-companion pair` in the terminal (2026-11-29); the phone Settings sheet and the laptop pairing window UI are not built. For commands, verified with the dev stand-in client on 2026-11-29 (status worked; media, volume, slide and lock answered `permission_missing` because the test shell lacks macOS input permission, so key posting is not yet observed). No phone screen exists yet.

## Route and screen inventory

| Screen | Purpose | Entry | Allowed roles | Primary actions | Contracts | Responsive/accessibility acceptance | Exclusions |
|---|---|---|---|---|---|---|---|
| Media | Play and volume | Bottom tab | Paired phone | play/pause, prev, next, volume, mute | media, volume | 64pt buttons; slider announces value | No playlists |
| Slides | Present | Bottom tab | Paired phone | next, back, start/end, black | slides | Next button fills lower half | No slide previews |
| Mouse | Point and type | Bottom tab | Paired phone + group | move, click, scroll, type | pointer, keys | Landscape allowed | No arbitrary shortcuts |
| System | Lock, power, apps, status | Bottom tab | Paired phone + groups | lock, brightness, hold-to-sleep/shut down, open app | power, display, apps, status | Danger buttons apart from others | No restart-into-recovery |
| Files | Send files | Bottom tab | Paired phone + group | pick, send, retry | file | Progress announced | No pulling files from laptop |
| Settings | Pairing and preferences | Header gear | Owner | pair, unpair, Wi-Fi backup toggle, haptics | pairing | Code boxes labelled | Cannot enable laptop groups |

States everywhere: **disabled** (not connected; reason in the pill), **forbidden** (group off on laptop: "Turn on Typing in the Bluetooth Remote menu on your laptop"), **session-expired** (reconnect automatically; never resend the last command), **unauthorized** (not paired: go to Settings). Loading is short and shown on the button.

## Protocol contracts consumed by the UI

Owned by the companion core (to live in `protocol/` once built). The UI never invents commands.

| Operation | Request | Success | Expected errors | UI behaviour |
|---|---|---|---|---|
| Any command | command id, args, counter (inside session) | `ok` + optional status | `group_off`, `not_allowed`, `rate_limited`, `bad_request`, session closed | Toast with plain text; haptic error pattern; never retry power commands automatically |
| Pairing | handshake + code | `paired(name)` | `mismatch`, `window_closed`, `locked_out` | Explain next step; no detail about crypto |
| File send | name, size, chunks | `saved(name)` | `too_large`, `no_space`, `bt_limit` | Offer to wait for Wi-Fi when over the Bluetooth limit |

## UI-relevant data models

| Field | Type | Classification | Display rule | Validation owner |
|---|---|---|---|---|
| Laptop name | text | INTERNAL | Settings and pill | Companion |
| Battery | percent + charging | INTERNAL | System tab | Companion |
| Typed text | text | SENSITIVE | Never stored or shown after sending | Companion enforces limits |
| File name | text | CONFIDENTIAL | Files tab list | Companion sanitises |

## Authentication and permissions

Pairing is the only "sign-in". After pairing, the phone's own lock protects the app: high-risk commands after 5 minutes in the background ask for the phone's unlock (biometric or passcode). Hiding a control is not authorization: the companion enforces groups and the allow-list. The phone shows which groups are off but cannot turn them on.

## Design and interface tokens

Approved values live in `.opskeep/project-gate/tokens.json` (direction A, Friendly Remote): primary `#2563eb`, background `#f4f8ff`, text `#1c2333`, radius 10/18/28, Plus Jakarta Sans, button height 64. Dark theme in `color_dark`. Do not restate or override them in code.

## Responsive and accessibility requirements

As `.opskeep/project-gate/responsive.md` and `accessibility.md`: phones 360 to 430pt, portrait (landscape on Mouse and Slides), 48pt minimum targets, labels on every icon button, toasts announced, hold-to-confirm reachable by VoiceOver/TalkBack actions, reduced motion respected, contrast 4.5:1 in both themes. Verify with VoiceOver and TalkBack before release; no conformance claimed until then.

## Analytics, audit, and privacy

No analytics or telemetry. The companion's local audit log records event types only (CTL-LOG-001). No typed text, pointer data or file contents anywhere in logs.

## Hard boundaries for implementers

Implementers may refine presentation and local interaction within the tokens and this contract. They must not silently change the protocol, the command allow-list, key-combination rules, pairing, encryption, rate limits, file limits, default-off groups, logging content, or approval state. They also must not add analytics, WebViews loading remote content, or any network access beyond the phone-to-laptop link. Any such need is a change proposal (old rule, new rule, reason, impact, affected IDs) for the owner to approve.
