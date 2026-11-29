# Security

Status: APPROVED for development only (baseline 0.2.0, 2026-11-29T06:09:15Z, approver Caleb)  
Baseline version: 0.2.0  
Canonical record: `security-baseline.yaml`  
Owner: Caleb  
Last reviewed: 2026-11-29

This file is the human-readable view. `security-baseline.yaml` is authoritative. Baseline 0.2.0 is approved for `development:owner-devices-only` (digest `0daddb7a...`); it changes pairing to a typed code (CHG-001) and records the public repo and stack (CHG-002). The repo variable `APPROVED_BASELINE_DIGEST` moves to the 0.2.0 digest when this branch reaches main. Every control is still PLANNED in the record: slice 1 code exists but nothing is marked implemented or verified until evidence is recorded.

## Posture and scope

- Risk: **HIGH / FULL**. One user, but the companion can type, move the pointer, open apps, receive files and shut the laptop down, and the laptop holds client credentials. Reachable by anyone in Bluetooth range or on the same Wi-Fi.
- Proposed approval scope: `development:owner-devices-only`. Production (daily use on the work laptop) needs a later approval once DEC-003 is decided and the protocol tests pass.
- Locks: development UNLOCKED (owner devices only), deployment LOCKED.
- Exclusions: no cloud, no accounts, no analytics, no shell commands, no AI.

## Assurance targets and standards

- ASVS L2 (skill policy minimum for HIGH).
- SLSA build L1 and source L1, **below** the HIGH minimums (build 2, source 3). Recorded deviation: local builds (Windows on the Windows PC, iPhone in Xcode), GitHub Actions blocked by billing, no branch protection on private GitHub Free repos. Compensated by the local release gate, SBOMs and checksums. Re-assess before anyone else installs it.
- Controls cite OWASP Top 10:2025, ASVS 5.0, NIST SSDF 1.1, SLSA 1.2 and CISA Secure by Design. These show topics covered, not conformance.
- AI_AGENT domain: NOT_APPLICABLE (no model or agent; adding one is a material change).

## Supply chain and vulnerability management

Lockfiles required; osv-scanner blocks HIGH and CRITICAL; weekly Dependabot updates; CycloneDX SBOM and SHA-256 checksums per release; release record per artifact. Fix SLA 14 days, pre-authentication listener bugs first. Latest release supported. Issues are tracked in the repository.

## Regulatory context

| Regime | Status | Note |
|---|---|---|
| Ghana Data Protection Act 843 | NOT_APPLICABLE (owner to confirm) | No third party's personal data |
| App store rules | NOT_APPLICABLE (owner to confirm) | Not distributed |
| Radio type approval (NCA) | NOT_APPLICABLE (owner to confirm) | Built-in certified radios only |
| Client contracts for data on the laptop | APPLICABLE | Why the tier is HIGH |

## Baseline controls

| Control ID | Requirement (short) | Owner | Status | Evidence | Next step |
|---|---|---|---|---|---|
| CTL-GOV-001 | No code until baseline approved | Caleb | PLANNED | EVD-001 | Owner approval |
| CTL-AUTH-001 | Own device keys; typed 6-digit code through SPAKE2 into Noise XXpsk3, one attempt per 2-minute window; lockout (CHG-001) | Caleb | PLANNED | EVD-003 | Code and 13 pairing tests exist (core/tests/pairing_security.rs); status moves once GATE-003 evidence is recorded |
| CTL-AUTH-002 | Phone unlock before high-risk commands after 5 min in background | Caleb | PLANNED | EVD-003 | Build + test |
| CTL-AUTHZ-001 | Fixed command list, groups enabled on laptop, risky groups off by default, https-only links, app IDs not paths | Caleb | PLANNED | EVD-003 | Build + test |
| CTL-SES-001 | Fresh keys per connection, counters, no queued commands, stale power commands dropped | Caleb | PLANNED | EVD-003 | Build + test |
| CTL-CRY-001 | Noise handshake, X25519, ChaCha20-Poly1305 from a maintained library | Caleb | PLANNED | EVD-003 | Pick library (DEC-002) |
| CTL-INP-001 | Strict schema, size limits, memory-safe parser, fuzzed | Caleb | PLANNED | EVD-002 | Build + fuzz |
| CTL-INP-002 | Key-combination allow-list, no terminal/run shortcuts, 1,000-char cap | Caleb | PLANNED | EVD-002 | Build + test |
| CTL-API-001 | Rate limits, 5-second handshake timeout, one session | Caleb | PLANNED | EVD-003 | Build + test |
| CTL-FILE-001 | Inbox folder, safe names, size limits, quarantine mark, never auto-open | Caleb | PLANNED | EVD-003 | Build + test |
| CTL-FE-001 | No remote WebView, no analytics SDKs, hold-to-confirm power | Caleb | PLANNED | EVD-002 | Build + review |
| CTL-SEC-001 | Keys in OS keystores; signing keys outside repo; gitleaks | Caleb | PLANNED | EVD-002 | Set up scanning |
| CTL-CFG-001 | Secure defaults: pairing off, Wi-Fi listener only when paired and on a trusted network, not admin, visible indicator, Pause | Caleb | PLANNED | EVD-003 | Build + test |
| CTL-CFG-002 | Dev builds never login items; Accessibility removed after testing | Caleb | PLANNED | EVD-001 | Follow during development |
| CTL-DATA-001 | Nothing leaves the devices; typed text never logged | Caleb | PLANNED | EVD-002 | Build + inspect |
| CTL-ERR-001 | Fail closed on any error; power needs the hold flag | Caleb | PLANNED | EVD-003 | Build + test |
| CTL-LOG-001 | Local audit log and notifications on connect, pairing, power | Caleb | PLANNED | EVD-003 | Build + test |
| CTL-SC-001 | Lockfiles, osv-scanner gate, dependency review | Caleb | PLANNED | EVD-002 | Set up |
| CTL-SC-002 | SBOM, checksums, release record | Caleb | PLANNED | EVD-004 | Release command |
| CTL-DEP-001 | Release only through the release command with the approval check | Caleb | PLANNED | EVD-004 | Release command |
| CTL-REC-001 | Pause, Quit, Unpair; lost-phone and compromise steps; rollback | Caleb | PLANNED | EVD-004 | Rehearse |
| CTL-AI-001 | No AI or agents | Caleb | NOT_APPLICABLE | None | None |

## Identity, data, and boundaries

The paired phone may send only allow-listed commands in groups enabled on the laptop. It can never run shell commands, read laptop files, change companion settings or pair another device. The companion runs as the normal user, makes no internet connections and reads nothing outside its own folders. Device keys stay in OS keystores. Typed text and file contents are never stored or logged.

## Gates and evidence

| Gate | Stage | Blocking | Status |
|---|---|---|---|
| GATE-001 Baseline approval | PRE_IMPLEMENTATION | yes | NOT_YET_BUILT |
| GATE-002 Pre-push / PR checks | PULL_REQUEST | yes | NOT_YET_BUILT |
| GATE-003 Protocol security tests | BUILD | yes | NOT_YET_BUILT |
| GATE-004 Release gate | PRE_DEPLOY | yes | NOT_YET_BUILT |

## Known risks and open decisions

- Residual MEDIUM: lost or stolen unlocked phone (THR-004), typing abuse (THR-005), compromised dependency (THR-011), developing on the work laptop (THR-013).
- Open, non-blocking: DEC-001 repo visibility, DEC-002 stack, DEC-003 signing, DEC-004 trusted Wi-Fi networks.

## Reporting and response

To report a vulnerability, use GitHub's private vulnerability reporting on this repository (Security tab, "Report a vulnerability"). Please do not open a public issue. Fixes target 14 days.

Owner handles everything. Runbooks to be written during build:

- **Lost phone:** Unpair it on the laptop's menu. Its key is deleted at once.
- **Suspected compromise:** Quit the companion, unpair all phones and remove its Accessibility/input permission. Then read the audit log, reinstall from a known-good release, pair again and write a root-cause note.
- **Unexpected commands:** Pause the remote and check the audit log.
- **Vulnerabilities:** Fix within 14 days, starting with anything reachable before pairing.
