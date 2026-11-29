# Proposed change CHG-001: how a phone gets paired

Status: PROPOSED (needs owner approval as baseline 0.2.0 before pairing is built)  
Raised: 2026-11-29, during slice 1  
Affects: CTL-AUTH-001, FLW-001, THR-002, PG-010

## The problem with the approved wording

CTL-AUTH-001 says the 6-digit code is "derived from the handshake (short authentication string)": both screens show a number computed from the key exchange, and the owner checks they match.

Done naively, that can be beaten. A person in Bluetooth range who sits in the middle controls their own random keys in both conversations. They can try about a million keys in well under a second, until both screens happen to show the same 6 digits, and then the owner sees matching codes. Bluetooth's own "numeric comparison" pairing avoids this with a commitment step. Building that ourselves would be custom cryptography, which the baseline rules out (CTL-CRY-001).

## Options

| Option | How it works | Security | Effort |
|---|---|---|---|
| **A. QR code (recommended)** | The laptop shows a QR code holding its public key and a one-time 256-bit secret, valid for 2 minutes. The phone scans it and connects with Noise `IKpsk2`: the phone already knows the laptop's key, and the secret proves it saw the screen. The laptop pins the phone's key only if that handshake succeeds. | No man-in-the-middle is possible: the attacker never sees the QR, and 256 bits can't be guessed. Uses a standard Noise pattern from the same `snow` library. | Small. Needs camera permission on the phone. |
| B. Typed 6-digit code with a PAKE | The laptop shows a random 6-digit code; the phone and laptop run SPAKE2 (RFC 9382) with it, then Noise with the result. | An attacker gets one guess per pairing window (1 in a million), then the window closes. | Medium. Adds a second crypto library on both sides. |
| C. Matching-number check with a commitment | As written today, plus a commitment step. | Sound only if we design the commitment correctly ourselves. | Medium, and custom crypto. Not recommended. |

**Recommendation:** A now. B can come later as a fallback for when the camera can't be used, as its own change.

## What changes in the baseline (0.2.0)

- CTL-AUTH-001: "pairing uses a QR code shown by the laptop (laptop public key + one-time 256-bit secret, 2-minute window, single use); the phone connects with Noise IKpsk2; only a successful handshake pins the phone key". Acceptance: pairing outside the window fails; a reused or wrong secret fails; a phone that never saw the QR cannot pair.
- FLW-001 processing text to match.
- The rest of the 0.2.0 update folds in: DEC-001 (public repo), DEC-002 (stack), and raising the SLSA source/build levels now that the public repo gets branch protection and GitHub Actions for free.

## Until approved

Slice 1 doesn't pair at all. The dev build pins a test client's key by hand (`btremote-companion trust <hex>`, dev builds only), which is the owner doing the pinning on his own machine.
