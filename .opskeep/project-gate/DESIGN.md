# Bluetooth Remote: DESIGN.md

Source of truth for every agent that touches the phone app or the laptop companion UI. Read this before writing UI code. Decisions cite their IDs in `decisions.yaml`.

## Product in one paragraph

Bluetooth Remote is a personal tool (PG-003) for Caleb: a native phone app for Android and iPhone (PG-005) that controls a Mac or Windows laptop (PG-006) through a small companion program on the laptop (PG-004, PG-009). It connects over Bluetooth Low Energy and falls back to the same Wi-Fi network (PG-008). The job is firing short commands quickly from anywhere in the room (PG-015): media, volume, slides, lock, touchpad and typing, sleep and shut down, brightness, opening apps and sending files (PG-007, "Everything").

## Direction: Friendly Remote

"Soft cards, big blue buttons, one tab per mode." Chosen because it matches the workshop picks (friendly, elevated, blue, PG-016) and keeps the right button easy to hit while walking. It is deliberately **not** a dense power-user console, not a dark-only theme, and not a single crowded screen.

## Foundation

| Area | Decision |
|---|---|
| Theme | Light and dark, following the phone setting (PG-017) |
| Navigation | Bottom tabs per mode, Settings behind a gear in the header (PG-012) |
| Content width | Full phone width |
| Density | Low, big targets (PG-011) |
| Corner radius | 18px cards, 10px small, 28px large (tokens) |
| Typography | Plus Jakarta Sans, system fallback |
| Primary interaction | Large tap buttons, plus a touchpad surface on the Mouse tab |
| Mobile strategy | Phone only; the laptop side is a menu bar / tray program, not a full window |
| Animation | Gentle press feedback only (scale and colour on press) |
| Icons | Phosphor |

## Rules

1. Every command button is at least 64px tall and never smaller than 48x48px (PG-011, PG-018).
2. Primary actions sit in the lower two thirds of the screen, inside thumb reach (PG-011).
3. Every command fires a haptic tap and a short result toast ("Paused", "Volume 40%", "Could not reach laptop") (PG-011, PG-013).
4. Media, volume, slides, lock, brightness, touchpad and typing act instantly with no dialog (PG-013).
5. Sleep and shut down need press-and-hold (about 1 second, with a filling ring); never a single tap (PG-013).
6. The connection status pill is visible at the top of every remote screen: Connected via Bluetooth, Connected via Wi-Fi, Reconnecting, or Not paired (PG-014).
7. When the app opens it reconnects on its own to the paired laptop; the user never has to press Connect for the normal case (PG-014).
8. While disconnected, command buttons are shown disabled with the reason in the status pill; taps never silently do nothing (PG-014).
9. Pairing happens only in Settings: the laptop shows a 6-digit code (or QR) and the phone confirms it. Only the paired phone is accepted afterwards (PG-010). Protocol details come from the Elliot security gate.
10. The laptop companion lives in the menu bar (Mac) or tray (Windows), starts at login, shows the connected phone and always offers Disconnect and Pause remote in one click (PG-009).
11. One accent colour (primary blue) for command buttons; danger red only for sleep and shut down.
12. Colours, radii and spacing come from `tokens.json` only; no raw hex values in components.
13. All text meets 4.5:1 contrast in both themes, and every icon-only button has an accessible label (PG-018).

## Do and don't

- **Do** give each tab one clear group of large buttons. **Don't** cram every control onto one screen (rejected direction C).
- **Do** use raised white (or dark surface) cards on the tinted background. **Don't** go flat dark-only console style (rejected direction B).
- **Do** confirm every command with haptic plus toast. **Don't** rely on watching the laptop screen to know a command landed.

## Tokens

All values are in `tokens.json` (`color`, `color_dark`, `radius`, `font`, `space`, `density`). Do not restate them here or hard-code them in code.

## Change process

Do not edit these files by hand. Reopen the decision with `gate.py reopen --id PG-xxx --reason "..."`, answer it on the dashboard, then re-seal.
