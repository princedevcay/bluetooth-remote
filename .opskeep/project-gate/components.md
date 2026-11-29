# Bluetooth Remote: components

Token names refer to `tokens.json`. Character-carrying components are marked with a star.

## Navigation
- **Bottom tab bar**: five tabs (Media, Slides, Mouse, System, Files), icon plus label, 64px tall, `color.primary` for the active tab, `color.muted` for inactive. Never more than five tabs.
- **Header**: app title or tab name on the left, gear button on the right (48px target, label "Settings").

## Feedback
- **Connection status pill** (star): rounded `radius.lg`, states Connected via Bluetooth (`color.success`), Connected via Wi-Fi (`color.success`, Wi-Fi icon), Reconnecting (`color.warning`, spinner), Not paired / Laptop not found (`color.danger`). Always visible on remote tabs (PG-014).
- **Result toast**: short text at the bottom above the tab bar, 2 seconds, `color.surface` card with shadow. Success and error variants. Paired with a haptic tap (PG-013).
- **Disabled overlay**: buttons at reduced opacity with the reason shown in the pill, never a silent no-op.

## Controls
- **Command button** (star): raised card, `radius.md`, min height `density.button_height` (64px), icon above label. Variants: primary (filled `color.primary`, text `color.primary_contrast`), secondary (surface card with primary icon), large (Slides Next/Back, fills half the screen). States: default, pressed (slight scale and darker fill), disabled, sending.
- **Hold-to-confirm button** (star): danger variant for Sleep and Shut down. A ring fills over about 1 second while held; releasing early cancels. Uses `color.danger` (PG-013).
- **Slider**: volume and brightness, 48px tall thumb area, sends value while dragging, throttled.
- **Touchpad surface**: full-width `color.surface` area with `radius.lg`, supports move, tap to click, two-finger scroll; sensitivity setting in Settings.
- **Keyboard field**: opens the phone keyboard; each character or the whole line is sent (setting).

## Data display
- **Status card**: battery level, charging state, laptop name, on the System tab.
- **File send row**: file name, size, progress bar, result, retry.
- **App list row**: app name and icon (as chosen on the laptop), tap to open.

## Overlays
- **Pairing sheet**: bottom sheet with code entry (6 large boxes) and Scan QR button.
- **Permission notice**: inline card explaining which laptop permission is missing and how to allow it.

## Laptop companion
- **Tray / menu bar menu**: native menu, not a custom window. Items listed in `screens.md`.
- **Pairing window**: small native window showing the 6-digit code in large type and a QR.
