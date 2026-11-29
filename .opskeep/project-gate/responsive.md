# Bluetooth Remote: responsive and connection behaviour

## Screen sizes
- Phone only, portrait first. Support small phones (360pt wide) to large phones (430pt wide); layouts stretch, they do not change structure.
- Landscape: allowed only on the Mouse tab (bigger touchpad) and Slides tab; other tabs stay portrait.
- Tablets run the phone layout centred, max width 480pt. No dedicated tablet layout in v1.
- Respect safe areas (notch, home indicator) on both Android and iPhone.

## Touch targets
- Minimum 48x48pt for anything tappable; command buttons 64pt tall (PG-011, PG-018).
- At least 8pt between neighbouring targets; Sleep and Shut down sit apart from other buttons.

## Navigation
- Bottom tab bar on all sizes. Settings stays behind the header gear.

## Connection behaviour (PG-008, PG-014)
- Bluetooth Low Energy is the default link.
- When Bluetooth drops or is out of range and both devices are on the same Wi-Fi network, switch to Wi-Fi automatically and update the pill.
- When neither works, show Reconnecting and retry in the background with backoff; commands are not queued (a late "shut down" is worse than none).
- Volume and brightness sliders throttle sends so a slow link does not lag.
- Large file sends wait for Wi-Fi; over Bluetooth only small files go.

## Laptop companion
- Menu bar (Mac) and system tray (Windows) only; the pairing and first-run windows are small fixed-size native windows.
