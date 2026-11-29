# Bluetooth Remote: screens

Navigation map (PG-012): bottom tabs **Media, Slides, Mouse, System, Files**. A gear in the header opens **Settings**. Every remote tab shares the header with the connection status pill (PG-014). The app opens on the last tab used; on first launch it opens Settings to pair.

## Phone app

### Media (tab)
- Purpose: control what is playing on the laptop.
- Layout: large play/pause in the centre, previous and next beside it, volume slider and mute below, now-playing title if the laptop can report it.
- States: populated; disconnected (buttons disabled, pill explains); error toast if a command fails.

### Slides (tab)
- Purpose: present from anywhere in the room.
- Layout: two very large buttons filling most of the screen, Next (lower, bigger) and Back; small Start / End presentation and Black screen buttons on top.
- Volume keys on the phone may map to next/back while this tab is open (setting, off by default).

### Mouse (tab)
- Purpose: point, click, scroll and type (PG-007).
- Layout: touchpad surface filling the screen, left/right click buttons below, two-finger scroll, keyboard button that opens the phone keyboard and sends typed text.
- Needs laptop accessibility / input permission; if missing, the tab shows a plain message telling you to allow it on the laptop.

### System (tab)
- Purpose: lock, brightness, sleep, shut down, open apps or links, see battery.
- Layout: battery and status card on top; Lock (instant); brightness slider; Open app list (apps chosen on the laptop); Sleep and Shut down at the bottom as press-and-hold danger buttons (PG-013).

### Files (tab)
- Purpose: send a file from the phone to the laptop.
- Layout: Pick file button, list of recent sends with progress and result.
- Large files go over Wi-Fi when available; over Bluetooth only small files are allowed (limit set at build time).
- States: empty (explains what this does), sending (progress), done, failed with retry.

### Settings (header gear)
- Purpose: pairing, connection and app preferences.
- Content: paired laptop name and Unpair; Pair new laptop flow (enter or scan the code shown on the laptop, PG-010); Wi-Fi backup on/off; haptics on/off; volume-keys-for-slides toggle; app version.

### Pairing flow
1. Laptop companion shows "Pair a phone" with a 6-digit code and QR.
2. Phone finds the laptop over Bluetooth, user scans or types the code.
3. Both sides show "Paired with <name>". Phone returns to the last tab.
- Error states: code wrong, laptop not found (check the companion is running), timed out.

## Laptop companion (menu bar / tray, PG-009)

- Menu shows: status (Waiting, Connected to <phone>, Paused), Pair a phone, Disconnect, Pause remote, Allowed controls (on/off per group), Start at login, Quit.
- First run: a small window that explains permissions needed (accessibility for mouse and typing) and opens the pairing code.
- Notification when a phone connects and when a risky command (sleep, shut down) is received.
