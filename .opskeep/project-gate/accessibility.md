# Bluetooth Remote: accessibility

Baseline: WCAG 2.2 AA adapted to native mobile (PG-018).

## Rules
- **Contrast**: text and icons meet 4.5:1 in both themes; the light and dark palettes in `tokens.json` were validated by `gate.py validate`. Do not introduce colours outside the tokens.
- **Touch targets**: at least 48x48pt; command buttons 64pt tall (PG-011).
- **Labels**: every button, especially icon-only ones (gear, play, next), has an accessibility label ("Play or pause", "Next slide"). Sliders announce their value ("Volume 40 percent").
- **Screen readers**: TalkBack and VoiceOver can reach every tab and control in a logical order: status pill, main controls, tab bar.
- **Feedback in more than one sense**: every command gives haptic plus a visible toast; result toasts are announced to screen readers (live region / announcement) (PG-013).
- **Hold-to-confirm**: also activatable with the screen reader's long-press / custom action, so Sleep and Shut down are not blocked for VoiceOver or TalkBack users.
- **Text size**: layouts survive the phone's largest standard text size without clipping labels; buttons grow in height rather than truncate.
- **Reduced motion**: when the phone asks for reduced motion, remove press scaling and the ring animation (show a countdown number instead).
- **Errors**: plain language with what to do next ("Laptop not found. Check the Bluetooth Remote companion is running.").
- **Laptop companion**: native menus are keyboard reachable; the pairing code is shown in large type and readable by the system screen reader.

## Verify before release
- Run every tab with VoiceOver (iPhone) and TalkBack (Android).
- Check both themes for contrast with the largest text size.
- Confirm Sleep and Shut down cannot fire on a single tap, including via screen reader.
- Confirm a disconnected state is announced, not just shown.
