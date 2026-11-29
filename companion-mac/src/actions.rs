//! macOS actions for the commands in this slice. No shell, no AppleScript, no subprocesses:
//! only synthetic key events and read-only power-source queries (vulnerability_class_reduction).

use btremote_core::proto::{Command, Status, StatusReport};
use btremote_core::server::Actions;
use objc2_app_kit::{NSEvent, NSEventModifierFlags, NSEventType};
use objc2_core_graphics::{CGEvent, CGEventFlags, CGEventTapLocation, CGPreflightPostEventAccess};
use objc2_foundation::NSPoint;

// Special-key codes from IOKit's ev_keymap.h (NX_KEYTYPE_*).
const NX_SOUND_UP: isize = 0;
const NX_SOUND_DOWN: isize = 1;
const NX_MUTE: isize = 7;
const NX_PLAY: isize = 16;
const NX_NEXT: isize = 17;
const NX_PREVIOUS: isize = 18;

// Virtual key codes from Carbon's Events.h (kVK_*).
const VK_RIGHT: u16 = 0x7C;
const VK_LEFT: u16 = 0x7B;
const VK_B: u16 = 0x0B;
const VK_Q: u16 = 0x0C;

pub struct MacActions;

impl MacActions {
    /// Whether macOS lets this process post input events (Accessibility / "control your computer").
    pub fn can_post_events() -> bool {
        CGPreflightPostEventAccess()
    }

    fn special_key(key: isize) -> Status {
        for down in [true, false] {
            let state: isize = if down { 0xA } else { 0xB };
            let event = NSEvent::otherEventWithType_location_modifierFlags_timestamp_windowNumber_context_subtype_data1_data2(
                NSEventType::SystemDefined,
                NSPoint::new(0.0, 0.0),
                NSEventModifierFlags((state as usize) << 8),
                0.0,
                0,
                None,
                8, // NX_SUBTYPE_AUX_CONTROL_BUTTONS
                (key << 16) | (state << 8),
                -1,
            );
            let Some(cg) = event.and_then(|e| e.CGEvent()) else { return Status::Failed };
            CGEvent::post(CGEventTapLocation::HIDEventTap, Some(&cg));
        }
        Status::Ok
    }

    fn key(code: u16, flags: CGEventFlags) -> Status {
        for down in [true, false] {
            let Some(ev) = CGEvent::new_keyboard_event(None, code, down) else { return Status::Failed };
            CGEvent::set_flags(Some(&ev), flags);
            CGEvent::post(CGEventTapLocation::HIDEventTap, Some(&ev));
        }
        Status::Ok
    }
}

impl Actions for MacActions {
    fn run(&mut self, cmd: Command) -> Status {
        if !Self::can_post_events() {
            return Status::PermissionMissing;
        }
        let none = CGEventFlags(0);
        match cmd {
            Command::MediaPlayPause => Self::special_key(NX_PLAY),
            Command::MediaNext => Self::special_key(NX_NEXT),
            Command::MediaPrevious => Self::special_key(NX_PREVIOUS),
            Command::VolumeUp => Self::special_key(NX_SOUND_UP),
            Command::VolumeDown => Self::special_key(NX_SOUND_DOWN),
            Command::VolumeMute => Self::special_key(NX_MUTE),
            Command::SlidesNext => Self::key(VK_RIGHT, none),
            Command::SlidesPrevious => Self::key(VK_LEFT, none),
            Command::SlidesBlack => Self::key(VK_B, none),
            // Control+Command+Q is macOS's own Lock Screen shortcut.
            Command::LockScreen => Self::key(VK_Q, CGEventFlags::MaskControl | CGEventFlags::MaskCommand),
            // Not in this slice: handled by the core (status) or not built yet (power).
            Command::StatusGet | Command::PowerSleep | Command::PowerShutdown => Status::Unsupported,
        }
    }

    fn status(&mut self) -> StatusReport {
        battery::read().unwrap_or(StatusReport { battery_percent: 255, charging: false })
    }
}

/// Read-only battery query through IOKit's power-source API.
#[allow(unsafe_code)]
mod battery {
    use btremote_core::proto::StatusReport;
    use core_foundation::array::{CFArray, CFArrayRef};
    use core_foundation::base::{CFType, CFTypeRef, TCFType};
    use core_foundation::boolean::CFBoolean;
    use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
    use core_foundation::number::CFNumber;
    use core_foundation::string::CFString;

    #[link(name = "IOKit", kind = "framework")]
    unsafe extern "C" {
        fn IOPSCopyPowerSourcesInfo() -> CFTypeRef;
        fn IOPSCopyPowerSourcesList(blob: CFTypeRef) -> CFArrayRef;
        fn IOPSGetPowerSourceDescription(blob: CFTypeRef, ps: CFTypeRef) -> CFDictionaryRef;
    }

    pub fn read() -> Option<StatusReport> {
        // SAFETY: the Copy functions return +1 references that we wrap under the create rule; the
        // description is a +0 reference owned by the blob, wrapped under the get rule while the blob
        // is alive.
        unsafe {
            let blob_ref = IOPSCopyPowerSourcesInfo();
            if blob_ref.is_null() {
                return None;
            }
            let blob = CFType::wrap_under_create_rule(blob_ref);
            let list_ref = IOPSCopyPowerSourcesList(blob.as_CFTypeRef());
            if list_ref.is_null() {
                return None;
            }
            let list: CFArray<CFType> = CFArray::wrap_under_create_rule(list_ref);
            for ps in list.iter() {
                let d = IOPSGetPowerSourceDescription(blob.as_CFTypeRef(), ps.as_CFTypeRef());
                if d.is_null() {
                    continue;
                }
                let d: CFDictionary<CFString, CFType> = CFDictionary::wrap_under_get_rule(d);
                let num = |k: &str| {
                    d.find(CFString::new(k))
                        .and_then(|v| v.downcast::<CFNumber>())
                        .and_then(|n| n.to_i64())
                };
                let (Some(cur), Some(max)) = (num("Current Capacity"), num("Max Capacity")) else { continue };
                if max <= 0 {
                    continue;
                }
                let pct = (cur * 100 / max).clamp(0, 100) as u8;
                let charging = d
                    .find(CFString::new("Is Charging"))
                    .and_then(|v| v.downcast::<CFBoolean>())
                    .map(bool::from)
                    .unwrap_or(false);
                return Some(StatusReport { battery_percent: pct, charging });
            }
            None
        }
    }
}
