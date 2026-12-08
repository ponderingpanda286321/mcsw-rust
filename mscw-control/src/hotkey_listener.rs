use std::sync::mpsc::{self, Receiver};

#[cfg(target_os = "macos")]
use std::thread;

#[cfg(target_os = "macos")]
use core_foundation::runloop::{CFRunLoop, kCFRunLoopCommonModes};
#[cfg(target_os = "macos")]
use core_graphics::event::{
    CGEvent, CGEventFlags, CGEventTap, CGEventTapLocation, CGEventTapOptions, CGEventTapPlacement,
    CGEventType, EventField,
};

use crate::hotkeys::HotKeyChoice;

pub(crate) struct Listener {
    pub(crate) events: Receiver<(HotKeyChoice, bool)>,
    pub(crate) errors: Receiver<String>,
}

/// Start a global CGEventTap listener on a dedicated thread. The callback reads
/// virtual key codes and modifier flags directly, avoiding rdev's keyboard-layout
/// translation (which asserts the main dispatch queue on macOS GUI processes).
#[cfg(target_os = "macos")]
pub(crate) fn start() -> Listener {
    let (event_tx, event_rx) = mpsc::channel();
    let (error_tx, error_rx) = mpsc::channel();
    thread::spawn(move || {
        let run_loop = CFRunLoop::get_current();
        let tap = CGEventTap::new(
            CGEventTapLocation::HID,
            CGEventTapPlacement::HeadInsertEventTap,
            CGEventTapOptions::ListenOnly,
            vec![
                CGEventType::KeyDown,
                CGEventType::KeyUp,
                CGEventType::FlagsChanged,
            ],
            move |_proxy, event_type, event| {
                if let Some((choice, pressed)) = convert(event_type, event) {
                    let _ = event_tx.send((choice, pressed));
                }
                None
            },
        );
        let Ok(tap) = tap else {
            let _ = error_tx
                .send("CGEventTapCreate failed; grant Accessibility permission".to_string());
            return;
        };
        let Ok(source) = tap.mach_port.create_runloop_source(0) else {
            let _ = error_tx.send("CFMachPortCreateRunLoopSource failed".to_string());
            return;
        };
        unsafe {
            run_loop.add_source(&source, kCFRunLoopCommonModes);
        }
        tap.enable();
        CFRunLoop::run_current();
    });
    Listener {
        events: event_rx,
        errors: error_rx,
    }
}

#[cfg(target_os = "macos")]
fn convert(event_type: CGEventType, event: &CGEvent) -> Option<(HotKeyChoice, bool)> {
    let keycode = event.get_integer_value_field(EventField::KEYBOARD_EVENT_KEYCODE);
    let keycode = u16::try_from(keycode).ok()?;
    let choice = HotKeyChoice::from_keycode(keycode)?;
    match event_type {
        CGEventType::KeyDown => Some((choice, true)),
        CGEventType::KeyUp => Some((choice, false)),
        CGEventType::FlagsChanged => {
            let flags = event.get_flags();
            let pressed = match choice {
                HotKeyChoice::Ctrl => flags.contains(CGEventFlags::CGEventFlagControl),
                HotKeyChoice::Shift => flags.contains(CGEventFlags::CGEventFlagShift),
                HotKeyChoice::Alt => flags.contains(CGEventFlags::CGEventFlagAlternate),
                HotKeyChoice::Cmd => flags.contains(CGEventFlags::CGEventFlagCommand),
                _ => false,
            };
            Some((choice, pressed))
        }
        _ => None,
    }
}

/// Non-macOS fallback: no global event tap exists, so report unavailable hotkeys
/// and leave the event channel idle. Control still works through `tools/vac.sh`.
#[cfg(not(target_os = "macos"))]
pub(crate) fn start() -> Listener {
    let (_event_tx, event_rx) = mpsc::channel();
    let (error_tx, error_rx) = mpsc::channel();
    let _ = error_tx.send("Global hotkeys are macOS-only; use tools/vac.sh".to_string());
    Listener {
        events: event_rx,
        errors: error_rx,
    }
}

#[cfg(all(test, not(target_os = "macos")))]
mod tests {
    use super::*;

    #[test]
    fn fallback_reports_macos_only_and_stays_idle() {
        let listener = start();
        assert_eq!(
            listener.errors.try_recv().expect("fallback error"),
            "Global hotkeys are macOS-only; use tools/vac.sh"
        );
        assert!(listener.events.try_recv().is_err());
    }
}
