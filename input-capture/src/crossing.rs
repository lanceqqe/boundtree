//! boundtree: switching cursor crossing on and off.
//!
//! While crossing is off, moving the cursor against a screen edge does not
//! start a capture. The daemon is the only writer of the flag
//! ([`set_crossing_enabled`]); the capture backends only read it and report
//! presses of the toggle hotkey through [`toggle_requests`].
//!
//! The state is process-wide: [`crate::InputCapture`] is rebuilt every time
//! capture is re-enabled, and the backends run on their own threads (the
//! macOS event tap, the Windows hook thread).

// the local hotkey is only watched by the macOS and Windows backends
#![cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]

use std::{
    collections::HashSet,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use input_event::scancode::Linux;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

static CROSSING_ENABLED: AtomicBool = AtomicBool::new(true);
static TOGGLE_BIND: Mutex<Vec<Linux>> = Mutex::new(Vec::new());
static TOGGLE_TX: Mutex<Option<UnboundedSender<()>>> = Mutex::new(None);

/// Whether the cursor may cross into another computer.
pub fn crossing_enabled() -> bool {
    CROSSING_ENABLED.load(Ordering::Relaxed)
}

/// Turn cursor crossing on or off. Releasing an active capture is up to the
/// caller.
pub fn set_crossing_enabled(enabled: bool) {
    CROSSING_ENABLED.store(enabled, Ordering::Relaxed);
}

/// Set the hotkey that toggles crossing while the cursor is on this
/// computer; empty turns it off.
pub fn set_toggle_bind(keys: Vec<Linux>) {
    *TOGGLE_BIND.lock().unwrap_or_else(|e| e.into_inner()) = keys;
}

pub(crate) fn toggle_bind() -> Vec<Linux> {
    TOGGLE_BIND
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// Presses of the toggle hotkey seen by the capture backends. Each call
/// replaces the previous receiver.
pub fn toggle_requests() -> UnboundedReceiver<()> {
    let (tx, rx) = unbounded_channel();
    *TOGGLE_TX.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
    rx
}

/// Non-blocking: called from the keyboard hook / event tap.
fn request_toggle() {
    if let Some(tx) = TOGGLE_TX.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        let _ = tx.send(());
    }
}

pub(crate) fn is_modifier(key: Linux) -> bool {
    matches!(
        key,
        Linux::KeyLeftCtrl
            | Linux::KeyRightCtrl
            | Linux::KeyLeftShift
            | Linux::KeyRightShift
            | Linux::KeyLeftAlt
            | Linux::KeyRightalt
            | Linux::KeyLeftMeta
            | Linux::KeyRightmeta
    )
}

/// What the backend should do with a key event it passed to [`HotkeyMatcher`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// deliver the event to applications as usual
    Pass,
    /// eat it: the trigger key of the hotkey (down, repeats and up)
    Swallow,
}

/// Watches local key events (while the cursor is on this computer) for the
/// toggle hotkey. Modifiers are checked live by the backend, since a key-up
/// can get lost (lock screen, secure input) and a remembered "held" state
/// would then stay wrong.
#[derive(Debug, Default)]
pub(crate) struct HotkeyMatcher {
    /// non-modifier keys currently down
    pressed: HashSet<Linux>,
    /// last key that went down, to tell auto-repeat from a new press
    last_down: Option<Linux>,
    /// trigger key being swallowed until its key-up
    swallowing: Option<Linux>,
}

impl HotkeyMatcher {
    /// Feed one key event. `modifier_down` reports the live state of a
    /// modifier key; `key` itself counts as down when `down` is set.
    pub(crate) fn key(
        &mut self,
        key: Linux,
        down: bool,
        modifier_down: impl Fn(Linux) -> bool,
    ) -> Verdict {
        let bind = toggle_bind();
        let (verdict, fire) = self.step(&bind, key, down, modifier_down);
        if fire {
            log::info!("cursor-crossing hotkey pressed");
            request_toggle();
        }
        verdict
    }

    /// Pure part of [`Self::key`]: the verdict and whether the hotkey fired.
    fn step(
        &mut self,
        bind: &[Linux],
        key: Linux,
        down: bool,
        modifier_down: impl Fn(Linux) -> bool,
    ) -> (Verdict, bool) {
        if !down {
            self.pressed.remove(&key);
            if self.last_down == Some(key) {
                self.last_down = None;
            }
            if self.swallowing == Some(key) {
                self.swallowing = None;
                return (Verdict::Swallow, false);
            }
            return (Verdict::Pass, false);
        }

        let repeat = self.last_down == Some(key);
        self.last_down = Some(key);
        if self.swallowing == Some(key) {
            return (Verdict::Swallow, false);
        }
        if !is_modifier(key) {
            self.pressed.insert(key);
        }
        if repeat || bind.is_empty() || !bind.contains(&key) {
            return (Verdict::Pass, false);
        }
        let all_down = bind.iter().all(|&k| {
            k == key
                || if is_modifier(k) {
                    modifier_down(k)
                } else {
                    self.pressed.contains(&k)
                }
        });
        if !all_down {
            return (Verdict::Pass, false);
        }
        // a modifier is never swallowed: applications would see it stuck
        if is_modifier(key) {
            (Verdict::Pass, true)
        } else {
            self.swallowing = Some(key);
            (Verdict::Swallow, true)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Linux::*;

    const BIND: [Linux; 3] = [KeyLeftCtrl, KeyLeftAlt, KeyK];

    fn mods(down: &'static [Linux]) -> impl Fn(Linux) -> bool {
        move |k| down.contains(&k)
    }

    #[test]
    fn letter_chord_fires_once_and_swallows_the_letter() {
        let mut m = HotkeyMatcher::default();
        let held = &[KeyLeftCtrl, KeyLeftAlt];
        assert_eq!(
            m.step(&BIND, KeyLeftCtrl, true, mods(held)),
            (Verdict::Pass, false)
        );
        assert_eq!(
            m.step(&BIND, KeyLeftAlt, true, mods(held)),
            (Verdict::Pass, false)
        );
        assert_eq!(
            m.step(&BIND, KeyK, true, mods(held)),
            (Verdict::Swallow, true)
        );
        // auto-repeat of K: swallowed, no second toggle
        assert_eq!(
            m.step(&BIND, KeyK, true, mods(held)),
            (Verdict::Swallow, false)
        );
        assert_eq!(
            m.step(&BIND, KeyK, false, mods(held)),
            (Verdict::Swallow, false)
        );
        // the next K press is ordinary typing again unless the chord is held
        assert_eq!(m.step(&BIND, KeyK, true, mods(&[])), (Verdict::Pass, false));
    }

    #[test]
    fn missing_modifier_does_not_fire() {
        let mut m = HotkeyMatcher::default();
        assert_eq!(
            m.step(&BIND, KeyK, true, mods(&[KeyLeftCtrl])),
            (Verdict::Pass, false)
        );
    }

    #[test]
    fn modifier_only_chord_fires_on_the_modifier_and_passes_it() {
        let bind = [KeyLeftCtrl, KeyLeftAlt, KeyLeftMeta];
        let mut m = HotkeyMatcher::default();
        let held = &[KeyLeftCtrl, KeyLeftAlt];
        assert_eq!(
            m.step(&bind, KeyLeftCtrl, true, mods(held)),
            (Verdict::Pass, false)
        );
        assert_eq!(
            m.step(&bind, KeyLeftAlt, true, mods(held)),
            (Verdict::Pass, false)
        );
        assert_eq!(
            m.step(&bind, KeyLeftMeta, true, mods(held)),
            (Verdict::Pass, true)
        );
    }

    #[test]
    fn stale_modifier_state_is_not_trusted() {
        // Ctrl's key-up was lost; the live check says it is not down
        let mut m = HotkeyMatcher::default();
        m.step(&BIND, KeyLeftCtrl, true, mods(&[]));
        assert_eq!(
            m.step(&BIND, KeyK, true, mods(&[KeyLeftAlt])),
            (Verdict::Pass, false)
        );
    }

    #[test]
    fn empty_bind_never_fires() {
        let mut m = HotkeyMatcher::default();
        assert_eq!(m.step(&[], KeyK, true, mods(&[])), (Verdict::Pass, false));
    }
}
