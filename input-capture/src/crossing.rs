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
        Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use crate::Position;

use input_event::scancode::Linux;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

static CROSSING_ENABLED: AtomicBool = AtomicBool::new(true);
/// the persistent control-direction setting allows leaving this computer;
/// kept apart from `CROSSING_ENABLED` so the toggle hotkey can not override it
static OUTGOING_ALLOWED: AtomicBool = AtomicBool::new(true);
static TOGGLE_BIND: Mutex<Vec<Linux>> = Mutex::new(Vec::new());
/// whether `TOGGLE_BIND` is non-empty: keeps the lock off the keyboard hook
/// path while no toggle hotkey is set (the usual case)
static TOGGLE_BIND_SET: AtomicBool = AtomicBool::new(false);
static TOGGLE_TX: Mutex<Option<UnboundedSender<()>>> = Mutex::new(None);
/// set when the hotkey was pressed while captured: its keys are still held
/// as capture ends, and their auto-repeat must not toggle a second time
static PRESSED_WHILE_CAPTURED: AtomicBool = AtomicBool::new(false);

/// Whether the cursor may cross into another computer.
pub fn crossing_enabled() -> bool {
    CROSSING_ENABLED.load(Ordering::Relaxed)
}

/// Turn cursor crossing on or off. Releasing an active capture is up to the
/// caller.
pub fn set_crossing_enabled(enabled: bool) {
    CROSSING_ENABLED.store(enabled, Ordering::Relaxed);
}

/// Whether the control-direction setting lets the cursor leave this
/// computer at all. Releasing an active capture is up to the caller.
pub fn set_outgoing_allowed(allowed: bool) {
    OUTGOING_ALLOWED.store(allowed, Ordering::Relaxed);
}

/// Whether the local mouse may take the cursor to another computer right
/// now: crossing is switched on and the control direction allows it.
pub fn may_cross() -> bool {
    crossing_enabled() && OUTGOING_ALLOWED.load(Ordering::Relaxed)
}

/// How long an edge stays closed after the device behind it refused the
/// cursor. Without this the local mouse pushing against that edge would be
/// grabbed and let go again on every move.
const REFUSED_FOR: Duration = Duration::from_secs(3);
/// per edge: until when it is closed, in ms since `epoch()` (0: open)
static REFUSED_UNTIL: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

fn epoch() -> Instant {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    *EPOCH.get_or_init(Instant::now)
}

fn edge_index(pos: Position) -> usize {
    match pos {
        Position::Left => 0,
        Position::Right => 1,
        Position::Top => 2,
        Position::Bottom => 3,
    }
}

fn now_ms() -> u64 {
    epoch().elapsed().as_millis() as u64
}

/// The device behind `pos` refused control (it allows no incoming control):
/// the local mouse stops crossing that edge for a few seconds.
pub fn refuse_edge(pos: Position) {
    let until = now_ms() + REFUSED_FOR.as_millis() as u64;
    REFUSED_UNTIL[edge_index(pos)].store(until, Ordering::Relaxed);
}

/// Whether the local mouse must not cross `pos` because the device behind
/// it refused control a moment ago.
pub(crate) fn edge_refused(pos: Position) -> bool {
    let until = REFUSED_UNTIL[edge_index(pos)].load(Ordering::Relaxed);
    until != 0 && now_ms() < until
}

/// Set the hotkey that toggles crossing while the cursor is on this
/// computer; empty turns it off.
pub fn set_toggle_bind(keys: Vec<Linux>) {
    let mut bind = TOGGLE_BIND.lock().unwrap_or_else(|e| e.into_inner());
    TOGGLE_BIND_SET.store(!keys.is_empty(), Ordering::Relaxed);
    *bind = keys;
}

/// The toggle hotkey was pressed while the cursor was on another computer;
/// the local matcher ignores its keys until they are let go.
pub fn toggle_pressed_while_captured() {
    PRESSED_WHILE_CAPTURED.store(true, Ordering::Relaxed);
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
    /// the hotkey's keys are still held from a press handled while captured
    held_from_capture: bool,
    /// `held_from_capture` lapses at this time unless a key of the hotkey
    /// (a repeat) shows up: its key-up may have gone to the other device
    held_deadline: Option<std::time::Instant>,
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
        if !TOGGLE_BIND_SET.load(Ordering::Relaxed) {
            return Verdict::Pass;
        }
        // longer than the slowest macOS / Windows delay before auto-repeat
        const HOLD: std::time::Duration = std::time::Duration::from_millis(2500);
        let now = std::time::Instant::now();
        let bind = toggle_bind();
        if PRESSED_WHILE_CAPTURED.swap(false, Ordering::Relaxed) {
            self.held_from_capture = true;
            self.held_deadline = Some(now + HOLD);
        }
        if self.held_from_capture {
            match self.held_deadline {
                Some(deadline) if now > deadline => self.held_from_capture = false,
                _ if bind.contains(&key) => self.held_deadline = Some(now + HOLD),
                _ => {}
            }
        }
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
        if self.held_from_capture && bind.contains(&key) {
            // the press already toggled on the capture side: its repeats
            // neither toggle again nor reach applications. Done once the
            // trigger (or, for a modifier-only hotkey, any of its keys) is up.
            let trigger = !is_modifier(key) || bind.iter().all(|&k| is_modifier(k));
            if !down && trigger {
                self.held_from_capture = false;
            }
            let verdict = if is_modifier(key) {
                Verdict::Pass
            } else {
                Verdict::Swallow
            };
            return (verdict, false);
        }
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

    /// Regression: pressed while the cursor was on the other computer, the
    /// hotkey turned crossing off; the trigger's auto-repeat then reached
    /// the local matcher and turned it straight back on.
    #[test]
    fn repeat_after_a_press_while_captured_does_not_toggle_again() {
        let mut m = HotkeyMatcher {
            held_from_capture: true,
            ..Default::default()
        };
        let held = &[KeyLeftCtrl, KeyLeftAlt];
        assert_eq!(
            m.step(&BIND, KeyK, true, mods(held)),
            (Verdict::Swallow, false)
        );
        assert_eq!(
            m.step(&BIND, KeyK, true, mods(held)),
            (Verdict::Swallow, false)
        );
        // letting go of a modifier first does not end it while K repeats
        assert_eq!(
            m.step(&BIND, KeyLeftAlt, false, mods(&[KeyLeftCtrl])),
            (Verdict::Pass, false)
        );
        assert_eq!(
            m.step(&BIND, KeyK, true, mods(&[KeyLeftCtrl])),
            (Verdict::Swallow, false)
        );
        assert_eq!(
            m.step(&BIND, KeyK, false, mods(&[])),
            (Verdict::Swallow, false)
        );
        // a new press works again
        assert_eq!(
            m.step(&BIND, KeyK, true, mods(held)),
            (Verdict::Swallow, true)
        );
    }

    #[test]
    fn empty_bind_never_fires() {
        let mut m = HotkeyMatcher::default();
        assert_eq!(m.step(&[], KeyK, true, mods(&[])), (Verdict::Pass, false));
    }
}
