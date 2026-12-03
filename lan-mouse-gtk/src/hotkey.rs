//! boundtree: release-hotkey editing — map GDK key events to the Linux evdev
//! codes the daemon uses (`input_event::scancode::Linux`) and back to names.

use gtk::gdk::{self, Key, prelude::DisplayExtManual};

/// (evdev code, display name). Letters, digits and F1-F10 are handled separately.
const NAMED: &[(u32, &str)] = &[
    (1, "Esc"),
    (12, "-"),
    (13, "="),
    (14, "Backspace"),
    (15, "Tab"),
    (26, "["),
    (27, "]"),
    (28, "Enter"),
    (29, "Ctrl"),
    (39, ";"),
    (40, "'"),
    (41, "`"),
    (42, "Shift"),
    (43, "\\"),
    (51, ","),
    (52, "."),
    (53, "/"),
    (54, "Right Shift"),
    (56, ALT),
    (57, "Space"),
    (58, "Caps Lock"),
    (70, "Scroll Lock"),
    (87, "F11"),
    (88, "F12"),
    (97, "Right Ctrl"),
    (99, "Print Screen"),
    (100, RIGHT_ALT),
    (102, "Home"),
    (103, "Up"),
    (104, "Page Up"),
    (105, "Left"),
    (106, "Right"),
    (107, "End"),
    (108, "Down"),
    (109, "Page Down"),
    (110, "Insert"),
    (111, "Delete"),
    (119, "Pause"),
    (125, META),
    (126, RIGHT_META),
];

#[cfg(target_os = "macos")]
const ALT: &str = "Option";
#[cfg(not(target_os = "macos"))]
const ALT: &str = "Alt";
#[cfg(target_os = "macos")]
const RIGHT_ALT: &str = "Right Option";
#[cfg(not(target_os = "macos"))]
const RIGHT_ALT: &str = "Right Alt";
#[cfg(target_os = "macos")]
const META: &str = "Cmd";
#[cfg(windows)]
const META: &str = "Win";
#[cfg(not(any(target_os = "macos", windows)))]
const META: &str = "Super";
#[cfg(target_os = "macos")]
const RIGHT_META: &str = "Right Cmd";
#[cfg(windows)]
const RIGHT_META: &str = "Right Win";
#[cfg(not(any(target_os = "macos", windows)))]
const RIGHT_META: &str = "Right Super";

/// evdev codes of the letter keys a..z (QWERTY positions).
const LETTERS: [u32; 26] = [
    30, 48, 46, 32, 18, 33, 34, 35, 23, 36, 37, 38, 50, 49, 24, 25, 16, 19, 31, 20, 22, 47, 17, 45,
    21, 44,
];
/// evdev codes of 1..9, 0.
const DIGITS: [u32; 10] = [2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
/// Ctrl, Alt/Option, Cmd/Win (left and right). Shift and AltGr do not count:
/// with them a chord would fire on ordinary typing.
const CHORD_MODIFIERS: [u32; 5] = [29, 97, 56, 125, 126];

/// Display name of one evdev code.
pub(crate) fn key_name(code: u32) -> String {
    if let Some(i) = LETTERS.iter().position(|&c| c == code) {
        return ((b'A' + i as u8) as char).to_string();
    }
    if let Some(i) = DIGITS.iter().position(|&c| c == code) {
        return ((i + 1) % 10).to_string();
    }
    if (59..=68).contains(&code) {
        return format!("F{}", code - 58);
    }
    if let Some((_, name)) = KEYPAD.iter().find(|(c, _)| *c == code) {
        return format!("Num {name}");
    }
    NAMED
        .iter()
        .find(|(c, _)| *c == code)
        .map(|(_, name)| name.to_string())
        .unwrap_or_else(|| format!("key {code}"))
}

/// "Ctrl + Shift + Alt + Win"
pub(crate) fn chord_name(codes: &[u32]) -> String {
    codes
        .iter()
        .map(|&c| key_name(c))
        .collect::<Vec<_>>()
        .join(" + ")
}

/// A usable hotkey: at least two keys, one of them Ctrl, Alt/Option or
/// Cmd/Win, so that plain typing can never trigger it by accident.
/// Keep in sync with `valid_release_bind` in the daemon (src/service.rs).
pub(crate) fn is_valid_chord(codes: &[u32]) -> bool {
    codes.len() >= 2 && codes.iter().any(|c| CHORD_MODIFIERS.contains(c))
}

/// Ctrl, Shift, Alt/Option/AltGr, Cmd/Win: keys that are held, not typed.
pub(crate) fn is_modifier(code: u32) -> bool {
    matches!(code, 29 | 97 | 42 | 54 | 56 | 100 | 125 | 126)
}

/// Two hotkeys clash when one is contained in the other: holding the
/// larger one would also fire the smaller one. Keep in sync with
/// `binds_overlap` in the daemon (src/service.rs).
pub(crate) fn binds_overlap(a: &[u32], b: &[u32]) -> bool {
    !a.is_empty()
        && !b.is_empty()
        && (a.iter().all(|k| b.contains(k)) || b.iter().all(|k| a.contains(k)))
}

/// Map a key event to an evdev code. Falls back to the other keyboard
/// groups of the same physical key, so letters work on e.g. a Russian layout.
pub(crate) fn code_for_event(keyval: Key, keycode: u32) -> Option<u32> {
    code_for_keyval(keyval).or_else(|| {
        gdk::Display::default()?
            .map_keycode(keycode)?
            .into_iter()
            .find_map(|(_, keyval)| code_for_keyval(keyval))
    })
}

/// Numpad keys (evdev code, label): matched before the character fallback,
/// which would otherwise turn them into main-row codes.
const KEYPAD: &[(u32, &str)] = &[
    (55, "*"),
    (71, "7"),
    (72, "8"),
    (73, "9"),
    (74, "-"),
    (75, "4"),
    (76, "5"),
    (77, "6"),
    (78, "+"),
    (79, "1"),
    (80, "2"),
    (81, "3"),
    (82, "0"),
    (83, "."),
    (96, "Enter"),
    (98, "/"),
];

fn code_for_keyval(keyval: Key) -> Option<u32> {
    let code = match keyval {
        Key::KP_Multiply => 55,
        Key::KP_7 | Key::KP_Home => 71,
        Key::KP_8 | Key::KP_Up => 72,
        Key::KP_9 | Key::KP_Page_Up => 73,
        Key::KP_Subtract => 74,
        Key::KP_4 | Key::KP_Left => 75,
        Key::KP_5 | Key::KP_Begin => 76,
        Key::KP_6 | Key::KP_Right => 77,
        Key::KP_Add => 78,
        Key::KP_1 | Key::KP_End => 79,
        Key::KP_2 | Key::KP_Down => 80,
        Key::KP_3 | Key::KP_Page_Down => 81,
        Key::KP_0 | Key::KP_Insert => 82,
        Key::KP_Decimal | Key::KP_Delete => 83,
        Key::KP_Enter => 96,
        Key::KP_Divide => 98,
        Key::Control_L => 29,
        Key::Control_R => 97,
        Key::Shift_L => 42,
        Key::Shift_R => 54,
        Key::Alt_L => 56,
        Key::Alt_R | Key::ISO_Level3_Shift => 100,
        Key::Meta_L | Key::Super_L | Key::Hyper_L => 125,
        Key::Meta_R | Key::Super_R | Key::Hyper_R => 126,
        Key::Escape => 1,
        Key::BackSpace => 14,
        Key::Tab | Key::ISO_Left_Tab => 15,
        Key::Return => 28,
        Key::space => 57,
        Key::Caps_Lock => 58,
        Key::Scroll_Lock => 70,
        Key::Print => 99,
        Key::Pause => 119,
        Key::Home => 102,
        Key::Up => 103,
        Key::Page_Up => 104,
        Key::Left => 105,
        Key::Right => 106,
        Key::End => 107,
        Key::Down => 108,
        Key::Page_Down => 109,
        Key::Insert => 110,
        Key::Delete => 111,
        Key::F1 => 59,
        Key::F2 => 60,
        Key::F3 => 61,
        Key::F4 => 62,
        Key::F5 => 63,
        Key::F6 => 64,
        Key::F7 => 65,
        Key::F8 => 66,
        Key::F9 => 67,
        Key::F10 => 68,
        Key::F11 => 87,
        Key::F12 => 88,
        _ => {
            let c = keyval.to_lower().to_unicode()?;
            return match c {
                'a'..='z' => Some(LETTERS[(c as u8 - b'a') as usize]),
                '1'..='9' => Some(DIGITS[(c as u8 - b'1') as usize]),
                '0' => Some(DIGITS[9]),
                // shifted digits on a US layout
                '!' => Some(DIGITS[0]),
                '@' => Some(DIGITS[1]),
                '#' => Some(DIGITS[2]),
                '$' => Some(DIGITS[3]),
                '%' => Some(DIGITS[4]),
                '^' => Some(DIGITS[5]),
                '&' => Some(DIGITS[6]),
                '*' => Some(DIGITS[7]),
                '(' => Some(DIGITS[8]),
                ')' => Some(DIGITS[9]),
                '-' | '_' => Some(12),
                '=' | '+' => Some(13),
                '[' | '{' => Some(26),
                ']' | '}' => Some(27),
                ';' | ':' => Some(39),
                '\'' | '"' => Some(40),
                '`' | '~' => Some(41),
                '\\' | '|' => Some(43),
                ',' | '<' => Some(51),
                '.' | '>' => Some(52),
                '/' | '?' => Some(53),
                _ => None,
            };
        }
    };
    Some(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_bind_has_readable_name() {
        // KeyLeftCtrl, KeyLeftShift, KeyLeftMeta, KeyLeftAlt
        let name = chord_name(&[29, 42, 125, 56]);
        assert!(name.starts_with("Ctrl + Shift + "));
        assert_eq!(name.split(" + ").count(), 4);
    }

    #[test]
    fn letters_digits_and_fkeys_have_names() {
        assert_eq!(key_name(30), "A");
        assert_eq!(key_name(44), "Z");
        assert_eq!(key_name(2), "1");
        assert_eq!(key_name(11), "0");
        assert_eq!(key_name(59), "F1");
        assert_eq!(key_name(88), "F12");
    }

    #[test]
    fn keyvals_map_to_evdev_codes() {
        assert_eq!(code_for_keyval(Key::a), Some(30));
        assert_eq!(code_for_keyval(Key::A), Some(30));
        assert_eq!(code_for_keyval(Key::z), Some(44));
        assert_eq!(code_for_keyval(Key::exclam), Some(2));
        assert_eq!(code_for_keyval(Key::Control_L), Some(29));
        assert_eq!(code_for_keyval(Key::Super_L), Some(125));
        assert_eq!(code_for_keyval(Key::Cyrillic_ef), None);
    }

    #[test]
    fn chord_needs_a_modifier_and_two_keys() {
        assert!(is_valid_chord(&[29, 57])); // Ctrl + Space
        assert!(is_valid_chord(&[125, 56])); // Cmd + Option
        assert!(!is_valid_chord(&[30])); // A
        assert!(!is_valid_chord(&[30, 31])); // A + S
        assert!(!is_valid_chord(&[29])); // Ctrl alone
        assert!(!is_valid_chord(&[42, 30])); // Shift + A: any capital A
        assert!(!is_valid_chord(&[100, 18])); // AltGr + E
    }

    #[test]
    fn overlap_and_modifiers() {
        assert!(binds_overlap(&[29, 56, 125], &[29, 56, 125, 37]));
        assert!(binds_overlap(&[29, 56], &[29, 56]));
        assert!(!binds_overlap(&[29, 56, 125], &[29, 42, 37]));
        assert!(!binds_overlap(&[], &[29, 56]));
        assert!(is_modifier(125) && is_modifier(100));
        assert!(!is_modifier(30) && !is_modifier(58));
    }

    #[test]
    fn numpad_keeps_its_own_codes() {
        assert_eq!(code_for_keyval(Key::KP_1), Some(79));
        assert_eq!(code_for_keyval(Key::KP_Add), Some(78));
        assert_eq!(code_for_keyval(Key::KP_Enter), Some(96));
        assert_eq!(code_for_keyval(Key::Return), Some(28));
        assert_eq!(key_name(79), "Num 1");
    }
}
