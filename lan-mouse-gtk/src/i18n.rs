//! boundtree: Russian interface.
//!
//! English text is the key: [`tr`] (and the `tr!` macro) look it up in
//! [`RU`] when the interface is Russian and fall back to the English text
//! otherwise. Text that comes from the `.ui` templates is translated after a
//! widget is built, by [`translate_tree`].
//!
//! The interface is English unless Russian was picked in the settings (kept
//! in the `language` file next to the config, read once at start, so a new
//! choice shows after a restart); `BOUNDTREE_LANG=en` or `=ru` overrides
//! both. Only text that is shown is
//! translated: config values, IPC and logs stay English, so nothing may parse
//! a displayed string back into a setting.

use std::{collections::HashMap, fmt::Display, sync::OnceLock};

use adw::prelude::*;
use gtk::{gio, glib};

/// Translate `$text` (a string literal) and fill its `{}` placeholders, in
/// order, with the following arguments. Returns a `String`.
macro_rules! tr {
    ($text:literal $(,)?) => {
        $crate::i18n::tr($text).to_string()
    };
    ($text:literal, $($arg:expr),+ $(,)?) => {
        $crate::i18n::fill(
            $crate::i18n::tr($text),
            &[$(&$arg as &dyn ::std::fmt::Display),+],
        )
    };
}

/// English → Russian. Keys must match the English text exactly, including
/// case and punctuation; `{}` marks where an argument goes.
const RU: &[(&str, &str)] = &[
    // updates
    ("updates", "обновления"),
    ("installed version {}", "установлена версия {}"),
    ("Check for updates", "Проверить обновления"),
    ("boundtree {} installed", "boundtree {} установлен"),
    ("Restart", "Перезапустить"),
    (
        "boundtree {} is the latest version",
        "boundtree {} — последняя версия",
    ),
    (
        "Could not check for updates: {}",
        "Не удалось проверить обновления: {}",
    ),
    // menu bar, tray
    ("Open boundtree", "Открыть boundtree"),
    ("Cursor crossing", "Переход курсора"),
    ("Quit boundtree", "Выйти из boundtree"),
    ("Quit", "Выйти"),
    ("_File", "_Файл"),
    ("_Close window", "_Закрыть окно"),
    // toasts
    ("device connected: {}", "устройство подключено: {}"),
    (
        "device entered: {} ({})",
        "курсор пришёл с устройства: {} ({})",
    ),
    ("{} disconnected", "{} отключилось"),
    // main window
    (
        "easily use your mouse and keyboard on multiple computers",
        "мышь и клавиатура сразу на нескольких компьютерах",
    ),
    ("Capture / Emulation Status", "Захват и эмуляция ввода"),
    ("input capture is disabled", "захват ввода выключен"),
    (
        "required for outgoing and incoming connections",
        "нужен для исходящих и входящих подключений",
    ),
    ("Reenable", "Включить снова"),
    ("input emulation is disabled", "эмуляция ввода выключена"),
    (
        "required for incoming connections",
        "нужна для входящих подключений",
    ),
    ("relaunch required", "нужен перезапуск"),
    (
        "Accessibility granted — restart to activate capture and emulation",
        "доступ «Универсальный доступ» выдан — перезапусти, чтобы включить захват и эмуляцию",
    ),
    (
        "grant Accessibility permission to enable",
        "дай доступ «Универсальный доступ», чтобы включить",
    ),
    ("Relaunch", "Перезапустить"),
    ("Grant", "Выдать"),
    (
        "Failed to relaunch boundtree",
        "Не удалось перезапустить boundtree",
    ),
    ("General", "Общие"),
    ("hostname &amp; port", "имя компьютера и порт"),
    (
        "<span font_style=\"italic\" font_weight=\"light\" foreground=\"darkgrey\">could not determine hostname</span>",
        "<span font_style=\"italic\" font_weight=\"light\" foreground=\"darkgrey\">не удалось определить имя компьютера</span>",
    ),
    ("certificate fingerprint", "отпечаток сертификата"),
    ("return hotkey", "хоткей возврата"),
    (
        "brings the cursor back to this computer",
        "возвращает курсор на этот компьютер",
    ),
    (
        "{} — brings the cursor back to this computer",
        "{} — возвращает курсор на этот компьютер",
    ),
    ("Change", "Изменить"),
    ("cursor crossing", "переход курсора"),
    (
        "move the cursor to other computers across the screen edge",
        "курсор уходит на другие компьютеры через край экрана",
    ),
    ("crossing hotkey", "хоткей перехода"),
    (
        "not set — switches cursor crossing on and off",
        "не задан — включает и выключает переход курсора",
    ),
    (
        "{} — switches cursor crossing on and off",
        "{} — включает и выключает переход курсора",
    ),
    ("center on hotkey return", "в центр при возврате хоткеем"),
    (
        "a hotkey brings the cursor back to the middle of the screen, not to the edge",
        "хоткей возвращает курсор в центр экрана, а не к краю",
    ),
    ("shared clipboard", "общий буфер обмена"),
    (
        "copy on one computer, paste on the other (needs to be on for both)",
        "копируешь на одном компьютере, вставляешь на другом (нужно включить на обоих)",
    ),
    ("control direction", "кто кем управляет"),
    ("both ways", "в обе стороны"),
    ("only from this computer", "только с этого компьютера"),
    ("only to this computer", "только на этот компьютер"),
    (
        "this computer controls others and others control it",
        "управляет другими, и другие — им",
    ),
    (
        "this computer controls others; they can not take over this one",
        "управляет другими, им — нельзя",
    ),
    (
        "others control this computer; its cursor stays on this screen",
        "им управляют, курсор не уходит",
    ),
    ("Connections", "Подключения"),
    ("Add", "Добавить"),
    ("No connections!", "Нет подключений!"),
    (
        "add a new client via the + button",
        "добавь клиента кнопкой «Добавить»",
    ),
    ("Incoming Connections", "Входящие подключения"),
    ("Authorize", "Разрешить"),
    ("no devices registered!", "нет разрешённых устройств!"),
    (
        "authorize a new device via the \"Authorize\" button",
        "разреши новое устройство кнопкой «Разрешить»",
    ),
    // hotkey dialog
    ("Return hotkey", "Хоткей возврата"),
    ("Crossing hotkey", "Хоткей перехода"),
    (
        "Hold Ctrl, Alt/Option or Cmd/Win and press a key,",
        "Зажми Ctrl, Alt/Option или Cmd/Win и нажми клавишу,",
    ),
    (
        "or hold only modifier keys and let go.",
        "или зажми только модификаторы и отпусти.",
    ),
    ("Esc cancels.", "Esc — отмена."),
    ("Reset to default", "Сбросить по умолчанию"),
    ("Remove", "Убрать"),
    ("Cancel", "Отмена"),
    (
        "Use at least two keys, one of them Ctrl, Alt/Option or Cmd/Win.",
        "Нужно минимум две клавиши, одна из них — Ctrl, Alt/Option или Cmd/Win.",
    ),
    (
        "{} overlaps the crossing hotkey. Pick another combination.",
        "{} пересекается с хоткеем перехода. Выбери другую комбинацию.",
    ),
    (
        "{} overlaps the return hotkey. Pick another combination.",
        "{} пересекается с хоткеем возврата. Выбери другую комбинацию.",
    ),
    (
        "This key cannot be used in a hotkey.",
        "Эту клавишу нельзя использовать в хоткее.",
    ),
    // client rows
    ("enable", "включить"),
    ("resolve host", "определить адрес"),
    ("hostname", "имя компьютера"),
    ("port", "порт"),
    ("position", "положение"),
    ("Left", "Слева"),
    ("Right", "Справа"),
    ("Top", "Сверху"),
    ("Bottom", "Снизу"),
    ("delete this client", "удалить этого клиента"),
    ("no hostname!", "нет имени!"),
    (
        "no ip addresses associated with this client",
        "у этого клиента нет IP-адресов",
    ),
    (
        "Peer version: unknown · Ours: {}",
        "Версия на другом компьютере: неизвестна · у нас: {}",
    ),
    (
        "Peer version: {} · matched",
        "Версия на другом компьютере: {} · совпадает",
    ),
    (
        "Peer version: {} · Ours: {}",
        "Версия на другом компьютере: {} · у нас: {}",
    ),
    // authorized keys
    ("revoke authorization", "отозвать разрешение"),
    // authorization window
    ("Unauthorized Device", "Неразрешённое устройство"),
    ("Unverified Device", "Непроверенное устройство"),
    (
        "An unauthorized Device is trying to connect. Do you want to authorize this Device?",
        "Неразрешённое устройство пытается подключиться. Разрешить ему доступ?",
    ),
    ("sha256 fingerprint", "отпечаток sha256"),
    (
        "“{}”, the device this one connects to, presented a certificate that is not on the authorized list, so nothing was sent to it.",
        "«{}» — устройство, к которому подключается этот компьютер, — предъявило сертификат, которого нет в списке разрешённых, поэтому ему ничего не отправлено.",
    ),
    (
        "The device this one connects to presented a certificate that is not on the authorized list, so nothing was sent to it.",
        "Устройство, к которому подключается этот компьютер, предъявило сертификат, которого нет в списке разрешённых, поэтому ему ничего не отправлено.",
    ),
    (
        "Compare the fingerprint below with the certificate fingerprint shown in boundtree on that device and authorize only if they match. If these two devices already worked together, an unexpected prompt can mean another device is pretending to be it.",
        "Сравни отпечаток ниже с отпечатком сертификата в boundtree на том устройстве и разрешай, только если они совпадают. Если эти два устройства уже работали вместе, неожиданный запрос может значить, что за него выдаёт себя другое устройство.",
    ),
    (
        "Authorizing also lets that device control this one.",
        "Разрешив, ты также даёшь тому устройству управлять этим.",
    ),
    // fingerprint window
    (
        "Add Certificate Fingerprint",
        "Добавить отпечаток сертификата",
    ),
    (
        "The certificate fingerprint serves as a unique identifier for your device.",
        "Отпечаток сертификата — уникальный идентификатор твоего устройства.",
    ),
    (
        "You can find it under the `General` section of the device you want to connect",
        "Его можно найти в разделе «Общие» на устройстве, которое хочешь подключить",
    ),
    ("description", "описание"),
    ("Confirm", "Подтвердить"),
    ("language", "язык"),
    (
        "The language changes after a restart",
        "Язык сменится после перезапуска",
    ),
    (
        "Could not save the language: {}",
        "Не удалось сохранить язык: {}",
    ),
];

static RUSSIAN: OnceLock<bool> = OnceLock::new();

/// Whether the interface is shown in Russian.
pub(crate) fn russian() -> bool {
    *RUSSIAN.get_or_init(|| {
        let lang = std::env::var("BOUNDTREE_LANG")
            .ok()
            .filter(|lang| !lang.is_empty())
            .or_else(stored_language);
        log::debug!("interface language: {lang:?}");
        lang.is_some_and(|lang| is_russian(&lang))
    })
}

/// Whether Russian is the language picked in the settings.
pub(crate) fn russian_picked() -> bool {
    stored_language().is_some_and(|lang| is_russian(&lang))
}

/// Remember the picked language for the next start.
pub(crate) fn pick_russian(russian: bool) -> std::io::Result<()> {
    let path = language_file().ok_or_else(|| std::io::Error::other("no config directory"))?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, if russian { "ru\n" } else { "en\n" })
}

fn stored_language() -> Option<String> {
    let text = std::fs::read_to_string(language_file()?).ok()?;
    Some(text.trim().to_owned())
}

/// `language` in the daemon's default config directory. The daemon only
/// watches `config.toml` there, so this file is the GUI's own.
fn language_file() -> Option<std::path::PathBuf> {
    #[cfg(unix)]
    let dir = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|dir| !dir.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| Some(std::path::PathBuf::from(std::env::var_os("HOME")?).join(".config")))?;
    #[cfg(not(unix))]
    let dir = std::env::var_os("LOCALAPPDATA")
        .filter(|dir| !dir.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| {
            Some(std::path::PathBuf::from(std::env::var_os("USERPROFILE")?).join(".config"))
        })?;
    Some(dir.join("boundtree").join("language"))
}

fn is_russian(lang: &str) -> bool {
    lang.get(..2)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("ru"))
}

fn table() -> &'static HashMap<&'static str, &'static str> {
    static TABLE: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
    TABLE.get_or_init(|| RU.iter().copied().collect())
}

/// The shown form of `en`.
pub(crate) fn tr(en: &'static str) -> &'static str {
    if russian() {
        lookup(en).unwrap_or(en)
    } else {
        en
    }
}

fn lookup(en: &str) -> Option<&'static str> {
    table().get(en).copied()
}

/// Replace each `{}` in `template` with the next argument.
pub(crate) fn fill(template: &str, args: &[&dyn Display]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut args = args.iter();
    let mut rest = template;
    while let Some(at) = rest.find("{}") {
        out.push_str(&rest[..at]);
        match args.next() {
            Some(arg) => out.push_str(&arg.to_string()),
            None => out.push_str("{}"),
        }
        rest = &rest[at + 2..];
    }
    out.push_str(rest);
    debug_assert!(
        args.next().is_none(),
        "more arguments than {{}} in {template:?}"
    );
    out
}

/// String properties that carry text from the `.ui` templates.
const TEXT_PROPERTIES: [&str; 6] = [
    "title",
    "subtitle",
    "label",
    "description",
    "tooltip-text",
    "placeholder-text",
];

/// Translate the template text of `root` and everything inside it. Call it
/// once, right after the widget is built and before code sets its own text.
pub(crate) fn translate_tree(root: &impl IsA<gtk::Widget>) {
    if russian() {
        translate_widget(root.as_ref());
    }
}

fn translate_widget(widget: &gtk::Widget) {
    translate_properties(widget.upcast_ref());
    if let Some(combo) = widget.downcast_ref::<adw::ComboRow>() {
        if let Some(list) = combo.model().and_downcast::<gtk::StringList>() {
            translate_string_list(&list);
        }
    }
    if let Some(button) = widget.downcast_ref::<gtk::MenuButton>() {
        if let Some(menu) = button.menu_model() {
            button.set_menu_model(Some(&translated_menu(&menu)));
        }
    }
    let mut child = widget.first_child();
    while let Some(widget) = child {
        translate_widget(&widget);
        child = widget.next_sibling();
    }
}

fn translate_properties(object: &glib::Object) {
    for name in TEXT_PROPERTIES {
        let Some(spec) = object.find_property(name) else {
            continue;
        };
        let flags = spec.flags();
        // reading an unreadable or writing a construct-only property panics
        if spec.value_type() != glib::Type::STRING
            || !flags.contains(glib::ParamFlags::READWRITE)
            || flags.contains(glib::ParamFlags::CONSTRUCT_ONLY)
        {
            continue;
        }
        let Ok(Some(text)) = object.property_value(name).get::<Option<String>>() else {
            continue;
        };
        if let Some(russian) = lookup(&text) {
            object.set_property(name, russian);
        }
    }
}

fn translate_string_list(list: &gtk::StringList) {
    let items: Vec<String> = (0..list.n_items())
        .filter_map(|i| list.string(i))
        .map(|text| lookup(&text).map_or_else(|| text.to_string(), str::to_owned))
        .collect();
    let items: Vec<&str> = items.iter().map(String::as_str).collect();
    list.splice(0, list.n_items(), &items);
}

/// A copy of a menu with translated labels; every other attribute and link
/// (targets, icons, sections, submenus) is kept, and links are translated too.
fn translated_menu(menu: &gio::MenuModel) -> gio::Menu {
    let out = gio::Menu::new();
    for i in 0..menu.n_items() {
        let item = gio::MenuItem::from_model(menu, i);
        let label = item
            .attribute_value("label", Some(glib::VariantTy::STRING))
            .and_then(|v| v.get::<String>());
        if let Some(russian) = label.as_deref().and_then(lookup) {
            item.set_label(Some(russian));
        }
        for link in [gio::MENU_LINK_SECTION, gio::MENU_LINK_SUBMENU] {
            if let Some(inner) = item.link(link) {
                item.set_link(link, Some(&translated_menu(&inner)));
            }
        }
        out.append_item(&item);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fill_puts_arguments_in_order() {
        assert_eq!(fill("a {} b {}", &[&1, &"x"]), "a 1 b x");
        assert_eq!(fill("no args", &[]), "no args");
        assert_eq!(fill("{} {}", &[&1]), "1 {}");
    }

    #[test]
    fn russian_detection() {
        assert!(is_russian("ru"));
        assert!(is_russian("ru-RU"));
        assert!(is_russian("RU_ru.UTF-8"));
        assert!(!is_russian("en-RU"));
        assert!(!is_russian("r"));
        assert!(!is_russian(""));
    }

    #[test]
    fn table_has_no_duplicates_and_keeps_placeholders() {
        let mut seen = std::collections::HashSet::new();
        for (en, ru) in RU {
            assert!(seen.insert(en), "duplicate key {en:?}");
            assert_eq!(
                en.matches("{}").count(),
                ru.matches("{}").count(),
                "placeholders differ for {en:?}"
            );
            assert!(!ru.is_empty(), "empty translation for {en:?}");
        }
    }

    fn unescape_xml(text: &str) -> String {
        let mut out = String::new();
        let mut rest = text;
        while let Some(at) = rest.find('&') {
            out.push_str(&rest[..at]);
            rest = &rest[at..];
            let Some(semi) = rest.find(';') else { break };
            let entity = &rest[1..semi];
            let decoded = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ => entity
                    .strip_prefix("#x")
                    .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                    .or_else(|| entity.strip_prefix('#').and_then(|n| n.parse().ok()))
                    .and_then(char::from_u32),
            };
            match decoded {
                Some(c) => {
                    out.push(c);
                    rest = &rest[semi + 1..];
                }
                None => {
                    out.push('&');
                    rest = &rest[1..];
                }
            }
        }
        out.push_str(rest);
        out
    }

    /// Shown text of a template: values of the translated properties, menu
    /// labels and list items, after XML decoding.
    fn template_texts(xml: &str) -> Vec<String> {
        // drop comments
        let mut text = String::new();
        let mut rest = xml;
        while let Some(at) = rest.find("<!--") {
            text.push_str(&rest[..at]);
            rest = rest[at..]
                .find("-->")
                .map_or("", |end| &rest[at + end + 3..]);
        }
        text.push_str(rest);

        let mut found = Vec::new();
        for (open, close, names) in [
            ("<property name=\"", "</property>", &TEXT_PROPERTIES[..]),
            ("<attribute name=\"", "</attribute>", &["label"][..]),
        ] {
            let mut rest = text.as_str();
            while let Some(at) = rest.find(open) {
                rest = &rest[at + open.len()..];
                let Some(quote) = rest.find('"') else { break };
                let name = &rest[..quote];
                let Some(tag_end) = rest.find('>') else { break };
                if rest[..tag_end].ends_with('/') || !names.contains(&name) {
                    continue;
                }
                let value = &rest[tag_end + 1..];
                let Some(end) = value.find(close) else { break };
                found.push(unescape_xml(&value[..end]));
            }
        }
        let mut rest = text.as_str();
        while let Some(at) = rest.find("<item>") {
            rest = &rest[at + 6..];
            let Some(end) = rest.find("</item>") else {
                break;
            };
            found.push(unescape_xml(&rest[..end]));
        }
        found
    }

    fn files(dir: &std::path::Path, extension: &str, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files(&path, extension, out);
            } else if path.extension().is_some_and(|e| e == extension) {
                out.push(path);
            }
        }
    }

    #[test]
    fn template_text_is_translated() {
        let mut paths = Vec::new();
        files(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("resources"),
            "ui",
            &mut paths,
        );
        assert!(!paths.is_empty(), "no templates found");
        let mut checked = 0;
        for path in paths {
            let xml = std::fs::read_to_string(&path).unwrap();
            for text in template_texts(&xml) {
                let text = text.trim();
                if text.is_empty()
                    || text == "boundtree"
                    || text.chars().all(|c| c.is_ascii_digit())
                    || text.contains('<')
                {
                    continue;
                }
                checked += 1;
                assert!(
                    lookup(text).is_some(),
                    "{}: no translation for {text:?}",
                    path.display()
                );
            }
        }
        assert!(checked > 50, "scanner found only {checked} texts");
        // the one shown text with markup
        assert!(lookup(
            "<span font_style=\"italic\" font_weight=\"light\" foreground=\"darkgrey\">could not determine hostname</span>"
        )
        .is_some());
    }

    /// The text of a Rust string literal that starts at `src` (after its
    /// opening quote), and what follows the closing quote.
    fn rust_literal(src: &str) -> Option<(String, &str)> {
        let mut out = String::new();
        let mut chars = src.char_indices();
        while let Some((i, c)) = chars.next() {
            match c {
                '"' => return Some((out, &src[i + 1..])),
                '\\' => match chars.next()?.1 {
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    '"' => out.push('"'),
                    '\'' => out.push('\''),
                    '\\' => out.push('\\'),
                    'u' => {
                        let mut hex = String::new();
                        for (_, c) in chars.by_ref() {
                            match c {
                                '{' => {}
                                '}' => break,
                                c => hex.push(c),
                            }
                        }
                        out.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
                    }
                    // a backslash at the end of a line skips the indentation
                    '\n' => {
                        while let Some((_, c)) = chars.clone().next() {
                            if !c.is_whitespace() {
                                break;
                            }
                            chars.next();
                        }
                    }
                    _ => return None,
                },
                c => out.push(c),
            }
        }
        None
    }

    #[test]
    fn rust_literals_are_translated() {
        let mut paths = Vec::new();
        files(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            "rs",
            &mut paths,
        );
        let call = ["tr", "!("].concat();
        let mut checked = 0;
        for path in paths {
            if path.file_name().is_some_and(|name| name == "i18n.rs") {
                continue;
            }
            let src = std::fs::read_to_string(&path).unwrap();
            let mut rest = src.as_str();
            while let Some(at) = rest.find(&call) {
                let before = rest[..at].chars().next_back();
                rest = &rest[at + call.len()..];
                if before.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                    continue;
                }
                let Some(literal) = rest.trim_start().strip_prefix('"') else {
                    continue;
                };
                let (text, _) = rust_literal(literal)
                    .unwrap_or_else(|| panic!("{}: unreadable tr! literal", path.display()));
                checked += 1;
                assert!(
                    lookup(&text).is_some(),
                    "{}: no translation for {text:?}",
                    path.display()
                );
            }
        }
        assert!(checked > 20, "scanner found only {checked} literals");
    }

    #[test]
    fn xml_entities() {
        assert_eq!(unescape_xml("a &#38;amp; b"), "a &amp; b");
        assert_eq!(unescape_xml("&lt;b&gt; &quot;x&quot;"), "<b> \"x\"");
        assert_eq!(unescape_xml("fish & chips"), "fish & chips");
    }
}
