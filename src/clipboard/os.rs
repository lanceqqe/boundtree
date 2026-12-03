//! The OS clipboard, owned by one dedicated thread.
//!
//! The thread polls the system change counter (cheap, never reads content),
//! reads the clipboard at most once per change, and skips content that
//! password managers mark as concealed. Content written from a peer is
//! remembered so it is not sent straight back.

use std::{
    io,
    sync::{Arc, mpsc},
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};
use tokio::sync::watch;

#[cfg_attr(not(any(target_os = "macos", windows)), allow(unused_imports))]
use super::frame::{ClipContent, Image};

const POLL: Duration = Duration::from_millis(300);
/// a peer's content seen again this soon after writing it is our own echo
const ECHO_WINDOW: Duration = Duration::from_secs(2);
/// extra polls spent re-reading a clipboard that could not be read
const READ_RETRIES: u32 = 2;

pub(crate) enum OsCommand {
    /// put content received from a peer on the clipboard
    Write(ClipContent),
    /// shared clipboard switched on or off
    Enable(bool),
    Stop,
}

trait Platform {
    /// changes whenever anything is copied; reading it never reads content
    fn change_count(&mut self) -> u64;
    /// content a password manager asked clipboard tools to leave alone
    fn concealed(&mut self) -> bool;
    fn read(&mut self) -> Option<ClipContent>;
    fn write(&mut self, content: &ClipContent) -> bool;
}

fn digest(content: &ClipContent) -> [u8; 32] {
    let mut hash = Sha256::new();
    match content {
        ClipContent::Text(t) => {
            hash.update(b"text");
            hash.update(t.as_bytes());
        }
        ClipContent::Image(i) => {
            hash.update(b"image");
            hash.update(i.width.to_be_bytes());
            hash.update(i.height.to_be_bytes());
            hash.update(&i.rgba);
        }
        ClipContent::Files(paths) => {
            hash.update(b"files");
            for p in paths {
                hash.update(p.as_os_str().as_encoded_bytes());
                hash.update([0]);
            }
        }
    }
    hash.finalize().into()
}

#[cfg(any(target_os = "macos", windows))]
/// What to share, in order of preference. Files first: Finder also puts a
/// copied file's name on the clipboard as text. Text before images: Office
/// and browsers put a picture of copied text next to it.
fn read_with(clipboard: &mut arboard::Clipboard) -> Option<ClipContent> {
    match clipboard.get().file_list() {
        Ok(files) if !files.is_empty() => return Some(ClipContent::Files(files)),
        Ok(_) | Err(arboard::Error::ContentNotAvailable) => {}
        Err(e) => log::debug!("clipboard: no file list: {e}"),
    }
    match clipboard.get_text() {
        Ok(text) if !text.is_empty() => return Some(ClipContent::Text(text)),
        Ok(_) | Err(arboard::Error::ContentNotAvailable) => {}
        Err(e) => log::debug!("clipboard: no text: {e}"),
    }
    match clipboard.get_image() {
        Ok(image) => to_image(image).map(ClipContent::Image),
        Err(arboard::Error::ContentNotAvailable) => None,
        Err(e) => {
            log::debug!("clipboard: no image: {e}");
            None
        }
    }
}

#[cfg(any(target_os = "macos", windows))]
fn to_image(image: arboard::ImageData<'_>) -> Option<Image> {
    let width = u32::try_from(image.width).ok()?;
    let height = u32::try_from(image.height).ok()?;
    let rgba = image.bytes.into_owned();
    (rgba.len() as u64 == width as u64 * height as u64 * 4).then_some(Image {
        width,
        height,
        rgba,
    })
}

/// Starts the clipboard thread. Local copies are published on `local_tx`
/// (latest wins); commands go to the returned sender.
#[cfg(any(target_os = "macos", windows))]
pub(crate) fn spawn(
    enabled: bool,
    local_tx: watch::Sender<Option<Arc<ClipContent>>>,
) -> io::Result<mpsc::Sender<OsCommand>> {
    let (tx, rx) = mpsc::channel();
    let (ready_tx, ready_rx) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("boundtree-clipboard".into())
        .spawn(move || match imp::Os::new() {
            Ok(os) => {
                let _ = ready_tx.send(Ok(()));
                run(os, enabled, rx, local_tx)
            }
            Err(e) => {
                let _ = ready_tx.send(Err(io::Error::other(format!("clipboard unavailable: {e}"))));
            }
        })?;
    ready_rx
        .recv()
        .map_err(|_| io::Error::other("clipboard thread died"))??;
    Ok(tx)
}

#[cfg(not(any(target_os = "macos", windows)))]
pub(crate) fn spawn(
    _enabled: bool,
    _local_tx: watch::Sender<Option<Arc<ClipContent>>>,
) -> io::Result<mpsc::Sender<OsCommand>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "shared clipboard is only supported on macOS and Windows",
    ))
}

#[cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
fn run(
    mut os: impl Platform,
    mut enabled: bool,
    rx: mpsc::Receiver<OsCommand>,
    local_tx: watch::Sender<Option<Arc<ClipContent>>>,
) {
    let mut last_count = os.change_count();
    let mut last_applied: Option<([u8; 32], Instant)> = None;
    let mut retries = 0;
    loop {
        match rx.recv_timeout(POLL) {
            Ok(OsCommand::Write(content)) => {
                if enabled {
                    if os.write(&content) {
                        log::info!("clipboard: pasted {} from peer", content.describe());
                        last_applied = Some((digest(&content), Instant::now()));
                    }
                    // our own write is not a local copy
                    last_count = os.change_count();
                }
                continue;
            }
            Ok(OsCommand::Enable(on)) => {
                enabled = on;
                // only copies made from now on are shared
                last_count = os.change_count();
                continue;
            }
            Ok(OsCommand::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => return,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        if !enabled {
            continue;
        }
        let count = os.change_count();
        if count == last_count {
            continue;
        }
        let previous = last_count;
        last_count = count;
        if os.concealed() {
            log::info!("clipboard: skipping concealed content (password manager)");
            continue;
        }
        let content = os.read();
        // Something else was copied while reading (maybe a password, marked
        // concealed only now): drop what was read, look again next poll.
        if os.change_count() != count {
            last_count = previous;
            continue;
        }
        if os.concealed() {
            log::info!("clipboard: skipping concealed content (password manager)");
            continue;
        }
        let Some(content) = content else {
            // the clipboard may be busy (Windows): try again next poll
            if retries < READ_RETRIES {
                retries += 1;
                last_count = previous;
            } else {
                retries = 0;
            }
            continue;
        };
        retries = 0;
        let hash = digest(&content);
        if last_applied.is_some_and(|(h, at)| h == hash && at.elapsed() < ECHO_WINDOW) {
            // what a peer just sent us, seen again: do not echo it back
            continue;
        }
        last_applied = None;
        log::info!("clipboard: copied {}", content.describe());
        local_tx.send_replace(Some(Arc::new(content)));
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use super::{ClipContent, Image, Platform, read_with};
    use objc2::rc::autoreleasepool;
    use objc2_app_kit::NSPasteboard;

    /// markers from nspasteboard.org that clipboard tools must respect
    const CONCEALED: [&str; 3] = [
        "org.nspasteboard.ConcealedType",
        "org.nspasteboard.TransientType",
        "org.nspasteboard.AutoGeneratedType",
    ];

    pub(super) struct Os {
        clipboard: arboard::Clipboard,
    }

    impl Os {
        pub(super) fn new() -> Result<Self, arboard::Error> {
            Ok(Self {
                clipboard: arboard::Clipboard::new()?,
            })
        }
    }

    impl Platform for Os {
        fn change_count(&mut self) -> u64 {
            autoreleasepool(|_| NSPasteboard::generalPasteboard().changeCount() as u64)
        }

        fn concealed(&mut self) -> bool {
            autoreleasepool(|_| {
                NSPasteboard::generalPasteboard()
                    .types()
                    .is_some_and(|types| {
                        types
                            .iter()
                            .any(|t| CONCEALED.contains(&t.to_string().as_str()))
                    })
            })
        }

        fn read(&mut self) -> Option<ClipContent> {
            read_with(&mut self.clipboard).or_else(|| png().map(ClipContent::Image))
        }

        fn write(&mut self, content: &ClipContent) -> bool {
            let res = match content {
                ClipContent::Text(t) => self.clipboard.set_text(t.as_str()),
                ClipContent::Image(i) => self.clipboard.set_image(arboard::ImageData {
                    width: i.width as usize,
                    height: i.height as usize,
                    bytes: i.rgba.as_slice().into(),
                }),
                ClipContent::Files(paths) => self.clipboard.set().file_list(paths),
            };
            res.map_err(|e| log::warn!("clipboard write failed: {e}"))
                .is_ok()
        }
    }

    /// arboard reads images only as TIFF; screenshots and browsers often
    /// put just a PNG on the pasteboard
    fn png() -> Option<Image> {
        let data = autoreleasepool(|_| {
            let pb = NSPasteboard::generalPasteboard();
            // SAFETY: NSPasteboardTypePNG is an immutable framework constant
            unsafe { pb.dataForType(objc2_app_kit::NSPasteboardTypePNG) }.map(|d| d.to_vec())
        })?;
        let rgba = image::load_from_memory_with_format(&data, image::ImageFormat::Png)
            .map_err(|e| log::debug!("clipboard: bad PNG: {e}"))
            .ok()?
            .into_rgba8();
        let (width, height) = rgba.dimensions();
        Some(Image {
            width,
            height,
            rgba: rgba.into_raw(),
        })
    }
}

#[cfg(windows)]
mod imp {
    use super::{ClipContent, Platform, read_with};
    use arboard::SetExtWindows;
    use windows_sys::Win32::System::{
        DataExchange::{
            CloseClipboard, GetClipboardData, GetClipboardSequenceNumber,
            IsClipboardFormatAvailable, OpenClipboard, RegisterClipboardFormatW,
        },
        Memory::{GlobalLock, GlobalSize, GlobalUnlock},
    };

    /// formats password managers set to keep clipboard tools away
    const CONCEALED: [&str; 2] = [
        "ExcludeClipboardContentFromMonitorProcessing",
        "Clipboard Viewer Ignore",
    ];
    /// DWORD formats; 0 keeps the content out of clipboard history and
    /// cloud sync, which is what some password managers ask for instead
    const PRIVATE_IF_ZERO: [&str; 2] =
        ["CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"];

    fn register(names: &[&str]) -> Vec<u32> {
        names
            .iter()
            .map(|name| {
                let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
                // SAFETY: `wide` is a NUL-terminated UTF-16 string
                unsafe { RegisterClipboardFormatW(wide.as_ptr()) }
            })
            .filter(|&f| f != 0)
            .collect()
    }

    /// Whether the DWORD in `format` is 0; `None` if it cannot be read.
    fn dword_is_zero(format: u32) -> Option<bool> {
        // SAFETY: the clipboard is opened and closed here, and the global
        // memory is read only while locked and only if it holds a DWORD
        unsafe {
            // another program may hold it for a moment
            let mut tries = 0;
            while OpenClipboard(std::ptr::null_mut()) == 0 {
                tries += 1;
                if tries == 5 {
                    return None;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            let handle = GetClipboardData(format);
            let value = if handle.is_null() || GlobalSize(handle) < 4 {
                None
            } else {
                let ptr = GlobalLock(handle) as *const u32;
                if ptr.is_null() {
                    None
                } else {
                    let value = ptr.read_unaligned();
                    GlobalUnlock(handle);
                    Some(value == 0)
                }
            };
            CloseClipboard();
            value
        }
    }

    pub(super) struct Os {
        clipboard: arboard::Clipboard,
        concealed_formats: Vec<u32>,
        private_formats: Vec<u32>,
    }

    impl Os {
        pub(super) fn new() -> Result<Self, arboard::Error> {
            Ok(Self {
                clipboard: arboard::Clipboard::new()?,
                concealed_formats: register(&CONCEALED),
                private_formats: register(&PRIVATE_IF_ZERO),
            })
        }
    }

    impl Platform for Os {
        fn change_count(&mut self) -> u64 {
            // SAFETY: no arguments, no clipboard ownership needed
            unsafe { GetClipboardSequenceNumber() as u64 }
        }

        fn concealed(&mut self) -> bool {
            // SAFETY: plain format id query, no clipboard ownership needed
            let available = |f: u32| unsafe { IsClipboardFormatAvailable(f) } != 0;
            if self.concealed_formats.iter().any(|&f| available(f)) {
                return true;
            }
            self.private_formats
                .iter()
                .filter(|&&f| available(f))
                // unreadable (clipboard busy): rather skip one copy than leak
                .any(|&f| dword_is_zero(f).unwrap_or(true))
        }

        fn read(&mut self) -> Option<ClipContent> {
            read_with(&mut self.clipboard)
        }

        fn write(&mut self, content: &ClipContent) -> bool {
            // keep peer content out of Windows clipboard history/cloud sync
            let set = self
                .clipboard
                .set()
                .exclude_from_history()
                .exclude_from_cloud();
            let res = match content {
                ClipContent::Text(t) => set.text(t.as_str()),
                ClipContent::Image(i) => set.image(arboard::ImageData {
                    width: i.width as usize,
                    height: i.height as usize,
                    bytes: i.rgba.as_slice().into(),
                }),
                ClipContent::Files(paths) => set.file_list(paths),
            };
            res.map_err(|e| log::warn!("clipboard write failed: {e}"))
                .is_ok()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::VecDeque, sync::Mutex, time::Instant};

    /// A scripted clipboard: `copy` simulates the user copying.
    #[derive(Clone, Default)]
    struct Fake(Arc<Mutex<FakeState>>);

    #[derive(Default)]
    struct FakeState {
        count: u64,
        content: Option<ClipContent>,
        concealed: bool,
        polls: usize,
        reads: usize,
        writes: VecDeque<ClipContent>,
        /// copied by someone else right while we read
        during_read: Option<(String, bool)>,
    }

    impl Fake {
        fn copy(&self, text: &str, concealed: bool) {
            let mut s = self.0.lock().unwrap();
            s.count += 1;
            s.content = Some(ClipContent::Text(text.to_owned()));
            s.concealed = concealed;
        }
        fn reads(&self) -> usize {
            self.0.lock().unwrap().reads
        }
    }

    impl Platform for Fake {
        fn change_count(&mut self) -> u64 {
            let mut s = self.0.lock().unwrap();
            s.polls += 1;
            s.count
        }
        fn concealed(&mut self) -> bool {
            self.0.lock().unwrap().concealed
        }
        fn read(&mut self) -> Option<ClipContent> {
            let mut s = self.0.lock().unwrap();
            s.reads += 1;
            let read = s.content.clone();
            if let Some((text, concealed)) = s.during_read.take() {
                s.count += 1;
                s.content = Some(ClipContent::Text(text));
                s.concealed = concealed;
            }
            read
        }
        fn write(&mut self, content: &ClipContent) -> bool {
            let mut s = self.0.lock().unwrap();
            s.count += 1;
            s.content = Some(content.clone());
            s.writes.push_back(content.clone());
            true
        }
    }

    struct Harness {
        fake: Fake,
        tx: mpsc::Sender<OsCommand>,
        local: watch::Receiver<Option<Arc<ClipContent>>>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Harness {
        fn start(enabled: bool) -> Self {
            let fake = Fake::default();
            let (tx, rx) = mpsc::channel();
            let (local_tx, local) = watch::channel(None);
            let os = fake.clone();
            let thread = std::thread::spawn(move || run(os, enabled, rx, local_tx));
            // wait until the thread has taken its starting change count
            while fake.0.lock().unwrap().polls == 0 {
                std::thread::sleep(Duration::from_millis(5));
            }
            Self {
                fake,
                tx,
                local,
                thread: Some(thread),
            }
        }

        /// next published local copy within `wait`, if any
        fn next(&mut self, wait: Duration) -> Option<ClipContent> {
            let deadline = Instant::now() + wait;
            while Instant::now() < deadline {
                if self.local.has_changed().unwrap_or(false) {
                    return self.local.borrow_and_update().as_deref().cloned();
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            None
        }
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            let _ = self.tx.send(OsCommand::Stop);
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    const WAIT: Duration = Duration::from_millis(1500);
    const QUIET: Duration = Duration::from_millis(800);

    fn text(t: &str) -> ClipContent {
        ClipContent::Text(t.to_owned())
    }

    #[test]
    fn local_copy_is_published() {
        let mut h = Harness::start(true);
        h.fake.copy("hello", false);
        assert_eq!(h.next(WAIT), Some(text("hello")));
    }

    #[test]
    fn disabled_never_reads() {
        let mut h = Harness::start(false);
        h.fake.copy("secret", false);
        assert_eq!(h.next(QUIET), None);
        assert_eq!(h.fake.reads(), 0);
    }

    #[test]
    fn concealed_content_is_not_read() {
        let mut h = Harness::start(true);
        h.fake.copy("p4ssw0rd", true);
        assert_eq!(h.next(QUIET), None);
        assert_eq!(h.fake.reads(), 0);
    }

    #[test]
    fn peer_content_is_not_echoed() {
        let mut h = Harness::start(true);
        h.tx.send(OsCommand::Write(text("from peer"))).unwrap();
        assert_eq!(h.next(QUIET), None);
        assert_eq!(h.fake.0.lock().unwrap().writes.len(), 1);
        // a later local copy still goes out
        h.fake.copy("mine", false);
        assert_eq!(h.next(WAIT), Some(text("mine")));
    }

    #[test]
    fn writes_are_ignored_while_disabled() {
        let mut h = Harness::start(false);
        h.tx.send(OsCommand::Write(text("from peer"))).unwrap();
        assert_eq!(h.next(QUIET), None);
        assert!(h.fake.0.lock().unwrap().writes.is_empty());
    }

    #[test]
    fn enabling_does_not_send_what_was_already_there() {
        let mut h = Harness::start(false);
        h.fake.copy("old", false);
        h.tx.send(OsCommand::Enable(true)).unwrap();
        assert_eq!(h.next(QUIET), None);
        h.fake.copy("new", false);
        assert_eq!(h.next(WAIT), Some(text("new")));
    }

    #[test]
    fn password_copied_during_a_read_is_not_sent() {
        let mut h = Harness::start(true);
        h.fake.0.lock().unwrap().during_read = Some(("p4ssw0rd".to_owned(), true));
        h.fake.copy("plain", false);
        // what was read is dropped (the clipboard changed under it), and the
        // concealed password that replaced it is never read
        assert_eq!(h.next(QUIET), None);
        assert_eq!(h.fake.reads(), 1);
    }

    #[test]
    fn copy_replaced_during_a_read_sends_the_newer_one() {
        let mut h = Harness::start(true);
        h.fake.0.lock().unwrap().during_read = Some(("newer".to_owned(), false));
        h.fake.copy("older", false);
        assert_eq!(h.next(WAIT), Some(text("newer")));
    }

    #[test]
    fn same_content_copied_again_later_is_sent() {
        let mut h = Harness::start(true);
        h.tx.send(OsCommand::Write(text("foo"))).unwrap();
        assert_eq!(h.next(QUIET), None);
        std::thread::sleep(ECHO_WINDOW);
        h.fake.copy("foo", false);
        assert_eq!(h.next(WAIT), Some(text("foo")));
    }
}
