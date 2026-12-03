//! boundtree: notification-area (tray) icon on Windows, the counterpart of
//! the macOS status item. With it, closing the window only hides it: input
//! sharing keeps running until "Quit" in the tray menu.
//!
//! The icon lives on its own thread with a hidden top-level window and a
//! plain Win32 message loop, so it does not depend on GDK dispatching
//! messages for foreign windows. Clicks are forwarded to the GTK thread as
//! [`Command`]s over an `async_channel`.
//!
//! The icon can be missing for a while: at logon the app may start before
//! Explorer has a taskbar, and Explorer can restart. Adding is retried every
//! few seconds and on "TaskbarCreated"; [`icon_shown`] tells the window
//! whether hiding is safe right now.

use std::{
    cell::RefCell,
    sync::{
        atomic::{AtomicBool, AtomicIsize, Ordering},
        mpsc,
    },
    thread,
};

use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM},
    System::LibraryLoader::GetModuleHandleW,
    UI::{
        Shell::{
            NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
            Shell_NotifyIconW,
        },
        WindowsAndMessaging::{
            AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu,
            DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, GetSystemMetrics, HICON,
            IDI_APPLICATION, IMAGE_ICON, KillTimer, LR_SHARED, LoadIconW, LoadImageW, MF_CHECKED,
            MF_SEPARATOR, MF_STRING, MSG, PostMessageW, PostQuitMessage, RegisterClassExW,
            RegisterWindowMessageW, SM_CXSMICON, SM_CYSMICON, SMTO_ABORTIFHUNG,
            SendMessageTimeoutW, SetForegroundWindow, SetTimer, TPM_NONOTIFY, TPM_RETURNCMD,
            TPM_RIGHTBUTTON, TrackPopupMenu, TranslateMessage, WM_APP, WM_CLOSE, WM_DESTROY,
            WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WM_TIMER, WNDCLASSEXW,
            WS_OVERLAPPED,
        },
    },
};

/// What a click in the tray asks the GTK side to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Command {
    Open,
    ToggleCrossing,
    CheckUpdates,
    Quit,
}

/// Menu text, already translated.
pub(crate) struct Labels {
    pub open: String,
    pub crossing: String,
    /// `None` when the updater is off: no "Check for updates" item
    pub check_updates: Option<String>,
    pub quit: String,
}

/// Checkmark of the "Cursor crossing" item.
static CROSSING: AtomicBool = AtomicBool::new(true);
/// The icon is in the notification area right now.
static ICON_SHOWN: AtomicBool = AtomicBool::new(false);
/// The tray thread's hidden window (0: none). `HWND` is a raw pointer and
/// not `Send`, so it is kept as an integer.
static WINDOW: AtomicIsize = AtomicIsize::new(0);

const CALLBACK: u32 = WM_APP + 1;
/// sent by [`remove`]: delete the icon and end the thread
const SHUTDOWN: u32 = WM_APP + 2;
const ICON_ID: u32 = 1;
const RETRY_TIMER: usize = 1;
const RETRY_MS: u32 = 2000;
/// [`remove`] gives the tray thread this long, so a hung Explorer cannot
/// hold up quitting
const REMOVE_TIMEOUT_MS: u32 = 2000;

const ITEM_OPEN: usize = 1;
const ITEM_CROSSING: usize = 2;
const ITEM_UPDATES: usize = 3;
const ITEM_QUIT: usize = 4;

struct State {
    labels: Labels,
    commands: async_channel::Sender<Command>,
    icon: HICON,
    /// "TaskbarCreated": Explorer restarted and dropped every tray icon
    taskbar_created: u32,
}

thread_local! {
    // only the tray thread touches it, from its window procedure
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
}

/// Show the crossing state in the menu.
pub(crate) fn set_crossing(enabled: bool) {
    CROSSING.store(enabled, Ordering::Relaxed);
}

/// Whether the icon is in the notification area, i.e. a hidden window can
/// be brought back from it.
pub(crate) fn icon_shown() -> bool {
    ICON_SHOWN.load(Ordering::Relaxed)
}

/// Start the tray thread. The icon itself may appear later (see the module
/// docs). Returns `None` (and logs why) when even the thread or its window
/// could not be created.
pub(crate) fn start(labels: Labels) -> Option<async_channel::Receiver<Command>> {
    let (commands, rx) = async_channel::unbounded();
    let (ready_tx, ready_rx) = mpsc::channel::<bool>();
    let spawned = thread::Builder::new().name("tray".into()).spawn(move || {
        // SAFETY: all calls are plain Win32 on this thread's own window
        let created = unsafe { create(labels, commands) };
        let _ = ready_tx.send(created);
        if created {
            // SAFETY: standard message loop for the window created above
            unsafe { message_loop() };
        }
    });
    if let Err(e) = spawned {
        log::warn!("tray: could not start: {e}");
        return None;
    }
    match ready_rx.recv() {
        Ok(true) => Some(rx),
        Ok(false) => None,
        Err(_) => {
            log::warn!("tray: the tray thread ended while starting");
            None
        }
    }
}

/// Take the icon down and stop the tray thread. Call it before the process
/// exits, or Windows shows a dead icon until the mouse passes over it.
pub(crate) fn remove() {
    let hwnd = WINDOW.swap(0, Ordering::AcqRel);
    if hwnd == 0 {
        return;
    }
    let mut result = 0;
    // SAFETY: a window of the tray thread; if it is already gone the call
    // fails harmlessly
    unsafe {
        SendMessageTimeoutW(
            hwnd as HWND,
            SHUTDOWN,
            0,
            0,
            SMTO_ABORTIFHUNG,
            REMOVE_TIMEOUT_MS,
            &mut result,
        )
    };
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Copy `text` into a fixed, NUL-terminated UTF-16 field, cut if too long.
fn fill_wide(field: &mut [u16], text: &str) {
    let max = field.len() - 1;
    let mut n = 0;
    for unit in text.encode_utf16().take(max) {
        field[n] = unit;
        n += 1;
    }
    field[n] = 0;
}

unsafe fn create(labels: Labels, commands: async_channel::Sender<Command>) -> bool {
    let instance = GetModuleHandleW(std::ptr::null());
    let class = wide("boundtree-tray");
    let wc = WNDCLASSEXW {
        cbSize: size_of::<WNDCLASSEXW>() as u32,
        lpfnWndProc: Some(window_proc),
        hInstance: instance,
        lpszClassName: class.as_ptr(),
        ..Default::default()
    };
    if RegisterClassExW(&wc) == 0 {
        log::warn!(
            "tray: RegisterClassExW failed: {}",
            std::io::Error::last_os_error()
        );
        return false;
    }
    // a hidden top-level window: message-only windows (HWND_MESSAGE) do not
    // get the "TaskbarCreated" broadcast
    let title = wide("boundtree tray");
    let hwnd = CreateWindowExW(
        0,
        class.as_ptr(),
        title.as_ptr(),
        WS_OVERLAPPED,
        0,
        0,
        0,
        0,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        instance,
        std::ptr::null(),
    );
    if hwnd.is_null() {
        log::warn!(
            "tray: CreateWindowExW failed: {}",
            std::io::Error::last_os_error()
        );
        return false;
    }
    // the app icon embedded by build.rs (winresource, id 1), at the small
    // icon size so the shell does not scale a 32 px one down
    let resource = ICON_ID as usize as *const u16;
    let mut icon = LoadImageW(
        instance,
        resource,
        IMAGE_ICON,
        GetSystemMetrics(SM_CXSMICON),
        GetSystemMetrics(SM_CYSMICON),
        LR_SHARED,
    ) as HICON;
    if icon.is_null() {
        icon = LoadIconW(instance, resource);
    }
    if icon.is_null() {
        icon = LoadIconW(std::ptr::null_mut(), IDI_APPLICATION);
    }
    let taskbar_created = RegisterWindowMessageW(wide("TaskbarCreated").as_ptr());
    STATE.with(|state| {
        state.replace(Some(State {
            labels,
            commands,
            icon,
            taskbar_created,
        }))
    });
    WINDOW.store(hwnd as isize, Ordering::Release);
    show_icon(hwnd);
    true
}

/// Add the icon; on failure retry from a timer until it works.
unsafe fn show_icon(hwnd: HWND) {
    let added = add_icon(hwnd);
    if WINDOW.load(Ordering::Acquire) == 0 {
        // a shutdown ran while Shell_NotifyIconW was waiting on Explorer
        // (sent messages are handled inside it): do not leave an icon behind
        remove_icon(hwnd);
        return;
    }
    if added {
        log::info!("tray icon added");
        ICON_SHOWN.store(true, Ordering::Relaxed);
        KillTimer(hwnd, RETRY_TIMER);
    } else {
        log::warn!(
            "tray: icon not added yet ({}), retrying",
            std::io::Error::last_os_error()
        );
        ICON_SHOWN.store(false, Ordering::Relaxed);
        SetTimer(hwnd, RETRY_TIMER, RETRY_MS, None);
    }
}

unsafe fn add_icon(hwnd: HWND) -> bool {
    let icon = STATE.with(|state| state.borrow().as_ref().map(|s| s.icon));
    let Some(icon) = icon else {
        return false;
    };
    let mut data = icon_data(hwnd);
    data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    data.uCallbackMessage = CALLBACK;
    data.hIcon = icon;
    fill_wide(&mut data.szTip, "boundtree");
    // NIM_ADD can time out on a busy Explorer and still add the icon; a
    // later NIM_ADD then fails while NIM_MODIFY tells it is there
    Shell_NotifyIconW(NIM_ADD, &data) != 0 || Shell_NotifyIconW(NIM_MODIFY, &data) != 0
}

unsafe fn remove_icon(hwnd: HWND) {
    ICON_SHOWN.store(false, Ordering::Relaxed);
    Shell_NotifyIconW(NIM_DELETE, &icon_data(hwnd));
}

fn icon_data(hwnd: HWND) -> NOTIFYICONDATAW {
    NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: ICON_ID,
        ..Default::default()
    }
}

unsafe fn message_loop() {
    let mut msg = MSG::default();
    while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

fn send(command: Command) {
    STATE.with(|state| {
        if let Some(state) = state.borrow().as_ref() {
            // unbounded: never blocks the tray thread
            let _ = state.commands.send_blocking(command);
        }
    });
}

unsafe extern "system" fn window_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        // legacy (version 0) callback: the mouse message is in lparam
        CALLBACK => {
            match lparam as u32 {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK => send(Command::Open),
                WM_RBUTTONUP => {
                    if let Some(command) = show_menu(hwnd) {
                        send(command);
                    }
                }
                _ => {}
            }
            0
        }
        WM_TIMER if wparam == RETRY_TIMER => {
            show_icon(hwnd);
            0
        }
        SHUTDOWN => {
            DestroyWindow(hwnd);
            0
        }
        // only boundtree itself ends the tray (Quit, [`remove`])
        WM_CLOSE => 0,
        WM_DESTROY => {
            KillTimer(hwnd, RETRY_TIMER);
            remove_icon(hwnd);
            WINDOW.store(0, Ordering::Release);
            STATE.with(|state| state.take());
            PostQuitMessage(0);
            0
        }
        _ => {
            let taskbar_created =
                STATE.with(|state| state.borrow().as_ref().map(|s| s.taskbar_created));
            if taskbar_created.is_some_and(|m| m != 0 && m == msg) {
                log::info!("tray: Explorer restarted, adding the icon again");
                show_icon(hwnd);
                return 0;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
    }
}

/// Show the context menu at the cursor and return the picked command.
unsafe fn show_menu(hwnd: HWND) -> Option<Command> {
    let menu = CreatePopupMenu();
    if menu.is_null() {
        return None;
    }
    STATE.with(|state| {
        let state = state.borrow();
        let Some(state) = state.as_ref() else {
            return;
        };
        let labels = &state.labels;
        AppendMenuW(menu, MF_STRING, ITEM_OPEN, wide(&labels.open).as_ptr());
        let checked = if CROSSING.load(Ordering::Relaxed) {
            MF_CHECKED
        } else {
            0
        };
        AppendMenuW(
            menu,
            MF_STRING | checked,
            ITEM_CROSSING,
            wide(&labels.crossing).as_ptr(),
        );
        if let Some(check_updates) = &labels.check_updates {
            AppendMenuW(menu, MF_STRING, ITEM_UPDATES, wide(check_updates).as_ptr());
        }
        AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
        AppendMenuW(menu, MF_STRING, ITEM_QUIT, wide(&labels.quit).as_ptr());
    });
    let mut at = POINT::default();
    GetCursorPos(&mut at);
    // without the foreground switch the menu does not close on a click
    // elsewhere; the WM_NULL afterwards is the documented companion fix
    SetForegroundWindow(hwnd);
    let picked = TrackPopupMenu(
        menu,
        TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY,
        at.x,
        at.y,
        0,
        hwnd,
        std::ptr::null(),
    );
    PostMessageW(hwnd, WM_NULL, 0, 0);
    DestroyMenu(menu);
    match picked as usize {
        ITEM_OPEN => Some(Command::Open),
        ITEM_CROSSING => Some(Command::ToggleCrossing),
        ITEM_UPDATES => Some(Command::CheckUpdates),
        ITEM_QUIT => Some(Command::Quit),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fill_wide_cuts_and_terminates() {
        let mut field = [0xffffu16; 4];
        fill_wide(&mut field, "boundtree");
        assert_eq!(field, [b'b' as u16, b'o' as u16, b'u' as u16, 0]);
        let mut field = [0xffffu16; 8];
        fill_wide(&mut field, "ок");
        assert_eq!(&field[..3], &[0x43e, 0x43a, 0]);
    }
}
