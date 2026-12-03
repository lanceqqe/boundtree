mod imp;

use std::collections::HashMap;

use adw::prelude::*;
use adw::subclass::prelude::*;
use glib::{Object, clone};
use gtk::{
    NoSelection, gio,
    glib::{self, closure_local},
};

use lan_mouse_ipc::{
    ClientConfig, ClientHandle, ClientState, ControlDirection, DEFAULT_PORT, FrontendRequest,
    FrontendRequestWriter, Position,
};

use crate::{
    authorization_window::AuthorizationWindow, fingerprint_window::FingerprintWindow,
    key_object::KeyObject, key_row::KeyRow,
};

use super::{client_object::ClientObject, client_row::ClientRow};

#[cfg(target_os = "macos")]
fn set_button_content_label(button: &gtk::Button, label: &str) {
    // The Reenable/Grant/Relaunch button wraps its icon+label in an
    // AdwButtonContent (see window.ui). Walk into it and swap the label
    // rather than GtkButton::set_label, which would replace the content
    // widget and drop the icon.
    if let Some(content) = button.child().and_downcast::<adw::ButtonContent>() {
        content.set_label(label);
    }
}

glib::wrapper! {
    pub struct Window(ObjectSubclass<imp::Window>)
        @extends adw::ApplicationWindow, gtk::Window, gtk::Widget,
        @implements gio::ActionGroup, gio::ActionMap, gtk::Accessible, gtk::Buildable,
                    gtk::ConstraintTarget, gtk::Native, gtk::Root, gtk::ShortcutManager;
}

impl Window {
    pub(super) fn new(app: &adw::Application, conn: FrontendRequestWriter) -> Self {
        let window: Self = Object::builder().property("application", app).build();
        window
            .imp()
            .frontend_request_writer
            .borrow_mut()
            .replace(conn);
        window
    }

    fn clients(&self) -> gio::ListStore {
        self.imp()
            .clients
            .borrow()
            .clone()
            .expect("Could not get clients")
    }

    fn authorized(&self) -> gio::ListStore {
        self.imp()
            .authorized
            .borrow()
            .clone()
            .expect("Could not get authorized")
    }

    fn client_by_idx(&self, idx: u32) -> Option<ClientObject> {
        self.clients().item(idx).map(|o| o.downcast().unwrap())
    }

    fn authorized_by_idx(&self, idx: u32) -> Option<KeyObject> {
        self.authorized().item(idx).map(|o| o.downcast().unwrap())
    }

    fn row_by_idx(&self, idx: i32) -> Option<ClientRow> {
        self.imp()
            .client_list
            .get()
            .row_at_index(idx)
            .map(|o| o.downcast().expect("expected ClientRow"))
    }

    fn setup_authorized(&self) {
        let store = gio::ListStore::new::<KeyObject>();
        self.imp().authorized.replace(Some(store));
        let selection_model = NoSelection::new(Some(self.authorized()));
        self.imp().authorized_list.bind_model(
            Some(&selection_model),
            clone!(
                #[weak(rename_to = window)]
                self,
                #[upgrade_or_panic]
                move |obj| {
                    let key_obj = obj.downcast_ref().expect("object of type `KeyObject`");
                    let row = window.create_key_row(key_obj);
                    row.connect_closure(
                        "request-delete",
                        false,
                        closure_local!(
                            #[strong]
                            window,
                            move |row: KeyRow| {
                                if let Some(key_obj) = window.authorized_by_idx(row.index() as u32)
                                {
                                    window.request_fingerprint_remove(key_obj.get_fingerprint());
                                }
                            }
                        ),
                    );
                    row.upcast()
                }
            ),
        )
    }

    fn setup_clients(&self) {
        let model = gio::ListStore::new::<ClientObject>();
        self.imp().clients.replace(Some(model));

        let selection_model = NoSelection::new(Some(self.clients()));
        self.imp().client_list.bind_model(
            Some(&selection_model),
            clone!(
                #[weak(rename_to = window)]
                self,
                #[upgrade_or_panic]
                move |obj| {
                    let client_object = obj
                        .downcast_ref()
                        .expect("Expected object of type `ClientObject`.");
                    let row = window.create_client_row(client_object);
                    row.connect_closure(
                        "request-hostname-change",
                        false,
                        closure_local!(
                            #[strong]
                            window,
                            move |row: ClientRow, hostname: String| {
                                log::debug!("request-hostname-change");
                                if let Some(client) = window.client_by_idx(row.index() as u32) {
                                    let hostname = Some(hostname).filter(|s| !s.is_empty());
                                    /* changed in response to FrontendEvent
                                     * -> do not request additional update */
                                    window.request(FrontendRequest::UpdateHostname(
                                        client.handle(),
                                        hostname,
                                    ));
                                }
                            }
                        ),
                    );
                    row.connect_closure(
                        "request-port-change",
                        false,
                        closure_local!(
                            #[strong]
                            window,
                            move |row: ClientRow, port: u32| {
                                if let Some(client) = window.client_by_idx(row.index() as u32) {
                                    window.request(FrontendRequest::UpdatePort(
                                        client.handle(),
                                        port as u16,
                                    ));
                                }
                            }
                        ),
                    );
                    row.connect_closure(
                        "request-activate",
                        false,
                        closure_local!(
                            #[strong]
                            window,
                            move |row: ClientRow, active: bool| {
                                if let Some(client) = window.client_by_idx(row.index() as u32) {
                                    log::debug!(
                                        "request: {} client",
                                        if active { "activating" } else { "deactivating" }
                                    );
                                    window.request(FrontendRequest::Activate(
                                        client.handle(),
                                        active,
                                    ));
                                }
                            }
                        ),
                    );
                    row.connect_closure(
                        "request-delete",
                        false,
                        closure_local!(
                            #[strong]
                            window,
                            move |row: ClientRow| {
                                if let Some(client) = window.client_by_idx(row.index() as u32) {
                                    window.request(FrontendRequest::Delete(client.handle()));
                                }
                            }
                        ),
                    );
                    row.connect_closure(
                        "request-dns",
                        false,
                        closure_local!(
                            #[strong]
                            window,
                            move |row: ClientRow| {
                                if let Some(client) = window.client_by_idx(row.index() as u32) {
                                    window.request(FrontendRequest::ResolveDns(
                                        client.get_data().handle,
                                    ));
                                }
                            }
                        ),
                    );
                    row.connect_closure(
                        "request-position-change",
                        false,
                        closure_local!(
                            #[strong]
                            window,
                            move |row: ClientRow, pos_idx: u32| {
                                if let Some(client) = window.client_by_idx(row.index() as u32) {
                                    let position = match pos_idx {
                                        0 => Position::Left,
                                        1 => Position::Right,
                                        2 => Position::Top,
                                        _ => Position::Bottom,
                                    };
                                    window.request(FrontendRequest::UpdatePosition(
                                        client.handle(),
                                        position,
                                    ));
                                }
                            }
                        ),
                    );
                    row.upcast()
                }
            ),
        );
    }

    fn setup_icon(&self) {
        self.set_icon_name(Some("app.boundtree.boundtree"));
    }

    /// workaround for a bug in libadwaita that shows an ugly line beneath
    /// the last element if a placeholder is set.
    /// https://gitlab.gnome.org/GNOME/gtk/-/merge_requests/6308
    fn update_placeholder_visibility(&self) {
        let visible = self.clients().n_items() == 0;
        let placeholder = self.imp().client_placeholder.get();
        self.imp().client_list.set_placeholder(match visible {
            true => Some(&placeholder),
            false => None,
        });
    }

    fn update_auth_placeholder_visibility(&self) {
        let visible = self.authorized().n_items() == 0;
        let placeholder = self.imp().authorized_placeholder.get();
        self.imp().authorized_list.set_placeholder(match visible {
            true => Some(&placeholder),
            false => None,
        });
    }

    fn create_client_row(&self, client_object: &ClientObject) -> ClientRow {
        let row = ClientRow::new(client_object);
        row.bind(client_object);
        row
    }

    fn create_key_row(&self, key_object: &KeyObject) -> KeyRow {
        let row = KeyRow::new();
        row.bind(key_object);
        row
    }

    pub(super) fn new_client(
        &self,
        handle: ClientHandle,
        client: ClientConfig,
        state: ClientState,
    ) {
        let client = ClientObject::new(handle, client, state.clone());
        self.clients().append(&client);
        self.update_placeholder_visibility();
        self.update_dns_state(handle, !state.ips.is_empty());
    }

    pub(super) fn update_client_list(
        &self,
        clients: Vec<(ClientHandle, ClientConfig, ClientState)>,
    ) {
        for (handle, client, state) in clients {
            if self.client_idx(handle).is_some() {
                self.update_client_config(handle, client);
                self.update_client_state(handle, state);
            } else {
                self.new_client(handle, client, state);
            }
        }
    }

    pub(super) fn update_port(&self, port: u16, msg: Option<String>) {
        if let Some(msg) = msg {
            self.show_toast(msg.as_str());
        }
        self.imp().set_port(port);
    }

    fn client_idx(&self, handle: ClientHandle) -> Option<usize> {
        self.clients()
            .iter::<ClientObject>()
            .position(|c| c.ok().map(|c| c.handle() == handle).unwrap_or_default())
    }

    pub(super) fn delete_client(&self, handle: ClientHandle) {
        let Some(idx) = self.client_idx(handle) else {
            log::warn!("could not find client with handle {handle}");
            return;
        };

        self.clients().remove(idx as u32);
        if self.clients().n_items() == 0 {
            self.update_placeholder_visibility();
        }
    }

    pub(super) fn update_client_config(&self, handle: ClientHandle, client: ClientConfig) {
        let Some(row) = self.row_for_handle(handle) else {
            log::warn!("could not find row for handle {handle}");
            return;
        };
        row.set_hostname(client.hostname);
        row.set_port(client.port);
        row.set_position(client.pos);
    }

    pub(super) fn update_client_state(&self, handle: ClientHandle, state: ClientState) {
        let Some(row) = self.row_for_handle(handle) else {
            log::warn!("could not find row for handle {handle}");
            return;
        };
        let Some(client_object) = self.client_object_for_handle(handle) else {
            log::warn!("could not find row for handle {handle}");
            return;
        };

        /* activation state */
        row.set_active(state.active);

        /* dns state */
        client_object.set_resolving(state.resolving);

        self.update_dns_state(handle, !state.ips.is_empty());
        let ips = state
            .ips
            .into_iter()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>();
        client_object.set_ips(ips);

        /* peer build version (drives the version-match indicator) */
        client_object.set_property(
            "peer-commit",
            crate::client_object::peer_commit_to_string(state.peer_commit),
        );
        row.refresh_version_status();
    }

    fn client_object_for_handle(&self, handle: ClientHandle) -> Option<ClientObject> {
        self.client_idx(handle)
            .and_then(|i| self.client_by_idx(i as u32))
    }

    fn row_for_handle(&self, handle: ClientHandle) -> Option<ClientRow> {
        self.client_idx(handle)
            .and_then(|i| self.row_by_idx(i as i32))
    }

    fn update_dns_state(&self, handle: ClientHandle, resolved: bool) {
        if let Some(client_row) = self.row_for_handle(handle) {
            client_row.set_dns_state(resolved);
        }
    }

    fn request_port_change(&self) {
        let port = self
            .imp()
            .port_entry
            .get()
            .text()
            .as_str()
            .parse::<u16>()
            .unwrap_or(DEFAULT_PORT);
        self.request(FrontendRequest::ChangePort(port));
    }

    fn request_capture(&self) {
        self.request(FrontendRequest::EnableCapture);
    }

    fn request_emulation(&self) {
        self.request(FrontendRequest::EnableEmulation);
    }

    fn request_client_create(&self) {
        self.request(FrontendRequest::Create);
    }

    fn open_fingerprint_dialog(&self, fp: Option<String>) {
        let window = FingerprintWindow::new(fp);
        window.set_transient_for(Some(self));
        window.connect_closure(
            "confirm-clicked",
            false,
            closure_local!(
                #[strong(rename_to = parent)]
                self,
                move |w: FingerprintWindow, desc: String, fp: String| {
                    parent.request_fingerprint_add(desc, fp);
                    w.close();
                }
            ),
        );
        window.present();
        self.imp().fingerprint_window.replace(Some(window));
    }

    fn request_fingerprint_add(&self, desc: String, fp: String) {
        self.request(FrontendRequest::AuthorizeKey(desc, fp));
    }

    fn request_fingerprint_remove(&self, fp: String) {
        self.request(FrontendRequest::RemoveAuthorizedKey(fp));
    }

    fn request(&self, request: FrontendRequest) {
        let mut requester = self.imp().frontend_request_writer.borrow_mut();
        let requester = requester.as_mut().unwrap();
        if let Err(e) = requester.request(request) {
            log::error!("error sending message: {e}");
        };
    }

    pub(super) fn show_toast(&self, msg: &str) {
        let toast = adw::Toast::new(msg);
        self.add_toast(toast);
    }

    /// boundtree: the auto-updater runs, so offer "Check for updates"
    #[cfg(any(all(windows, target_arch = "x86_64"), target_os = "macos"))]
    pub(super) fn show_updates_row(&self, version: &str) {
        let row = &self.imp().updates_row;
        row.set_subtitle(&tr!("installed version {}", version));
        row.set_visible(true);
    }

    pub(super) fn add_toast(&self, toast: adw::Toast) {
        let toast_overlay = &self.imp().toast_overlay;
        toast_overlay.add_toast(toast);
    }

    pub(super) fn set_capture(&self, active: bool) {
        self.imp().capture_active.replace(active);
        self.update_capture_emulation_status();
    }

    pub(super) fn set_emulation(&self, active: bool) {
        self.imp().emulation_active.replace(active);
        self.update_capture_emulation_status();
    }

    #[cfg(target_os = "macos")]
    pub(super) fn refresh_capture_emulation_status(&self) {
        self.update_capture_emulation_status();
    }

    fn update_capture_emulation_status(&self) {
        let capture = self.imp().capture_active.get();
        let emulation = self.imp().emulation_active.get();

        #[cfg(target_os = "macos")]
        {
            // On macOS, capture and emulation share the same TCC gate
            // (Accessibility). Collapse to a single warning row —
            // emulation_status_row stays hidden and capture_status_row
            // doubles as the shared status indicator. Its text and
            // button mutate based on whether we're waiting for AX or
            // waiting for the user to relaunch the app.
            let anything_off = !capture || !emulation;
            self.imp().emulation_status_row.set_visible(false);
            self.imp().capture_status_row.set_visible(anything_off);
            self.imp().capture_emulation_group.set_visible(anything_off);

            if anything_off {
                self.update_macos_warning_row_text();
            }
        }

        #[cfg(not(target_os = "macos"))]
        {
            self.imp().capture_status_row.set_visible(!capture);
            self.imp().emulation_status_row.set_visible(!emulation);
            self.imp()
                .capture_emulation_group
                .set_visible(!capture || !emulation);
        }
    }

    #[cfg(target_os = "macos")]
    fn update_macos_warning_row_text(&self) {
        let row = &self.imp().capture_status_row;
        let button = &self.imp().input_capture_button;

        if crate::macos_privacy::accessibility_granted() {
            // AX granted but capture/emulation still off → the daemon
            // subprocess bailed at startup and needs a fresh process to
            // re-initialize with the new grant in place.
            row.set_title(&tr!("relaunch required"));
            row.set_subtitle(&tr!(
                "Accessibility granted — restart to activate capture and emulation"
            ));
            set_button_content_label(button, &tr!("Relaunch"));
        } else {
            // AX missing → send the user to System Settings.
            row.set_title(&tr!("input capture is disabled"));
            row.set_subtitle(&tr!("grant Accessibility permission to enable"));
            set_button_content_label(button, &tr!("Grant"));
        }
    }

    pub(super) fn set_authorized_keys(&self, fingerprints: HashMap<String, String>) {
        let authorized = self.authorized();
        // clear list
        authorized.remove_all();
        // insert fingerprints
        for (fingerprint, description) in fingerprints {
            let key_obj = KeyObject::new(description, fingerprint);
            authorized.append(&key_obj);
        }
        self.update_auth_placeholder_visibility();
    }

    /// boundtree: show the current return hotkey
    pub(super) fn set_release_bind(&self, keys: &[u32]) {
        self.imp().release_bind.replace(keys.to_vec());
        self.imp().release_bind_row.set_subtitle(&tr!(
            "{} — brings the cursor back to this computer",
            crate::hotkey::chord_name(keys)
        ));
    }

    /// boundtree: show the current crossing-toggle hotkey
    pub(super) fn set_toggle_bind(&self, keys: &[u32]) {
        self.imp().toggle_bind.replace(keys.to_vec());
        let subtitle = if keys.is_empty() {
            tr!("not set — switches cursor crossing on and off")
        } else {
            tr!(
                "{} — switches cursor crossing on and off",
                crate::hotkey::chord_name(keys)
            )
        };
        self.imp().toggle_bind_row.set_subtitle(&subtitle);
    }

    /// boundtree: show whether the cursor may cross into other computers
    pub(super) fn set_crossing(&self, enabled: bool) {
        // set before the switch, so its notify handler sees no change
        self.imp().crossing.set(enabled);
        self.imp().crossing_switch.set_active(enabled);
    }

    /// boundtree: flip cursor crossing (menu-bar item)
    /// for the macOS status menu and the Windows tray
    #[cfg(any(target_os = "macos", windows))]
    pub(crate) fn toggle_crossing(&self) {
        self.request(FrontendRequest::SetCrossing(!self.imp().crossing.get()));
    }

    /// boundtree: the crossing switch was flipped by the user
    pub(super) fn crossing_switched(&self, active: bool) {
        if active != self.imp().crossing.get() {
            self.request(FrontendRequest::SetCrossing(active));
        }
    }

    /// boundtree: show whether a hotkey return centres the cursor
    pub(super) fn set_center_on_return(&self, center: bool) {
        // set before the switch, so its notify handler sees no change
        self.imp().center_on_return.set(center);
        self.imp().center_switch.set_active(center);
    }

    /// boundtree: the centre switch was flipped by the user
    pub(super) fn center_switched(&self, active: bool) {
        if active != self.imp().center_on_return.get() {
            // remember what was asked for, so flipping back before the
            // daemon answers is sent too
            self.imp().center_on_return.set(active);
            self.request(FrontendRequest::SetCenterOnReturn(active));
        }
    }

    /// boundtree: show whether the clipboard is shared
    pub(super) fn set_shared_clipboard(&self, shared: bool) {
        // set before the switch, so its notify handler sees no change
        self.imp().shared_clipboard.set(shared);
        self.imp().clipboard_switch.set_active(shared);
    }

    /// boundtree: the shared-clipboard switch was flipped by the user
    pub(super) fn clipboard_switched(&self, active: bool) {
        if active != self.imp().shared_clipboard.get() {
            self.imp().shared_clipboard.set(active);
            self.request(FrontendRequest::SetSharedClipboard(active));
        }
    }

    /// boundtree: send the direction the user picks to the daemon
    pub(super) fn setup_direction(&self) {
        self.set_direction(ControlDirection::default());
        self.imp().direction_row.connect_selected_notify(clone!(
            #[weak(rename_to = window)]
            self,
            move |row| {
                let picked = direction_from_index(row.selected());
                if picked != window.imp().direction.get() {
                    window.imp().direction.set(picked);
                    window.request(FrontendRequest::SetDirection(picked));
                }
            }
        ));
    }

    /// boundtree: the language row. Its items are language names, so they
    /// are set here, after the template was translated, and never translated.
    /// A new choice is saved and shows after a restart.
    pub(super) fn setup_language(&self) {
        let row = &self.imp().language_row;
        row.set_model(Some(&gtk::StringList::new(&["English", "Русский"])));
        row.set_selected(u32::from(crate::i18n::russian_picked()));
        // the last language toast, replaced by the next one
        let shown = std::cell::RefCell::new(None::<adw::Toast>);
        row.connect_selected_notify(clone!(
            #[weak(rename_to = window)]
            self,
            move |row| {
                let russian = row.selected() == 1;
                if russian == crate::i18n::russian_picked() {
                    return;
                }
                if let Some(old) = shown.take() {
                    old.dismiss();
                }
                let toast = match crate::i18n::pick_russian(russian) {
                    Err(e) => {
                        log::warn!("could not save the language: {e}");
                        adw::Toast::builder()
                            .title(tr!(
                                "Could not save the language: {}",
                                glib::markup_escape_text(&e.to_string())
                            ))
                            .timeout(0)
                            .build()
                    }
                    // back to the language shown now, or BOUNDTREE_LANG
                    // decides anyway: a restart would change nothing
                    Ok(())
                        if russian == crate::i18n::russian()
                            || std::env::var_os("BOUNDTREE_LANG")
                                .is_some_and(|lang| !lang.is_empty()) =>
                    {
                        return;
                    }
                    Ok(()) => {
                        let toast = adw::Toast::builder()
                            .title(tr!("The language changes after a restart"))
                            .timeout(0)
                            .build();
                        // `app.restart` exists only in installed builds
                        let restart = window
                            .application()
                            .and_then(|app| app.lookup_action("restart"));
                        if restart.is_some() {
                            toast.set_button_label(Some(&tr!("Restart")));
                            toast.set_action_name(Some("app.restart"));
                        }
                        toast
                    }
                };
                shown.replace(Some(toast.clone()));
                window.add_toast(toast);
            }
        ));
    }

    /// boundtree: show the control direction reported by the daemon
    pub(super) fn set_direction(&self, direction: ControlDirection) {
        // set before the row, so its notify handler sees no change
        self.imp().direction.set(direction);
        let row = &self.imp().direction_row;
        row.set_selected(direction_index(direction));
        row.set_subtitle(&match direction {
            ControlDirection::Both => tr!("this computer controls others and others control it"),
            ControlDirection::FromHere => {
                tr!("this computer controls others; they can not take over this one")
            }
            ControlDirection::ToHere => {
                tr!("others control this computer; its cursor stays on this screen")
            }
        });
    }

    /// boundtree: record a new hotkey. Holding modifiers and pressing any
    /// other key records at once; a modifier-only combination is recorded
    /// when the first key is let go. Neither waits for every key-up, which
    /// macOS does not deliver for keys pressed together with Cmd.
    pub(super) fn open_bind_dialog(&self, kind: BindKind) {
        use crate::hotkey;
        use std::{cell::RefCell, rc::Rc};

        let title = match kind {
            BindKind::Release => tr!("Return hotkey"),
            BindKind::Toggle => tr!("Crossing hotkey"),
        };
        let other_bind = match kind {
            BindKind::Release => self.imp().toggle_bind.borrow().clone(),
            BindKind::Toggle => self.imp().release_bind.borrow().clone(),
        };
        let dialog = gtk::Window::builder()
            .transient_for(self)
            .modal(true)
            .resizable(false)
            .title(title)
            .default_width(380)
            .build();
        let content = gtk::Box::new(gtk::Orientation::Vertical, 12);
        for margin in [
            gtk::Widget::set_margin_top,
            gtk::Widget::set_margin_bottom,
            gtk::Widget::set_margin_start,
            gtk::Widget::set_margin_end,
        ] {
            margin(content.upcast_ref(), 18);
        }
        let hint = gtk::Label::new(Some(&format!(
            "{}\n{}\n{}",
            tr!("Hold Ctrl, Alt/Option or Cmd/Win and press a key,"),
            tr!("or hold only modifier keys and let go."),
            tr!("Esc cancels."),
        )));
        hint.set_justify(gtk::Justification::Center);
        let chord_label = gtk::Label::new(Some("…"));
        chord_label.add_css_class("title-2");
        let error = gtk::Label::new(None);
        error.add_css_class("error");
        error.set_wrap(true);
        error.set_justify(gtk::Justification::Center);
        let buttons = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        buttons.set_halign(gtk::Align::Center);
        let reset = gtk::Button::with_label(&match kind {
            BindKind::Release => tr!("Reset to default"),
            BindKind::Toggle => tr!("Remove"),
        });
        let cancel = gtk::Button::with_label(&tr!("Cancel"));
        buttons.append(&reset);
        buttons.append(&cancel);
        content.append(&hint);
        content.append(&chord_label);
        content.append(&error);
        content.append(&buttons);
        dialog.set_child(Some(&content));

        let send = clone!(
            #[weak(rename_to = window)]
            self,
            move |keys: Vec<u32>| window.request(match kind {
                BindKind::Release => FrontendRequest::UpdateReleaseBind(keys),
                BindKind::Toggle => FrontendRequest::UpdateToggleBind(keys),
            })
        );
        // keys of the combination so far, as evdev codes
        let chord: Rc<RefCell<Vec<u32>>> = Rc::default();
        let commit = Rc::new(clone!(
            #[strong]
            chord,
            #[weak]
            dialog,
            #[weak]
            chord_label,
            #[weak]
            error,
            #[strong]
            send,
            move |keep_modifiers: bool| {
                let keys = chord.take();
                // after a rejected key press the modifiers are still held
                // and stay part of the next attempt
                if keep_modifiers {
                    chord.replace(
                        keys.iter()
                            .copied()
                            .filter(|&k| hotkey::is_modifier(k))
                            .collect(),
                    );
                }
                if !hotkey::is_valid_chord(&keys) {
                    chord_label.set_label("…");
                    error.set_label(&tr!(
                        "Use at least two keys, one of them Ctrl, Alt/Option or Cmd/Win."
                    ));
                } else if hotkey::binds_overlap(&keys, &other_bind) {
                    chord_label.set_label("…");
                    let chord = hotkey::chord_name(&keys);
                    error.set_label(&match kind {
                        BindKind::Release => tr!(
                            "{} overlaps the crossing hotkey. Pick another combination.",
                            chord
                        ),
                        BindKind::Toggle => tr!(
                            "{} overlaps the return hotkey. Pick another combination.",
                            chord
                        ),
                    });
                } else {
                    send(keys);
                    dialog.close();
                }
            }
        ));
        // set while the combination is modifiers only: letting go of one
        // of them then records it
        let modifiers_only: Rc<std::cell::Cell<bool>> = Rc::default();
        let keys = gtk::EventControllerKey::new();
        // capture phase: see keys before the buttons (Space/Enter/Tab)
        keys.set_propagation_phase(gtk::PropagationPhase::Capture);
        keys.connect_key_pressed(clone!(
            #[strong]
            chord,
            #[strong]
            commit,
            #[strong]
            modifiers_only,
            #[weak]
            dialog,
            #[weak]
            chord_label,
            #[weak]
            error,
            #[upgrade_or]
            glib::Propagation::Stop,
            move |_, keyval, keycode, _| {
                if keyval == gtk::gdk::Key::Escape {
                    dialog.close();
                    return glib::Propagation::Stop;
                }
                let Some(code) = hotkey::code_for_event(keyval, keycode) else {
                    error.set_label(&tr!("This key cannot be used in a hotkey."));
                    return glib::Propagation::Stop;
                };
                if !chord.borrow().contains(&code) {
                    chord.borrow_mut().push(code);
                }
                chord_label.set_label(&hotkey::chord_name(&chord.borrow()));
                error.set_label("");
                let modifier = hotkey::is_modifier(code);
                modifiers_only.set(modifier);
                if !modifier {
                    commit(true);
                }
                glib::Propagation::Stop
            }
        ));
        keys.connect_key_released(clone!(
            #[strong]
            chord,
            #[strong]
            commit,
            move |_, keyval, keycode, _| {
                if modifiers_only.replace(false) {
                    if !chord.borrow().is_empty() {
                        commit(false);
                    }
                } else if let Some(code) = hotkey::code_for_event(keyval, keycode) {
                    // a modifier kept after a rejected attempt is let go
                    chord.borrow_mut().retain(|&k| k != code);
                }
            }
        ));
        // a key-up that happens in another window is never seen here:
        // start over whenever the dialog loses focus
        dialog.connect_is_active_notify(clone!(
            #[weak]
            chord_label,
            move |dialog| {
                if !dialog.is_active() {
                    chord.borrow_mut().clear();
                    chord_label.set_label("…");
                }
            }
        ));
        dialog.add_controller(keys);
        reset.connect_clicked(clone!(
            #[weak]
            dialog,
            move |_| {
                send(Vec::new());
                dialog.close();
            }
        ));
        cancel.connect_clicked(clone!(
            #[weak]
            dialog,
            move |_| dialog.close()
        ));
        dialog.present();
    }

    pub(super) fn set_pk_fp(&self, fingerprint: &str) {
        self.imp().fingerprint_row.set_subtitle(fingerprint);
    }

    pub(super) fn request_authorization(&self, fingerprint: &str) {
        self.present_authorization(AuthorizationWindow::new(fingerprint));
    }

    /// boundtree: the device this one connects to is not authorized
    pub(super) fn request_server_authorization(&self, fingerprint: &str, name: Option<&str>) {
        self.present_authorization(AuthorizationWindow::new_for_server(fingerprint, name));
    }

    fn present_authorization(&self, window: AuthorizationWindow) {
        // boundtree: never swap a prompt the user is reading (or the
        // fingerprint dialog it led to) for a new one: a peer could time a
        // swap so "Authorize" lands on its own fingerprint. Bring the open
        // one to the front instead; the peer asks again on its next attempt.
        let imp = self.imp();
        let open: Option<gtk::Window> = imp
            .authorization_window
            .borrow()
            .as_ref()
            .filter(|w| w.is_visible())
            .map(|w| w.clone().upcast())
            .or_else(|| {
                imp.fingerprint_window
                    .borrow()
                    .as_ref()
                    .filter(|w| w.is_visible())
                    .map(|w| w.clone().upcast())
            });
        if let Some(open) = open {
            open.present();
            window.destroy();
            return;
        }
        window.set_transient_for(Some(self));
        window.connect_closure(
            "confirm-clicked",
            false,
            closure_local!(
                #[strong(rename_to = parent)]
                self,
                move |w: AuthorizationWindow, fp: String| {
                    w.close();
                    parent.open_fingerprint_dialog(Some(fp));
                }
            ),
        );
        window.connect_closure(
            "cancel-clicked",
            false,
            closure_local!(move |w: AuthorizationWindow| {
                w.close();
            }),
        );
        window.present();
        self.imp().authorization_window.replace(Some(window));
    }
}

/// boundtree: which hotkey a dialog edits
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BindKind {
    /// brings the cursor back to this computer
    Release,
    /// switches cursor crossing on and off
    Toggle,
}

/// boundtree: rows of the control-direction list, in template order
const DIRECTIONS: [ControlDirection; 3] = [
    ControlDirection::Both,
    ControlDirection::FromHere,
    ControlDirection::ToHere,
];

fn direction_index(direction: ControlDirection) -> u32 {
    DIRECTIONS.iter().position(|&d| d == direction).unwrap_or(0) as u32
}

fn direction_from_index(index: u32) -> ControlDirection {
    DIRECTIONS.get(index as usize).copied().unwrap_or_default()
}
