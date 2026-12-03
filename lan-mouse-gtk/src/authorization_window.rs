mod imp;

use glib::Object;
use gtk::{gio, glib, prelude::GtkWindowExt, subclass::prelude::ObjectSubclassIsExt};

glib::wrapper! {
    pub struct AuthorizationWindow(ObjectSubclass<imp::AuthorizationWindow>)
    @extends adw::Window, gtk::Window, gtk::Widget,
    @implements gio::ActionGroup, gio::ActionMap, gtk::Accessible, gtk::Buildable,
                gtk::ConstraintTarget, gtk::Native, gtk::Root, gtk::ShortcutManager;
}

impl AuthorizationWindow {
    pub(crate) fn new(fingerprint: &str) -> Self {
        let window: Self = Object::builder().build();
        window.imp().set_fingerprint(fingerprint);
        window
    }

    /// boundtree: a device this one connects to presented a certificate
    /// that is not authorized
    pub(crate) fn new_for_server(fingerprint: &str, name: Option<&str>) -> Self {
        let window = Self::new(fingerprint);
        window.set_title(Some(&tr!("Unverified Device")));
        window.imp().set_message(&server_message(name));
        window
    }
}

fn server_message(name: Option<&str>) -> String {
    let head = match name {
        Some(name) => tr!(
            "“{}”, the device this one connects to, presented a certificate that is not on the authorized list, so nothing was sent to it.",
            name
        ),
        None => tr!(
            "The device this one connects to presented a certificate that is not on the authorized list, so nothing was sent to it."
        ),
    };
    [
        head,
        tr!(
            "Compare the fingerprint below with the certificate fingerprint shown in boundtree on that device and authorize only if they match. If these two devices already worked together, an unexpected prompt can mean another device is pretending to be it."
        ),
        tr!("Authorizing also lets that device control this one."),
    ]
    .join("\n\n")
}
