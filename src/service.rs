use crate::{
    capture::{Capture, CaptureType, ICaptureEvent},
    client::ClientManager,
    clipboard::Clipboard,
    config::{Config, ConfigClient},
    connect::{LanMouseConnection, ServerTrust, UNTRUSTED_REPORT_QUEUE},
    crypto,
    dns::{DnsEvent, DnsResolver},
    emulation::{Emulation, EmulationEvent},
    listen::{LanMouseListener, ListenerCreationError},
};
use futures::StreamExt;
use lan_mouse_ipc::{
    AsyncFrontendListener, ClientHandle, ControlDirection, FrontendEvent, FrontendRequest,
    IpcError, IpcListenerCreationError, Position, Status,
};
use log;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};
use thiserror::Error;
use tokio::{
    process::Command,
    signal,
    sync::{Notify, mpsc},
};

/// boundtree: ask about an untrusted server at most this often per client
const UNTRUSTED_SERVER_PROMPT_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Debug, Error)]
pub enum ServiceError {
    #[error(transparent)]
    IpcListen(#[from] IpcListenerCreationError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    ListenError(#[from] ListenerCreationError),
    #[error("failed to load certificate: `{0}`")]
    Certificate(#[from] crypto::Error),
}

pub struct Service {
    /// configuration
    config: Config,
    /// input capture
    capture: Capture,
    /// input emulation
    emulation: Emulation,
    /// dns resolver
    resolver: DnsResolver,
    /// frontend listener
    frontend_listener: AsyncFrontendListener,
    /// authorized public key sha256 fingerprints
    authorized_keys: Arc<RwLock<HashMap<String, String>>>,
    /// (outgoing) client information
    client_manager: ClientManager,
    /// current port
    port: u16,
    /// the public key fingerprint for (D)TLS
    public_key_fingerprint: String,
    /// notify for pending frontend events
    frontend_event_pending: Notify,
    /// frontend events queued for sending
    pending_frontend_events: VecDeque<FrontendEvent>,
    /// status of input capture (enabled / disabled)
    capture_status: Status,
    /// status of input emulation (enabled / disabled)
    emulation_status: Status,
    /// keep track of registered connections to avoid duplicate barriers
    incoming_conns: HashSet<SocketAddr>,
    /// map from capture handle to connection info
    incoming_conn_info: HashMap<ClientHandle, Incoming>,
    next_trigger_handle: u64,
    /// boundtree: presses of the crossing-toggle hotkey seen by capture
    toggle_requests: tokio::sync::mpsc::UnboundedReceiver<()>,
    /// boundtree: servers we dialled whose certificate is not authorized
    untrusted_servers: mpsc::Receiver<(ClientHandle, String)>,
    /// boundtree: when each client last prompted about an untrusted server
    untrusted_prompted: HashMap<ClientHandle, Instant>,
    /// boundtree: shared clipboard
    clipboard: Clipboard,
}

#[derive(Debug)]
struct Incoming {
    fingerprint: String,
    addr: SocketAddr,
    pos: Position,
}

impl Service {
    pub async fn new(config: Config) -> Result<Self, ServiceError> {
        let client_manager = ClientManager::default();
        for client in config.clients() {
            client_manager.add_with_config(client);
        }

        // load certificate
        let cert = crypto::load_or_generate_key_and_cert(config.cert_path())?;
        let public_key_fingerprint = crypto::certificate_fingerprint(&cert);

        // create frontend communication adapter, exit if already running
        let frontend_listener = AsyncFrontendListener::new().await?;

        let authorized_keys = Arc::new(RwLock::new(config.authorized_fingerprints()));
        // listener + connection
        let listener =
            LanMouseListener::new(config.port(), cert.clone(), authorized_keys.clone()).await?;
        let (untrusted_tx, untrusted_servers) = mpsc::channel(UNTRUSTED_REPORT_QUEUE);
        let trust = ServerTrust::new(authorized_keys.clone(), untrusted_tx);
        let conn = LanMouseConnection::new(cert.clone(), client_manager.clone(), trust);
        let clipboard = Clipboard::new(
            &cert,
            authorized_keys.clone(),
            client_manager.clone(),
            config.port(),
            config.shared_clipboard(),
        );

        // input capture + emulation
        let capture_backend = config.capture_backend().map(|b| b.into());
        let capture = Capture::new(
            capture_backend,
            conn,
            config.release_bind(),
            config.center_on_return(),
        );
        input_capture::set_toggle_bind(checked_toggle_bind(&config));
        let direction = config.control_direction();
        input_capture::set_outgoing_allowed(direction.outgoing());
        let toggle_requests = input_capture::toggle_requests();
        let emulation_backend = config.emulation_backend().map(|b| b.into());
        let emulation = Emulation::new(emulation_backend, listener, direction.incoming());

        // create dns resolver
        let resolver = DnsResolver::new()?;

        let port = config.port();
        let service = Self {
            config,
            capture,
            emulation,
            frontend_listener,
            resolver,
            authorized_keys,
            public_key_fingerprint,
            client_manager,
            frontend_event_pending: Default::default(),
            port,
            pending_frontend_events: Default::default(),
            capture_status: Default::default(),
            emulation_status: Default::default(),
            incoming_conn_info: Default::default(),
            incoming_conns: Default::default(),
            next_trigger_handle: 0,
            toggle_requests,
            untrusted_servers,
            untrusted_prompted: Default::default(),
            clipboard,
        };
        Ok(service)
    }

    pub async fn run(&mut self) -> Result<(), ServiceError> {
        let active = self.client_manager.active_clients();
        for handle in active.iter() {
            // small hack: `activate_client()` checks, if the client
            // is already active in client_manager and does not create a
            // capture barrier in that case so we have to deactivate it first
            self.client_manager.deactivate_client(*handle);
        }

        for handle in active {
            self.activate_client(handle);
        }

        loop {
            tokio::select! {
                request = self.frontend_listener.next() => self.handle_frontend_request(request),
                _ = self.frontend_event_pending.notified() => self.handle_frontend_pending().await,
                event = self.emulation.event() => self.handle_emulation_event(event),
                event = self.capture.event() => self.handle_capture_event(event),
                Some(()) = self.toggle_requests.recv() => self.toggle_crossing(),
                Some((handle, fingerprint)) = self.untrusted_servers.recv() => {
                    self.handle_untrusted_server(handle, fingerprint)
                }
                event = self.resolver.event() => self.handle_resolver_event(event),
                _ = self.config.changed() => self.handle_config_change(),
                r = signal::ctrl_c() => break r.expect("failed to wait for CTRL+C"),
            }
        }

        log::info!("terminating service ...");
        log::debug!("terminating capture ...");
        self.capture.terminate().await;
        log::debug!("terminating emulation ...");
        self.emulation.terminate().await;
        log::debug!("terminating dns resolver ...");
        self.resolver.terminate().await;
        self.clipboard.terminate();

        Ok(())
    }

    fn handle_frontend_request(&mut self, request: Option<Result<FrontendRequest, IpcError>>) {
        let request = match request.expect("frontend listener closed") {
            Ok(r) => r,
            Err(e) => return log::error!("error receiving request: {e}"),
        };
        match request {
            FrontendRequest::Activate(handle, active) => {
                self.set_client_active(handle, active);
                self.save_config();
            }
            FrontendRequest::AuthorizeKey(desc, fp) => {
                self.add_authorized_key(desc, fp);
                self.save_config();
            }
            FrontendRequest::ChangePort(port) => self.change_port(port),
            FrontendRequest::Create => {
                self.add_client();
                self.save_config();
            }
            FrontendRequest::Delete(handle) => {
                self.remove_client(handle);
                self.save_config();
            }
            FrontendRequest::EnableCapture => self.capture.reenable(),
            FrontendRequest::EnableEmulation => self.emulation.reenable(),
            FrontendRequest::Enumerate() => self.enumerate(),
            FrontendRequest::UpdateFixIps(handle, fix_ips) => {
                self.update_fix_ips(handle, fix_ips);
                self.save_config();
            }
            FrontendRequest::UpdateHostname(handle, host) => {
                self.update_hostname(handle, host);
                self.save_config();
            }
            FrontendRequest::UpdatePort(handle, port) => {
                self.update_port(handle, port);
                self.save_config();
            }
            FrontendRequest::UpdatePosition(handle, pos) => {
                self.update_pos(handle, pos);
                self.save_config();
            }
            FrontendRequest::ResolveDns(handle) => self.resolve(handle),
            FrontendRequest::Sync => self.sync_frontend(),
            FrontendRequest::RemoveAuthorizedKey(key) => {
                self.remove_authorized_key(key);
                self.save_config();
            }
            FrontendRequest::UpdateEnterHook(handle, enter_hook) => {
                self.update_enter_hook(handle, enter_hook)
            }
            FrontendRequest::UpdateLeaveHook(handle, leave_hook) => {
                self.update_leave_hook(handle, leave_hook)
            }
            FrontendRequest::SaveConfiguration => self.save_config(),
            FrontendRequest::UpdateReleaseBind(keys) => {
                self.update_release_bind(keys);
                self.save_config();
            }
            FrontendRequest::UpdateToggleBind(keys) => {
                self.update_toggle_bind(keys);
                self.save_config();
            }
            FrontendRequest::SetCrossing(enabled) => self.set_crossing(enabled),
            FrontendRequest::SetCenterOnReturn(center) => {
                self.config.set_center_on_return(center);
                self.capture.set_center_on_return(center);
                self.notify_frontend(FrontendEvent::CenterOnReturn(center));
                self.save_config();
            }
            FrontendRequest::SetDirection(direction) => {
                self.config.set_control_direction(direction);
                self.apply_direction(direction);
                self.save_config();
            }
            FrontendRequest::SetSharedClipboard(shared) => {
                self.config.set_shared_clipboard(shared);
                self.clipboard.set_enabled(shared);
                self.notify_frontend(FrontendEvent::SharedClipboard(shared));
                self.save_config();
            }
        }
    }

    /// boundtree: enforce the control direction on both paths. Turning a
    /// direction off also ends control that is going that way right now.
    fn apply_direction(&mut self, direction: ControlDirection) {
        log::info!("control direction: {direction:?}");
        input_capture::set_outgoing_allowed(direction.outgoing());
        if !direction.outgoing() {
            self.capture.release();
        }
        self.emulation.set_incoming(direction.incoming());
        self.notify_frontend(FrontendEvent::Direction(direction));
    }

    /// boundtree: change the hotkey that brings the cursor back to this device
    fn update_release_bind(&mut self, keys: Vec<u32>) {
        let new = if keys.is_empty() {
            None
        } else {
            match valid_release_bind(&keys) {
                Some(keys) => Some(keys),
                None => {
                    log::warn!("rejected invalid release bind {keys:?}");
                    self.notify_release_bind();
                    return;
                }
            }
        };
        let candidate = new
            .clone()
            .unwrap_or_else(|| crate::config::DEFAULT_RELEASE_KEYS.to_vec());
        if binds_overlap(&candidate, &self.config.toggle_bind()) {
            log::warn!("rejected release bind {keys:?}: overlaps the crossing-toggle hotkey");
            self.notify_release_bind();
            return;
        }
        self.config.set_release_bind(new);
        let bind = self.config.release_bind();
        log::info!("release bind changed to {bind:?}");
        self.capture.set_release_bind(bind);
        self.notify_release_bind();
    }

    /// boundtree: change the hotkey that switches cursor crossing on and off
    fn update_toggle_bind(&mut self, keys: Vec<u32>) {
        let bind = if keys.is_empty() {
            Vec::new()
        } else {
            match valid_release_bind(&keys) {
                Some(bind) if !binds_overlap(&bind, &self.config.release_bind()) => bind,
                _ => {
                    log::warn!("rejected crossing-toggle hotkey {keys:?}");
                    self.notify_toggle_bind();
                    return;
                }
            }
        };
        log::info!("crossing-toggle hotkey changed to {bind:?}");
        self.config
            .set_toggle_bind((!bind.is_empty()).then(|| bind.clone()));
        input_capture::set_toggle_bind(bind);
        self.notify_toggle_bind();
    }

    fn notify_toggle_bind(&mut self) {
        let keys = self
            .config
            .toggle_bind()
            .into_iter()
            .map(|k| k as u32)
            .collect();
        self.notify_frontend(FrontendEvent::ToggleBind(keys));
    }

    fn toggle_crossing(&mut self) {
        self.set_crossing(!input_capture::crossing_enabled());
    }

    /// boundtree: switch cursor crossing on or off; switching it off while
    /// the cursor is on another device brings the cursor back
    fn set_crossing(&mut self, enabled: bool) {
        log::info!("cursor crossing {}", if enabled { "on" } else { "off" });
        input_capture::set_crossing_enabled(enabled);
        if !enabled {
            self.capture.release();
        }
        self.notify_frontend(FrontendEvent::Crossing(enabled));
    }

    fn notify_release_bind(&mut self) {
        let keys = self
            .config
            .release_bind()
            .into_iter()
            .map(|k| k as u32)
            .collect();
        self.notify_frontend(FrontendEvent::ReleaseBind(keys));
    }

    fn save_config(&mut self) {
        let clients = self.client_manager.clients();
        let clients = clients
            .into_iter()
            .map(|(c, s)| ConfigClient {
                ips: HashSet::from_iter(c.fix_ips),
                hostname: c.hostname,
                port: c.port,
                pos: c.pos,
                active: s.active,
                enter_hook: c.cmd,
                leave_hook: c.leave_cmd,
            })
            .collect();
        self.config.set_clients(clients);
        let authorized_keys = self.authorized_keys.read().expect("lock").clone();
        self.config.set_authorized_keys(authorized_keys);
        if let Err(e) = self.config.write_back() {
            log::warn!("failed to write config: {e}");
        }
    }

    fn handle_config_change(&mut self) {
        for h in self.client_manager.registered_clients() {
            self.remove_client(h);
        }
        for c in self.config.clients() {
            let handle = self.client_manager.add_with_config(c);
            log::info!("added client {handle}");
            let (c, s) = self.client_manager.get_state(handle).unwrap();
            if s.active {
                self.client_manager.deactivate_client(handle);
                self.activate_client(handle);
            }
            self.notify_frontend(FrontendEvent::Created(handle, c, s));
        }
        let release_bind = self.config.release_bind();
        self.capture.set_release_bind(release_bind);
        self.notify_release_bind();
        input_capture::set_toggle_bind(checked_toggle_bind(&self.config));
        self.notify_toggle_bind();
        let center = self.config.center_on_return();
        self.capture.set_center_on_return(center);
        self.notify_frontend(FrontendEvent::CenterOnReturn(center));
        self.apply_direction(self.config.control_direction());
        let shared = self.config.shared_clipboard();
        self.clipboard.set_enabled(shared);
        self.notify_frontend(FrontendEvent::SharedClipboard(shared));
        let authorized_keys = self.config.authorized_fingerprints();
        self.authorized_keys
            .write()
            .unwrap()
            .clone_from(&authorized_keys);
        self.sync_frontend();
    }

    async fn handle_frontend_pending(&mut self) {
        while let Some(event) = self.pending_frontend_events.pop_front() {
            self.frontend_listener.broadcast(event).await;
        }
    }

    /// boundtree: a server we dialled presented an unauthorized certificate.
    /// Debounced per client (not per fingerprint: those come from the peer).
    fn handle_untrusted_server(&mut self, handle: ClientHandle, fingerprint: String) {
        // stale report: client deleted or key authorized while it was queued
        let authorized = self
            .authorized_keys
            .read()
            .map(|keys| keys.contains_key(&fingerprint))
            .unwrap_or(false);
        if authorized || self.client_manager.get_state(handle).is_none() {
            return;
        }
        let now = Instant::now();
        if let Some(last) = self.untrusted_prompted.get(&handle) {
            if now.duration_since(*last) < UNTRUSTED_SERVER_PROMPT_INTERVAL {
                return;
            }
        }
        self.untrusted_prompted.insert(handle, now);
        let hostname = self.client_manager.get_hostname(handle);
        self.notify_frontend(FrontendEvent::ServerNotTrusted {
            handle,
            hostname,
            fingerprint,
        });
    }

    fn handle_emulation_event(&mut self, event: EmulationEvent) {
        match event {
            EmulationEvent::ConnectionAttempt { fingerprint } => {
                self.notify_frontend(FrontendEvent::ConnectionAttempt { fingerprint });
            }
            EmulationEvent::Entered {
                addr,
                pos,
                fingerprint,
            } => {
                // check if already registered
                if !self.incoming_conns.contains(&addr) {
                    self.add_incoming(addr, pos, fingerprint.clone());
                    self.notify_frontend(FrontendEvent::DeviceEntered {
                        fingerprint,
                        addr,
                        pos,
                    });
                } else {
                    self.update_incoming(addr, pos, fingerprint);
                }
            }
            EmulationEvent::Disconnected { addr } => {
                if let Some(addr) = self.remove_incoming(addr) {
                    self.notify_frontend(FrontendEvent::IncomingDisconnected(addr));
                }
            }
            EmulationEvent::PortChanged(port) => match port {
                Ok(port) => {
                    self.port = port;
                    self.clipboard.set_port(port);
                    self.notify_frontend(FrontendEvent::PortChanged(port, None));
                }
                Err(e) => self
                    .notify_frontend(FrontendEvent::PortChanged(self.port, Some(format!("{e}")))),
            },
            EmulationEvent::EmulationDisabled => {
                self.emulation_status = Status::Disabled;
                self.notify_frontend(FrontendEvent::EmulationStatus(self.emulation_status));
            }
            EmulationEvent::EmulationEnabled => {
                self.emulation_status = Status::Enabled;
                self.notify_frontend(FrontendEvent::EmulationStatus(self.emulation_status));
            }
            EmulationEvent::ReleaseNotify => self.capture.release(),
            EmulationEvent::Connected { addr, fingerprint } => {
                self.notify_frontend(FrontendEvent::DeviceConnected { addr, fingerprint });
            }
            EmulationEvent::PeerHello { addr, commit } => {
                // Map the peer's source addr back to its client handle
                // and stamp the commit. Skip if we don't have an
                // outgoing client configured for this peer (incoming-
                // only setup) — there's nowhere to display the version
                // in that case anyway.
                if let Some(handle) = self.client_manager.get_client(addr) {
                    self.client_manager.set_peer_commit(handle, Some(commit));
                    self.broadcast_client(handle);
                }
            }
        }
    }

    fn handle_capture_event(&mut self, event: ICaptureEvent) {
        match event {
            ICaptureEvent::CaptureBegin(handle) => {
                // we entered the capture zone for an incoming connection
                // => notify it that its capture should be released
                if let Some(incoming) = self.incoming_conn_info.get(&handle) {
                    self.emulation.send_leave_event(incoming.addr);
                }
            }
            ICaptureEvent::CaptureDisabled => {
                self.capture_status = Status::Disabled;
                self.notify_frontend(FrontendEvent::CaptureStatus(self.capture_status));
            }
            ICaptureEvent::CaptureEnabled => {
                self.capture_status = Status::Enabled;
                self.notify_frontend(FrontendEvent::CaptureStatus(self.capture_status));
            }
            ICaptureEvent::ClientEntered(handle) => {
                log::info!("entering client {handle} ...");
                self.spawn_hook_command(handle, HookKind::Enter);
            }
            ICaptureEvent::ClientLeft(handle) => {
                log::info!("leaving client {handle} ...");
                self.spawn_hook_command(handle, HookKind::Leave);
            }
            ICaptureEvent::ToggleCrossing => self.toggle_crossing(),
        }
    }

    fn handle_resolver_event(&mut self, event: DnsEvent) {
        let handle = match event {
            DnsEvent::Resolving(handle) => {
                self.client_manager.set_resolving(handle, true);
                handle
            }
            DnsEvent::Resolved(handle, hostname, ips) => {
                self.client_manager.set_resolving(handle, false);
                if let Err(e) = &ips {
                    log::warn!("could not resolve {hostname}: {e}");
                }
                let ips = ips.unwrap_or_default();
                self.client_manager.set_dns_ips(handle, ips);
                handle
            }
        };
        self.broadcast_client(handle);
    }

    fn resolve(&self, handle: ClientHandle) {
        if let Some(hostname) = self.client_manager.get_hostname(handle) {
            self.resolver.resolve(handle, hostname);
        }
    }

    fn sync_frontend(&mut self) {
        self.enumerate();
        self.notify_frontend(FrontendEvent::EmulationStatus(self.emulation_status));
        self.notify_frontend(FrontendEvent::CaptureStatus(self.capture_status));
        self.notify_frontend(FrontendEvent::PortChanged(self.port, None));
        self.notify_frontend(FrontendEvent::PublicKeyFingerprint(
            self.public_key_fingerprint.clone(),
        ));
        let keys = self.authorized_keys.read().expect("lock").clone();
        self.notify_frontend(FrontendEvent::AuthorizedUpdated(keys));
        self.notify_release_bind();
        self.notify_toggle_bind();
        self.notify_frontend(FrontendEvent::Crossing(input_capture::crossing_enabled()));
        self.notify_frontend(FrontendEvent::CenterOnReturn(
            self.config.center_on_return(),
        ));
        self.notify_frontend(FrontendEvent::Direction(self.config.control_direction()));
        self.notify_frontend(FrontendEvent::SharedClipboard(
            self.config.shared_clipboard(),
        ));
    }

    const ENTER_HANDLE_BEGIN: u64 = u64::MAX / 2 + 1;

    fn add_incoming(&mut self, addr: SocketAddr, pos: Position, fingerprint: String) {
        let handle = Self::ENTER_HANDLE_BEGIN + self.next_trigger_handle;
        self.next_trigger_handle += 1;
        self.capture.create(handle, pos, CaptureType::EnterOnly);
        self.incoming_conns.insert(addr);
        self.incoming_conn_info.insert(
            handle,
            Incoming {
                fingerprint,
                addr,
                pos,
            },
        );
    }

    fn update_incoming(&mut self, addr: SocketAddr, pos: Position, fingerprint: String) {
        let incoming = self
            .incoming_conn_info
            .iter_mut()
            .find(|(_, i)| i.addr == addr)
            .map(|(_, i)| i)
            .expect("no such client");
        let mut changed = false;
        if incoming.fingerprint != fingerprint {
            incoming.fingerprint = fingerprint.clone();
            changed = true;
        }
        if incoming.pos != pos {
            incoming.pos = pos;
            changed = true;
        }
        if changed {
            self.remove_incoming(addr);
            self.add_incoming(addr, pos, fingerprint.clone());
            self.notify_frontend(FrontendEvent::IncomingDisconnected(addr));
            self.notify_frontend(FrontendEvent::DeviceEntered {
                fingerprint,
                addr,
                pos,
            });
        }
    }

    fn remove_incoming(&mut self, addr: SocketAddr) -> Option<SocketAddr> {
        let handle = self
            .incoming_conn_info
            .iter()
            .find(|(_, incoming)| incoming.addr == addr)
            .map(|(k, _)| *k)?;
        self.capture.destroy(handle);
        self.incoming_conns.remove(&addr);
        self.incoming_conn_info
            .remove(&handle)
            .map(|incoming| incoming.addr)
    }

    fn notify_frontend(&mut self, event: FrontendEvent) {
        self.pending_frontend_events.push_back(event);
        self.frontend_event_pending.notify_one();
    }

    fn add_authorized_key(&mut self, desc: String, fp: String) {
        self.authorized_keys.write().expect("lock").insert(fp, desc);
        let keys = self.authorized_keys.read().expect("lock").clone();
        self.notify_frontend(FrontendEvent::AuthorizedUpdated(keys));
    }

    fn remove_authorized_key(&mut self, fp: String) {
        self.authorized_keys.write().expect("lock").remove(&fp);
        let keys = self.authorized_keys.read().expect("lock").clone();
        self.notify_frontend(FrontendEvent::AuthorizedUpdated(keys));
    }

    fn enumerate(&mut self) {
        let clients = self.client_manager.get_client_states();
        self.notify_frontend(FrontendEvent::Enumerate(clients));
    }

    fn add_client(&mut self) {
        let handle = self.client_manager.add_client();
        log::info!("added client {handle}");
        let (c, s) = self.client_manager.get_state(handle).unwrap();
        self.notify_frontend(FrontendEvent::Created(handle, c, s));
    }

    fn set_client_active(&mut self, handle: ClientHandle, active: bool) {
        if active {
            self.activate_client(handle);
        } else {
            self.deactivate_client(handle);
        }
    }

    fn deactivate_client(&mut self, handle: ClientHandle) {
        log::debug!("deactivating client {handle}");
        if self.client_manager.deactivate_client(handle) {
            self.capture.destroy(handle);
            self.broadcast_client(handle);
            log::info!("deactivated client {handle}");
        }
    }

    fn activate_client(&mut self, handle: ClientHandle) {
        log::debug!("activating client {handle}");

        /* resolve dns on activate */
        self.resolve(handle);

        /* deactivate potential other client at this position */
        let Some(pos) = self.client_manager.get_pos(handle) else {
            return;
        };

        if let Some(other) = self.client_manager.client_at(pos) {
            if other != handle {
                self.deactivate_client(other);
            }
        }

        /* activate the client */
        if self.client_manager.activate_client(handle) {
            /* notify capture and frontends */
            self.capture.create(handle, pos, CaptureType::Default);
            self.broadcast_client(handle);
            log::info!("activated client {handle} ({pos})");
        }
    }

    fn change_port(&mut self, port: u16) {
        if self.port != port {
            self.emulation.request_port_change(port);
        } else {
            self.notify_frontend(FrontendEvent::PortChanged(self.port, None));
        }
    }

    fn remove_client(&mut self, handle: ClientHandle) {
        if self
            .client_manager
            .remove_client(handle)
            .map(|(_, s)| s.active)
            .unwrap_or(false)
        {
            self.capture.destroy(handle);
        }
        self.untrusted_prompted.remove(&handle);
        self.notify_frontend(FrontendEvent::Deleted(handle));
    }

    fn update_fix_ips(&mut self, handle: ClientHandle, fix_ips: Vec<IpAddr>) {
        self.client_manager.set_fix_ips(handle, fix_ips);
        self.broadcast_client(handle);
    }

    fn update_hostname(&mut self, handle: ClientHandle, hostname: Option<String>) {
        log::info!("hostname changed: {hostname:?}");
        if self.client_manager.set_hostname(handle, hostname.clone()) {
            self.resolve(handle);
        }
        self.broadcast_client(handle);
    }

    fn update_port(&mut self, handle: ClientHandle, port: u16) {
        self.client_manager.set_port(handle, port);
        self.broadcast_client(handle);
    }

    fn update_pos(&mut self, handle: ClientHandle, pos: Position) {
        // update state in event input emulator & input capture
        if self.client_manager.set_pos(handle, pos) {
            self.deactivate_client(handle);
            self.activate_client(handle);
        }
        self.broadcast_client(handle);
    }

    fn update_enter_hook(&mut self, handle: ClientHandle, enter_hook: Option<String>) {
        self.client_manager.set_enter_hook(handle, enter_hook);
        self.broadcast_client(handle);
    }

    fn update_leave_hook(&mut self, handle: ClientHandle, leave_hook: Option<String>) {
        self.client_manager.set_leave_hook(handle, leave_hook);
        self.broadcast_client(handle);
    }

    fn broadcast_client(&mut self, handle: ClientHandle) {
        let event = self
            .client_manager
            .get_state(handle)
            .map(|(c, s)| FrontendEvent::State(handle, c, s))
            .unwrap_or(FrontendEvent::NoSuchClient(handle));
        self.notify_frontend(event);
    }

    fn spawn_hook_command(&self, handle: ClientHandle, kind: HookKind) {
        let cmd = match kind {
            HookKind::Enter => self.client_manager.get_enter_cmd(handle),
            HookKind::Leave => self.client_manager.get_leave_cmd(handle),
        };
        let Some(cmd) = cmd else { return };
        tokio::task::spawn_local(async move {
            log::info!("spawning {kind} hook for client {handle}");
            let mut command = Command::new("sh");
            command.arg("-c").arg(cmd.as_str());
            // boundtree is a GUI-subsystem app on Windows: keep console hooks from
            // popping up a console window each time (CREATE_NO_WINDOW).
            #[cfg(windows)]
            command.creation_flags(0x0800_0000);
            let mut child = match command.spawn() {
                Ok(c) => c,
                Err(e) => {
                    log::warn!("could not execute {kind} hook for client {handle}: {e}");
                    return;
                }
            };
            match child.wait().await {
                Ok(s) => {
                    if s.success() {
                        log::info!("{kind} hook for client {handle} ({cmd}) exited successfully");
                    } else {
                        log::warn!("{kind} hook for client {handle} ({cmd}) exited with {s}");
                    }
                }
                Err(e) => log::warn!("{kind} hook for client {handle} ({cmd}): {e}"),
            }
        });
    }
}

#[derive(Clone, Copy, Debug)]
enum HookKind {
    Enter,
    Leave,
}

impl std::fmt::Display for HookKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HookKind::Enter => f.write_str("enter"),
            HookKind::Leave => f.write_str("leave"),
        }
    }
}

/// boundtree: accept a release bind only if every code is a real key and the
/// chord has two or more keys including Ctrl, Alt or Meta (Shift and AltGr do
/// not count), so ordinary typing on the remote side can never trigger it.
/// Mirrors `hotkey::is_valid_chord` in the GTK frontend.
fn valid_release_bind(keys: &[u32]) -> Option<Vec<input_event::scancode::Linux>> {
    use input_event::scancode::Linux;
    const MODIFIERS: [Linux; 5] = [
        Linux::KeyLeftCtrl,
        Linux::KeyRightCtrl,
        Linux::KeyLeftAlt,
        Linux::KeyLeftMeta,
        Linux::KeyRightmeta,
    ];
    let keys = keys
        .iter()
        .map(|&k| Linux::try_from(k).ok())
        .collect::<Option<Vec<_>>>()?;
    let real = keys.iter().all(|k| {
        !matches!(
            k,
            Linux::KeyReserved
                | Linux::Invalid
                | Linux::Invalid1
                | Linux::Invalid2
                | Linux::Invalid3
                | Linux::Invalid4
                | Linux::Invalid5
        )
    });
    // duplicates would let e.g. [Ctrl, Ctrl] fire on Ctrl alone
    let unique = keys.iter().enumerate().all(|(i, k)| !keys[..i].contains(k));
    let has_modifier = keys.iter().any(|k| MODIFIERS.contains(k));
    (real && unique && keys.len() >= 2 && has_modifier).then_some(keys)
}

/// boundtree: the crossing-toggle hotkey from the config, if it is usable. A
/// hand-edited one is checked like one set in the window: a single plain key
/// would otherwise be swallowed system-wide.
fn checked_toggle_bind(config: &Config) -> Vec<input_event::scancode::Linux> {
    let bind = config.toggle_bind();
    if bind.is_empty() {
        return bind;
    }
    let codes: Vec<u32> = bind.iter().map(|&k| k as u32).collect();
    if valid_release_bind(&codes).is_none() || binds_overlap(&bind, &config.release_bind()) {
        log::warn!("ignoring unusable crossing-toggle hotkey {bind:?} from the config");
        return Vec::new();
    }
    bind
}

/// boundtree: two hotkeys clash when one is contained in the other: holding
/// the larger one would also fire the smaller one.
fn binds_overlap(a: &[input_event::scancode::Linux], b: &[input_event::scancode::Linux]) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    a.iter().all(|k| b.contains(k)) || b.iter().all(|k| a.contains(k))
}

#[cfg(test)]
mod release_bind_tests {
    use super::{binds_overlap, valid_release_bind};
    use input_event::scancode::Linux::*;

    #[test]
    fn overlapping_binds_are_detected() {
        let release = [KeyLeftCtrl, KeyLeftAlt, KeyLeftMeta];
        assert!(binds_overlap(
            &release,
            &[KeyLeftCtrl, KeyLeftAlt, KeyLeftMeta, KeyK]
        ));
        assert!(binds_overlap(&release, &[KeyLeftCtrl, KeyLeftAlt]));
        assert!(binds_overlap(&release, &release));
        assert!(!binds_overlap(&release, &[KeyLeftCtrl, KeyLeftShift, KeyK]));
        assert!(!binds_overlap(&release, &[]));
    }

    #[test]
    fn accepts_modifier_chords_only() {
        assert!(valid_release_bind(&[29, 56, 125]).is_some()); // Ctrl+Alt+Meta
        assert!(valid_release_bind(&[29, 30]).is_some()); // Ctrl+A
        assert!(valid_release_bind(&[29]).is_none());
        assert!(valid_release_bind(&[42, 30]).is_none()); // Shift+A
        assert!(valid_release_bind(&[29, 99_999]).is_none()); // unknown code
        assert!(valid_release_bind(&[0, 29]).is_none()); // KeyReserved
        assert!(valid_release_bind(&[29, 195]).is_none()); // Invalid1
        assert!(valid_release_bind(&[29, 29]).is_none()); // duplicate Ctrl
    }
}
