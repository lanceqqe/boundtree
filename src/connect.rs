use crate::client::ClientManager;
use crate::config::local_commit;
use crate::crypto;
use crate::listen::VerifyPeerCertificateFn;
use lan_mouse_ipc::{ClientHandle, DEFAULT_PORT};
use lan_mouse_proto::{MAX_EVENT_SIZE, ProtoEvent};
use local_channel::mpsc::{Receiver, Sender, channel};
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    io,
    net::SocketAddr,
    rc::Rc,
    sync::{Arc, Mutex as StdMutex, RwLock},
    time::Duration,
};
use thiserror::Error;
use tokio::{
    net::UdpSocket,
    sync::{Mutex, mpsc},
    task::{JoinSet, spawn_local},
};
use webrtc_dtls::{
    config::{Config, ExtendedMasterSecretType},
    conn::DTLSConn,
    crypto::Certificate,
};
use webrtc_util::Conn;

#[derive(Debug, Error)]
pub(crate) enum LanMouseConnectionError {
    #[error(transparent)]
    Bind(#[from] io::Error),
    #[error(transparent)]
    Dtls(#[from] webrtc_dtls::Error),
    #[error(transparent)]
    Webrtc(#[from] webrtc_util::Error),
    #[error("not connected")]
    NotConnected,
    #[error("emulation is disabled on the target device")]
    TargetEmulationDisabled,
    #[error("Connection timed out")]
    Timeout,
    #[error("server certificate {fingerprint} is not authorized")]
    UntrustedServer { fingerprint: String },
}

const DEFAULT_CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);

/// boundtree: how many untrusted-server reports may wait for the service;
/// more are dropped (the service only prompts once every few seconds anyway)
pub(crate) const UNTRUSTED_REPORT_QUEUE: usize = 8;

/// boundtree: pins the certificate of the device we connect to.
///
/// The device we dial must present a certificate whose fingerprint is in the
/// same authorized list the listener checks incoming devices against, so
/// input is never sent to an impostor. When no address of a client could be
/// reached with a trusted certificate, the unknown fingerprints are reported
/// on `untrusted_tx` so the user can be asked.
#[derive(Clone)]
pub(crate) struct ServerTrust {
    authorized: Arc<RwLock<HashMap<String, String>>>,
    untrusted_tx: mpsc::Sender<(ClientHandle, String)>,
}

/// What a server's certificate list amounts to.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Trusted,
    /// fingerprint of the single, unauthorized certificate
    Untrusted(String),
    /// not exactly one certificate (count)
    Malformed(usize),
}

impl ServerTrust {
    pub(crate) fn new(
        authorized: Arc<RwLock<HashMap<String, String>>>,
        untrusted_tx: mpsc::Sender<(ClientHandle, String)>,
    ) -> Self {
        Self {
            authorized,
            untrusted_tx,
        }
    }

    /// Trusted only for exactly one certificate whose fingerprint is
    /// authorized. Never panics: it runs inside the DTLS handshake, and a
    /// poisoned lock trusts nobody.
    fn verdict(&self, certs: &[Vec<u8>]) -> Verdict {
        let [cert] = certs else {
            return Verdict::Malformed(certs.len());
        };
        let fingerprint = crypto::generate_fingerprint(cert);
        let trusted = match self.authorized.read() {
            Ok(keys) => keys.contains_key(&fingerprint),
            Err(_) => {
                log::error!("authorized keys lock poisoned, trusting no server");
                false
            }
        };
        if trusted {
            Verdict::Trusted
        } else {
            Verdict::Untrusted(fingerprint)
        }
    }

    /// DTLS callback; stores the fingerprint it rejected in `rejected`.
    fn verifier(&self, rejected: Arc<StdMutex<Option<String>>>) -> VerifyPeerCertificateFn {
        let trust = self.clone();
        Arc::new(move |certs, _chains| match trust.verdict(certs) {
            Verdict::Trusted => Ok(()),
            Verdict::Untrusted(fingerprint) => {
                if let Ok(mut slot) = rejected.lock() {
                    *slot = Some(fingerprint);
                }
                Err(webrtc_dtls::Error::ErrVerifyDataMismatch)
            }
            Verdict::Malformed(_) => Err(webrtc_dtls::Error::ErrNoCertificates),
        })
    }

    fn report(&self, handle: ClientHandle, fingerprint: String) {
        // Full queue or service gone: dropping the report is harmless,
        // the connection was refused either way.
        let _ = self.untrusted_tx.try_send((handle, fingerprint));
    }
}

async fn connect(
    addr: SocketAddr,
    cert: Certificate,
    trust: ServerTrust,
) -> Result<(Arc<dyn Conn + Sync + Send>, SocketAddr), (SocketAddr, LanMouseConnectionError)> {
    log::info!("connecting to {addr} ...");
    let conn = Arc::new(
        UdpSocket::bind("0.0.0.0:0")
            .await
            .map_err(|e| (addr, e.into()))?,
    );
    conn.connect(addr).await.map_err(|e| (addr, e.into()))?;
    let rejected = Arc::new(StdMutex::new(None));
    let config = Config {
        certificates: vec![cert],
        server_name: "ignored".to_owned(),
        // Self-signed certificates have no CA chain to check; trust comes
        // from the fingerprint pin in `verify_peer_certificate` instead. The
        // library still checks the ServerKeyExchange signature against that
        // certificate, so the server must hold its private key.
        insecure_skip_verify: true,
        verify_peer_certificate: Some(trust.verifier(rejected.clone())),
        extended_master_secret: ExtendedMasterSecretType::Require,
        ..Default::default()
    };
    let timeout = tokio::time::sleep(DEFAULT_CONNECTION_TIMEOUT);
    let dtls_conn = tokio::select! {
        _ = timeout => return Err((addr, LanMouseConnectionError::Timeout)),
        result = DTLSConn::new(conn, config, true, None) => match result {
            Ok(dtls_conn) => dtls_conn,
            Err(e) => {
                let untrusted = rejected.lock().ok().and_then(|mut slot| slot.take());
                let e = match untrusted {
                    Some(fingerprint) => LanMouseConnectionError::UntrustedServer { fingerprint },
                    None => e.into(),
                };
                return Err((addr, e));
            }
        }
    };
    // Fail closed: check the pin again on the finished connection, so no
    // handshake path that skipped the callback can get through.
    let certs = dtls_conn.connection_state().await.peer_certificates;
    let refused = match trust.verdict(&certs) {
        Verdict::Trusted => return Ok((Arc::new(dtls_conn), addr)),
        Verdict::Untrusted(fingerprint) => LanMouseConnectionError::UntrustedServer { fingerprint },
        Verdict::Malformed(_) => webrtc_dtls::Error::ErrNoCertificates.into(),
    };
    let _ = dtls_conn.close().await;
    Err((addr, refused))
}

async fn connect_any(
    addrs: &[SocketAddr],
    cert: Certificate,
    trust: ServerTrust,
    handle: ClientHandle,
) -> Result<(Arc<dyn Conn + Send + Sync>, SocketAddr), LanMouseConnectionError> {
    let mut joinset = JoinSet::new();
    for &addr in addrs {
        joinset.spawn_local(connect(addr, cert.clone(), trust.clone()));
    }
    let mut untrusted = Vec::new();
    loop {
        match joinset.join_next().await {
            None => {
                // Ask the user only when no address worked: an impostor on
                // one address of a client that is reachable on another must
                // not get a prompt the user might approve.
                // in address order: a peer cannot choose to come first
                let mut seen = HashSet::new();
                untrusted.retain(|fp: &String| seen.insert(fp.clone()));
                for fingerprint in untrusted {
                    trust.report(handle, fingerprint);
                }
                return Err(LanMouseConnectionError::NotConnected);
            }
            Some(Err(e)) => log::error!("connection task failed: {e}"),
            Some(Ok(r)) => match r {
                Ok(conn) => return Ok(conn),
                Err((a, e)) => {
                    log::warn!("failed to connect to {a}: `{e}`");
                    if let LanMouseConnectionError::UntrustedServer { fingerprint } = e {
                        untrusted.push(fingerprint);
                    }
                }
            },
        };
    }
}

pub(crate) struct LanMouseConnection {
    cert: Certificate,
    trust: ServerTrust,
    client_manager: ClientManager,
    conns: Rc<Mutex<HashMap<SocketAddr, Arc<dyn Conn + Send + Sync>>>>,
    connecting: Rc<Mutex<HashSet<ClientHandle>>>,
    recv_rx: Receiver<(ClientHandle, ProtoEvent)>,
    recv_tx: Sender<(ClientHandle, ProtoEvent)>,
    ping_response: Rc<RefCell<HashSet<SocketAddr>>>,
}

impl LanMouseConnection {
    pub(crate) fn new(
        cert: Certificate,
        client_manager: ClientManager,
        trust: ServerTrust,
    ) -> Self {
        let (recv_tx, recv_rx) = channel();
        Self {
            cert,
            trust,
            client_manager,
            conns: Default::default(),
            connecting: Default::default(),
            recv_rx,
            recv_tx,
            ping_response: Default::default(),
        }
    }

    pub(crate) async fn recv(&mut self) -> (ClientHandle, ProtoEvent) {
        self.recv_rx.recv().await.expect("channel closed")
    }

    pub(crate) async fn send(
        &self,
        event: ProtoEvent,
        handle: ClientHandle,
    ) -> Result<(), LanMouseConnectionError> {
        let (buf, len): ([u8; MAX_EVENT_SIZE], usize) = event.into();
        let buf = &buf[..len];
        if let Some(addr) = self.client_manager.active_addr(handle) {
            let conn = {
                let conns = self.conns.lock().await;
                conns.get(&addr).cloned()
            };
            if let Some(conn) = conn {
                if !self.client_manager.alive(handle) {
                    return Err(LanMouseConnectionError::TargetEmulationDisabled);
                }
                match conn.send(buf).await {
                    Ok(_) => {}
                    Err(e) => {
                        log::warn!("client {handle} failed to send: {e}");
                        disconnect(&self.client_manager, handle, addr, &self.conns).await;
                    }
                }
                log::trace!("{event} >->->->->- {addr}");
                return Ok(());
            }
        }

        // check if we are already trying to connect
        let mut connecting = self.connecting.lock().await;
        if !connecting.contains(&handle) {
            connecting.insert(handle);
            // connect in the background
            spawn_local(connect_to_handle(
                self.client_manager.clone(),
                self.cert.clone(),
                self.trust.clone(),
                handle,
                self.conns.clone(),
                self.connecting.clone(),
                self.recv_tx.clone(),
                self.ping_response.clone(),
            ));
        }
        Err(LanMouseConnectionError::NotConnected)
    }
}

#[allow(clippy::too_many_arguments)] // shared state of one background dial
async fn connect_to_handle(
    client_manager: ClientManager,
    cert: Certificate,
    trust: ServerTrust,
    handle: ClientHandle,
    conns: Rc<Mutex<HashMap<SocketAddr, Arc<dyn Conn + Send + Sync>>>>,
    connecting: Rc<Mutex<HashSet<ClientHandle>>>,
    tx: Sender<(ClientHandle, ProtoEvent)>,
    ping_response: Rc<RefCell<HashSet<SocketAddr>>>,
) -> Result<(), LanMouseConnectionError> {
    log::info!("client {handle} connecting ...");
    // sending did not work, figure out active conn.
    if let Some(addrs) = client_manager.get_ips(handle) {
        let port = client_manager.get_port(handle).unwrap_or(DEFAULT_PORT);
        let addrs = addrs
            .into_iter()
            .map(|a| SocketAddr::new(a, port))
            .collect::<Vec<_>>();
        log::info!("client ({handle}) connecting ... (ips: {addrs:?})");
        let res = connect_any(&addrs, cert, trust, handle).await;
        let (conn, addr) = match res {
            Ok(c) => c,
            Err(e) => {
                connecting.lock().await.remove(&handle);
                return Err(e);
            }
        };
        log::info!("client ({handle}) connected @ {addr}");
        client_manager.set_active_addr(handle, Some(addr));
        conns.lock().await.insert(addr, conn.clone());
        connecting.lock().await.remove(&handle);

        // Best-effort version handshake. Send our commit hash once
        // immediately after the DTLS handshake; the listen side
        // mirrors a Hello back so the receive loop can populate
        // `peer_commit`. Old peers will silently skip this event
        // per the forward-compat handler in [`receive_loop`].
        let (buf, len) = ProtoEvent::Hello {
            commit: local_commit(),
        }
        .into();
        if let Err(e) = conn.send(&buf[..len]).await {
            log::debug!("hello send to {addr} failed: {e}");
        }

        // poll connection for active
        spawn_local(ping_pong(addr, conn.clone(), ping_response.clone()));

        // receiver
        spawn_local(receive_loop(
            client_manager,
            handle,
            addr,
            conn,
            conns,
            tx,
            ping_response.clone(),
        ));
        return Ok(());
    }
    connecting.lock().await.remove(&handle);
    Err(LanMouseConnectionError::NotConnected)
}

async fn ping_pong(
    addr: SocketAddr,
    conn: Arc<dyn Conn + Send + Sync>,
    ping_response: Rc<RefCell<HashSet<SocketAddr>>>,
) {
    loop {
        let (buf, len) = ProtoEvent::Ping.into();

        // send 4 pings, at least one must be answered
        for _ in 0..4 {
            if let Err(e) = conn.send(&buf[..len]).await {
                log::warn!("{addr}: send error `{e}`, closing connection");
                let _ = conn.close().await;
                break;
            }
            log::trace!("PING >->->->->- {addr}");

            tokio::time::sleep(Duration::from_millis(500)).await;
        }

        if !ping_response.borrow_mut().remove(&addr) {
            log::warn!("{addr} did not respond, closing connection");
            let _ = conn.close().await;
            return;
        }
    }
}

async fn receive_loop(
    client_manager: ClientManager,
    handle: ClientHandle,
    addr: SocketAddr,
    conn: Arc<dyn Conn + Send + Sync>,
    conns: Rc<Mutex<HashMap<SocketAddr, Arc<dyn Conn + Send + Sync>>>>,
    tx: Sender<(ClientHandle, ProtoEvent)>,
    ping_response: Rc<RefCell<HashSet<SocketAddr>>>,
) {
    let mut buf = [0u8; MAX_EVENT_SIZE];
    while conn.recv(&mut buf).await.is_ok() {
        match buf.try_into() {
            Ok(event) => {
                log::trace!("{addr} <==<==<== {event}");
                match event {
                    ProtoEvent::Pong(b) => {
                        client_manager.set_active_addr(handle, Some(addr));
                        client_manager.set_alive(handle, b);
                        ping_response.borrow_mut().insert(addr);
                    }
                    ProtoEvent::Hello { commit } => {
                        client_manager.set_peer_commit(handle, Some(commit));
                    }
                    event => tx.send((handle, event)).expect("channel closed"),
                }
            }
            // Skip undecodable datagrams without dropping the
            // connection. Each DTLS recv is one framed message, so
            // skipping is safe and keeps us forward-compatible with
            // peers that send event types we don't yet know about.
            Err(e) => log::debug!("ignoring undecodable event from {addr}: {e}"),
        }
    }
    log::warn!("recv error");
    disconnect(&client_manager, handle, addr, &conns).await;
}

async fn disconnect(
    client_manager: &ClientManager,
    handle: ClientHandle,
    addr: SocketAddr,
    conns: &Mutex<HashMap<SocketAddr, Arc<dyn Conn + Send + Sync>>>,
) {
    log::warn!("client ({handle}) @ {addr} connection closed");
    conns.lock().await.remove(&addr);
    client_manager.set_active_addr(handle, None);
    client_manager.set_peer_commit(handle, None);
    let active: Vec<SocketAddr> = conns.lock().await.keys().copied().collect();
    log::info!("active connections: {active:?}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tokio::{
        sync::mpsc::{Receiver, channel},
        task::{JoinHandle, LocalSet},
        time::timeout,
    };
    use webrtc_dtls::{config::ClientAuthType::RequireAnyClientCert, listener::listen};
    use webrtc_util::conn::Listener;

    type ArcConn = Arc<dyn Conn + Send + Sync>;

    fn new_cert() -> Certificate {
        Certificate::generate_self_signed(["ignored".to_owned()]).expect("cert")
    }

    fn fingerprint(cert: &Certificate) -> String {
        crypto::certificate_fingerprint(cert)
    }

    fn trust(authorized: &[&Certificate]) -> (ServerTrust, Receiver<(ClientHandle, String)>) {
        let keys = authorized
            .iter()
            .map(|c| (fingerprint(c), "peer".to_owned()))
            .collect::<HashMap<_, _>>();
        let (tx, rx) = channel(UNTRUSTED_REPORT_QUEUE);
        (ServerTrust::new(Arc::new(RwLock::new(keys)), tx), rx)
    }

    /// A DTLS server configured like `LanMouseListener` (accepts any
    /// client), accepting in the background until dropped.
    struct TestServer {
        cert: Certificate,
        addr: SocketAddr,
        listener: Arc<dyn Listener + Send + Sync>,
        accepted: JoinHandle<ArcConn>,
    }

    impl TestServer {
        async fn start() -> Self {
            let cert = new_cert();
            let cfg = Config {
                certificates: vec![cert.clone()],
                extended_master_secret: ExtendedMasterSecretType::Require,
                client_auth: RequireAnyClientCert,
                ..Default::default()
            };
            let listener: Arc<dyn Listener + Send + Sync> =
                Arc::new(listen("127.0.0.1:0", cfg).await.expect("listen"));
            let addr = listener.addr().await.expect("addr");
            let accepting = listener.clone();
            let accepted = tokio::spawn(async move {
                loop {
                    match accepting.accept().await {
                        Ok((conn, _)) => return conn,
                        // a failed handshake is not a connection: keep waiting
                        Err(_) => tokio::task::yield_now().await,
                    }
                }
            });
            Self {
                cert,
                addr,
                listener,
                accepted,
            }
        }

        /// The first connection whose handshake completed, if any in `wait`.
        async fn accepted(&mut self, wait: Duration) -> Option<ArcConn> {
            match timeout(wait, &mut self.accepted).await {
                Ok(conn) => Some(conn.expect("accept task")),
                Err(_) => None,
            }
        }
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            self.accepted.abort();
            let listener = self.listener.clone();
            tokio::spawn(async move {
                let _ = listener.close().await;
            });
        }
    }

    const NEVER: Duration = Duration::from_millis(1500);
    const SOON: Duration = Duration::from_secs(5);

    fn assert_untrusted(
        res: Result<(ArcConn, SocketAddr), (SocketAddr, LanMouseConnectionError)>,
        server: &TestServer,
    ) {
        match res {
            Ok(_) => panic!("connected to an untrusted server"),
            Err((_, LanMouseConnectionError::UntrustedServer { fingerprint: fp })) => {
                assert_eq!(fp, fingerprint(&server.cert))
            }
            Err((_, e)) => panic!("expected an untrusted-server rejection, got `{e}`"),
        }
    }

    #[tokio::test]
    async fn untrusted_server_is_rejected() {
        let mut server = TestServer::start().await;
        let (trust, mut reports) = trust(&[]);
        assert_untrusted(connect(server.addr, new_cert(), trust).await, &server);
        // rejected inside the handshake: the server never gets a connection
        assert!(server.accepted(NEVER).await.is_none());
        // a single dial does not report; `connect_any` decides that
        assert!(reports.try_recv().is_err());
    }

    #[tokio::test]
    async fn other_authorized_key_does_not_trust_server() {
        let mut server = TestServer::start().await;
        let (trust, _reports) = trust(&[&new_cert()]);
        assert_untrusted(connect(server.addr, new_cert(), trust).await, &server);
        assert!(server.accepted(NEVER).await.is_none());
    }

    #[tokio::test]
    async fn trusted_server_connects_and_receives() {
        let mut server = TestServer::start().await;
        let (trust, _reports) = trust(&[&server.cert]);
        let (conn, _) = match connect(server.addr, new_cert(), trust).await {
            Ok(c) => c,
            Err((_, e)) => panic!("trusted server rejected: {e}"),
        };
        conn.send(b"ping").await.expect("send");
        let server_conn = server.accepted(SOON).await.expect("no connection");
        let mut buf = [0u8; 16];
        let n = timeout(SOON, server_conn.recv(&mut buf))
            .await
            .expect("recv timed out")
            .expect("recv");
        assert_eq!(&buf[..n], b"ping");
        let _ = conn.close().await;
    }

    #[tokio::test]
    async fn impostor_on_another_address_is_not_reported() {
        LocalSet::new()
            .run_until(async {
                let impostor = TestServer::start().await;
                let legit = TestServer::start().await;
                let (trust, mut reports) = trust(&[&legit.cert]);
                let (_, addr) = connect_any(&[impostor.addr, legit.addr], new_cert(), trust, 4)
                    .await
                    .expect("legit address must connect");
                assert_eq!(addr, legit.addr);
                assert!(reports.try_recv().is_err(), "impostor was reported");
            })
            .await;
    }

    #[test]
    fn verdict_needs_exactly_one_authorized_certificate() {
        let cert = new_cert();
        let der = cert.certificate[0].to_vec();
        let other = new_cert().certificate[0].to_vec();
        let (trust, _reports) = trust(&[&cert]);
        assert_eq!(trust.verdict(std::slice::from_ref(&der)), Verdict::Trusted);
        assert_eq!(trust.verdict(&[]), Verdict::Malformed(0));
        assert_eq!(
            trust.verdict(&[der.clone(), der.clone()]),
            Verdict::Malformed(2)
        );
        assert_eq!(
            trust.verdict(std::slice::from_ref(&other)),
            Verdict::Untrusted(crypto::generate_fingerprint(&other))
        );
    }

    #[test]
    fn poisoned_trust_list_trusts_nobody() {
        let cert = new_cert();
        let der = cert.certificate[0].to_vec();
        let (trust, _reports) = trust(&[&cert]);
        let keys = trust.authorized.clone();
        let _ = std::thread::spawn(move || {
            let _guard = keys.write().expect("lock");
            panic!("poison the lock");
        })
        .join();
        assert!(matches!(trust.verdict(&[der]), Verdict::Untrusted(_)));
    }

    /// The production path: `send` dials in the background through the pin.
    async fn dial_via_send(trusted: bool) {
        let mut server = TestServer::start().await;
        let authorized: Vec<&Certificate> = if trusted { vec![&server.cert] } else { vec![] };
        let (trust, mut reports) = trust(&authorized);

        let clients = ClientManager::default();
        let handle = clients.add_client();
        clients.set_fix_ips(handle, vec![server.addr.ip()]);
        clients.set_port(handle, server.addr.port());
        let conn = LanMouseConnection::new(new_cert(), clients, trust);

        // first send starts the background dial
        assert!(matches!(
            conn.send(ProtoEvent::Ping, handle).await,
            Err(LanMouseConnectionError::NotConnected)
        ));

        if trusted {
            // the client sends its Hello right after the handshake
            let server_conn = server.accepted(SOON).await.expect("no connection");
            let mut buf = [0u8; MAX_EVENT_SIZE];
            timeout(SOON, server_conn.recv(&mut buf))
                .await
                .expect("recv timed out")
                .expect("recv");
            assert!(matches!(
                ProtoEvent::try_from(buf).expect("decode"),
                ProtoEvent::Hello { .. }
            ));
            assert!(reports.try_recv().is_err());
        } else {
            let report = timeout(SOON, reports.recv())
                .await
                .expect("no untrusted report")
                .expect("channel");
            assert_eq!(report, (handle, fingerprint(&server.cert)));
            assert!(
                server.accepted(NEVER).await.is_none(),
                "server got a connection"
            );
            // still not connected: nothing can be sent
            assert!(matches!(
                conn.send(ProtoEvent::Ping, handle).await,
                Err(LanMouseConnectionError::NotConnected)
            ));
        }
    }

    #[tokio::test]
    async fn send_never_dials_untrusted_server() {
        LocalSet::new().run_until(dial_via_send(false)).await;
    }

    #[tokio::test]
    async fn send_dials_trusted_server() {
        LocalSet::new().run_until(dial_via_send(true)).await;
    }
}
