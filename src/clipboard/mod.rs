//! boundtree: shared clipboard.
//!
//! Each copy is sent to every switched-on client over its own short TLS 1.3
//! connection on TCP, on the same port number as the (UDP) input
//! connection. Both sides pin the other's certificate to the authorized
//! list. Nothing is read from or written to the clipboard while this
//! device's "shared clipboard" switch is off.

mod frame;
mod os;
mod tls;

use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    rc::Rc,
    sync::{Arc, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use lan_mouse_ipc::DEFAULT_PORT;
use rustls::pki_types::ServerName;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::{JoinHandle, JoinSet, spawn_local},
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector, server};
use webrtc_dtls::crypto::Certificate;

use crate::client::ClientManager;
use frame::{ClipContent, Outgoing, prepare, read_body, read_header, write_frame};
use lan_mouse_ipc::ClientHandle;

/// time for TCP connect and for the TLS handshake, each
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// time to receive one clipboard frame
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(30);
/// slowest transfer rate tolerated on top of [`TRANSFER_TIMEOUT`], bytes/s
const MIN_RATE: u64 = 2 * 1024 * 1024;
/// received file copies kept on disk (older ones are deleted)
const KEEP_RECEIVED: usize = 3;
/// simultaneous incoming transfers; more are dropped
const MAX_INCOMING: usize = 4;
/// unauthenticated connections allowed from one address at a time
const HANDSHAKES_PER_IP: usize = 2;
/// wait before trying again to open a port that was taken
const BIND_RETRY: Duration = Duration::from_secs(5);

type LocalCopies = watch::Receiver<Option<Arc<ClipContent>>>;
type OsTx = std::sync::mpsc::Sender<os::OsCommand>;

pub(crate) struct Clipboard {
    enabled: watch::Sender<bool>,
    os: Option<OsTx>,
    port_tx: watch::Sender<u16>,
    tasks: Vec<JoinHandle<()>>,
}

impl Clipboard {
    pub(crate) fn new(
        cert: &Certificate,
        authorized: Arc<RwLock<HashMap<String, String>>>,
        client_manager: ClientManager,
        port: u16,
        enabled: bool,
    ) -> Self {
        let (enabled_tx, _) = watch::channel(enabled);
        let (port_tx, _) = watch::channel(port);
        let mut this = Self {
            enabled: enabled_tx,
            os: None,
            port_tx,
            tasks: Vec::new(),
        };
        let (server, client) = match tls::configs(cert, authorized) {
            Ok(c) => c,
            Err(e) => {
                log::error!("shared clipboard disabled: TLS setup failed: {e}");
                return this;
            }
        };
        let (local_tx, local_rx) = watch::channel(None);
        let os = match os::spawn(enabled, local_tx) {
            Ok(os) => os,
            Err(e) if e.kind() == io::ErrorKind::Unsupported && !enabled => {
                log::debug!("shared clipboard: {e}");
                return this;
            }
            Err(e) => {
                log::error!("shared clipboard disabled: {e}");
                return this;
            }
        };
        let receiver = Rc::new(Receiver {
            enabled: this.enabled.subscribe(),
            os: os.clone(),
            root: received_root(),
            receiving: Default::default(),
        });
        this.tasks.push(spawn_local(listen(
            this.port_tx.subscribe(),
            TlsAcceptor::from(server),
            receiver,
        )));
        this.tasks.push(spawn_local(send_copies(
            local_rx,
            TlsConnector::from(client),
            client_manager,
            this.enabled.subscribe(),
        )));
        this.os = Some(os);
        this
    }

    pub(crate) fn set_enabled(&self, enabled: bool) {
        // a repeated "on" would make the OS thread forget a fresh copy
        if self.enabled.send_replace(enabled) == enabled {
            return;
        }
        if let Some(os) = &self.os {
            let _ = os.send(os::OsCommand::Enable(enabled));
        }
    }

    /// follow the input listener to a new port
    pub(crate) fn set_port(&self, port: u16) {
        self.port_tx.send_replace(port);
    }

    pub(crate) fn terminate(&mut self) {
        for task in self.tasks.drain(..) {
            task.abort();
        }
        if let Some(os) = self.os.take() {
            let _ = os.send(os::OsCommand::Stop);
        }
    }
}

/// Counts users of a limited resource; the count drops with the guard.
struct Slot(Rc<Cell<usize>>);

impl Slot {
    fn take(count: &Rc<Cell<usize>>, max: usize) -> Option<Self> {
        if count.get() >= max {
            return None;
        }
        count.set(count.get() + 1);
        Some(Self(count.clone()))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}

async fn bind(port: u16) -> Option<TcpListener> {
    match TcpListener::bind(SocketAddr::new(IpAddr::from([0, 0, 0, 0]), port)).await {
        Ok(l) => Some(l),
        Err(e) => {
            log::warn!("shared clipboard: cannot listen on TCP port {port}: {e}");
            None
        }
    }
}

/// Accepts copies from peers. The port is open only while the switch is on.
async fn listen(mut port: watch::Receiver<u16>, acceptor: TlsAcceptor, receiver: Rc<Receiver>) {
    let mut enabled = receiver.enabled.clone();
    let mut listener = None;
    let handshakes: Rc<RefCell<HashMap<IpAddr, Rc<Cell<usize>>>>> = Default::default();
    let busy = Rc::new(Cell::new(0usize));
    loop {
        let on = *enabled.borrow_and_update();
        if !on {
            listener = None;
        } else if listener.is_none() {
            listener = bind(*port.borrow_and_update()).await;
        }
        let accepted = async {
            match &listener {
                Some(l) => l.accept().await,
                None => std::future::pending().await,
            }
        };
        let retry = async {
            if on && listener.is_none() {
                tokio::time::sleep(BIND_RETRY).await
            } else {
                std::future::pending().await
            }
        };
        tokio::select! {
            changed = port.changed() => {
                if changed.is_err() {
                    return;
                }
                listener = None;
            }
            changed = enabled.changed() => {
                if changed.is_err() {
                    return;
                }
            }
            _ = retry => {}
            accepted = accepted => match accepted {
                Ok((stream, addr)) => {
                    // a few unauthenticated connections per address, so one
                    // device in the network cannot take every slot
                    let count = handshakes.borrow_mut().entry(addr.ip()).or_default().clone();
                    let Some(handshake) = Slot::take(&count, HANDSHAKES_PER_IP) else {
                        log::debug!("clipboard: too many connections from {addr}");
                        continue;
                    };
                    handshakes.borrow_mut().retain(|_, c| c.get() > 0);
                    let acceptor = acceptor.clone();
                    let receiver = receiver.clone();
                    let busy = busy.clone();
                    spawn_local(async move {
                        let tls = match handshake_tls(stream, &acceptor).await {
                            Ok(tls) => tls,
                            Err(e) => {
                                log::warn!("clipboard from {addr}: {e}");
                                return;
                            }
                        };
                        drop(handshake);
                        let Some(_busy) = Slot::take(&busy, MAX_INCOMING) else {
                            log::warn!("clipboard from {addr}: too many transfers at once");
                            return;
                        };
                        if let Err(e) = receiver.receive(tls).await {
                            log::warn!("clipboard from {addr}: {e}");
                        }
                    });
                }
                Err(e) => {
                    // e.g. out of file handles: don't spin
                    log::warn!("clipboard accept: {e}");
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            },
        }
    }
}

fn timed_out(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, format!("{what} timed out"))
}

fn transfer_timeout(len: u64) -> Duration {
    TRANSFER_TIMEOUT + Duration::from_secs(len / MIN_RATE)
}

/// a folder name that sorts by time
fn stamp() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{nanos:024}")
}

/// where received files are put: one fresh directory per copy
fn received_root() -> PathBuf {
    std::env::temp_dir().join("boundtree-clipboard")
}

async fn handshake_tls(
    stream: TcpStream,
    acceptor: &TlsAcceptor,
) -> io::Result<server::TlsStream<TcpStream>> {
    timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream))
        .await
        .map_err(|_| timed_out("TLS handshake"))?
}

struct Receiver {
    enabled: watch::Receiver<bool>,
    os: OsTx,
    /// received files go in a fresh folder under this one
    root: PathBuf,
    /// folders still being written, never pruned
    receiving: RefCell<HashSet<PathBuf>>,
}

/// A received copy's folder: forgotten as in use when dropped, and deleted
/// unless kept.
struct Staging<'a> {
    receiver: &'a Receiver,
    dir: PathBuf,
    keep: bool,
}

impl Staging<'_> {
    /// Renames the folder for the time it was completed, so pruning goes by
    /// that; returns the new folder.
    async fn finish(&mut self) -> io::Result<PathBuf> {
        let done = self.receiver.root.join(stamp());
        tokio::fs::rename(&self.dir, &done).await?;
        let mut receiving = self.receiver.receiving.borrow_mut();
        receiving.remove(&self.dir);
        receiving.insert(done.clone());
        self.dir = done.clone();
        Ok(done)
    }
}

impl Drop for Staging<'_> {
    fn drop(&mut self) {
        self.receiver.receiving.borrow_mut().remove(&self.dir);
        if !self.keep {
            // out of pruning's sight at once, deleted in the background
            let hidden = self.dir.file_name().map(|name| {
                let mut hidden = std::ffi::OsString::from(".deleting-");
                hidden.push(name);
                self.receiver.root.join(hidden)
            });
            let dir = match hidden {
                Some(hidden) if std::fs::rename(&self.dir, &hidden).is_ok() => hidden,
                _ => self.dir.clone(),
            };
            let delete = move || {
                if let Err(e) = std::fs::remove_dir_all(&dir) {
                    log::debug!("clipboard: cannot delete {dir:?}: {e}");
                }
            };
            // may be many files: keep it off the event loop
            match tokio::runtime::Handle::try_current() {
                Ok(rt) => drop(rt.spawn_blocking(delete)),
                Err(_) => delete(),
            }
        }
    }
}

impl Receiver {
    fn enabled(&self) -> bool {
        *self.enabled.borrow()
    }

    /// Deletes all but the newest `keep` received copies that are complete.
    async fn prune(&self, keep: usize) {
        let Ok(mut dir) = tokio::fs::read_dir(&self.root).await else {
            return;
        };
        let mut copies = Vec::new();
        while let Ok(Some(entry)) = dir.next_entry().await {
            copies.push(entry.path());
        }
        copies.retain(|p| {
            let hidden = p
                .file_name()
                .is_none_or(|n| n.as_encoded_bytes().starts_with(b"."));
            !hidden && !self.receiving.borrow().contains(p)
        });
        // names are zero-padded timestamps, so they sort by age
        copies.sort();
        let old = copies.len().saturating_sub(keep);
        for path in copies.into_iter().take(old) {
            if let Err(e) = tokio::fs::remove_dir_all(&path).await {
                log::debug!("clipboard: cannot delete {path:?}: {e}");
            }
        }
    }

    async fn staging(&self) -> io::Result<Staging<'_>> {
        self.prune(KEEP_RECEIVED - 1).await;
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = tokio::fs::DirBuilder::new();
        #[cfg(unix)]
        builder.mode(0o700);
        match builder.create(&self.root).await {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        // never follow a link someone else planted in a shared temp folder
        if !tokio::fs::symlink_metadata(&self.root).await?.is_dir() {
            return Err(io::Error::other(format!("{:?} is not a folder", self.root)));
        }
        let dir = self.root.join(stamp());
        builder.create(&dir).await?;
        self.receiving.borrow_mut().insert(dir.clone());
        Ok(Staging {
            receiver: self,
            dir,
            keep: false,
        })
    }

    async fn receive<S: AsyncRead + AsyncWrite + Unpin>(&self, mut tls: S) -> io::Result<()> {
        let header = timeout(HANDSHAKE_TIMEOUT, read_header(&mut tls))
            .await
            .map_err(|_| timed_out("transfer"))?
            .map_err(io::Error::other)?;
        let mut staging = if header.has_files() {
            Some(self.staging().await?)
        } else {
            None
        };
        let dir = staging.as_ref().map_or(&self.root, |s| &s.dir).clone();
        let content = timeout(
            transfer_timeout(header.len),
            read_body(&mut tls, header, &dir),
        )
        .await
        .map_err(|_| timed_out("transfer"))?
        .map_err(io::Error::other)?;
        // tells the sender everything arrived
        let _ = timeout(HANDSHAKE_TIMEOUT, tls.shutdown()).await;
        if !self.enabled() {
            return Ok(());
        }
        let content = match (&mut staging, content) {
            (Some(staging), ClipContent::Files(paths)) => {
                let old = staging.dir.clone();
                let done = staging.finish().await?;
                let paths = paths
                    .into_iter()
                    .map(|p| done.join(p.strip_prefix(&old).unwrap_or(&p)))
                    .collect();
                ClipContent::Files(paths)
            }
            (_, content) => content,
        };
        let describe = content.describe();
        if self.os.send(os::OsCommand::Write(content)).is_err() {
            return Err(io::Error::other("clipboard thread is gone"));
        }
        log::info!("clipboard: received {describe}");
        if let Some(staging) = &mut staging {
            staging.keep = true;
        }
        Ok(())
    }
}

/// Sends every local copy to the switched-on clients. A newer copy, or
/// switching off, cancels transfers still running.
async fn send_copies(
    mut local: LocalCopies,
    connector: TlsConnector,
    client_manager: ClientManager,
    mut enabled: watch::Receiver<bool>,
) {
    let mut transfers = JoinSet::new();
    loop {
        tokio::select! {
            changed = local.changed() => {
                if changed.is_err() {
                    return;
                }
                transfers.abort_all();
                let Some(content) = local.borrow_and_update().clone() else {
                    continue;
                };
                if !*enabled.borrow() {
                    continue;
                }
                let targets: Vec<(ClientHandle, Vec<SocketAddr>)> = client_manager
                    .active_clients()
                    .into_iter()
                    .filter_map(|handle| {
                        let ips = client_manager.get_ips(handle)?;
                        let port = client_manager.get_port(handle).unwrap_or(DEFAULT_PORT);
                        Some((handle, ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect()))
                    })
                    .collect();
                if !targets.is_empty() {
                    transfers.spawn_local(send_copy(content, targets, connector.clone()));
                }
            }
            changed = enabled.changed() => {
                if changed.is_err() {
                    return;
                }
                if !*enabled.borrow_and_update() {
                    transfers.abort_all();
                }
            }
            Some(_) = transfers.join_next(), if !transfers.is_empty() => {}
        }
    }
}

/// Sends one copy to every target at once.
async fn send_copy(
    content: Arc<ClipContent>,
    targets: Vec<(ClientHandle, Vec<SocketAddr>)>,
    connector: TlsConnector,
) {
    // walked once, before connecting: the receiver waits only briefly
    let out = match prepare(&content).await {
        Ok(out) => out,
        Err(e) => {
            log::warn!("clipboard: not sharing {}: {e}", content.describe());
            return;
        }
    };
    let out = &out;
    let content = &content;
    let connector = &connector;
    futures::future::join_all(targets.into_iter().map(|(handle, addrs)| async move {
        match send_frame(&addrs, connector, out).await {
            Ok(addr) => log::info!("clipboard: sent {} to {addr}", content.describe()),
            // switched off there, or an older boundtree
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                log::debug!("clipboard to client {handle}: {e}")
            }
            Err(e) => log::warn!("clipboard to client {handle}: {e}"),
        }
    }))
    .await;
}

/// Sends a prepared copy to the first address that takes it.
async fn send_frame(
    addrs: &[SocketAddr],
    connector: &TlsConnector,
    out: &Outgoing<'_>,
) -> io::Result<SocketAddr> {
    let mut last_err = io::Error::new(io::ErrorKind::NotFound, "no address");
    for &addr in addrs {
        let stream = match timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                last_err = e;
                continue;
            }
            Err(_) => {
                last_err = timed_out("connect");
                continue;
            }
        };
        let name = ServerName::try_from(tls::SERVER_NAME).expect("valid name");
        // an old address of the client may now be some other device: try
        // the next one, as for a failed connect
        let mut tls = match timeout(HANDSHAKE_TIMEOUT, connector.connect(name, stream)).await {
            Ok(Ok(tls)) => tls,
            Ok(Err(e)) => {
                last_err = e;
                continue;
            }
            Err(_) => {
                last_err = timed_out("TLS handshake");
                continue;
            }
        };
        let sent = timeout(transfer_timeout(out.header.len), async {
            write_frame(&mut tls, out).await.map_err(io::Error::other)?;
            tls.shutdown().await?;
            // The receiver closes only after reading everything. In TLS 1.3
            // a client learns that the server refused its certificate only
            // here, so a refusal is an error, not a "sent".
            let mut rest = Vec::new();
            tls.read_to_end(&mut rest).await?;
            if !rest.is_empty() {
                return Err(io::Error::other("unexpected reply"));
            }
            Ok(())
        })
        .await;
        match sent {
            Ok(Ok(())) => return Ok(addr),
            // refused (maybe another of our devices on an old address): next
            Ok(Err(e)) => last_err = e,
            Err(_) => last_err = timed_out("transfer"),
        }
    }
    Err(last_err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use frame::tests::TempDir;
    use std::path::Path;

    fn trusting_each_other() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
        let a = Certificate::generate_self_signed(["a".to_owned()]).expect("cert");
        let b = Certificate::generate_self_signed(["b".to_owned()]).expect("cert");
        let keys = |c: &Certificate| {
            Arc::new(RwLock::new(HashMap::from([(
                crate::crypto::certificate_fingerprint(c),
                "peer".to_owned(),
            )])))
        };
        let (server, _) = tls::configs(&a, keys(&b)).expect("server");
        let (_, client) = tls::configs(&b, keys(&a)).expect("client");
        (server, client)
    }

    fn receiver(
        root: &Path,
        enabled: bool,
    ) -> (Receiver, std::sync::mpsc::Receiver<os::OsCommand>) {
        let (os_tx, os_rx) = std::sync::mpsc::channel();
        let (_, enabled_rx) = watch::channel(enabled);
        let receiver = Receiver {
            enabled: enabled_rx,
            os: os_tx,
            root: root.to_owned(),
            receiving: Default::default(),
        };
        (receiver, os_rx)
    }

    /// Sends `content` over a real TLS connection into `root`; returns what
    /// the receiver handed to the OS clipboard thread.
    async fn transfer(content: ClipContent, root: &Path, enabled: bool) -> Option<ClipContent> {
        let (server, client) = trusting_each_other();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addrs = [listener.local_addr().expect("addr")];
        let (receiver, os_rx) = receiver(root, enabled);
        let acceptor = TlsAcceptor::from(server);
        let srv = async {
            let (tcp, _) = listener.accept().await.expect("accept");
            let tls = handshake_tls(tcp, &acceptor).await?;
            receiver.receive(tls).await
        };
        let out = prepare(&content).await.expect("prepare");
        let connector = TlsConnector::from(client);
        let (received, sent) = tokio::join!(srv, send_frame(&addrs, &connector, &out));
        received.expect("receive");
        sent.expect("send");
        // let the background delete of refused copies finish
        tokio::time::sleep(Duration::from_millis(100)).await;
        match os_rx.try_recv() {
            Ok(os::OsCommand::Write(content)) => Some(content),
            _ => None,
        }
    }

    #[tokio::test]
    async fn files_arrive_in_a_fresh_folder() {
        let src = TempDir::new();
        let root = TempDir::new();
        std::fs::write(src.0.join("a.txt"), b"hello").expect("write");
        let files = vec![src.0.join("a.txt")];
        let Some(ClipContent::Files(got)) =
            transfer(ClipContent::Files(files.clone()), &root.0, true).await
        else {
            panic!("no files");
        };
        assert_eq!(got.len(), 1);
        assert!(got[0].starts_with(&root.0));
        assert_eq!(std::fs::read(&got[0]).expect("read"), b"hello");
        // a second copy gets its own folder, and the first one is kept
        let Some(ClipContent::Files(again)) =
            transfer(ClipContent::Files(files), &root.0, true).await
        else {
            panic!("no files");
        };
        assert_ne!(again[0].parent(), got[0].parent());
        assert!(got[0].exists());
    }

    #[tokio::test]
    async fn files_received_while_switched_off_are_deleted() {
        let src = TempDir::new();
        let root = TempDir::new();
        std::fs::write(src.0.join("a.txt"), b"hello").expect("write");
        let got = transfer(
            ClipContent::Files(vec![src.0.join("a.txt")]),
            &root.0,
            false,
        )
        .await;
        assert!(got.is_none());
        assert_eq!(std::fs::read_dir(&root.0).expect("root").count(), 0);
    }

    #[tokio::test]
    async fn text_arrives() {
        let root = TempDir::new();
        let got = transfer(ClipContent::Text("hi".to_owned()), &root.0, true).await;
        assert!(matches!(got, Some(ClipContent::Text(t)) if t == "hi"));
    }

    #[tokio::test]
    async fn sender_learns_its_certificate_was_refused() {
        let (server, _) = trusting_each_other();
        // a client the server does not know
        let (_, stranger) = trusting_each_other();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addrs = [listener.local_addr().expect("addr")];
        let acceptor = TlsAcceptor::from(server);
        let srv = async {
            let (tcp, _) = listener.accept().await.expect("accept");
            handshake_tls(tcp, &acceptor).await.map(|_| ())
        };
        let content = ClipContent::Text("secret".to_owned());
        let out = prepare(&content).await.expect("prepare");
        let connector = TlsConnector::from(stranger);
        let (received, sent) = tokio::join!(srv, send_frame(&addrs, &connector, &out));
        assert!(received.is_err());
        assert!(sent.is_err(), "a refused copy was reported as sent");
    }

    #[tokio::test]
    async fn only_the_newest_finished_copies_are_kept() {
        let root = TempDir::new();
        let (receiver, _os) = receiver(&root.0, true);
        // one copy still arriving, five finished ones
        let mut arriving = receiver.staging().await.expect("dir");
        arriving.keep = true;
        let mut finished = Vec::new();
        for _ in 0..5 {
            let mut s = receiver.staging().await.expect("dir");
            s.keep = true;
            finished.push(s.dir.clone());
            // finishing: no longer in use
            receiver.receiving.borrow_mut().remove(&s.dir);
        }
        let mut left: Vec<PathBuf> = std::fs::read_dir(&root.0)
            .expect("root")
            .map(|e| e.expect("entry").path())
            .collect();
        left.sort();
        let mut want = vec![arriving.dir.clone()];
        want.extend_from_slice(&finished[finished.len() - KEEP_RECEIVED..]);
        want.sort();
        assert_eq!(left, want);
    }

    #[tokio::test]
    async fn refusal_on_one_address_tries_the_next() {
        let (server, client) = trusting_each_other();
        // first address: a device that does not trust us
        let (stranger, _) = trusting_each_other();
        let first = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let second = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addrs = [
            first.local_addr().expect("addr"),
            second.local_addr().expect("addr"),
        ];
        let root = TempDir::new();
        let (receiver, os_rx) = receiver(&root.0, true);
        let refuse = async {
            let (tcp, _) = first.accept().await.expect("accept");
            assert!(
                handshake_tls(tcp, &TlsAcceptor::from(stranger))
                    .await
                    .is_err()
            );
        };
        let take = async {
            let (tcp, _) = second.accept().await.expect("accept");
            let tls = handshake_tls(tcp, &TlsAcceptor::from(server)).await?;
            receiver.receive(tls).await
        };
        let content = ClipContent::Text("hi".to_owned());
        let out = prepare(&content).await.expect("prepare");
        let connector = TlsConnector::from(client);
        let ((), received, sent) = tokio::join!(refuse, take, send_frame(&addrs, &connector, &out));
        received.expect("receive");
        assert_eq!(sent.expect("send"), addrs[1]);
        assert!(matches!(os_rx.try_recv(), Ok(os::OsCommand::Write(_))));
    }

    #[tokio::test]
    async fn a_failed_copy_being_deleted_does_not_push_out_a_kept_one() {
        let root = TempDir::new();
        let (receiver, _os) = receiver(&root.0, true);
        let mut kept = Vec::new();
        for _ in 0..KEEP_RECEIVED {
            let mut s = receiver.staging().await.expect("dir");
            std::fs::write(s.dir.join("f"), b"x").unwrap();
            kept.push(s.finish().await.expect("finish"));
            s.keep = true;
        }
        // a copy that fails: its folder leaves pruning's sight at once
        drop(receiver.staging().await.expect("dir"));
        let s = receiver.staging().await.expect("dir");
        // the newest kept ones survive: only the oldest made room for `s`
        for dir in &kept[1..] {
            assert!(dir.exists(), "{dir:?} was pruned");
        }
        drop(s);
    }
}
