//! TLS 1.3 with both certificates pinned to the authorized fingerprints.
//!
//! The certificates are self-signed, so there is no chain to check. Each
//! side accepts exactly one certificate whose SHA-256 fingerprint is on the
//! authorized list (the same list the DTLS input connection uses), and the
//! handshake signature is checked against that certificate by the crypto
//! provider, so the peer must hold its private key.

use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, RwLock},
};

use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error, ServerConfig,
    SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    server::danger::{ClientCertVerified, ClientCertVerifier},
};
use webrtc_dtls::crypto::Certificate;

use crate::crypto;

/// Server name sent in the ClientHello; never checked (we pin instead).
pub(crate) const SERVER_NAME: &str = "boundtree";

/// Accepts a peer certificate only if its fingerprint is authorized.
pub(crate) struct PinnedPeers {
    authorized: Arc<RwLock<HashMap<String, String>>>,
    provider: Arc<CryptoProvider>,
}

impl fmt::Debug for PinnedPeers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PinnedPeers")
    }
}

impl PinnedPeers {
    fn check(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> Result<(), Error> {
        if !intermediates.is_empty() {
            return Err(Error::InvalidCertificate(CertificateError::BadEncoding));
        }
        let fingerprint = crypto::generate_fingerprint(end_entity.as_ref());
        let trusted = match self.authorized.read() {
            Ok(keys) => keys.contains_key(&fingerprint),
            Err(_) => false,
        };
        if trusted {
            Ok(())
        } else {
            log::warn!("clipboard: certificate {fingerprint} is not authorized");
            Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn tls12(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn tls13(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

impl ServerCertVerifier for PinnedPeers {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.check(end_entity, intermediates)
            .map(|_| ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.tls12(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.tls13(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes()
    }
}

impl ClientCertVerifier for PinnedPeers {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.check(end_entity, intermediates)
            .map(|_| ClientCertVerified::assertion())
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.tls12(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.tls13(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes()
    }
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn identity(cert: &Certificate) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let key = PrivatePkcs8KeyDer::from(cert.private_key.serialized_der.clone());
    (cert.certificate.clone(), PrivateKeyDer::Pkcs8(key))
}

/// TLS configs for both directions, sharing one pinned verifier.
pub(crate) fn configs(
    cert: &Certificate,
    authorized: Arc<RwLock<HashMap<String, String>>>,
) -> Result<(Arc<ServerConfig>, Arc<ClientConfig>), Error> {
    let provider = provider();
    let pinned = Arc::new(PinnedPeers {
        authorized,
        provider: provider.clone(),
    });
    let (chain, key) = identity(cert);
    let mut server = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(pinned.clone())
        .with_single_cert(chain.clone(), key.clone_key())?;
    let mut client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(pinned)
        .with_client_auth_cert(chain, key)?;
    // No session resumption: a resumed session skips the verifier, so a
    // device removed from the authorized list could keep using its ticket.
    // Connections are rare and short; a full handshake each time is cheap.
    server.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    server.send_tls13_tickets = 0;
    client.resumption = rustls::client::Resumption::disabled();
    Ok((Arc::new(server), Arc::new(client)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{
        client::ResolvesClientCert,
        sign::{CertifiedKey, SigningKey},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    fn new_cert() -> Certificate {
        Certificate::generate_self_signed(["ignored".to_owned()]).expect("cert")
    }

    fn keys(certs: &[&Certificate]) -> Arc<RwLock<HashMap<String, String>>> {
        Arc::new(RwLock::new(
            certs
                .iter()
                .map(|c| (crypto::certificate_fingerprint(c), "peer".to_owned()))
                .collect(),
        ))
    }

    /// Runs one TLS exchange; returns what the server read, or the errors.
    async fn exchange(
        server: Arc<ServerConfig>,
        client: Arc<ClientConfig>,
    ) -> Result<Vec<u8>, String> {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            let mut tls = TlsAcceptor::from(server)
                .accept(tcp)
                .await
                .map_err(|e| format!("server: {e}"))?;
            let mut buf = Vec::new();
            tls.read_to_end(&mut buf)
                .await
                .map_err(|e| format!("server read: {e}"))?;
            Ok::<_, String>(buf)
        });
        let tcp = TcpStream::connect(addr).await.expect("connect");
        let name = ServerName::try_from(SERVER_NAME).expect("name");
        let cli = async {
            let mut tls = TlsConnector::from(client)
                .connect(name, tcp)
                .await
                .map_err(|e| format!("client: {e}"))?;
            tls.write_all(b"secret")
                .await
                .map_err(|e| format!("client write: {e}"))?;
            tls.shutdown()
                .await
                .map_err(|e| format!("client shutdown: {e}"))
        };
        let client_res = cli.await;
        let server_res = srv.await.expect("join");
        match (client_res, server_res) {
            (Ok(()), Ok(data)) => Ok(data),
            (c, s) => Err(format!("{c:?} / {s:?}")),
        }
    }

    #[tokio::test]
    async fn mutually_authorized_peers_talk() {
        let (a, b) = (new_cert(), new_cert());
        let (server, _) = configs(&a, keys(&[&b])).expect("a");
        let (_, client) = configs(&b, keys(&[&a])).expect("b");
        assert_eq!(exchange(server, client).await.expect("exchange"), b"secret");
    }

    #[tokio::test]
    async fn client_rejects_unauthorized_server() {
        let (a, b) = (new_cert(), new_cert());
        let (server, _) = configs(&a, keys(&[&b])).expect("a");
        let (_, client) = configs(&b, keys(&[])).expect("b");
        assert!(exchange(server, client).await.is_err());
    }

    #[tokio::test]
    async fn server_rejects_unauthorized_client() {
        let (a, b) = (new_cert(), new_cert());
        let (server, _) = configs(&a, keys(&[])).expect("a");
        let (_, client) = configs(&b, keys(&[&a])).expect("b");
        let err = exchange(server, client).await.expect_err("must fail");
        assert!(!err.contains("Ok(\"secret"), "server read data: {err}");
    }

    /// Presents an authorized certificate but signs with another key.
    #[derive(Debug)]
    struct StolenCert(Arc<CertifiedKey>);

    impl ResolvesClientCert for StolenCert {
        fn resolve(
            &self,
            _root_hint_subjects: &[&[u8]],
            _sigschemes: &[SignatureScheme],
        ) -> Option<Arc<CertifiedKey>> {
            Some(self.0.clone())
        }

        fn has_certs(&self) -> bool {
            true
        }
    }

    #[tokio::test]
    async fn authorized_cert_with_wrong_key_is_rejected() {
        let (a, b, thief) = (new_cert(), new_cert(), new_cert());
        // the server trusts b; the thief shows b's certificate with its own key
        let (server, _) = configs(&a, keys(&[&b])).expect("a");
        let provider = provider();
        let (_, thief_key) = identity(&thief);
        let signer: Arc<dyn SigningKey> = provider
            .key_provider
            .load_private_key(thief_key)
            .expect("key");
        let stolen = Arc::new(CertifiedKey::new(b.certificate.clone(), signer));
        let pinned = Arc::new(PinnedPeers {
            authorized: keys(&[&a]),
            provider: provider.clone(),
        });
        let client = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("versions")
            .dangerous()
            .with_custom_certificate_verifier(pinned)
            .with_client_cert_resolver(Arc::new(StolenCert(stolen)));
        assert!(exchange(server, Arc::new(client)).await.is_err());
    }
}
