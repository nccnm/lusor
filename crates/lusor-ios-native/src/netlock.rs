//! Lockdown over the local network, for a device that already trusts this
//! computer and has Wi-Fi connections turned on.
//!
//! `idevice` accepts any TLS certificate, which is fine over USB. Here the peer
//! must present the device certificate of the pairing record and prove its key.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use idevice::ReadWrite;
use idevice::pairing_file::PairingFile;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::wireless::dial;
use crate::{Error, LABEL, Result, STEP_TIMEOUT, bounded, mdns};

const PORT: u16 = 62078;
const FIND_TIMEOUT: Duration = Duration::from_secs(12);
const MAX_REPLY: u32 = 1 << 20;

type Stream = Box<dyn ReadWrite>;

#[derive(Debug)]
struct Pinned {
    certificate: CertificateDer<'static>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if end_entity.as_ref() == self.certificate.as_ref() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(CertificateError::ApplicationVerificationFailure.into())
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls12_signature(message, cert, dss, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, cert, dss, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn tls_config(record: &PairingFile) -> Result<Arc<ClientConfig>> {
    let bad = |_| Error::new("pairing", "the pairing record holds an unusable key");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let key = PrivateKeyDer::from_pem_slice(&record.host_private_key)
        .map_err(|_| Error::new("pairing", "the pairing record holds no host key"))?;
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(bad)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pinned {
            certificate: record.device_certificate.clone(),
            provider,
        }))
        .with_client_auth_cert(vec![record.host_certificate.clone()], key)
        .map_err(bad)?;
    Ok(Arc::new(config))
}

fn io(e: std::io::Error) -> Error {
    if e.get_ref()
        .and_then(|e| e.downcast_ref::<rustls::Error>())
        .is_some_and(|e| matches!(e, rustls::Error::InvalidCertificate(_)))
    {
        return Error::new(
            "wireless_impostor",
            format!("the peer at this address is not the paired device: {e}"),
        );
    }
    Error::new("transport", format!("lockdown over Wi-Fi: {e}"))
}

async fn send(stream: &mut Stream, message: plist::Dictionary) -> Result<()> {
    let mut body = Vec::new();
    plist::to_writer_xml(&mut body, &message)
        .map_err(|_| Error::new("transport", "a lockdown request did not serialize"))?;
    let len = u32::try_from(body.len()).unwrap_or(u32::MAX);
    stream
        .write_all(&[&len.to_be_bytes()[..], &body].concat())
        .await
        .map_err(io)?;
    stream.flush().await.map_err(io)
}

async fn receive(stream: &mut Stream) -> Result<plist::Dictionary> {
    let bad = || Error::new("transport", "the device sent an invalid lockdown reply");
    let len = stream.read_u32().await.map_err(io)?;
    if len > MAX_REPLY {
        return Err(bad());
    }
    let mut body = vec![0; usize::try_from(len).map_err(|_| bad())?];
    stream.read_exact(&mut body).await.map_err(io)?;
    plist::from_bytes(&body).map_err(|_| bad())
}

fn message(fields: &[(&str, &str)]) -> plist::Dictionary {
    fields
        .iter()
        .map(|(k, v)| ((*k).to_owned(), plist::Value::from(*v)))
        .collect()
}

async fn request(stream: &mut Stream, fields: &[(&str, &str)]) -> Result<plist::Dictionary> {
    let mut all = message(fields);
    all.insert("Label".into(), LABEL.into());
    send(stream, all).await?;
    let reply = receive(stream).await?;
    match reply.get("Error").and_then(|e| e.as_string()) {
        None => Ok(reply),
        Some("PasswordProtected") => Err(Error::new("locked", "unlock the device first")),
        Some(e @ ("InvalidHostID" | "InvalidPairRecord")) => Err(Error::new(
            "untrusted",
            format!("the device no longer trusts this computer ({e})"),
        )),
        Some(e) => Err(Error::new("transport", format!("lockdown refused: {e}"))),
    }
}

/// An authenticated lockdown session, with the heartbeat the device requires
/// before it serves anything over the network.
pub(crate) struct NetLockdown {
    session: Stream,
    ip: IpAddr,
    tls: Arc<ClientConfig>,
    heartbeat: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for NetLockdown {
    fn drop(&mut self) {
        if let Some(task) = &self.heartbeat {
            task.abort();
        }
    }
}

impl NetLockdown {
    async fn connect(ip: IpAddr, record: &PairingFile) -> Result<Self> {
        let mut plain: Stream = Box::new(dial(SocketAddr::new(ip, PORT)).await?);
        let reply = request(
            &mut plain,
            &[
                ("Request", "StartSession"),
                ("HostID", &record.host_id),
                ("SystemBUID", &record.system_buid),
            ],
        )
        .await?;
        if reply.get("EnableSessionSSL").and_then(|v| v.as_boolean()) != Some(true) {
            return Err(Error::new(
                "transport",
                "the device offered no secure session",
            ));
        }
        let tls = tls_config(record)?;
        let mut this = Self {
            session: secure(plain, &tls).await?,
            ip,
            tls,
            heartbeat: None,
        };
        let mut beat = this.service("com.apple.mobile.heartbeat").await?;
        this.heartbeat = Some(tokio::spawn(async move {
            while receive(&mut beat).await.is_ok()
                && send(&mut beat, message(&[("Command", "Polo")]))
                    .await
                    .is_ok()
            {}
        }));
        Ok(this)
    }

    /// Where the device answered.
    pub(crate) fn ip(&self) -> IpAddr {
        self.ip
    }

    /// Start `name` and connect to it. A service without TLS is refused.
    pub(crate) async fn service(&mut self, name: &str) -> Result<Stream> {
        let reply = request(
            &mut self.session,
            &[("Request", "StartService"), ("Service", name)],
        )
        .await?;
        let port = reply
            .get("Port")
            .and_then(|p| p.as_unsigned_integer())
            .and_then(|p| u16::try_from(p).ok())
            .ok_or_else(|| Error::new("transport", format!("{name} did not start")))?;
        if reply.get("EnableServiceSSL").and_then(|v| v.as_boolean()) != Some(true) {
            return Err(Error::new("transport", format!("{name} offered no TLS")));
        }
        let stream: Stream = Box::new(dial(SocketAddr::new(self.ip, port)).await?);
        secure(stream, &self.tls).await
    }
}

async fn secure(stream: Stream, tls: &Arc<ClientConfig>) -> Result<Stream> {
    let name = ServerName::try_from("device").map_err(|_| Error::new("transport", "TLS name"))?;
    let stream = tokio_rustls::TlsConnector::from(tls.clone())
        .connect(name, stream)
        .await
        .map_err(io)?;
    Ok(Box::new(stream))
}

/// Find the device `record` belongs to on the local network and open lockdown.
pub(crate) async fn open(record: &PairingFile) -> Result<NetLockdown> {
    let mut browse = mdns::browse(mdns::LOCKDOWN)
        .map_err(|e| Error::new("transport", format!("Bonjour browsing failed: {e}")))?;
    let mut answers = mdns::Answers::default();
    let mut tried = Vec::new();
    let mut failed = None;
    let deadline = tokio::time::Instant::now() + FIND_TIMEOUT;
    while let Ok(Some(record_found)) =
        tokio::time::timeout_at(deadline, browse.records.recv()).await
    {
        answers.add(record_found);
        let found = answers
            .resolve(|id| idevice::mdns::derive_auth_tag(record.host_id.as_bytes(), id.as_bytes()));
        for address in found {
            if tried.contains(&address) {
                continue;
            }
            tried.push(address);
            let connect = NetLockdown::connect(address.ip(), record);
            match bounded("lockdown over Wi-Fi", STEP_TIMEOUT, connect).await {
                Ok(lockdown) => return Ok(lockdown),
                Err(e) => failed = Some(e),
            }
        }
    }
    Err(failed.unwrap_or_else(|| {
        Error::new(
            "no_device",
            "the device is neither on USB nor on this network with Wi-Fi connections on; \
             wake it, or connect it over USB once",
        )
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pairing::{DefaultPairingStore, PairingStore, quiet};

    /// Opens lockdown on the trusted device `LUSOR_TEST_UDID` and changes
    /// nothing; then expects a record with another device's certificate to be
    /// refused.
    #[tokio::test]
    #[ignore = "needs a trusted device on the local network"]
    async fn opens_only_the_pinned_device() {
        let udid = std::env::var("LUSOR_TEST_UDID").unwrap();
        let bytes = DefaultPairingStore::from_env().get(&udid).await.unwrap();
        let mut record = PairingFile::from_bytes(&bytes.unwrap()).unwrap();
        let t = std::time::Instant::now();
        let lockdown = quiet(open(&record)).await.unwrap();
        println!("lockdown and heartbeat up in {:?}", t.elapsed());
        let ip = lockdown.ip;
        drop(lockdown);
        record.device_certificate = record.root_certificate.clone();
        let refused = quiet(NetLockdown::connect(ip, &record)).await.err();
        assert_eq!(refused.unwrap().code, "wireless_impostor");
    }
}
