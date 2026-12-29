//! Direct Wi-Fi connections: no cable, no `usbmuxd` and no heartbeat.
//!
//! [`pair_wireless`] registers this computer once. From then on
//! [`crate::connect`] reaches the device on the local network by itself when it
//! is not on USB: it dials the last address while Bonjour looks for the current
//! one, proves the device's identity, and tunnels over TLS-PSK.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use idevice::remote_pairing::tls_psk::tls_psk_handshake;
use idevice::remote_pairing::{RemotePairingLockdownService, compute_auth_tag};
use idevice::{IdeviceService, ReadWrite};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;

use crate::pairing::{DefaultPairingStore, FilePairingStore, PairedProvider, PairingStore, quiet};
use crate::rppair::{Client, DeviceIdentity, HostIdentity, host_info};
use crate::{Error, NetTunnel, Result, STEP_TIMEOUT, bounded, mdns, netlock, tx};

const DIR_ENV: &str = "LUSOR_REMOTE_PAIRING_DIR";
/// One address: a device on the network answers in milliseconds, one whose
/// radio dozes within a beacon or two.
const DIAL_TIMEOUT: Duration = Duration::from_secs(3);
/// Finding the device at all, Bonjour included.
const FIND_TIMEOUT: Duration = Duration::from_secs(12);
const REDIAL_EVERY: Duration = Duration::from_millis(1500);
/// Where iOS serves RemotePairing; Bonjour has the last word.
const USUAL_PORT: u16 = 49152;
const CDTUNNEL: &[u8] = b"CDTunnel";

/// A wireless pairing: as sensitive as a lockdown pairing record.
#[derive(Clone, Serialize, Deserialize)]
struct Pairing {
    host_identifier: String,
    host_key: plist::Data,
    device_identifier: plist::Data,
    device_public_key: plist::Data,
    device_alt_irk: plist::Data,
    /// Where the device last answered; only a hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    address: Option<String>,
}

impl Pairing {
    fn new(host: &HostIdentity, device: &DeviceIdentity) -> Self {
        Self {
            host_identifier: host.identifier.clone(),
            host_key: plist::Data::new(host.key.to_vec()),
            device_identifier: plist::Data::new(device.identifier.clone()),
            device_public_key: plist::Data::new(device.public_key.to_vec()),
            device_alt_irk: plist::Data::new(device.alt_irk.to_vec()),
            address: None,
        }
    }

    fn identities(&self) -> Result<(HostIdentity, DeviceIdentity)> {
        fn array<const N: usize>(d: &plist::Data) -> Result<[u8; N]> {
            <[u8; N]>::try_from(Vec::from(d.clone())).map_err(|_| damaged())
        }
        Ok((
            HostIdentity {
                identifier: self.host_identifier.clone(),
                key: array(&self.host_key)?,
            },
            DeviceIdentity {
                identifier: self.device_identifier.clone().into(),
                public_key: array(&self.device_public_key)?,
                alt_irk: array(&self.device_alt_irk)?,
            },
        ))
    }
}

fn damaged() -> Error {
    Error::new(
        "pairing",
        "the stored wireless pairing is damaged; pair again",
    )
}

/// `LUSOR_REMOTE_PAIRING_DIR`, or a per-user data directory.
fn directory() -> Result<PathBuf> {
    let var = |name: &str| {
        std::env::var_os(name)
            .filter(|v| !v.to_string_lossy().trim().is_empty())
            .map(PathBuf::from)
    };
    if let Some(dir) = var(DIR_ENV) {
        return Ok(dir);
    }
    let base = if cfg!(windows) {
        var("LOCALAPPDATA")
    } else if cfg!(target_os = "macos") {
        var("HOME").map(|h| h.join("Library/Application Support"))
    } else {
        var("XDG_DATA_HOME").or_else(|| var("HOME").map(|h| h.join(".local/share")))
    };
    base.map(|b| b.join("lusor").join("remote-pairing"))
        .ok_or_else(|| Error::new("pairing", format!("no home directory; set {DIR_ENV}")))
}

async fn load(udid: &str) -> Result<Option<Pairing>> {
    match FilePairingStore::new(directory()?).get(udid).await? {
        Some(bytes) => plist::from_bytes(&bytes).map(Some).map_err(|_| damaged()),
        None => Ok(None),
    }
}

async fn save(udid: &str, pairing: &Pairing) -> Result<()> {
    let mut bytes = Vec::new();
    plist::to_writer_xml(&mut bytes, pairing)
        .map_err(|_| Error::new("pairing", "the wireless pairing did not serialize"))?;
    FilePairingStore::new(directory()?).put(udid, &bytes).await
}

/// The marker [`crate::Session::unlock`] leaves after a passcode that did not work.
fn refused_marker(udid: &str) -> Result<PathBuf> {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
    if udid.is_empty() || !udid.bytes().all(plain) {
        return Err(Error::new(
            "bad_request",
            "the UDID is not a plain identifier",
        ));
    }
    Ok(directory()?.join(format!("{udid}.passcode-refused")))
}

pub(crate) fn passcode_refused(udid: &str) -> Result<bool> {
    refused_marker(udid)?
        .try_exists()
        .map_err(|e| Error::new("storage", format!("passcode marker: {e}")))
}

pub(crate) fn set_passcode_refused(udid: &str, refused: bool) -> Result<()> {
    let path = refused_marker(udid)?;
    let done = if refused {
        std::fs::create_dir_all(directory()?).and_then(|()| std::fs::write(&path, []))
    } else {
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            other => other,
        }
    };
    done.map_err(|e| Error::new("storage", format!("passcode marker: {e}")))
}

/// UDIDs of the devices paired with [`pair_wireless`], sorted.
pub fn wireless_devices() -> Result<Vec<String>> {
    let Ok(entries) = std::fs::read_dir(directory()?) else {
        return Ok(Vec::new());
    };
    let mut udids: Vec<String> = entries
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter_map(|n| n.strip_suffix(".plist").map(str::to_owned))
        .filter(|n| !n.starts_with('.'))
        .collect();
    udids.sort();
    Ok(udids)
}

/// Register this computer for direct Wi-Fi on a device that already trusts it,
/// and return the device's UDID. Shows no prompt. Goes over USB when the device
/// is attached, else over the network if its Wi-Fi connections are on (which
/// needs `udid`). The computer then appears on the device among its paired
/// developer computers.
///
/// # Errors
/// `no_device` when the device is on neither, `untrusted` before Trust was
/// tapped, `locked` or `wireless_untrusted` when the device refuses.
pub async fn pair_wireless(udid: Option<&str>) -> Result<String> {
    let raw = crate::list_raw_devices().await?;
    let usb = match udid {
        Some(u) => crate::pick_usb_device(raw, u).ok(),
        None => Some(crate::pick_only_usb_device(raw)?),
    };
    let udid = usb
        .as_ref()
        .map_or_else(|| udid.unwrap_or_default().to_owned(), |d| d.udid.clone());
    let record = DefaultPairingStore::from_env()
        .get(&udid)
        .await?
        .and_then(|b| idevice::pairing_file::PairingFile::from_bytes(&b).ok())
        .ok_or_else(|| {
            Error::new(
                "untrusted",
                "this computer is not trusted yet; connect the device over USB and tap Trust",
            )
        })?;
    // Pairing again keeps the identifier, so the device replaces its entry.
    let mut host = HostIdentity::generate();
    if let Ok(Some(old)) = load(&udid).await {
        host.identifier = old.host_identifier;
    }
    let info = host_info(&host, &host_name());
    let (device, ip) = quiet(bounded("wireless pairing", STEP_TIMEOUT, async {
        if let Some(dev) = &usb {
            let provider = PairedProvider::new(crate::provider(dev), record);
            let service = RemotePairingLockdownService::connect(&provider)
                .await
                .map_err(tx("remote pairing service"))?;
            let stream = service
                .idevice
                .get_socket()
                .ok_or_else(|| Error::new("transport", "the pairing service closed"))?;
            let device = Client::new(stream).pair_setup(&host, &info).await?;
            return Ok((device, None));
        }
        let mut lockdown = netlock::open(&record).await?;
        let stream = lockdown
            .service(&RemotePairingLockdownService::service_name())
            .await?;
        let device = Client::new(stream).pair_setup(&host, &info).await?;
        Ok((device, Some(lockdown.ip())))
    }))
    .await?;
    // A sleeping device answers but does not advertise, so remember where it is.
    let mut pairing = Pairing::new(&host, &device);
    pairing.address = ip.map(|ip| SocketAddr::new(ip, USUAL_PORT).to_string());
    save(&udid, &pairing).await?;
    Ok(udid)
}

fn host_name() -> String {
    ["COMPUTERNAME", "HOSTNAME"]
        .iter()
        .find_map(|v| std::env::var(v).ok().filter(|n| !n.is_empty()))
        .map_or_else(|| "Lusor".to_owned(), |n| format!("Lusor on {n}"))
}

/// The device a connect without USB would reach: `udid` when it is paired, or
/// the only paired one.
pub(crate) async fn target(udid: Option<&str>) -> Result<Option<String>> {
    let known = wireless_devices()?;
    Ok(match udid {
        Some(u) => known.into_iter().find(|k| crate::same_udid(k, u)),
        None if known.len() == 1 => known.into_iter().next(),
        None => None,
    })
}

struct Verified {
    control: Client<TcpStream>,
    address: SocketAddr,
    shared: [u8; 32],
}

/// Find `udid` on the network, prove it, and open its tunnel.
pub(crate) async fn open(udid: &str) -> Result<NetTunnel> {
    let mut pairing = load(udid).await?.ok_or_else(|| {
        Error::new(
            "untrusted",
            "this device is not paired for Wi-Fi yet; pair it once first",
        )
    })?;
    let (host, device) = pairing.identities()?;
    let last = pairing.address.as_deref().and_then(|a| a.parse().ok());
    let Verified {
        mut control,
        address,
        shared,
    } = quiet(find(&host, &device, last)).await?;
    if last != Some(address) {
        pairing.address = Some(address.to_string());
        if let Err(e) = save(udid, &pairing).await {
            log::warn!("could not remember the device's address: {e}");
        }
    }
    quiet(bounded("wireless tunnel", STEP_TIMEOUT, async {
        let port = control.create_listener(&shared).await?;
        let stream = dial(SocketAddr::new(address.ip(), port)).await?;
        let stream = tls_psk_handshake(stream, &shared)
            .await
            .map_err(tx("tunnel TLS"))?;
        let (stream, info) = cdtunnel(stream).await?;
        Ok(NetTunnel {
            stream: Box::new(stream),
            client_ip: info.0,
            server_ip: info.1,
            rsd_port: info.2,
            keepalive: Box::new(control),
        })
    }))
    .await
}

/// Race the last address against Bonjour; the first peer that proves itself
/// wins. A failed address is dialled again, since a dozing device misses some.
async fn find(
    host: &HostIdentity,
    device: &DeviceIdentity,
    last: Option<SocketAddr>,
) -> Result<Verified> {
    let mut dials: JoinSet<(SocketAddr, Result<Verified>)> = JoinSet::new();
    let dial = |dials: &mut JoinSet<_>, address, wait| {
        let (host, device) = (host.clone(), device.clone());
        dials.spawn(quiet(async move {
            tokio::time::sleep(wait).await;
            (address, verify(address, &host, &device).await)
        }));
    };
    let mut tried: Vec<SocketAddr> = last.into_iter().collect();
    if let Some(address) = last {
        dial(&mut dials, address, Duration::ZERO);
    }
    let mut browse = mdns::browse(mdns::REMOTE_PAIRING)
        .inspect_err(|e| log::warn!("Bonjour browsing failed: {e}"))
        .ok();
    let mut answers = mdns::Answers::default();
    let mut failed: Option<Error> = None;
    let deadline = tokio::time::Instant::now() + FIND_TIMEOUT;
    loop {
        tokio::select! {
            () = tokio::time::sleep_until(deadline) => break,
            Some(done) = dials.join_next() => match done {
                Ok((_, Ok(found))) => return Ok(found),
                Ok((address, Err(e))) => {
                    log::info!("{address} did not connect: {e}");
                    // A refusal says more than a timeout that follows it.
                    if failed.as_ref().is_none_or(|f| f.code != "wireless_untrusted") {
                        failed = Some(e);
                    }
                    dial(&mut dials, address, REDIAL_EVERY);
                }
                Err(_) => {}
            },
            Some(record) = async { browse.as_mut()?.records.recv().await }, if browse.is_some() => {
                answers.add(record);
                for address in answers.resolve(|id| compute_auth_tag(&device.alt_irk, id)) {
                    if !tried.contains(&address) {
                        tried.push(address);
                        dial(&mut dials, address, Duration::ZERO);
                    }
                }
            }
        }
    }
    Err(match failed {
        Some(e) if e.code == "wireless_untrusted" => {
            Error::new("wireless_untrusted", format!("{}; pair again", e.message))
        }
        Some(e) => Error::new(
            "no_device",
            format!("the device did not answer on Wi-Fi: {}", e.message),
        ),
        None => Error::new(
            "no_device",
            "the device is not on this network; wake it and check that both use the same Wi-Fi",
        ),
    })
}

async fn verify(
    address: SocketAddr,
    host: &HostIdentity,
    device: &DeviceIdentity,
) -> Result<Verified> {
    let stream = dial(address).await?;
    bounded("wireless pair-verify", DIAL_TIMEOUT, async {
        let mut control = Client::new(stream);
        let shared = control.pair_verify(host, device).await?;
        Ok(Verified {
            control,
            address,
            shared,
        })
    })
    .await
}

pub(crate) async fn dial(address: SocketAddr) -> Result<TcpStream> {
    bounded("wireless connect", DIAL_TIMEOUT, async {
        let fail = |e: std::io::Error| Error::new("transport", format!("connect {address}: {e}"));
        let stream = TcpStream::connect(address).await.map_err(fail)?;
        // Taps are small packets: never hold them back.
        stream.set_nodelay(true).map_err(fail)?;
        let keepalive = socket2::TcpKeepalive::new()
            .with_time(Duration::from_secs(15))
            .with_interval(Duration::from_secs(5));
        socket2::SockRef::from(&stream)
            .set_tcp_keepalive(&keepalive)
            .map_err(fail)?;
        Ok(stream)
    })
    .await
}

type TunnelAddresses = (IpAddr, IpAddr, u16);

async fn cdtunnel<S: ReadWrite>(mut stream: S) -> Result<(S, TunnelAddresses)> {
    fn io(e: std::io::Error) -> Error {
        Error::new("transport", format!("tunnel handshake: {e}"))
    }
    let bad = || Error::new("transport", "the device sent an invalid tunnel handshake");
    let body =
        serde_json::json!({"type": "clientHandshakeRequest", "mtu": crate::TUNNEL_MTU}).to_string();
    let len = u16::try_from(body.len()).map_err(|_| bad())?;
    let request = [CDTUNNEL, &len.to_be_bytes(), body.as_bytes()].concat();
    stream.write_all(&request).await.map_err(io)?;
    stream.flush().await.map_err(io)?;
    let mut head = [0u8; CDTUNNEL.len() + 2];
    stream.read_exact(&mut head).await.map_err(io)?;
    if !head.starts_with(CDTUNNEL) {
        return Err(bad());
    }
    let len = u16::from_be_bytes([head[CDTUNNEL.len()], head[CDTUNNEL.len() + 1]]);
    let mut body = vec![0u8; usize::from(len)];
    stream.read_exact(&mut body).await.map_err(io)?;
    let reply: serde_json::Value = serde_json::from_slice(&body).map_err(|_| bad())?;
    let ip = |v: &serde_json::Value| v.as_str().and_then(|s| s.parse().ok()).ok_or_else(bad);
    let port = reply["serverRSDPort"]
        .as_u64()
        .and_then(|p| u16::try_from(p).ok())
        .ok_or_else(bad)?;
    let addresses = (
        ip(&reply["clientParameters"]["address"])?,
        ip(&reply["serverAddress"])?,
        port,
    );
    Ok((stream, addresses))
}
