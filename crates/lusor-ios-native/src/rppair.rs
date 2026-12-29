//! RemotePairing client: pair-setup, mutually authenticated pair-verify and the
//! tunnel listener request, over any byte stream.
//!
//! `idevice` has a client for the same protocol, but it neither returns the
//! device's long-term key from pair-setup nor checks the device's signature in
//! pair-verify, so over a network it would accept any peer that answers. This
//! one keeps the key from pair-setup, which runs over the trusted USB lockdown
//! channel, and refuses a pair-verify that is not signed with it. Typed text,
//! passcodes included, travels over the resulting tunnel.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use hkdf::Hkdf;
use idevice_srp::client::SrpClient;
use idevice_srp::groups::G_3072;
use rand::Rng as _;
use serde_json::{Value, json};
use sha2::Sha512;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{Error, Result};

const MAGIC: &[u8] = b"RPPairing";
const WIRE_PROTOCOL_VERSION: u8 = 19;
/// Pair-setup over the trusted lockdown channel uses this fixed code.
const PINLESS_CODE: &[u8] = b"000000";

const METHOD: u8 = 0x00;
const IDENTIFIER: u8 = 0x01;
const SALT: u8 = 0x02;
const PUBLIC_KEY: u8 = 0x03;
const PROOF: u8 = 0x04;
const ENCRYPTED: u8 = 0x05;
const STATE: u8 = 0x06;
const ERROR: u8 = 0x07;
const SIGNATURE: u8 = 0x0a;
const INFO: u8 = 0x11;

/// This computer's identity towards one device.
#[derive(Clone)]
pub(crate) struct HostIdentity {
    pub identifier: String,
    pub key: [u8; 32],
}

impl HostIdentity {
    pub(crate) fn generate() -> Self {
        Self {
            identifier: uuid::Uuid::new_v4().to_string().to_uppercase(),
            key: random(),
        }
    }
}

/// The device's identity, learned in pair-setup.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct DeviceIdentity {
    pub identifier: Vec<u8>,
    pub public_key: [u8; 32],
    /// Resolves the device's rotating Bonjour `authTag`.
    pub alt_irk: [u8; 16],
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    rand::rng().fill_bytes(&mut bytes);
    bytes
}

fn bad(what: impl Into<String>) -> Error {
    Error::new("pairing", what)
}

fn io(what: &'static str) -> impl FnOnce(std::io::Error) -> Error {
    move |e| Error::new("transport", format!("remote pairing {what}: {e}"))
}

fn hkdf(key: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    Hkdf::<Sha512>::new((!salt.is_empty()).then_some(salt), key)
        .expand(info, &mut out)
        .expect("32 bytes is a valid HKDF-SHA512 length");
    out
}

fn cipher(key: &[u8; 32]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(Key::from_slice(key))
}

fn nonce(label: &[u8; 8]) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(label);
    n
}

fn seal(key: &[u8; 32], label: &[u8; 8], plain: &[u8]) -> Result<Vec<u8>> {
    cipher(key)
        .encrypt(Nonce::from_slice(&nonce(label)), plain)
        .map_err(|_| bad("could not encrypt a pairing message"))
}

fn open(key: &[u8; 32], label: &[u8; 8], sealed: &[u8]) -> Result<Vec<u8>> {
    cipher(key)
        .decrypt(Nonce::from_slice(&nonce(label)), sealed)
        .map_err(|_| bad("a pairing message did not decrypt"))
}

/// TLV8: values over 255 bytes are split over consecutive entries of one type.
fn tlv(entries: &[(u8, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (kind, data) in entries {
        for chunk in data.chunks(255) {
            out.push(*kind);
            out.push(u8::try_from(chunk.len()).unwrap_or(u8::MAX));
            out.extend_from_slice(chunk);
        }
    }
    out
}

struct Tlv(Vec<(u8, Vec<u8>)>);

impl Tlv {
    fn parse(mut bytes: &[u8]) -> Result<Self> {
        let mut out: Vec<(u8, Vec<u8>)> = Vec::new();
        while let [kind, len, rest @ ..] = bytes {
            let len = usize::from(*len);
            if rest.len() < len {
                return Err(bad("a pairing message is cut short"));
            }
            match out.iter_mut().find(|(k, _)| k == kind) {
                Some((_, data)) => data.extend_from_slice(&rest[..len]),
                None => out.push((*kind, rest[..len].to_vec())),
            }
            bytes = &rest[len..];
        }
        Ok(Self(out))
    }

    /// Like [`Self::parse`], failing on a device-reported error or the wrong step.
    fn step(bytes: &[u8], state: u8) -> Result<Self> {
        let t = Self::parse(bytes)?;
        if let Some(code) = t.find(ERROR) {
            return Err(Error::new(
                "wireless_untrusted",
                format!("the device refused the pairing (code {code:?})"),
            ));
        }
        if t.find(STATE) != Some(&[state]) {
            return Err(bad(format!("the device skipped pairing step {state}")));
        }
        Ok(t)
    }

    fn find(&self, kind: u8) -> Option<&[u8]> {
        self.0
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, d)| d.as_slice())
    }

    fn get(&self, kind: u8, what: &str) -> Result<&[u8]> {
        self.find(kind)
            .ok_or_else(|| bad(format!("the device sent no {what}")))
    }

    fn array<const N: usize>(&self, kind: u8, what: &str) -> Result<[u8; N]> {
        self.get(kind, what)?
            .try_into()
            .map_err(|_| bad(format!("the device sent a malformed {what}")))
    }
}

/// OPACK (Apple's compact serialization), the subset pair-setup uses.
mod opack {
    use super::{Result, bad};

    pub(super) enum Item<'a> {
        Text(&'a str),
        Data(&'a [u8]),
    }

    /// A dictionary of at most 14 text keys.
    pub(super) fn dict(entries: &[(&str, Item<'_>)]) -> Vec<u8> {
        fn put(out: &mut Vec<u8>, inline: u8, long: u8, bytes: &[u8]) {
            let len = u8::try_from(bytes.len().min(255)).unwrap_or(u8::MAX);
            if len <= 0x20 {
                out.push(inline + len);
            } else {
                out.extend_from_slice(&[long, len]);
            }
            out.extend_from_slice(&bytes[..usize::from(len)]);
        }
        debug_assert!(entries.len() < 15);
        let mut out = vec![0xE0 + u8::try_from(entries.len()).unwrap_or(0)];
        for (key, value) in entries {
            put(&mut out, 0x40, 0x61, key.as_bytes());
            match value {
                Item::Text(t) => put(&mut out, 0x40, 0x61, t.as_bytes()),
                Item::Data(d) => put(&mut out, 0x70, 0x91, d),
            }
        }
        out
    }

    #[derive(Clone, PartialEq)]
    enum Node {
        Text(Vec<u8>),
        Data(Vec<u8>),
        Other,
    }

    struct Reader<'a> {
        bytes: &'a [u8],
        /// Values a later 0xA0.. reference may name.
        seen: Vec<Node>,
        found: Option<Vec<u8>>,
        want: &'a str,
    }

    impl<'a> Reader<'a> {
        fn take(&mut self, n: usize) -> Result<&'a [u8]> {
            if self.bytes.len() < n {
                return Err(bad("the device's pairing info is cut short"));
            }
            let (head, tail) = self.bytes.split_at(n);
            self.bytes = tail;
            Ok(head)
        }

        fn number(&mut self, n: usize) -> Result<usize> {
            let le = self.take(n)?;
            let value = le.iter().rev().fold(0u64, |v, b| (v << 8) | u64::from(*b));
            usize::try_from(value).map_err(|_| bad("an oversized value in the pairing info"))
        }

        fn remember(&mut self, node: Node) -> Node {
            if !self.seen.contains(&node) {
                self.seen.push(node.clone());
            }
            node
        }

        fn sized(&mut self, tag: u8, inline: u8, long: u8) -> Result<Vec<u8>> {
            let len = if tag < long {
                usize::from(tag - inline)
            } else {
                self.number(1 << (tag - long))?
            };
            Ok(self.take(len)?.to_vec())
        }

        /// One value; `None` is the end marker of an unsized container.
        fn node(&mut self, depth: u8) -> Result<Option<Node>> {
            if depth > 8 {
                return Err(bad("the device's pairing info is nested too deep"));
            }
            let tag = self.take(1)?[0];
            Ok(Some(match tag {
                0x03 => return Ok(None),
                0x01 | 0x02 | 0x04 | 0x08..=0x2F => Node::Other,
                0x05 => {
                    self.take(16)?;
                    Node::Other
                }
                0x30..=0x33 => {
                    self.take(1 << (tag - 0x30))?;
                    Node::Other
                }
                0x35 | 0x36 => {
                    self.take(if tag == 0x35 { 4 } else { 8 })?;
                    Node::Other
                }
                0x40..=0x64 => {
                    let v = self.sized(tag, 0x40, 0x61)?;
                    self.remember(Node::Text(v))
                }
                0x70..=0x94 => {
                    let v = self.sized(tag, 0x70, 0x91)?;
                    self.remember(Node::Data(v))
                }
                0xA0..=0xC0 => self
                    .seen
                    .get(usize::from(tag - 0xA0))
                    .cloned()
                    .unwrap_or(Node::Other),
                0xD0..=0xDF => {
                    self.items((tag != 0xDF).then(|| usize::from(tag - 0xD0)), depth)?;
                    Node::Other
                }
                0xE0..=0xEF => {
                    self.pairs((tag != 0xEF).then(|| usize::from(tag - 0xE0)), depth)?;
                    Node::Other
                }
                _ => {
                    return Err(bad(format!(
                        "unknown tag 0x{tag:02x} in the device's pairing info"
                    )));
                }
            }))
        }

        fn items(&mut self, count: Option<usize>, depth: u8) -> Result<()> {
            let mut n = 0;
            while count != Some(n) && self.node(depth + 1)?.is_some() {
                n += 1;
            }
            Ok(())
        }

        fn pairs(&mut self, count: Option<usize>, depth: u8) -> Result<()> {
            let mut n = 0;
            while count != Some(n) {
                let Some(key) = self.node(depth + 1)? else {
                    break;
                };
                let value = self.node(depth + 1)?;
                if let (Node::Text(k), Some(Node::Data(d))) = (key, value)
                    && k == self.want.as_bytes()
                {
                    self.found = Some(d);
                }
                n += 1;
            }
            Ok(())
        }
    }

    /// The data value under text key `key`, at any level.
    pub(super) fn find_data(bytes: &[u8], key: &str) -> Result<Option<Vec<u8>>> {
        let mut r = Reader {
            bytes,
            seen: Vec::new(),
            found: None,
            want: key,
        };
        r.node(0)?;
        Ok(r.found)
    }
}

/// What the device files this computer under; the radio addresses are unused.
pub(crate) fn host_info(host: &HostIdentity, name: &str) -> Vec<u8> {
    opack::dict(&host_fields(host, name, &random()))
}

fn host_fields<'a>(
    host: &'a HostIdentity,
    name: &'a str,
    alt_irk: &'a [u8; 16],
) -> Vec<(&'static str, opack::Item<'a>)> {
    vec![
        ("altIRK", opack::Item::Data(alt_irk)),
        ("btAddr", opack::Item::Text("00:00:00:00:00:00")),
        ("mac", opack::Item::Data(&[0; 6])),
        (
            "remotepairing_serial_number",
            opack::Item::Text("000000000000"),
        ),
        ("accountID", opack::Item::Text(&host.identifier)),
        ("model", opack::Item::Text("computer-model")),
        ("name", opack::Item::Text(name)),
    ]
}

/// A RemotePairing control channel.
pub(crate) struct Client<S> {
    stream: S,
    sequence: u64,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    pub(crate) fn new(stream: S) -> Self {
        Self {
            stream,
            sequence: 0,
        }
    }

    async fn send(&mut self, message: Value) -> Result<()> {
        let body = json!({
            "message": message,
            "originatedBy": "host",
            "sequenceNumber": self.sequence,
        })
        .to_string();
        let len = u16::try_from(body.len()).map_err(|_| bad("an oversized pairing message"))?;
        let mut frame = Vec::with_capacity(MAGIC.len() + 2 + body.len());
        frame.extend_from_slice(MAGIC);
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(body.as_bytes());
        self.stream.write_all(&frame).await.map_err(io("write"))?;
        self.stream.flush().await.map_err(io("write"))?;
        self.sequence += 1;
        Ok(())
    }

    async fn receive(&mut self) -> Result<Value> {
        let mut head = [0u8; MAGIC.len() + 2];
        self.stream
            .read_exact(&mut head)
            .await
            .map_err(io("read"))?;
        if !head.starts_with(MAGIC) {
            return Err(bad("the peer does not speak RemotePairing"));
        }
        let len = u16::from_be_bytes([head[MAGIC.len()], head[MAGIC.len() + 1]]);
        let mut body = vec![0u8; usize::from(len)];
        self.stream
            .read_exact(&mut body)
            .await
            .map_err(io("read"))?;
        let mut value: Value =
            serde_json::from_slice(&body).map_err(|_| bad("a pairing message is not JSON"))?;
        Ok(value["message"].take())
    }

    async fn handshake(&mut self, verify: bool) -> Result<()> {
        self.send(
            json!({"plain": {"_0": {"request": {"_0": {"handshake": {"_0": {
                "hostOptions": {"attemptPairVerify": verify},
                "wireProtocolVersion": WIRE_PROTOCOL_VERSION,
            }}}}}}}),
        )
        .await?;
        let reply = self.receive().await?;
        if reply["plain"]["_0"]["response"]["_1"]["handshake"]["_0"].is_null() {
            return Err(bad("the device did not answer the pairing handshake"));
        }
        Ok(())
    }

    async fn send_tlv(&mut self, kind: &str, start: bool, data: &[u8]) -> Result<()> {
        self.send(
            json!({"plain": {"_0": {"event": {"_0": {"pairingData": {"_0": {
                "data": B64.encode(data),
                "kind": kind,
                "sendingHost": crate::LABEL,
                "startNewSession": start,
            }}}}}}}),
        )
        .await
    }

    async fn receive_tlv(&mut self) -> Result<Vec<u8>> {
        loop {
            let mut reply = self.receive().await?;
            let event = &mut reply["plain"]["_0"]["event"]["_0"];
            if event.get("awaitingUserConsent").is_some() {
                continue;
            }
            if let Some(why) = event.get("pairingRejectedWithError") {
                let text = why["wrappedError"]["userInfo"]["NSLocalizedDescription"]
                    .as_str()
                    .unwrap_or("no reason given");
                return Err(Error::new(
                    "wireless_untrusted",
                    format!("the device rejected the pairing: {text}"),
                ));
            }
            return event["pairingData"]["_0"]["data"]
                .as_str()
                .and_then(|s| B64.decode(s).ok())
                .ok_or_else(|| bad("the device sent no pairing data"));
        }
    }

    /// Pair-setup: register `host` on the device and learn the device's
    /// identity. Only for a channel that already proves the device, since the
    /// code is fixed.
    pub(crate) async fn pair_setup(
        &mut self,
        host: &HostIdentity,
        info: &[u8],
    ) -> Result<DeviceIdentity> {
        const KIND: &str = "setupManualPairing";
        self.handshake(false).await?;
        self.send_tlv(KIND, true, &tlv(&[(METHOD, &[0]), (STATE, &[1])]))
            .await?;
        let m2 = Tlv::step(&self.receive_tlv().await?, 2)?;

        let srp = SrpClient::<Sha512>::new(&G_3072);
        let secret: [u8; 32] = random();
        let public = srp.compute_public_ephemeral(&secret);
        let session = srp
            .process_reply(
                &secret,
                b"Pair-Setup",
                PINLESS_CODE,
                m2.get(SALT, "salt")?,
                m2.get(PUBLIC_KEY, "setup key")?,
                false,
            )
            .map_err(|_| bad("the device sent an invalid setup key"))?;
        self.send_tlv(
            KIND,
            false,
            &tlv(&[
                (STATE, &[3]),
                (PUBLIC_KEY, &public),
                (PROOF, session.proof()),
            ]),
        )
        .await?;
        let m4 = Tlv::step(&self.receive_tlv().await?, 4)?;
        session
            .verify_server(m4.get(PROOF, "setup proof")?)
            .map_err(|_| bad("the device's setup proof is wrong"))?;

        let shared = session.key();
        let sealing = hkdf(
            shared,
            b"Pair-Setup-Encrypt-Salt",
            b"Pair-Setup-Encrypt-Info",
        );
        let key = SigningKey::from_bytes(&host.key);
        let public = key.verifying_key().to_bytes();
        let proof = hkdf(
            shared,
            b"Pair-Setup-Controller-Sign-Salt",
            b"Pair-Setup-Controller-Sign-Info",
        );
        let signature = key
            .sign(&[&proof[..], host.identifier.as_bytes(), &public].concat())
            .to_bytes();
        let m5 = seal(
            &sealing,
            b"PS-Msg05",
            &tlv(&[
                (IDENTIFIER, host.identifier.as_bytes()),
                (PUBLIC_KEY, &public),
                (SIGNATURE, &signature),
                (INFO, info),
            ]),
        )?;
        self.send_tlv(KIND, false, &tlv(&[(ENCRYPTED, &m5), (STATE, &[5])]))
            .await?;
        let m6 = Tlv::step(&self.receive_tlv().await?, 6)?;
        let m6 = Tlv::parse(&open(
            &sealing,
            b"PS-Msg06",
            m6.get(ENCRYPTED, "identity")?,
        )?)?;

        let identifier = m6.get(IDENTIFIER, "identifier")?.to_vec();
        let public_key: [u8; 32] = m6.array(PUBLIC_KEY, "long-term key")?;
        let proof = hkdf(
            shared,
            b"Pair-Setup-Accessory-Sign-Salt",
            b"Pair-Setup-Accessory-Sign-Info",
        );
        check(
            &public_key,
            &[&proof[..], &identifier, &public_key].concat(),
            &m6.array(SIGNATURE, "signature")?,
        )?;
        let alt_irk = opack::find_data(m6.get(INFO, "info")?, "altIRK")?
            .and_then(|d| d.try_into().ok())
            .ok_or_else(|| bad("the device sent no Bonjour identity key"))?;
        Ok(DeviceIdentity {
            identifier,
            public_key,
            alt_irk,
        })
    }

    /// Pair-verify in both directions. Returns the shared key, or
    /// `wireless_impostor` when the peer is not `device` and
    /// `wireless_untrusted` when the device no longer knows `host`.
    pub(crate) async fn pair_verify(
        &mut self,
        host: &HostIdentity,
        device: &DeviceIdentity,
    ) -> Result<[u8; 32]> {
        const KIND: &str = "verifyManualPairing";
        self.handshake(true).await?;
        let secret = x25519_dalek::EphemeralSecret::random_from_rng(&mut rand::rng());
        let public = x25519_dalek::PublicKey::from(&secret).to_bytes();
        self.send_tlv(KIND, true, &tlv(&[(STATE, &[1]), (PUBLIC_KEY, &public)]))
            .await?;
        let m2 = Tlv::step(&self.receive_tlv().await?, 2)?;
        let peer: [u8; 32] = m2.array(PUBLIC_KEY, "session key")?;
        let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(peer));
        if !shared.was_contributory() {
            return Err(impostor());
        }
        let shared = shared.to_bytes();
        let sealing = hkdf(
            &shared,
            b"Pair-Verify-Encrypt-Salt",
            b"Pair-Verify-Encrypt-Info",
        );

        let proof = Tlv::parse(&open(
            &sealing,
            b"PV-Msg02",
            m2.get(ENCRYPTED, "identity proof")?,
        )?)?;
        if proof.get(IDENTIFIER, "identifier")? != device.identifier {
            return Err(impostor());
        }
        check(
            &device.public_key,
            &[&peer[..], &device.identifier, &public].concat(),
            &proof.array(SIGNATURE, "signature")?,
        )?;

        let signature = SigningKey::from_bytes(&host.key)
            .sign(&[&public[..], host.identifier.as_bytes(), &peer].concat())
            .to_bytes();
        let m3 = seal(
            &sealing,
            b"PV-Msg03",
            &tlv(&[
                (IDENTIFIER, host.identifier.as_bytes()),
                (SIGNATURE, &signature),
            ]),
        )?;
        self.send_tlv(KIND, false, &tlv(&[(STATE, &[3]), (ENCRYPTED, &m3)]))
            .await?;
        Tlv::step(&self.receive_tlv().await?, 4)?;
        Ok(shared)
    }

    /// Ask a verified device for a tunnel listener; returns its TCP port.
    pub(crate) async fn create_listener(&mut self, shared: &[u8; 32]) -> Result<u16> {
        let request = json!({"request": {"_0": {"createListener": {
            "key": B64.encode(shared),
            "transportProtocolType": "tcp",
        }}}})
        .to_string();
        // The first message of each direction: a zero counter.
        let counter = [0u8; 12];
        let sealed = cipher(&hkdf(shared, b"", b"ClientEncrypt-main"))
            .encrypt(Nonce::from_slice(&counter), request.as_bytes())
            .map_err(|_| bad("could not encrypt the listener request"))?;
        self.send(json!({"streamEncrypted": {"_0": B64.encode(sealed)}}))
            .await?;
        let reply = self.receive().await?;
        let sealed = reply["streamEncrypted"]["_0"]
            .as_str()
            .and_then(|s| B64.decode(s).ok())
            .ok_or_else(|| bad("the device did not answer the listener request"))?;
        let plain = cipher(&hkdf(shared, b"", b"ServerEncrypt-main"))
            .decrypt(Nonce::from_slice(&counter), &sealed[..])
            .map_err(|_| bad("the listener reply did not decrypt"))?;
        let reply: Value =
            serde_json::from_slice(&plain).map_err(|_| bad("the listener reply is not JSON"))?;
        reply["response"]["_1"]["createListener"]["port"]
            .as_u64()
            .and_then(|p| u16::try_from(p).ok())
            .filter(|p| *p != 0)
            .ok_or_else(|| Error::new("transport", "the device opened no tunnel listener"))
    }
}

fn impostor() -> Error {
    Error::new(
        "wireless_impostor",
        "the peer at this address is not the paired device",
    )
}

fn check(key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> Result<()> {
    VerifyingKey::from_bytes(key)
        .and_then(|k| k.verify(message, &Signature::from_bytes(signature)))
        .map_err(|_| impostor())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use idevice::remote_pairing::{PairableHost, PairableHostInfo, RpPairingFile, RpPairingSocket};

    /// The device's side of pair-verify and `createListener`, for one connection.
    pub(crate) async fn serve_verify<S: AsyncRead + AsyncWrite + Unpin>(
        stream: S,
        device_key: &[u8; 32],
        identifier: &[u8],
        host: &HostIdentity,
        port: u16,
    ) -> Result<[u8; 32]> {
        let mut c = Client::new(stream);
        c.receive().await?;
        c.send(json!({"plain": {"_0": {"response": {"_1": {"handshake": {"_0": {"ok": true}}}}}}}))
            .await?;
        let m1 = Tlv::step(&c.receive_tlv().await?, 1)?;
        let peer: [u8; 32] = m1.array(PUBLIC_KEY, "key")?;
        let secret = x25519_dalek::EphemeralSecret::random_from_rng(&mut rand::rng());
        let public = x25519_dalek::PublicKey::from(&secret).to_bytes();
        let shared = secret
            .diffie_hellman(&x25519_dalek::PublicKey::from(peer))
            .to_bytes();
        let sealing = hkdf(
            &shared,
            b"Pair-Verify-Encrypt-Salt",
            b"Pair-Verify-Encrypt-Info",
        );
        let signature = SigningKey::from_bytes(device_key)
            .sign(&[&public[..], identifier, &peer].concat())
            .to_bytes();
        let proof = seal(
            &sealing,
            b"PV-Msg02",
            &tlv(&[(IDENTIFIER, identifier), (SIGNATURE, &signature)]),
        )?;
        c.send_tlv(
            "verifyManualPairing",
            false,
            &tlv(&[(STATE, &[2]), (PUBLIC_KEY, &public), (ENCRYPTED, &proof)]),
        )
        .await?;
        let m3 = Tlv::step(&c.receive_tlv().await?, 3)?;
        let m3 = Tlv::parse(&open(&sealing, b"PV-Msg03", m3.get(ENCRYPTED, "proof")?)?)?;
        check(
            &SigningKey::from_bytes(&host.key).verifying_key().to_bytes(),
            &[&peer[..], host.identifier.as_bytes(), &public].concat(),
            &m3.array(SIGNATURE, "signature")?,
        )?;
        c.send_tlv("verifyManualPairing", false, &tlv(&[(STATE, &[4])]))
            .await?;
        c.receive().await?;
        let reply = json!({"response": {"_1": {"createListener": {"port": port}}}}).to_string();
        let sealed = cipher(&hkdf(&shared, b"", b"ServerEncrypt-main"))
            .encrypt(Nonce::from_slice(&[0; 12]), reply.as_bytes())
            .map_err(|_| bad("encrypt"))?;
        c.send(json!({"streamEncrypted": {"_0": B64.encode(sealed)}}))
            .await?;
        Ok(shared)
    }

    fn device(key: &[u8; 32]) -> DeviceIdentity {
        DeviceIdentity {
            identifier: b"DEVICE".to_vec(),
            public_key: SigningKey::from_bytes(key).verifying_key().to_bytes(),
            alt_irk: [7; 16],
        }
    }

    #[tokio::test]
    async fn pair_setup_learns_the_device_identity() {
        let (a, b) = tokio::io::duplex(1 << 16);
        let mut file = RpPairingFile::generate("device");
        let expected = (file.identifier.clone(), file.e_public_key.to_bytes());
        let info = PairableHostInfo {
            allows_pinless_pairing: true,
            alt_irk: [9; 16],
            udid: "x".repeat(40),
            ..PairableHostInfo::generate("Device", "iPad13,16")
        };
        let server = tokio::spawn(async move {
            PairableHost::new(RpPairingSocket::new_device(b), info)
                .accept(&mut file, |_| async {})
                .await
                .map(|p| p.name)
        });
        let host = HostIdentity::generate();
        // idevice's accessory, unlike a real one, insists on a UDID.
        let mut fields = host_fields(&host, "PC", &[2; 16]);
        fields.push(("remotepairing_udid", opack::Item::Text("HOST")));
        let got = Client::new(a)
            .pair_setup(&host, &opack::dict(&fields))
            .await
            .unwrap();
        assert_eq!(server.await.unwrap().unwrap(), "PC");
        assert_eq!(got.identifier, expected.0.as_bytes());
        assert_eq!(got.public_key, expected.1);
        assert_eq!(got.alt_irk, [9; 16]);
    }

    #[tokio::test]
    async fn pair_verify_opens_a_listener() {
        let (a, b) = tokio::io::duplex(1 << 16);
        let (host, key) = (HostIdentity::generate(), [3u8; 32]);
        let known = host.clone();
        let server =
            tokio::spawn(async move { serve_verify(b, &key, b"DEVICE", &known, 4242).await });
        let mut client = Client::new(a);
        let shared = client.pair_verify(&host, &device(&key)).await.unwrap();
        assert_eq!(client.create_listener(&shared).await.unwrap(), 4242);
        assert_eq!(server.await.unwrap().unwrap(), shared);
    }

    #[tokio::test]
    async fn pair_verify_refuses_another_device() {
        for identifier in [&b"DEVICE"[..], b"OTHER"] {
            let (a, b) = tokio::io::duplex(1 << 16);
            let host = HostIdentity::generate();
            let known = host.clone();
            let server =
                tokio::spawn(async move { serve_verify(b, &[4; 32], identifier, &known, 1).await });
            let mut client = Client::new(a);
            let err = client
                .pair_verify(&host, &device(&[3; 32]))
                .await
                .unwrap_err();
            assert_eq!(err.code, "wireless_impostor");
            drop(client);
            assert!(server.await.unwrap().is_err());
        }
    }

    #[test]
    fn tlv_joins_split_values_and_refuses_cut_ones() {
        let long = vec![5u8; 600];
        let bytes = tlv(&[(PUBLIC_KEY, &long), (STATE, &[2])]);
        let t = Tlv::step(&bytes, 2).unwrap();
        assert_eq!(t.find(PUBLIC_KEY), Some(&long[..]));
        assert!(Tlv::parse(&bytes[..100]).is_err());
        assert_eq!(
            Tlv::step(&tlv(&[(ERROR, &[2])]), 2).err().unwrap().code,
            "wireless_untrusted"
        );
    }

    #[test]
    fn opack_finds_data_past_other_values_and_references() {
        let mut bytes = vec![0xE3, 0x41, b'a', 0x30, 0xFF, 0x41, b'b', 0xD2, 0xA0, 0x01];
        bytes.extend_from_slice(&[0x46]);
        bytes.extend_from_slice(b"altIRK");
        bytes.push(0x80);
        bytes.extend_from_slice(&[1; 16]);
        assert_eq!(
            opack::find_data(&bytes, "altIRK").unwrap(),
            Some(vec![1; 16])
        );
        assert!(opack::find_data(&bytes[..12], "altIRK").is_err());
        assert!(opack::find_data(&[0xD1; 64], "altIRK").is_err());
    }
}
