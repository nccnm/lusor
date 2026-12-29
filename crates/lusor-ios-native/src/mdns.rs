//! Bonjour browsing for the services iOS devices advertise while their Wi-Fi is
//! awake.
//!
//! Windows answers from the system resolver, which already owns UDP 5353, so no
//! Bonjour service and no firewall rule are needed. Other platforms use a
//! socket of their own.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use tokio::sync::mpsc::UnboundedReceiver;

/// RemotePairing, iOS 17+.
pub(crate) const REMOTE_PAIRING: &str = "_remotepairing._tcp.local";
/// Lockdown over the network, on devices with Wi-Fi connections turned on.
pub(crate) const LOCKDOWN: &str = "_apple-mobdev2._tcp.local";

/// One fact from an answer; names compare without case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Record {
    Service {
        instance: String,
        host: String,
        port: u16,
    },
    Text {
        instance: String,
        values: Vec<String>,
    },
    Address {
        host: String,
        ip: IpAddr,
    },
}

#[derive(Default)]
struct Instance {
    target: Option<(String, u16)>,
    identifier: Option<String>,
    tags: Vec<Vec<u8>>,
}

/// Answers so far, joined by name.
#[derive(Default)]
pub(crate) struct Answers {
    instances: HashMap<String, Instance>,
    hosts: HashMap<String, Vec<IpAddr>>,
}

impl Answers {
    pub(crate) fn add(&mut self, record: Record) {
        match record {
            Record::Service {
                instance,
                host,
                port,
            } => {
                self.instances
                    .entry(instance.to_ascii_lowercase())
                    .or_default()
                    .target = Some((host.to_ascii_lowercase(), port));
            }
            Record::Text { instance, values } => {
                let entry = self
                    .instances
                    .entry(instance.to_ascii_lowercase())
                    .or_default();
                entry.identifier = None;
                entry.tags.clear();
                for value in values {
                    match value.split_once('=') {
                        Some(("identifier", v)) => entry.identifier = Some(v.to_owned()),
                        Some((k, v)) if k.starts_with("authTag") => {
                            entry.tags.extend(B64.decode(v).ok());
                        }
                        _ => {}
                    }
                }
            }
            Record::Address { host, ip } => {
                let ips = self.hosts.entry(host.to_ascii_lowercase()).or_default();
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
        }
    }

    /// Where the device whose tag for its identifier is `tag` listens. The tag
    /// only says where to look: the handshake that follows is the proof.
    pub(crate) fn resolve<T: AsRef<[u8]>>(&self, tag: impl Fn(&str) -> T) -> Vec<SocketAddr> {
        self.instances
            .values()
            .filter(|i| {
                i.identifier.as_ref().is_some_and(|id| {
                    let want = tag(id);
                    i.tags.iter().any(|t| t[..] == *want.as_ref())
                })
            })
            .filter_map(|i| i.target.as_ref())
            .flat_map(|(host, port)| {
                self.hosts
                    .get(host)
                    .into_iter()
                    .flatten()
                    .map(|ip| SocketAddr::new(*ip, *port))
            })
            .collect()
    }
}

/// A running browse; dropping it ends it.
pub(crate) struct Browse {
    pub records: UnboundedReceiver<Record>,
    _running: imp::Running,
}

pub(crate) fn browse(service: &str) -> std::io::Result<Browse> {
    let (tx, records) = tokio::sync::mpsc::unbounded_channel();
    Ok(Browse {
        records,
        _running: imp::start(service, tx)?,
    })
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use std::ffi::c_void;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::mpsc::{Receiver, Sender, channel};
    use std::time::Duration;

    use tokio::sync::mpsc::UnboundedSender;
    use windows_sys::Win32::Foundation::{DNS_REQUEST_PENDING, ERROR_CANCELLED};
    use windows_sys::Win32::NetworkManagement::Dns::{
        DNS_QUERY_REQUEST_VERSION1, DNS_RECORDW, DNS_SERVICE_BROWSE_REQUEST,
        DNS_SERVICE_BROWSE_REQUEST_0, DNS_SERVICE_CANCEL, DNS_TYPE_A, DNS_TYPE_SRV, DNS_TYPE_TEXT,
        DnsFree, DnsFreeRecordList, DnsServiceBrowse, DnsServiceBrowseCancel,
    };

    use super::Record;

    struct Context {
        records: UnboundedSender<Record>,
        ended: Sender<()>,
    }

    pub(super) struct Running {
        cancel: Box<DNS_SERVICE_CANCEL>,
        context: *mut Context,
        ended: Receiver<()>,
    }

    // SAFETY: `context` is only dereferenced by Windows' callback, whose fields
    // are `Send`, and freed once in `drop` after the last callback.
    unsafe impl Send for Running {}
    // SAFETY: no method takes `&Running`.
    unsafe impl Sync for Running {}

    pub(super) fn start(
        service: &str,
        records: UnboundedSender<Record>,
    ) -> std::io::Result<Running> {
        let name: Vec<u16> = service.encode_utf16().chain([0]).collect();
        let (ended_tx, ended) = channel();
        let context = Box::into_raw(Box::new(Context {
            records,
            ended: ended_tx,
        }));
        let mut cancel = Box::new(DNS_SERVICE_CANCEL {
            reserved: std::ptr::null_mut(),
        });
        let request = DNS_SERVICE_BROWSE_REQUEST {
            Version: DNS_QUERY_REQUEST_VERSION1,
            InterfaceIndex: 0,
            QueryName: name.as_ptr(),
            Anonymous: DNS_SERVICE_BROWSE_REQUEST_0 {
                pBrowseCallback: Some(answered),
            },
            pQueryContext: context.cast(),
        };
        // SAFETY: `request` and its name outlive the call, which copies them;
        // `cancel` is boxed and `context` leaked until `Running` drops.
        let status = unsafe { DnsServiceBrowse(&request, &mut *cancel) };
        if status != DNS_REQUEST_PENDING {
            // SAFETY: the browse did not start, so nothing else holds `context`.
            drop(unsafe { Box::from_raw(context) });
            return Err(std::io::Error::from_raw_os_error(status));
        }
        Ok(Running {
            cancel,
            context,
            ended,
        })
    }

    impl Drop for Running {
        fn drop(&mut self) {
            // SAFETY: `cancel` was filled by the browse started in `start`.
            unsafe { DnsServiceBrowseCancel(&*self.cancel) };
            // The last callback reports the cancel. Without it, leak the
            // context rather than free it under a callback.
            if self.ended.recv_timeout(Duration::from_millis(500)).is_ok() {
                // SAFETY: no callback follows the cancelled one.
                drop(unsafe { Box::from_raw(self.context) });
            }
        }
    }

    unsafe extern "system" fn answered(
        status: u32,
        context: *const c_void,
        records: *const DNS_RECORDW,
    ) {
        // SAFETY: `context` is the leaked `Context` of `start`, alive until after
        // the cancelled callback.
        let context = unsafe { &*context.cast::<Context>() };
        let mut next = records;
        while !next.is_null() {
            // SAFETY: Windows passes a valid list, freed only below.
            let record = unsafe { &*next };
            // SAFETY: as above.
            if let Some(found) = unsafe { read(record) } {
                let _ = context.records.send(found);
            }
            next = record.pNext;
        }
        if !records.is_null() {
            // SAFETY: the callback owns the list.
            unsafe { DnsFree(records.cast(), DnsFreeRecordList) };
        }
        if status == ERROR_CANCELLED {
            let _ = context.ended.send(());
        }
    }

    /// # Safety
    /// `record` must be a record Windows returned.
    unsafe fn read(record: &DNS_RECORDW) -> Option<Record> {
        // SAFETY: names and the union member named by `wType` are valid.
        unsafe {
            let owner = text(record.pName)?;
            match record.wType {
                DNS_TYPE_SRV => {
                    let srv = record.Data.SRV;
                    Some(Record::Service {
                        instance: owner,
                        host: text(srv.pNameTarget)?,
                        port: srv.wPort,
                    })
                }
                DNS_TYPE_TEXT => {
                    let count = usize::try_from(record.Data.TXT.dwStringCount).ok()?;
                    let first = (&raw const record.Data.TXT.pStringArray).cast::<*mut u16>();
                    Some(Record::Text {
                        instance: owner,
                        values: (0..count).filter_map(|i| text(*first.add(i))).collect(),
                    })
                }
                DNS_TYPE_A => Some(Record::Address {
                    host: owner,
                    ip: IpAddr::V4(Ipv4Addr::from(record.Data.A.IpAddress.to_ne_bytes())),
                }),
                _ => None,
            }
        }
    }

    /// # Safety
    /// `p` must be null or a NUL-terminated wide string.
    unsafe fn text(p: *const u16) -> Option<String> {
        if p.is_null() {
            return None;
        }
        // SAFETY: the string is NUL-terminated.
        let units = unsafe {
            let len = (0..).take_while(|&i| *p.add(i) != 0).count();
            std::slice::from_raw_parts(p, len)
        };
        Some(String::from_utf16_lossy(units))
    }
}

#[cfg(not(windows))]
mod imp {
    use mdns_sd::{ServiceDaemon, ServiceEvent};
    use tokio::sync::mpsc::UnboundedSender;

    use super::Record;

    pub(super) struct Running(ServiceDaemon);

    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.shutdown();
        }
    }

    pub(super) fn start(
        service: &str,
        records: UnboundedSender<Record>,
    ) -> std::io::Result<Running> {
        let daemon = ServiceDaemon::new().map_err(std::io::Error::other)?;
        let events = daemon
            .browse(&format!("{service}."))
            .map_err(std::io::Error::other)?;
        tokio::spawn(async move {
            while let Ok(event) = events.recv_async().await {
                let ServiceEvent::ServiceResolved(found) = event else {
                    continue;
                };
                let instance = found.get_fullname().to_owned();
                let host = found.get_hostname().to_owned();
                let values = found
                    .get_properties()
                    .iter()
                    .map(|p| format!("{}={}", p.key(), p.val_str()))
                    .collect();
                let _ = records.send(Record::Text {
                    instance: instance.clone(),
                    values,
                });
                let _ = records.send(Record::Service {
                    instance,
                    host: host.clone(),
                    port: found.get_port(),
                });
                for ip in found.get_addresses_v4() {
                    let _ = records.send(Record::Address {
                        host: host.clone(),
                        ip: ip.into(),
                    });
                }
            }
        });
        Ok(Running(daemon))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_only_the_device_whose_tag_matches() {
        let irk = [7u8; 16];
        let tag = B64.encode(idevice::remote_pairing::compute_auth_tag(&irk, "ID-1"));
        let mut a = Answers::default();
        a.add(Record::Address {
            host: "ipad.local".into(),
            ip: IpAddr::from([192, 168, 1, 5]),
        });
        a.add(Record::Service {
            instance: "One._remotepairing._tcp.local".into(),
            host: "iPad.local".into(),
            port: 49152,
        });
        let find = |a: &Answers, irk: [u8; 16]| {
            a.resolve(|id| idevice::remote_pairing::compute_auth_tag(&irk, id))
        };
        assert!(find(&a, irk).is_empty());
        a.add(Record::Text {
            instance: "one._remotepairing._tcp.local".into(),
            values: vec!["identifier=ID-1".into(), format!("authTag={tag}")],
        });
        assert_eq!(find(&a, irk), ["192.168.1.5:49152".parse().unwrap()]);
        assert!(find(&a, [8; 16]).is_empty());
    }

    /// Prints what the local network advertises; run by hand with `--ignored`.
    #[tokio::test]
    #[ignore = "needs devices on the local network"]
    async fn lists_the_local_network() {
        for service in [LOCKDOWN, REMOTE_PAIRING] {
            let mut b = browse(service).unwrap();
            let end = tokio::time::Instant::now() + std::time::Duration::from_secs(4);
            while let Ok(Some(r)) = tokio::time::timeout_at(end, b.records.recv()).await {
                println!("{r:?}");
            }
        }
    }
}
