use super::fingerprint;
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use if_addrs::IfAddr;
use mdns_sd::{IfKind, ServiceDaemon, ServiceEvent, ServiceInfo};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddrV4},
    time::{Duration, Instant},
};

const SERVICE: &str = "_tw-control._udp.local.";
fn interfaces() -> Vec<if_addrs::Ifv4Addr> {
    if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|i| match i.addr {
            IfAddr::V4(a) if a.ip.is_private() || a.ip.is_link_local() => Some(a),
            _ => None,
        })
        .collect()
}
pub fn addresses() -> Vec<Ipv4Addr> {
    let mut ips: Vec<_> = interfaces().into_iter().map(|a| a.ip).collect();
    ips.sort_unstable();
    ips.dedup();
    ips
}
pub fn local(ip: Ipv4Addr) -> bool {
    ip.is_loopback()
        || ((ip.is_private() || ip.is_link_local())
            && interfaces().iter().any(|a| {
                let mask = u32::from(a.netmask);
                mask != 0
                    && u32::from(a.ip) & mask == u32::from(ip) & mask
                    && a.broadcast != Some(ip)
            }))
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct Advert {
    pub id: String,
    pub cert: String,
    pub address: SocketAddrV4,
}
impl Advert {
    pub fn invite(&self) -> Result<String> {
        Ok(URL_SAFE_NO_PAD.encode(serde_json::to_vec(self)?))
    }
    pub fn parse(s: &str) -> Result<Self> {
        ensure!(s.len() < 4096, "邀请信息过长");
        let item: Self = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(s.trim())?)?;
        item.validate()?;
        Ok(item)
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.id.is_empty()
                && self.id.len() <= 128
                && self
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)),
            "无效设备 ID"
        );
        fingerprint(&self.cert)?;
        ensure!(
            self.address.port() != 0 && local(*self.address.ip()),
            "非直连地址"
        );
        Ok(())
    }
}
pub struct Beacon(ServiceDaemon, String);
impl Drop for Beacon {
    fn drop(&mut self) {
        let _ = self.0.unregister(&self.1);
        let _ = self.0.shutdown();
    }
}
fn daemon(ips: &[Ipv4Addr]) -> Result<ServiceDaemon> {
    ensure!(!ips.is_empty(), "没有可用的局域网 IPv4 接口");
    let mdns = ServiceDaemon::new()?;
    mdns.disable_interface(IfKind::All)?;
    for &ip in ips {
        mdns.enable_interface(IfKind::Addr(IpAddr::V4(ip)))?;
    }
    Ok(mdns)
}
pub fn announce(id: &str, cert: &str, port: u16, ips: &[Ipv4Addr]) -> Result<Beacon> {
    let name = format!("tw-{}", &fingerprint(cert)?[..16]);
    let mut fields = HashMap::from([("id".to_owned(), id.to_owned())]);
    for (i, chunk) in cert.as_bytes().chunks(220).enumerate() {
        fields.insert(format!("c{i}"), String::from_utf8(chunk.into())?);
    }
    let ips_s = ips
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let service = ServiceInfo::new(
        SERVICE,
        &name,
        &format!("{name}.local."),
        ips_s.as_str(),
        port,
        fields,
    )?;
    let mdns = daemon(ips)?;
    let fullname = service.get_fullname().to_owned();
    mdns.register(service)?;
    Ok(Beacon(mdns, fullname))
}
pub async fn discover(window: Duration) -> Result<Vec<Advert>> {
    tokio::task::spawn_blocking(move || {
        let daemon = daemon(&addresses())?;
        let events = daemon.browse(SERVICE)?;
        let deadline = Instant::now() + window;
        let mut result = Vec::new();
        while result.len() < 128 && Instant::now() < deadline {
            let Ok(event) = events.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            else {
                break;
            };
            if let ServiceEvent::ServiceResolved(info) = event {
                let Some(id) = info.get_property_val_str("id") else {
                    continue;
                };
                let cert: String = (0..5)
                    .filter_map(|n| info.get_property_val_str(&format!("c{n}")))
                    .collect();
                for ip in info.get_addresses_v4().into_iter().take(8) {
                    if ip.is_loopback() {
                        continue;
                    }
                    let item = Advert {
                        id: id.into(),
                        cert: cert.clone(),
                        address: SocketAddrV4::new(ip, info.get_port()),
                    };
                    if item.validate().is_ok() && !result.contains(&item) {
                        result.push(item);
                    }
                }
            }
        }
        let _ = daemon.stop_browse(SERVICE);
        let _ = daemon.shutdown();
        Ok(result)
    })
    .await?
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scope() {
        assert!(local(Ipv4Addr::LOCALHOST));
        for ip in ["8.8.8.8", "0.0.0.0", "224.0.0.251", "255.255.255.255"] {
            assert!(!local(ip.parse().unwrap()));
        }
    }
}
