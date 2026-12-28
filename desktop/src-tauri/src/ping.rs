use crate::probe::{bogus, Target};
use serde_json::Value;
use std::{net::{IpAddr, Ipv4Addr, SocketAddrV4}, time::Duration};
use tokio::{net::{lookup_host, TcpStream}, time::{timeout, Instant}};

/// What the ping tile measures. The UI labels it from the same settings.
pub fn target(prefs: &Value) -> Option<Target> {
    Target::ALL.into_iter().find(|target| prefs["profiles"][target.profile()] == true)
}

/// Roblox has no address that is the same everywhere. The block page of a provider must not be measured.
async fn roblox() -> Option<Ipv4Addr> {
    let found = timeout(Duration::from_millis(600), lookup_host((Target::Roblox.host(),443))).await.ok()?.ok()?;
    found.filter_map(|address| match address.ip() { IpAddr::V4(ip) if !bogus(ip.into()) => Some(ip), _ => None }).next()
}

pub async fn measure(target: Target) -> Option<u64> {
    let addresses = match target {
        Target::Discord => vec![Ipv4Addr::new(162,159,128,233), Ipv4Addr::new(162,159,135,232)],
        Target::Roblox => vec![roblox().await?],
    };
    for address in addresses {
        let start = Instant::now();
        if matches!(timeout(Duration::from_millis(600), TcpStream::connect(SocketAddrV4::new(address,443))).await, Ok(Ok(_))) {
            return Some(start.elapsed().as_millis() as u64);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn discord_is_measured_before_roblox() {
        let of = |discord: bool, roblox: bool| target(&json!({"profiles":{"discord":discord,"roblox":roblox,"browsers":true,"custom":true}}));
        assert_eq!(of(true,true),Some(Target::Discord));
        assert_eq!(of(false,true),Some(Target::Roblox));
        assert_eq!(of(false,false),None);
    }
}
