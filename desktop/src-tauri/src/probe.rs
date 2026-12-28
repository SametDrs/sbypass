//! Connection test of one profile: DNS, TCP and TLS against a fixed host of that profile.
//!
//! The TLS connection is made by this process, which the engine normally ignores. Each connection is therefore
//! registered with the engine first; only its `modified` answer proves that the bypass was applied.
//! The registration names the strategy for this one connection, so a test never changes how other traffic is handled.

use crate::{fallback::Strategy, ipc::Pipe};
use reqwest::{redirect::Policy, Client};
use rustls::{
    client::{danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier}, Resumption},
    crypto::{ring, CryptoProvider},
    pki_types::{CertificateDer, ServerName, UnixTime},
    ClientConfig, DigitallySignedStruct, SignatureScheme,
};
use rustls_platform_verifier::Verifier;
use serde::Serialize;
use serde_json::{json, Value};
use std::{future::Future, net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr}, sync::{Arc, Mutex, PoisonError, atomic::{AtomicBool, Ordering}}, time::Duration};
use tokio::{net::{lookup_host, TcpSocket, TcpStream}, task::JoinHandle, time::{sleep, timeout}};
use tokio_rustls::TlsConnector;

const RESOLVERS: [&str;2] = ["https://1.1.1.1/dns-query","https://8.8.8.8/resolve"];
/// Reached without a name or TLS. Any answer means that the computer is online.
const LANDMARKS: [Ipv4Addr;3] = [Ipv4Addr::new(1,1,1,1), Ipv4Addr::new(8,8,8,8), Ipv4Addr::new(9,9,9,9)];
/// Block page of Türk Telekom, as in the engine (`dns_poison.cpp`).
const BLOCK_V4: Ipv4Addr = Ipv4Addr::new(195,175,254,2);
const BLOCK_V6: Ipv6Addr = Ipv6Addr::new(0x2a01,0x358,0x4014,0xa00,0,0,0,3);

const DNS_LIMIT: Duration = Duration::from_secs(4);
const LANDMARK_LIMIT: Duration = Duration::from_secs(1);
// Together well below the 15 seconds a registration lives in the engine.
const CONNECT_LIMIT: Duration = Duration::from_millis(2500);
const TLS_LIMIT: Duration = Duration::from_secs(4);
/// Extra time once the server's certificate arrived: Windows may still be fetching revocation data.
const VERIFY_LIMIT: Duration = Duration::from_secs(4);
const MAX_DOH_REPLY: usize = 64 * 1024;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Target { Discord, Roblox }

impl Target {
    pub const ALL: [Self;2] = [Self::Discord, Self::Roblox];
    /// Name of the profile in the settings and in the engine.
    pub fn profile(self) -> &'static str { match self { Self::Discord=>"discord", Self::Roblox=>"roblox" } }
    pub fn host(self) -> &'static str { match self { Self::Discord=>"discord.com", Self::Roblox=>"www.roblox.com" } }
}

#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize)]
#[serde(rename_all="snake_case")]
pub enum Outcome {
    /// The verified TLS connection was made with the bypass applied to it.
    Ok,
    Offline,
    /// Online, but the DoH servers cannot be used, so nothing can be concluded.
    NoResolver,
    /// The connection works, but Windows does not get a usable address for the host.
    Dns,
    Tcp,
    /// The server accepted the connection but TLS got no answer, although the bypass was applied. Usually the SNI block,
    /// but an outage of the service looks the same.
    Tls,
    Certificate,
    /// The engine did not change the test connection, so its result says nothing about the bypass.
    NotApplied,
}

/// How far one connection got.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Handshake { Unreachable, Cut, Untrusted, Done }

fn classify(handshake: Handshake, applied: bool) -> Outcome {
    match (handshake,applied) {
        (Handshake::Unreachable,_) => Outcome::Tcp,
        (Handshake::Untrusted,_) => Outcome::Certificate,
        (Handshake::Cut|Handshake::Done,false) => Outcome::NotApplied,
        (Handshake::Cut,true) => Outcome::Tls,
        (Handshake::Done,true) => Outcome::Ok,
    }
}

/// An address that a public host cannot have.
pub fn bogus(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => ip == BLOCK_V4 || ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_broadcast()
            || ip.is_multicast() || ip.octets()[0] == 0,
        IpAddr::V6(ip) => ip == BLOCK_V6 || ip.is_loopback() || ip.is_unspecified() || ip.is_multicast()
            || ip.to_ipv4_mapped().is_some_and(|ip| bogus(ip.into())),
    }
}

#[derive(Debug,PartialEq,Eq)]
enum Dns {
    Good,
    Bad,
    /// A different public address, which is normal for large hosts: only connecting to it can tell.
    Unclear(Ipv4Addr),
}

fn judge_dns(system: &[IpAddr], trusted: &[Ipv4Addr]) -> Dns {
    if system.is_empty() || system.iter().copied().any(bogus) { return Dns::Bad; }
    let mut other = None;
    for address in system {
        if let IpAddr::V4(ip) = address {
            if trusted.contains(ip) { return Dns::Good; }
            other.get_or_insert(*ip);
        }
    }
    other.map_or(Dns::Good,Dns::Unclear)
}

/// The usable A records of a DoH reply in JSON form.
fn doh_addresses(reply: &Value) -> Vec<Ipv4Addr> {
    if reply["Status"] != 0 { return Vec::new(); }
    reply["Answer"].as_array().into_iter().flatten().filter(|record| record["type"] == 1)
        .filter_map(|record| record["data"].as_str()?.parse().ok())
        .filter(|ip: &Ipv4Addr| !bogus((*ip).into())).collect()
}

/// Tells when the test must end. Polled, so that it can combine any number of reasons.
#[derive(Clone,Copy)]
pub struct Stop<'a> {
    /// Any reason, including `quitting`.
    pub wanted: &'a (dyn Fn() -> bool + Sync),
    /// The app is closing: nothing is cleaned up in the engine, which is about to stop as well.
    pub quitting: &'a AtomicBool,
}

impl Stop<'_> {
    pub fn now(self) -> bool { (self.wanted)() }
    fn quitting(self) -> bool { self.quitting.load(Ordering::Acquire) }
}

/// `None` when `stop` was true before `work` completed. `work` is dropped then.
async fn unless<T>(stop: impl Fn() -> bool, work: impl Future<Output=T>) -> Option<T> {
    let stopped = async { while !stop() { sleep(Duration::from_millis(50)).await; } };
    tokio::select! { biased; () = stopped => None, value = work => Some(value) }
}

/// Aborts the task when it is no longer awaited.
struct Task<T>(JoinHandle<T>);
impl<T> Drop for Task<T> { fn drop(&mut self) { self.0.abort(); } }

/// The certificate check of Windows, with its state visible from outside.
#[derive(Debug)]
struct Verify {
    windows: Arc<Verifier>,
    /// True from the arrival of a certificate until it is accepted.
    unverified: Arc<AtomicBool>,
}

impl ServerCertVerifier for Verify {
    fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>], server_name: &ServerName<'_>,
        ocsp_response: &[u8], now: UnixTime) -> Result<ServerCertVerified,rustls::Error> {
        self.unverified.store(true,Ordering::Release);
        // Windows can spend seconds on revocation data. Other tasks of this worker thread must not wait for it.
        let verified = tokio::task::block_in_place(||
            self.windows.verify_server_cert(end_entity,intermediates,server_name,ocsp_response,now))?;
        self.unverified.store(false,Ordering::Release);
        Ok(verified)
    }
    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct)
        -> Result<HandshakeSignatureValid,rustls::Error> { self.windows.verify_tls12_signature(message,cert,dss) }
    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct)
        -> Result<HandshakeSignatureValid,rustls::Error> { self.windows.verify_tls13_signature(message,cert,dss) }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> { self.windows.supported_verify_schemes() }
}

pub struct Prober {
    pipe: Arc<Pipe>,
    provider: Arc<CryptoProvider>,
    windows: Arc<Verifier>,
    http: Client,
    notes: Mutex<Vec<String>>,
}

impl Prober {
    pub fn new(pipe: Arc<Pipe>) -> Result<Self,String> {
        // One small classic key share, no post-quantum: the host name must stay in the first TCP segment.
        #[expect(deprecated, reason = "deprecated only for lacking post-quantum key exchange, which is unwanted here")]
        let provider = Arc::new(CryptoProvider { kx_groups: vec![ring::kx_group::X25519,ring::kx_group::SECP256R1], ..ring::default_provider() });
        let windows = Arc::new(Verifier::new(provider.clone()).map_err(|e| e.to_string())?);
        let config = client_config(&provider,&windows,Arc::default()).map_err(|e| e.to_string())?;
        // No proxy and no idle connections: every query checks the direct connection again.
        let http = Client::builder().tls_backend_preconfigured(config).https_only(true).http1_only().no_proxy()
            .redirect(Policy::none()).pool_max_idle_per_host(0).timeout(DNS_LIMIT).build().map_err(|e| e.to_string())?;
        Ok(Self { pipe, provider, windows, http, notes: Mutex::default() })
    }

    /// Unexpected problems since the last call, for the log.
    pub fn notes(&self) -> Vec<String> { std::mem::take(&mut self.notes.lock().unwrap_or_else(PoisonError::into_inner)) }

    fn note(&self, message: String) { self.notes.lock().unwrap_or_else(PoisonError::into_inner).push(message); }

    /// Addresses of the target from DoH. The error is `Offline` or `NoResolver`.
    async fn resolve(&self, target: Target) -> Result<Vec<Ipv4Addr>,Outcome> {
        for resolver in RESOLVERS {
            let request = self.http.get(format!("{resolver}?name={}&type=A",target.host())).header("accept","application/dns-json");
            let mut task = Task(tokio::spawn(async move {
                let mut response = request.send().await.ok()?.error_for_status().ok()?;
                let mut body = Vec::new();
                while let Some(chunk) = response.chunk().await.ok()? {
                    if body.len() + chunk.len() > MAX_DOH_REPLY { return None; }
                    body.extend_from_slice(&chunk);
                }
                serde_json::from_slice::<Value>(&body).ok()
            }));
            if let Ok(Ok(Some(reply))) = timeout(DNS_LIMIT,&mut task.0).await {
                let addresses = doh_addresses(&reply);
                if !addresses.is_empty() { return Ok(addresses); }
            }
        }
        for landmark in LANDMARKS {
            if matches!(timeout(LANDMARK_LIMIT,TcpStream::connect((landmark,443))).await,Ok(Ok(_))) { return Err(Outcome::NoResolver); }
        }
        Err(Outcome::Offline)
    }

    async fn handshake(&self, socket: TcpSocket, address: Ipv4Addr, target: Target) -> Handshake {
        let Ok(Ok(stream)) = timeout(CONNECT_LIMIT,socket.connect(SocketAddr::from((address,443)))).await else { return Handshake::Unreachable; };
        let unverified = Arc::new(AtomicBool::new(false));
        let (config, name) = match (client_config(&self.provider,&self.windows,unverified.clone()),ServerName::try_from(target.host())) {
            (Ok(config),Ok(name)) => (config,name),
            _ => { self.note("TLS istemcisi hazırlanamadı.".into()); return Handshake::Cut; }
        };
        // On its own task: a slow certificate check cannot delay the caller or outlive its limits here.
        let mut task = Task(tokio::spawn(async move { TlsConnector::from(Arc::new(config)).connect(name,stream).await.is_ok() }));
        let mut done = timeout(TLS_LIMIT,&mut task.0).await;
        if done.is_err() && unverified.load(Ordering::Acquire) { done = timeout(VERIFY_LIMIT,&mut task.0).await; }
        match done {
            Ok(Ok(true)) => Handshake::Done,
            // The server answered, so this was not the SNI block.
            _ if unverified.load(Ordering::Acquire) => Handshake::Untrusted,
            // A block or a server that is out of service: nothing here can tell them apart.
            _ => Handshake::Cut,
        }
    }

    /// One registered connection to `address`, split with `strategy`. `None` when stopped. The registration is cancelled
    /// unless the app is closing or the engine does not answer; it then expires by itself.
    async fn attempt(&self, target: Target, address: Ipv4Addr, strategy: Strategy, stop: Stop<'_>) -> Option<Outcome> {
        let bound = TcpSocket::new_v4().and_then(|socket| {
            socket.bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED,0)))?;
            let port = socket.local_addr()?.port();
            Ok((socket,port))
        });
        let (socket, port) = match bound {
            Ok(bound) => bound,
            Err(e) => { self.note(format!("Test soketi açılamadı: {e}")); return Some(Outcome::NotApplied); }
        };
        // Only quitting interrupts it: dropping this request could lose the id that is needed for the cancellation.
        let registered = unless(|| stop.quitting(),self.pipe.request_once(json!({"cmd":"register_probe","profile":target.profile(),
            "local_port":port,"remote_addr":address.to_string(),"split_mode":strategy.0,"reverse_order":strategy.1}))).await?;
        let id = match registered.map(|reply| reply["probe_id"].as_u64()) {
            Ok(Some(id)) => id,
            Ok(None) => { self.note("Motor test kimliği vermedi.".into()); return Some(Outcome::NotApplied); }
            Err(e) => { self.note(format!("Test bağlantısı motora kaydedilemedi: {e}")); return Some(Outcome::NotApplied); }
        };
        let handshake = unless(|| stop.now(),self.handshake(socket,address,target)).await;
        let cancelled = unless(|| stop.quitting(),self.pipe.request_once(json!({"cmd":"cancel_probe","probe_id":id}))).await?;
        let handshake = handshake?;
        let applied = match cancelled {
            Ok(reply) => reply["result"] == "modified",
            Err(e) => { self.note(format!("Test sonucu motordan alınamadı: {e}")); false }
        };
        Some(classify(handshake,applied))
    }

    /// TCP and TLS with the real host name. Never `Dns`. `None` when stopped.
    async fn reach(&self, target: Target, addresses: &[Ipv4Addr], strategy: Strategy, stop: Stop<'_>) -> Option<Outcome> {
        let mut outcome = Outcome::Tcp;
        for address in addresses.iter().take(2) {
            outcome = self.attempt(target,*address,strategy,stop).await?;
            if outcome != Outcome::Tcp { break; }
        }
        // A lost connection looks the same as a block. Only count the failure when other TLS traffic still works.
        if matches!(outcome,Outcome::Tcp|Outcome::Tls) && let Err(cause) = unless(|| stop.now(),self.resolve(target)).await? { return Some(cause); }
        Some(outcome)
    }

    /// Whether the bypass opens the target with `strategy`, regardless of the DNS of Windows. `None` when stopped.
    pub async fn check(&self, target: Target, strategy: Strategy, stop: Stop<'_>) -> Option<Outcome> {
        match unless(|| stop.now(),self.resolve(target)).await? {
            Ok(addresses) => self.reach(target,&addresses,strategy,stop).await,
            Err(cause) => Some(cause),
        }
    }

    /// Like `check`, and also tells whether Windows itself gets a usable address. `None` when stopped.
    pub async fn diagnose(&self, target: Target, strategy: Strategy, stop: Stop<'_>) -> Option<Outcome> {
        let system = async {
            match timeout(DNS_LIMIT,lookup_host((target.host(),443))).await {
                Ok(Ok(found)) => found.map(|address| address.ip()).collect(),
                _ => Vec::new(),
            }
        };
        let (system, trusted) = unless(|| stop.now(),async { tokio::join!(system,self.resolve(target)) }).await?;
        let trusted = match trusted { Ok(trusted) => trusted, Err(cause) => return Some(cause) };
        let outcome = self.reach(target,&trusted,strategy,stop).await?;
        if !matches!(outcome,Outcome::Ok|Outcome::NotApplied) { return Some(outcome); }
        let bad = match judge_dns(&system,&trusted) {
            Dns::Good => false,
            Dns::Bad => true,
            Dns::Unclear(address) =>
                matches!(self.attempt(target,address,strategy,stop).await?,Outcome::Tcp|Outcome::Tls|Outcome::Certificate),
        };
        Some(if bad { Outcome::Dns } else { outcome })
    }
}

fn client_config(provider: &Arc<CryptoProvider>, windows: &Arc<Verifier>, unverified: Arc<AtomicBool>) -> Result<ClientConfig,rustls::Error> {
    let verify = Verify { windows: windows.clone(), unverified };
    // `dangerous` only because of the wrapper; `Verify` accepts nothing that Windows does not.
    let mut config = ClientConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions()?
        .dangerous().with_custom_certificate_verifier(Arc::new(verify)).with_no_client_auth();
    config.resumption = Resumption::disabled();
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr { text.parse().unwrap() }

    #[test]
    fn only_a_modified_connection_says_something_about_the_bypass() {
        assert_eq!(classify(Handshake::Done,true),Outcome::Ok);
        assert_eq!(classify(Handshake::Cut,true),Outcome::Tls);
        assert_eq!(classify(Handshake::Done,false),Outcome::NotApplied);
        assert_eq!(classify(Handshake::Cut,false),Outcome::NotApplied);
    }

    #[test]
    fn tcp_and_certificate_problems_do_not_depend_on_the_bypass() {
        for applied in [true,false] {
            assert_eq!(classify(Handshake::Unreachable,applied),Outcome::Tcp);
            assert_eq!(classify(Handshake::Untrusted,applied),Outcome::Certificate);
        }
    }

    #[test]
    fn dns_answers_are_compared_with_doh() {
        let trusted = [Ipv4Addr::new(162,159,137,232),Ipv4Addr::new(162,159,138,232)];
        assert_eq!(judge_dns(&[ip("162.159.138.232"),ip("2606:4700::1")],&trusted),Dns::Good);
        assert_eq!(judge_dns(&[ip("2606:4700::1")],&trusted),Dns::Good);
        assert_eq!(judge_dns(&[ip("104.16.1.1"),ip("104.16.1.2")],&trusted),Dns::Unclear(Ipv4Addr::new(104,16,1,1)));
        // One poisoned record is enough, whichever comes first.
        for poisoned in ["195.175.254.2","2a01:358:4014:a00::3","127.0.0.1","0.0.0.0","192.168.1.1","::","::ffff:195.175.254.2"] {
            assert_eq!(judge_dns(&[ip("162.159.137.232"),ip(poisoned)],&trusted),Dns::Bad,"{poisoned}");
        }
        assert_eq!(judge_dns(&[],&trusted),Dns::Bad);
    }

    #[test]
    fn doh_replies_yield_only_public_a_records() {
        let reply = json!({"Status":0,"Answer":[{"type":5,"data":"edge.example."},{"type":1,"data":"128.116.1.3"},
            {"type":1,"data":"195.175.254.2"},{"type":1,"data":"x"},{"type":1},{"type":28,"data":"2606:4700::1"}]});
        assert_eq!(doh_addresses(&reply),[Ipv4Addr::new(128,116,1,3)]);
        for empty in [json!({"Status":3}),json!({"Status":2,"Answer":[{"type":1,"data":"128.116.1.3"}]}),json!({"Status":0}),json!([]),Value::Null] {
            assert!(doh_addresses(&empty).is_empty());
        }
    }

    #[test]
    fn outcomes_keep_the_names_used_by_the_interface() {
        for (outcome, name) in [(Outcome::Ok,"ok"),(Outcome::Offline,"offline"),(Outcome::NoResolver,"no_resolver"),(Outcome::Dns,"dns"),
            (Outcome::Tcp,"tcp"),(Outcome::Tls,"tls"),(Outcome::Certificate,"certificate"),(Outcome::NotApplied,"not_applied")] {
            assert_eq!(json!(outcome),name);
        }
    }
}
