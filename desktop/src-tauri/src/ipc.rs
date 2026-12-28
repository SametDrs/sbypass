use serde_json::Value;
use std::{io, os::windows::io::AsRawHandle, time::{Duration, Instant}};
use tokio::{net::windows::named_pipe::{ClientOptions, NamedPipeClient}, sync::Mutex, time::timeout};
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;

const TIMED_OUT: &str = "Motor yanıtı zaman aşımına uğradı.";

pub struct Pipe {
    path: String,
    pid: u32,
    connection: Mutex<Option<NamedPipeClient>>,
}

impl Pipe {
    pub fn new(pid: u32) -> Self {
        Self { path: format!(r"\\.\pipe\sbypass.Engine.{}", std::process::id()), pid, connection: Mutex::new(None) }
    }

    fn open(&self) -> io::Result<NamedPipeClient> {
        // SECURITY_IDENTIFICATION prevents a local pipe imposter impersonating the elevated client.
        const IDENTIFICATION_ONLY: u32 = 0x0010_0000 | 0x0001_0000;
        let client = ClientOptions::new().security_qos_flags(IDENTIFICATION_ONLY).open(&self.path)?;
        let mut pid = 0;
        if unsafe { GetNamedPipeServerProcessId(client.as_raw_handle(), &mut pid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if pid != self.pid { return Err(io::Error::other("Motor kanalının sahibi doğrulanamadı.")); }
        Ok(client)
    }

    /// Tries to open the pipe until `deadline`, at least once. The engine serves one connection at a time and needs a
    /// moment after a dropped one.
    async fn open_until(&self, deadline: Instant) -> io::Result<NamedPipeClient> {
        loop {
            match self.open() {
                Err(_) if Instant::now() < deadline => tokio::time::sleep(Duration::from_millis(20)).await,
                result => return result,
            }
        }
    }

    pub async fn request(&self, payload: Value) -> Result<Value,String> { self.send(&payload,2,Instant::now()).await }

    /// Sends the request at most once and takes at most a second, including the wait for another request and for a
    /// connection. After a timeout it is unknown whether the engine acted on the request.
    pub async fn request_once(&self, payload: Value) -> Result<Value,String> {
        let open_until = Instant::now() + Duration::from_millis(900);
        timeout(Duration::from_secs(1),self.send(&payload,1,open_until)).await.unwrap_or_else(|_| Err(TIMED_OUT.into()))
    }

    async fn send(&self, payload: &Value, attempts: u32, open_until: Instant) -> Result<Value,String> {
        let mut bytes = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
        bytes.push(b'\n');
        if bytes.len() > 8192 { return Err("Motor isteği çok büyük.".into()); }
        let mut slot = self.connection.lock().await;
        let mut error = String::new();
        for attempt in 0..attempts {
            if attempt != 0 { tokio::time::sleep(Duration::from_millis(60)).await; }
            // Taking ownership ensures cancellation cannot leave a partial reply in the cache.
            let client = match slot.take() {
                Some(client) => client,
                None => match self.open_until(open_until).await {
                    Ok(client) => client,
                    Err(e) => { error = e.to_string(); continue; }
                },
            };
            match timeout(Duration::from_secs(2), exchange(&client,&bytes)).await {
                Ok(Ok(reply)) => {
                    if reply["ok"] != true { return Err(reply["error"].as_str().unwrap_or("Motor isteği reddedildi.").to_owned()); }
                    if reply["cmd"] != payload["cmd"] { return Err("Beklenmeyen motor yanıtı.".into()); }
                    if reply["cmd"] == "get_status" && !reply["stats"].is_object() {
                        return Err("Motor istatistikleri okunamadı.".into());
                    }
                    *slot = Some(client);
                    return Ok(reply);
                }
                Ok(Err(e)) => error = e.to_string(),
                Err(_) => error = TIMED_OUT.into(),
            }
        }
        Err(error)
    }
}

async fn exchange(pipe: &NamedPipeClient, mut request: &[u8]) -> io::Result<Value> {
    while !request.is_empty() {
        pipe.writable().await?;
        match pipe.try_write(request) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => request = &request[n..],
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        }
    }
    let mut line = Vec::new();
    let mut chunk = [0;4096];
    loop {
        pipe.readable().await?;
        let n = match pipe.try_read(&mut chunk) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        };
        if line.len() + n > 131072 { return Err(io::Error::other("Motor yanıtı çok büyük.")); }
        line.extend_from_slice(&chunk[..n]);
        if chunk[..n].contains(&b'\n') {
            return serde_json::from_slice(&line).map_err(io::Error::other);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};

    /// A client and its server, which has a single instance like the engine.
    fn pair(name: &str) -> (Pipe,NamedPipeServer) {
        let pid = std::process::id();
        let pipe = Pipe { path: format!(r"\\.\pipe\sbypass.Test.{name}.{pid}"), pid, connection: Mutex::new(None) };
        let server = ServerOptions::new().first_pipe_instance(true).max_instances(1).create(&pipe.path).unwrap();
        (pipe,server)
    }

    /// Waits for a request and leaves the connection open.
    async fn receive(server: &NamedPipeServer) {
        server.connect().await.unwrap();
        loop {
            server.readable().await.unwrap();
            match server.try_read(&mut [0;4096]) {
                Ok(n) => { assert!(n > 0); return; }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => panic!("{e}"),
            }
        }
    }

    #[tokio::test]
    async fn a_single_request_waits_until_the_engine_dropped_the_last_connection() {
        let (pipe, server) = pair("busy");
        let last = pipe.open().unwrap();
        assert!(pipe.open().is_err(),"busy");
        let (reply, ()) = tokio::join!(pipe.request_once(json!({"cmd":"cancel_probe","probe_id":1})),async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            drop(last);
            server.disconnect().unwrap();
            receive(&server).await;
            let reply = b"{\"ok\":true,\"cmd\":\"cancel_probe\"}\n";
            assert_eq!(server.try_write(reply).unwrap(),reply.len());
        });
        assert_eq!(reply.unwrap()["ok"],true);
    }

    #[tokio::test]
    async fn a_single_request_is_never_sent_again() {
        let (pipe, server) = pair("once");
        let (reply, ()) = tokio::join!(pipe.request_once(json!({"cmd":"cancel_probe","probe_id":1})),async {
            receive(&server).await;
            server.disconnect().unwrap();
            assert!(timeout(Duration::from_millis(300),receive(&server)).await.is_err());
        });
        assert!(reply.is_err());
    }

    #[tokio::test]
    async fn a_single_request_never_waits_long_for_a_silent_engine() {
        let (pipe, _silent) = pair("silent");
        let started = Instant::now();
        // The second request also has to wait for the first one.
        let (status, probe) = tokio::join!(pipe.request(json!({"cmd":"get_status"})),async {
            let reply = pipe.request_once(json!({"cmd":"cancel_probe","probe_id":1})).await;
            (reply,started.elapsed())
        });
        assert!(status.is_err());
        assert_eq!(probe.0,Err(TIMED_OUT.to_owned()));
        assert!(probe.1 < Duration::from_millis(1500),"{:?}",probe.1);
    }
}
