use super::{enterprise, hw_obs, model::*, service::Tokens};
use anyhow::{Result, ensure};
use std::{
    io::{ErrorKind, Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    process::{Child, Command},
    time::{Duration, Instant},
};

const LIMIT: Duration = Duration::from_millis(750);
fn listener() -> Result<TcpListener> {
    let l = TcpListener::bind(("127.0.0.1", 0))?;
    l.set_nonblocking(true)?;
    Ok(l)
}
fn accept(l: &TcpListener) -> Result<Option<TcpStream>> {
    match l.accept() {
        Ok((s, _)) => {
            s.set_nonblocking(false)?;
            s.set_read_timeout(Some(LIMIT))?;
            s.set_write_timeout(Some(LIMIT))?;
            Ok(Some(s))
        }
        Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(None),
        Err(e) => Err(e.into()),
    }
}
fn request(s: &mut TcpStream) -> Result<(String, String)> {
    let mut raw = vec![];
    loop {
        let mut byte = [0];
        s.read_exact(&mut byte)?;
        raw.push(byte[0]);
        ensure!(raw.len() < 8192, "oversized enterprise request");
        if raw.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers);
    ensure!(
        req.parse(&raw)?.is_complete() && req.method == Some("GET"),
        "expected GET"
    );
    let bearer = req
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("authorization"))
        .map(|h| std::str::from_utf8(h.value))
        .transpose()?
        .unwrap_or_default();
    Ok((req.path.unwrap_or_default().to_owned(), bearer.into()))
}

fn pause(child: &Child) -> Result<u64> {
    let start = Instant::now();
    #[cfg(unix)]
    unsafe {
        let pid = child.id() as i32;
        ensure!(libc::kill(pid, libc::SIGSTOP) == 0, "stop child");
        let mut state = 0;
        let stopped =
            libc::waitpid(pid, &mut state, libc::WUNTRACED) == pid && libc::WIFSTOPPED(state);
        std::thread::sleep(Duration::from_millis(35));
        ensure!(
            libc::kill(pid, libc::SIGCONT) == 0 && stopped,
            "resume child"
        );
    }
    #[cfg(windows)]
    unsafe {
        use std::os::windows::io::AsRawHandle;
        #[link(name = "ntdll")]
        unsafe extern "system" {
            fn NtSuspendProcess(process: std::os::windows::io::RawHandle) -> i32;
            fn NtResumeProcess(process: std::os::windows::io::RawHandle) -> i32;
        }
        ensure!(
            NtSuspendProcess(child.as_raw_handle()) >= 0,
            "suspend child"
        );
        std::thread::sleep(Duration::from_millis(35));
        ensure!(NtResumeProcess(child.as_raw_handle()) >= 0, "resume child");
    }
    Ok(start.elapsed().as_millis() as u64)
}

struct Enterprise {
    auth: TcpListener,
    proxy: TcpListener,
    #[cfg(unix)]
    ipc: std::os::unix::net::UnixListener,
    #[cfg(windows)]
    ipc: TcpListener,
    token: String,
    pending: Option<TcpStream>,
    cap: enterprise::Capture,
    suspend: bool,
}
impl Enterprise {
    fn start(
        c: &enterprise::Contract,
        cmd: &mut Command,
        tokens: &Tokens,
        work: &Path,
    ) -> Result<Self> {
        let auth = listener()?;
        let proxy = listener()?;
        let url = format!("http://{}", proxy.local_addr()?);
        let token = tokens.enterprise().to_owned();
        cmd.env(
            "LA_ENTERPRISE_AUTH_URL",
            format!("http://{}/auth", auth.local_addr()?),
        )
        .env("LA_ENTERPRISE_TOKEN", &token)
        .env("LA_ENTERPRISE_PROXY_URL", &url)
        .env("HTTP_PROXY", &url)
        .env("HTTPS_PROXY", &url)
        .env("LC_ALL", "C")
        .env("LA_ENTERPRISE_PHASE", "initial");
        #[cfg(unix)]
        let ipc = {
            let path = work.parent().unwrap().join("enterprise.sock");
            if path.exists() {
                std::fs::remove_file(&path)?;
            }
            cmd.env("LA_ENTERPRISE_IPC_ADDR", &path);
            std::os::unix::net::UnixListener::bind(path)?
        };
        #[cfg(windows)]
        let ipc = {
            let _ = work;
            let l = listener()?;
            cmd.env("LA_ENTERPRISE_IPC_ADDR", l.local_addr()?.to_string());
            l
        };
        ipc.set_nonblocking(true)?;
        let cap = enterprise::Capture {
            identity: c
                .expect_identity
                .clone()
                .unwrap_or_else(|| "local-user".into()),
            proxy_url: "loopback".into(),
            async_ops_expected: 2,
            boundary_protocol: if cfg!(windows) {
                "tcp-loopback"
            } else {
                "unix"
            }
            .into(),
            ..Default::default()
        };
        Ok(Self {
            auth,
            proxy,
            ipc,
            token,
            pending: None,
            cap,
            suspend: c.require_suspend_resumed,
        })
    }
    fn serve(&mut self, mut stream: TcpStream, proxied: bool) -> Result<()> {
        let (path, key) = request(&mut stream)?;
        ensure!(path == "/auth", "unknown authentication route");
        let (code, body) = if key == format!("Bearer {}", self.token) {
            self.cap.auth_ok = true;
            self.cap.proxy_used |= proxied;
            (200, self.cap.identity.as_str())
        } else {
            self.cap.denial_status = if key.is_empty() { 401 } else { 403 };
            (self.cap.denial_status, "denied")
        };
        self.cap.statuses.push(code);
        ensure!(
            self.cap.statuses.len() <= 32,
            "too many authentication requests"
        );
        write!(
            stream,
            "HTTP/1.1 {code} Response\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )?;
        Ok(())
    }
    fn poll(&mut self, child: &Child) -> Result<()> {
        if let Some(mut proxy) = accept(&self.proxy)? {
            let (target, key) = request(&mut proxy)?;
            ensure!(
                target == format!("http://{}/auth", self.auth.local_addr()?),
                "proxy only supports the harness endpoint"
            );
            self.cap.proxy_requests += 1;
            let mut client = TcpStream::connect_timeout(&self.auth.local_addr()?, LIMIT)?;
            client.set_read_timeout(Some(LIMIT))?;
            write!(
                client,
                "GET /auth HTTP/1.1\r\nHost: localhost\r\nAuthorization: {key}\r\n\r\n"
            )?;
            let server =
                accept(&self.auth)?.ok_or_else(|| anyhow::anyhow!("proxy forwarding failed"))?;
            ensure!(
                server.peer_addr()? == client.local_addr()?,
                "unexpected proxy peer"
            );
            self.serve(server, true)?;
            std::io::copy(&mut client, &mut proxy)?;
        }
        if let Some(mut stream) = accept(&self.auth)? {
            let mut byte = [0];
            if stream.peek(&mut byte)? == 1 && byte[0] == b'A' {
                let mut data = [0; 6];
                stream.read_exact(&mut data)?;
                if data == *b"ASYNC1" {
                    self.pending = Some(stream)
                } else if data == *b"ASYNC2"
                    && let Some(mut first) = self.pending.take()
                {
                    first.write_all(b"DONE1")?;
                    stream.write_all(b"DONE2")?;
                    self.cap.async_ops_completed = 2;
                }
            } else {
                self.serve(stream, false)?;
            }
        }
        match self.ipc.accept() {
            Ok((mut stream, _)) => {
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(LIMIT))?;
                stream.set_write_timeout(Some(LIMIT))?;
                if self.suspend {
                    self.cap.suspend_delta_ms = pause(child)?;
                }
                let mut challenge = [0; 32];
                getrandom::fill(&mut challenge)
                    .map_err(|_| anyhow::anyhow!("generate IPC challenge"))?;
                stream.write_all(&challenge)?;
                let mut reply = [0; 32];
                challenge.reverse();
                self.cap.boundary_ok = stream.read_exact(&mut reply).is_ok() && challenge == reply;
                self.cap.suspend_resumed = self.cap.boundary_ok && self.cap.suspend_delta_ms >= 30;
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }
}

struct Device {
    socket: TcpListener,
    lost: Option<Instant>,
    state: u8,
    cap: hw_obs::Capture,
}
impl Device {
    fn poll(&mut self) -> Result<()> {
        let Some(mut peer) = accept(&self.socket)? else {
            return Ok(());
        };
        let mut frame = [0; 8];
        if peer.read_exact(&mut frame).is_err() {
            return Ok(());
        }
        match (self.state, &frame) {
            (0, b"\x01\x06HID001") => {
                self.cap.hid_reports_ok = true;
                peer.write_all(b"OK")?;
            }
            (0, b"\x02\x06USB001") => {
                self.cap.usb_transfers_ok = true;
                self.lost = Some(Instant::now());
                self.state = 1;
                peer.shutdown(std::net::Shutdown::Both)?;
            }
            (1, b"\x02\x06RESUME") => {
                self.cap.disconnect_detected = true;
                self.cap.reconnected = true;
                self.cap.reconnect_ms = self.lost.unwrap().elapsed().as_millis() as u64;
                self.state = 2;
                peer.write_all(b"EACCES")?;
            }
            (2, b"\x02\x06DENIED") => {
                self.cap.denial_handled = true;
                self.state = 3;
                peer.write_all(b"RETRY")?;
            }
            (3, b"\x02\x06USB001") => {
                self.cap.denial_recovered = true;
                self.state = 4;
                peer.write_all(b"OK")?;
            }
            _ => peer.write_all(b"INVALID")?,
        }
        Ok(())
    }
}

pub(super) struct Peers {
    ent: Option<Enterprise>,
    hw: Option<Device>,
}
impl Peers {
    pub fn start(cmd: &mut Command, step: &Step, tokens: &Tokens, work: &Path) -> Result<Self> {
        let ent = step
            .enterprise
            .as_ref()
            .map(|s| Enterprise::start(s, cmd, tokens, work))
            .transpose()?;
        let hw = if step.hardware.is_some() {
            let socket = listener()?;
            cmd.env("LA_HW_ENDPOINT", socket.local_addr()?.to_string());
            Some(Device {
                socket,
                lost: None,
                state: 0,
                cap: hw_obs::Capture {
                    device_model: "virtual-hid-usb".into(),
                    driver_kind: "loopback".into(),
                    ..Default::default()
                },
            })
        } else {
            None
        };
        Ok(Self { ent, hw })
    }
    pub fn poll(&mut self, child: &Child) -> Result<()> {
        if let Some(e) = &mut self.ent {
            e.poll(child)?;
        }
        if let Some(h) = &mut self.hw {
            h.poll()?;
        }
        Ok(())
    }
    pub fn enterprise(&mut self) -> Option<enterprise::Capture> {
        self.ent.take().map(|e| e.cap)
    }
    pub fn hardware(&mut self) -> Option<hw_obs::Capture> {
        self.hw.take().map(|h| h.cap)
    }
}
