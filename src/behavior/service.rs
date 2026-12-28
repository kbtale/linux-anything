use super::model::*;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    path::Path,
    process::Child,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Http,
    Ipc,
}
#[derive(Default, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    #[default]
    Ok,
    Timeout,
    Disconnect,
}
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Credential {
    Valid,
    Denied,
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub protocol: Protocol,
    method: Option<String>,
    path: Option<String>,
    #[serde(default)]
    pub(super) body: String,
    credential: Option<Credential>,
    timeout_ms: Option<u64>,
    pub expect_status: Option<u16>,
    pub expect_body: Option<String>,
    #[serde(default)]
    pub expect_outcome: Outcome,
}
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub protocol: Protocol,
    pub outcome: Outcome,
    pub status: Option<u16>,
    pub body: String,
}
impl Response {
    pub fn validate(&self, req: &Request) -> Result<()> {
        ensure!(self.protocol == req.protocol, "response protocol mismatch");
        ensure!(
            self.protocol != Protocol::Ipc || self.outcome == Outcome::Ok,
            "missing IPC reply"
        );
        ensure!(
            self.status.is_some()
                == (req.protocol == Protocol::Http && self.outcome == Outcome::Ok),
            "missing or unexpected HTTP status"
        );
        if let Some(status) = self.status {
            ensure!((100..600).contains(&status), "invalid HTTP status")
        }
        ensure!(
            self.outcome == Outcome::Ok || self.body.is_empty(),
            "invalid failed exchange"
        );
        decode(&self.body)?;
        Ok(())
    }
}
pub fn check(c: &Case) -> Result<()> {
    let mut http = false;
    let mut ipc = false;
    let mut credentials = false;
    for step in &c.steps {
        ensure!(step.requests.len() <= 128, "too many exchanges");
        if c.observes("service") {
            ensure!(
                !step.requests.is_empty() && step.stdin.is_empty(),
                "service steps require requests and no static stdin"
            );
        }
        for req in &step.requests {
            ensure!(
                req.timeout_ms.is_none_or(|n| (1..=300000).contains(&n)),
                "invalid exchange timeout"
            );
            match req.protocol {
                Protocol::Ipc => {
                    ipc = true;
                    ensure!(
                        req.method.is_none()
                            && req.path.is_none()
                            && req.credential.is_none()
                            && req.expect_status.is_none()
                            && !req.body.contains(['\r', '\n'])
                            && req.expect_outcome == Outcome::Ok,
                        "IPC requires a single line and a reply"
                    );
                }
                Protocol::Http => {
                    http = true;
                    credentials |= req.credential.is_some();
                    let path = req.path.as_deref().context("HTTP path required")?;
                    ensure!(
                        path.starts_with('/')
                            && !path.starts_with("//")
                            && path.bytes().all(|b| b.is_ascii_graphic() && b != b'\\'),
                        "expected a local HTTP path"
                    );
                    ensure!(
                        matches!(
                            req.method.as_deref().unwrap_or("GET"),
                            "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
                        ),
                        "unsupported method"
                    );
                    ensure!(
                        req.expect_status.is_none_or(|n| (100..600).contains(&n)),
                        "invalid HTTP status"
                    );
                    ensure!(
                        req.expect_outcome == Outcome::Ok
                            || (req.expect_status.is_none() && req.expect_body.is_none()),
                        "failed exchanges cannot assert a response"
                    );
                }
            }
        }
    }
    ensure!(
        c.observes("service") == (ipc || http)
            && c.observes("http") == http
            && c.observes("ipc") == ipc
            && c.observes("credentials") == credentials,
        "observer list must match service requests"
    );
    ensure!(
        !(c.observes("library") && c.observes("service")),
        "use separate library and service cases"
    );
    Ok(())
}

pub struct Tokens([String; 2]);
impl Tokens {
    pub(super) fn enterprise(&self) -> &str {
        &self.0[0]
    }
    pub fn new() -> Result<Self> {
        let mut bytes = [0; 64];
        getrandom::fill(&mut bytes)
            .map_err(|_| anyhow::anyhow!("cannot initialize disposable credentials"))?;
        Ok(Self([digest(&bytes[..32]), digest(&bytes[32..])]))
    }
    pub fn check(&self, data: &[u8]) -> Result<()> {
        for secret in &self.0 {
            ensure!(
                !data.windows(secret.len()).any(|s| s == secret.as_bytes()),
                "service exposed a disposable credential; recording refused"
            );
        }
        Ok(())
    }
}
fn left(end: Instant) -> io::Result<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|n| !n.is_zero())
        .ok_or(io::ErrorKind::TimedOut.into())
}
fn http(req: &Request, port: u16, deadline: Instant, tokens: &Tokens) -> Result<Response> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, left(deadline)?)?;
    let mut headers = format!(
        "{} {} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        req.method.as_deref().unwrap_or("GET"),
        req.path.as_deref().context("missing path")?,
        req.body.len()
    );
    if let Some(kind) = req.credential {
        let token = &tokens.0[usize::from(kind == Credential::Denied)];
        headers.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    stream.set_write_timeout(Some(left(deadline)?))?;
    stream.write_all(format!("{headers}\r\n{}", req.body).as_bytes())?;
    let mut buf = Vec::new();
    let fault = |outcome, received: usize| -> Result<Response> {
        ensure!(received == 0, "incomplete HTTP response before {outcome:?}");
        Ok(Response {
            protocol: Protocol::Http,
            outcome,
            status: None,
            body: String::new(),
        })
    };
    loop {
        let Ok(wait) = left(deadline) else {
            return fault(Outcome::Timeout, buf.len());
        };
        stream.set_read_timeout(Some(wait))?;
        let mut chunk = [0; 8192];
        let n = match stream.read(&mut chunk) {
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return fault(Outcome::Timeout, buf.len());
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                ) =>
            {
                return fault(Outcome::Disconnect, buf.len());
            }
            Err(e) => return Err(e.into()),
        };
        buf.extend_from_slice(&chunk[..n]);
        ensure!(
            buf.len() <= STREAM as usize + 16384,
            "HTTP response exceeds limit"
        );
        if n == 0 && buf.is_empty() {
            return fault(Outcome::Disconnect, buf.len());
        }
        let mut fields = [httparse::EMPTY_HEADER; 64];
        let mut parsed = httparse::Response::new(&mut fields);
        let httparse::Status::Complete(start) = parsed.parse(&buf)? else {
            ensure!(
                n > 0 && buf.len() <= 16384,
                "incomplete or oversized HTTP headers"
            );
            continue;
        };
        ensure!(start <= 16384, "oversized HTTP headers");
        let mut size = None;
        for h in parsed.headers.iter() {
            ensure!(
                !h.name.eq_ignore_ascii_case("transfer-encoding"),
                "transfer-encoded responses unsupported"
            );
            if h.name.eq_ignore_ascii_case("content-length") {
                ensure!(size.is_none(), "duplicate content length");
                size = Some(std::str::from_utf8(h.value)?.trim().parse::<usize>()?);
            }
        }
        let body = &buf[start..];
        ensure!(
            body.len() <= STREAM as usize && size.is_none_or(|v| v <= STREAM as usize),
            "HTTP body exceeds limit"
        );
        ensure!(size.is_none_or(|len| body.len() <= len), "excess HTTP body");
        if size.is_some_and(|len| len == body.len()) || n == 0 {
            ensure!(
                size.is_none_or(|len| len == body.len()),
                "truncated HTTP body"
            );
            tokens.check(body)?;
            return Ok(Response {
                protocol: Protocol::Http,
                outcome: Outcome::Ok,
                status: parsed.code,
                body: encode(body),
            });
        }
    }
}

struct Pipe {
    send: mpsc::SyncSender<String>,
    receive: mpsc::Receiver<Result<Vec<u8>>>,
}
impl Pipe {
    fn open(child: &mut Child) -> Result<Self> {
        let mut input = child.stdin.take().context("IPC stdin unavailable")?;
        let mut output = BufReader::new(child.stdout.take().context("IPC stdout unavailable")?);
        let (send, rx) = mpsc::sync_channel::<String>(1);
        let (tx, receive) = mpsc::sync_channel(1);
        thread::spawn(move || {
            while let Ok(body) = rx.recv() {
                let result = (|| -> Result<Vec<u8>> {
                    writeln!(input, "{body}")?;
                    input.flush()?;
                    let mut line = Vec::new();
                    output
                        .by_ref()
                        .take(STREAM + 2)
                        .read_until(b'\n', &mut line)?;
                    ensure!(line.pop() == Some(b'\n'), "IPC reply missing or oversized");
                    if line.last() == Some(&b'\r') {
                        line.pop();
                    }
                    ensure!(line.len() as u64 <= STREAM, "IPC reply exceeds limit");
                    Ok(line)
                })();
                if tx.send(result).is_err() {
                    return;
                }
            }
            drop(input);
            let eof = output.fill_buf().map(|bytes| bytes.is_empty());
            let _ = tx.send(eof.map_err(Into::into).and_then(|empty| {
                ensure!(empty, "unexpected output after final IPC reply");
                Ok(Vec::new())
            }));
        });
        Ok(Self { send, receive })
    }
    fn finish(self, deadline: Instant) -> Result<()> {
        drop(self.send);
        self.receive
            .recv_timeout(left(deadline)?)
            .context("IPC shutdown timed out or pipe closed")??;
        Ok(())
    }
    fn exchange(&self, req: &Request, deadline: Instant, tokens: &Tokens) -> Result<Response> {
        self.send
            .send(req.body.clone())
            .map_err(|_| anyhow::anyhow!("IPC worker stopped"))?;
        let data = self
            .receive
            .recv_timeout(left(deadline)?)
            .context("IPC reply timed out or pipe closed")??;
        tokens.check(&data)?;
        Ok(Response {
            protocol: Protocol::Ipc,
            status: None,
            body: encode(&data),
            outcome: Outcome::Ok,
        })
    }
}
pub fn uses_pipe(s: &Step) -> bool {
    s.requests.iter().any(|r| r.protocol == Protocol::Ipc)
}
pub fn drive(
    child: &mut Child,
    step: &Step,
    ready: &Path,
    end: Instant,
    tokens: &Tokens,
    sample: &mut impl FnMut(&Child),
) -> Result<Vec<Response>> {
    let pipe = uses_pipe(step).then(|| Pipe::open(child)).transpose()?;
    while !ready.try_exists()? {
        sample(child);
        ensure!(child.try_wait()?.is_none(), "service exited before ready");
        ensure!(Instant::now() < end, "service readiness timed out");
        thread::sleep(Duration::from_millis(5))
    }
    ensure!(ready.symlink_metadata()?.is_file(), "invalid ready marker");
    let port = String::from_utf8(read(ready, 32)?)?
        .trim()
        .parse::<u16>()
        .context("expected a decimal port or 0 for pipe-only")?;
    let mut responses = vec![];
    let mut budget = MAX;
    for (i, req) in step.requests.iter().enumerate() {
        sample(child);
        let deadline =
            end.min(Instant::now() + Duration::from_millis(req.timeout_ms.unwrap_or(2000)));
        let response = match req.protocol {
            Protocol::Ipc => pipe
                .as_ref()
                .context("missing pipe")?
                .exchange(req, deadline, tokens),
            Protocol::Http => {
                ensure!(
                    port >= 1024,
                    "service must publish a nonprivileged loopback port"
                );
                http(req, port, deadline, tokens)
            }
        }
        .with_context(|| format!("exchange {}", i + 1))?;
        budget = budget
            .checked_sub(response.body.len() as u64)
            .context("service evidence exceeds limit")?;
        responses.push(response)
    }
    if let Some(pipe) = pipe {
        pipe.finish(end)?;
    }
    Ok(responses)
}
