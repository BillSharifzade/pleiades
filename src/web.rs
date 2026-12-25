//! A read-only HTTP server for the status page and its JSON.
//!
//! It speaks just enough HTTP/1.1 to answer `GET`: one request per connection,
//! bounded request size, read and write timeouts, a cap on concurrent
//! connections. TCP listeners only accept requests whose `Host` header names the
//! address they are bound to, which defeats DNS rebinding from a browser. Nothing
//! it serves changes any state.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::error::Error;
use crate::keys::hex;
use crate::membership::MAX_LIST_BYTES;

const MAX_REQUEST: usize = 8 * 1024;
const MAX_CONNECTIONS: usize = 16;
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const PAGE: &str = include_str!("ui.html");

/// The latest state, serialised, shared between the event loop and the server threads.
pub type Shared = Arc<Mutex<Arc<String>>>;

/// A signed list received on the control socket, with a channel for the event loop's verdict.
pub type ListRequest = (Vec<u8>, Sender<String>);

/// A parsed request line and the headers the server cares about.
#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    /// `GET`, `HEAD` or `POST`.
    pub method: String,
    /// The request target, query string removed.
    pub path: String,
    /// The `Host` header, if present.
    pub host: Option<String>,
    /// The `Content-Length` header, if present and numeric.
    pub content_length: Option<usize>,
}

/// Why a request was refused, as an HTTP status.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// 400
    Malformed,
    /// 405
    Method,
    /// 431
    TooLarge,
}

/// Parses the head of a request. Takes the bytes up to and including the blank line.
pub fn parse_request(head: &[u8]) -> Result<Request, Refusal> {
    if head.len() > MAX_REQUEST {
        return Err(Refusal::TooLarge);
    }
    let text = std::str::from_utf8(head).map_err(|_| Refusal::Malformed)?;
    let mut lines = text.split("\r\n");
    let first = lines.next().ok_or(Refusal::Malformed)?;
    let mut parts = first.split(' ');
    let (Some(method), Some(target), Some(version), None) = (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Refusal::Malformed);
    };
    if !version.starts_with("HTTP/1.") || !target.starts_with('/') {
        return Err(Refusal::Malformed);
    }
    if method != "GET" && method != "HEAD" && method != "POST" {
        return Err(Refusal::Method);
    }
    let mut host = None;
    let mut content_length = None;
    for l in lines {
        if l.is_empty() {
            break;
        }
        let (name, value) = l.split_once(':').ok_or(Refusal::Malformed)?;
        if name.eq_ignore_ascii_case("host") {
            host = Some(value.trim().to_ascii_lowercase());
        } else if name.eq_ignore_ascii_case("content-length") {
            content_length = value.trim().parse().ok();
        }
    }
    let path = target.split(['?', '#']).next().unwrap_or("/").to_owned();
    Ok(Request { method: method.to_owned(), path, host, content_length })
}

/// The `Host` values a loopback listener on `addr` accepts.
pub fn allowed_hosts(addr: SocketAddr) -> Vec<String> {
    let port = addr.port();
    vec![format!("127.0.0.1:{port}"), format!("localhost:{port}"), format!("[::1]:{port}")]
}

fn response(status: &str, content_type: &str, extra: &str, body: &[u8], head_only: bool) -> Vec<u8> {
    let mut r = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n{extra}\r\n",
        body.len()
    )
    .into_bytes();
    if !head_only {
        r.extend_from_slice(body);
    }
    r
}

/// Builds the response for a parsed request.
pub fn respond(req: &Request, allowed: &[String], state: &Shared) -> Vec<u8> {
    let head_only = req.method == "HEAD";
    if req.method == "POST" {
        return response("405 Method Not Allowed", "text/plain", "", b"read-only\n", false);
    }
    if !allowed.is_empty() && !req.host.as_ref().is_some_and(|h| allowed.contains(h)) {
        return response("403 Forbidden", "text/plain", "", b"forbidden host\n", head_only);
    }
    match req.path.as_str() {
        "/" | "/index.html" => {
            let mut nonce = [0u8; 12];
            let _ = getrandom::fill(&mut nonce);
            let nonce = hex(&nonce);
            let csp = format!(
                "Content-Security-Policy: default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; \
                 connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n"
            );
            let page = PAGE.replace("{{NONCE}}", &nonce);
            response("200 OK", "text/html; charset=utf-8", &csp, page.as_bytes(), head_only)
        }
        "/api/state" => {
            let body = state.lock().map_or_else(|_| Arc::default(), |g| Arc::clone(&g));
            response("200 OK", "application/json", "", body.as_bytes(), head_only)
        }
        _ => response("404 Not Found", "text/plain", "", b"not found\n", head_only),
    }
}

fn status_line(r: &Refusal) -> (&'static str, &'static [u8]) {
    match r {
        Refusal::Malformed => ("400 Bad Request", b"bad request\n"),
        Refusal::Method => ("405 Method Not Allowed", b"read-only\n"),
        Refusal::TooLarge => ("431 Request Header Fields Too Large", b"too large\n"),
    }
}

fn handle<S: Read + Write>(mut stream: S, allowed: &[String], state: &Shared, lists: Option<&Sender<ListRequest>>) {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if buf.len() > MAX_REQUEST {
            let (s, b) = status_line(&Refusal::TooLarge);
            let _ = stream.write_all(&response(s, "text/plain", "", b, false));
            return;
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(chunk.get(..n).unwrap_or(&[])),
        }
    };
    let out = match parse_request(buf.get(..head_end).unwrap_or(&[])) {
        Ok(req) if req.method == "POST" && req.path == "/api/list" => match lists {
            Some(tx) => post_list(&mut stream, &req, buf.get(head_end..).unwrap_or(&[]), tx),
            None => response("405 Method Not Allowed", "text/plain", "", b"read-only\n", false),
        },
        Ok(req) => respond(&req, allowed, state),
        Err(r) => {
            let (s, b) = status_line(&r);
            response(s, "text/plain", "", b, false)
        }
    };
    let _ = stream.write_all(&out);
    let _ = stream.flush();
}

/// Reads the body of `POST /api/list`, hands it to the event loop and relays the verdict.
fn post_list<S: Read>(stream: &mut S, req: &Request, already: &[u8], tx: &Sender<ListRequest>) -> Vec<u8> {
    let plain = |status: &str, msg: &str| response(status, "text/plain", "", msg.as_bytes(), false);
    let Some(len) = req.content_length.filter(|l| (1..=MAX_LIST_BYTES).contains(l)) else {
        return plain("411 Length Required", "a body of 1 to 65536 bytes is required\n");
    };
    let mut body = already.get(..already.len().min(len)).unwrap_or(&[]).to_vec();
    let mut chunk = [0u8; 4096];
    while body.len() < len {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return plain("400 Bad Request", "body ended early\n"),
            Ok(n) => body.extend_from_slice(chunk.get(..n.min(len - body.len())).unwrap_or(&[])),
        }
    }
    let (reply_tx, reply_rx) = mpsc::channel();
    if tx.send((body, reply_tx)).is_err() {
        return plain("503 Service Unavailable", "the node is shutting down\n");
    }
    match reply_rx.recv_timeout(Duration::from_secs(3)) {
        Ok(msg) if msg.starts_with("ok") => plain("200 OK", &format!("{msg}\n")),
        Ok(msg) => plain("422 Unprocessable Content", &format!("{msg}\n")),
        Err(_) => plain("504 Gateway Timeout", "the node did not answer\n"),
    }
}

/// Guard counting open connections.
struct Slot(Arc<AtomicUsize>);
impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn take_slot(open: &Arc<AtomicUsize>) -> Option<Slot> {
    if open.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
        open.fetch_sub(1, Ordering::SeqCst);
        return None;
    }
    Some(Slot(Arc::clone(open)))
}

/// Serves on a loopback TCP address until `stop` is set.
pub fn serve_tcp(
    addr: SocketAddr,
    state: Shared,
    stop: Arc<AtomicBool>,
) -> Result<(SocketAddr, JoinHandle<()>), Error> {
    if !addr.ip().is_loopback() {
        return Err(Error::Config("the web view has no authentication and only binds to loopback addresses".into()));
    }
    let l = TcpListener::bind(addr).map_err(|e| Error::runtime("binding the web view", e))?;
    l.set_nonblocking(true).map_err(|e| Error::runtime("web view", e))?;
    let bound = l.local_addr().map_err(|e| Error::runtime("web view", e))?;
    let allowed = allowed_hosts(bound);
    let open = Arc::new(AtomicUsize::new(0));
    let h = thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match l.accept() {
                Ok((s, _)) => {
                    let Some(slot) = take_slot(&open) else { continue };
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(IO_TIMEOUT));
                    let _ = s.set_write_timeout(Some(IO_TIMEOUT));
                    let (allowed, state) = (allowed.clone(), Arc::clone(&state));
                    thread::spawn(move || {
                        let _slot = slot;
                        handle(s, &allowed, &state, None);
                    });
                }
                Err(_) => thread::sleep(Duration::from_millis(20)),
            }
        }
    });
    Ok((bound, h))
}

/// Binds a Unix socket that is never reachable by other users, not even briefly: it is created inside a
/// fresh directory only this user can enter, made mode 0600, and only then moved to `path`.
fn bind_private(path: &Path) -> Result<UnixListener, Error> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let staging = parent.join(format!(".pleiades-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&staging);
    std::fs::DirBuilder::new().mode(0o700).create(&staging).map_err(|e| Error::io(&staging, e))?;
    let temp = staging.join("s");
    let result = UnixListener::bind(&temp).map_err(|e| Error::io(&temp, e)).and_then(|l| {
        std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o600)).map_err(|e| Error::io(&temp, e))?;
        std::fs::rename(&temp, path).map_err(|e| Error::io(path, e))?;
        Ok(l)
    });
    let _ = std::fs::remove_dir_all(&staging);
    result
}

/// Serves on a Unix socket (mode 0600) until `stop` is set. The `Host` header is not checked there.
/// Only this listener accepts `POST /api/list`; a list is still verified against the network key before use.
pub fn serve_unix(
    path: &Path,
    state: Shared,
    stop: Arc<AtomicBool>,
    lists: Sender<ListRequest>,
) -> Result<JoinHandle<()>, Error> {
    use std::os::unix::fs::FileTypeExt;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_socket() {
            if std::os::unix::net::UnixStream::connect(path).is_ok() {
                return Err(Error::Config(format!("{} is in use by another pleiades", path.display())));
            }
            let _ = std::fs::remove_file(path);
        } else {
            return Err(Error::Config(format!("{} exists and is not a socket", path.display())));
        }
    }
    let l = bind_private(path)?;
    l.set_nonblocking(true).map_err(|e| Error::io(path, e))?;
    let open = Arc::new(AtomicUsize::new(0));
    Ok(thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match l.accept() {
                Ok((s, _)) => {
                    let Some(slot) = take_slot(&open) else { continue };
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(IO_TIMEOUT));
                    let _ = s.set_write_timeout(Some(IO_TIMEOUT));
                    let (state, lists) = (Arc::clone(&state), lists.clone());
                    thread::spawn(move || {
                        let _slot = slot;
                        handle(s, &[], &state, Some(&lists));
                    });
                }
                Err(_) => thread::sleep(Duration::from_millis(20)),
            }
        }
    }))
}

/// Opens the control socket, saying in plain words why it cannot be used.
fn connect(path: &Path) -> Result<std::os::unix::net::UnixStream, Error> {
    use std::io::ErrorKind::{ConnectionRefused, NotFound, PermissionDenied};
    std::os::unix::net::UnixStream::connect(path).map_err(|e| match e.kind() {
        PermissionDenied => Error::Config(format!(
            "cannot read the control socket {}: permission denied. Only the user that started the node can use it, \
             so a node started with sudo needs sudo here too",
            path.display()
        )),
        NotFound | ConnectionRefused => {
            Error::Config(format!("nothing is listening on {}: is the node running?", path.display()))
        }
        _ => Error::io(path, e),
    })
}

/// Sends a signed list to a daemon's control socket and returns its verdict.
pub fn push_list(path: &Path, list: &[u8]) -> Result<String, Error> {
    let mut s = connect(path)?;
    s.set_read_timeout(Some(Duration::from_secs(5))).map_err(|e| Error::io(path, e))?;
    let head = format!(
        "POST /api/list HTTP/1.1\r\nHost: pleiades\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        list.len()
    );
    s.write_all(head.as_bytes()).and_then(|()| s.write_all(list)).map_err(|e| Error::io(path, e))?;
    let mut raw = Vec::new();
    s.take(64 * 1024).read_to_end(&mut raw).map_err(|e| Error::io(path, e))?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    if head.starts_with("HTTP/1.1 200") {
        Ok(body.trim().to_owned())
    } else {
        Err(Error::Config(format!("the node refused the list: {}", body.trim())))
    }
}

/// Fetches `/api/state` from a daemon's control socket.
pub fn fetch_state(path: &Path) -> Result<String, Error> {
    let mut s = connect(path)?;
    s.set_read_timeout(Some(Duration::from_secs(3))).map_err(|e| Error::io(path, e))?;
    s.write_all(b"GET /api/state HTTP/1.1\r\nHost: pleiades\r\nConnection: close\r\n\r\n")
        .map_err(|e| Error::io(path, e))?;
    let mut raw = Vec::new();
    s.take(4 * 1024 * 1024).read_to_end(&mut raw).map_err(|e| Error::io(path, e))?;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| Error::Config("the control socket sent no HTTP response".into()))?;
    let (head, body) = raw.split_at(split + 4);
    if !head.starts_with(b"HTTP/1.1 200") {
        return Err(Error::Config("the control socket refused the request".into()));
    }
    String::from_utf8(body.to_vec()).map_err(|_| Error::Config("the control socket sent invalid text".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn state(s: &str) -> Shared {
        Arc::new(Mutex::new(Arc::new(s.to_owned())))
    }

    fn req(path: &str, host: Option<&str>) -> Request {
        Request { method: "GET".into(), path: path.into(), host: host.map(str::to_owned), content_length: None }
    }

    #[test]
    fn parses_a_normal_request() {
        let r = parse_request(b"GET /api/state?x=1 HTTP/1.1\r\nHost: 127.0.0.1:41600\r\nAccept: */*\r\n\r\n").unwrap();
        assert_eq!(r, req("/api/state", Some("127.0.0.1:41600")));
    }

    #[test]
    fn refuses_bad_methods_and_garbage() {
        assert_eq!(parse_request(b"DELETE / HTTP/1.1\r\n\r\n"), Err(Refusal::Method));
        assert_eq!(parse_request(b"PUT / HTTP/1.1\r\n\r\n"), Err(Refusal::Method));
        assert_eq!(parse_request(b"GET\r\n\r\n"), Err(Refusal::Malformed));
        assert_eq!(parse_request(b"GET / HTTP/2\r\n\r\n"), Err(Refusal::Malformed));
        assert_eq!(parse_request(b"GET relative HTTP/1.1\r\n\r\n"), Err(Refusal::Malformed));
        assert_eq!(parse_request(b"GET / HTTP/1.1\r\nno colon\r\n\r\n"), Err(Refusal::Malformed));
        assert_eq!(parse_request(&[0xff, 0xfe]), Err(Refusal::Malformed));
        assert_eq!(parse_request(&vec![b'a'; MAX_REQUEST + 1]), Err(Refusal::TooLarge));
    }

    #[test]
    fn host_header_must_match_the_bound_address() {
        let allowed = allowed_hosts("127.0.0.1:41600".parse().unwrap());
        let s = state("{}");
        let ok = respond(&req("/api/state", Some("127.0.0.1:41600")), &allowed, &s);
        assert!(ok.starts_with(b"HTTP/1.1 200"));
        let ok = respond(&req("/api/state", Some("localhost:41600")), &allowed, &s);
        assert!(ok.starts_with(b"HTTP/1.1 200"));
        for bad in [Some("evil.example:41600"), Some("127.0.0.1:1"), None] {
            let r = respond(&req("/api/state", bad), &allowed, &s);
            assert!(r.starts_with(b"HTTP/1.1 403"), "{bad:?}");
        }
    }

    #[test]
    fn page_carries_a_fresh_nonce_and_csp() {
        let s = state("{}");
        let a = String::from_utf8(respond(&req("/", None), &[], &s)).unwrap();
        let b = String::from_utf8(respond(&req("/", None), &[], &s)).unwrap();
        assert!(a.contains("Content-Security-Policy: default-src 'none'"));
        assert!(!a.contains("{{NONCE}}"));
        let nonce = |t: &str| t.split("nonce-").nth(1).unwrap()[..24].to_owned();
        assert_ne!(nonce(&a), nonce(&b));
        assert!(a.contains(&format!("nonce=\"{}\"", nonce(&a))));
    }

    #[test]
    fn head_has_no_body_and_unknown_paths_are_404() {
        let s = state("{\"a\":1}");
        let mut r = req("/api/state", None);
        r.method = "HEAD".into();
        let out = String::from_utf8(respond(&r, &[], &s)).unwrap();
        assert!(out.ends_with("\r\n\r\n") && out.contains("Content-Length: 7"));
        assert!(respond(&req("/nope", None), &[], &s).starts_with(b"HTTP/1.1 404"));
    }

    #[test]
    fn non_loopback_bind_is_refused() {
        let r = serve_tcp("0.0.0.0:0".parse().unwrap(), state("{}"), Arc::new(AtomicBool::new(true)));
        assert!(r.is_err());
    }

    #[test]
    fn serves_over_tcp_and_unix() {
        use std::io::Read as _;
        let stop = Arc::new(AtomicBool::new(false));
        let st = state("{\"ok\":true}");
        let (addr, h) = serve_tcp("127.0.0.1:0".parse().unwrap(), Arc::clone(&st), Arc::clone(&stop)).unwrap();
        let mut c = std::net::TcpStream::connect(addr).unwrap();
        write!(c, "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", addr.port()).unwrap();
        let mut got = String::new();
        c.read_to_string(&mut got).unwrap();
        assert!(got.starts_with("HTTP/1.1 200") && got.ends_with("{\"ok\":true}"), "{got}");
        let mut c = std::net::TcpStream::connect(addr).unwrap();
        c.write_all(b"GET /api/state HTTP/1.1\r\nHost: attacker.test\r\n\r\n").unwrap();
        let mut got = String::new();
        c.read_to_string(&mut got).unwrap();
        assert!(got.starts_with("HTTP/1.1 403"));

        let dir = std::env::temp_dir().join(format!("pleiades-web-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("c.sock");
        let (tx, rx) = mpsc::channel::<ListRequest>();
        let hu = serve_unix(&sock, Arc::clone(&st), Arc::clone(&stop), tx.clone()).unwrap();
        assert_eq!(fetch_state(&sock).unwrap(), "{\"ok\":true}");
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777, 0o600);
            let leftovers: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name()).collect();
            assert_eq!(leftovers, vec![std::ffi::OsString::from("c.sock")], "no staging directory is left behind");
        }
        assert!(serve_unix(&sock, Arc::clone(&st), Arc::clone(&stop), tx).is_err(), "second server on the same socket");
        // A pushed list reaches the event loop and the verdict comes back.
        let loop_side = thread::spawn(move || {
            let (bytes, reply) = rx.recv().unwrap();
            reply.send(if bytes == b"good" { "ok version 2".into() } else { "error stale".into() }).unwrap();
            bytes
        });
        assert_eq!(push_list(&sock, b"good").unwrap(), "ok version 2");
        assert_eq!(loop_side.join().unwrap(), b"good");
        stop.store(true, Ordering::Relaxed);
        h.join().unwrap();
        hu.join().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn posting_over_tcp_is_refused_and_over_unix_needs_a_sane_length() {
        let mut r = req("/api/list", None);
        r.method = "POST".into();
        assert!(respond(&r, &[], &state("{}")).starts_with(b"HTTP/1.1 405"));
        let (tx, _rx) = mpsc::channel::<ListRequest>();
        let mut empty: &[u8] = b"";
        r.content_length = None;
        assert!(post_list(&mut empty, &r, b"", &tx).starts_with(b"HTTP/1.1 411"));
        r.content_length = Some(MAX_LIST_BYTES + 1);
        assert!(post_list(&mut empty, &r, b"", &tx).starts_with(b"HTTP/1.1 411"));
        r.content_length = Some(10);
        assert!(post_list(&mut empty, &r, b"abc", &tx).starts_with(b"HTTP/1.1 400"), "body shorter than declared");
    }

    #[test]
    fn slow_or_oversized_requests_do_not_hang_the_server() {
        let stop = Arc::new(AtomicBool::new(false));
        let (addr, h) = serve_tcp("127.0.0.1:0".parse().unwrap(), state("{}"), Arc::clone(&stop)).unwrap();
        let mut c = std::net::TcpStream::connect(addr).unwrap();
        c.write_all(&vec![b'A'; MAX_REQUEST + 100]).unwrap();
        let mut got = Vec::new();
        let _ = c.read_to_end(&mut got);
        assert!(got.starts_with(b"HTTP/1.1 431"), "{:?}", String::from_utf8_lossy(&got));
        stop.store(true, Ordering::Relaxed);
        h.join().unwrap();
    }

    proptest! {
        #[test]
        fn request_parser_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
            let _ = parse_request(&bytes);
        }
    }
}
