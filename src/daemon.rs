//! The daemon: a TUN interface, a UDP socket, and the event loop that joins them to a [`Node`].
//!
//! One thread does all packet work. A second set of threads serves the status
//! page from a snapshot the loop publishes a few times a second, so the web view
//! never takes a lock on the packet path.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mio::unix::SourceFd;
use mio::{Events, Interest, Poll, Token};

use crate::config::Config;
use crate::error::Error;
use crate::io::{Device, Runtime, Transport};
use crate::keys::{NetworkKey, SecretKey};
use crate::membership::SignedList;
use crate::node::{Event, Node};
use crate::time::{Clock, SystemClock};
use crate::web::{self, Shared};
use crate::{info, warn};

const UDP: Token = Token(0);
const TUN: Token = Token(1);
const SNAPSHOT_EVERY: Duration = Duration::from_millis(250);
const MAX_SLEEP: Duration = Duration::from_millis(250);
const SOCKET_BUFFER: usize = 4 * 1024 * 1024;

/// Everything `pleiades up` needs.
#[derive(Debug, Clone)]
pub struct UpOptions {
    /// Node private key file.
    pub key: PathBuf,
    /// Network public key file.
    pub network_key: PathBuf,
    /// Signed member list. Rewritten when a newer list arrives.
    pub members: PathBuf,
    /// UDP address to bind; defaults to the node's endpoint port on all addresses.
    pub listen: Option<SocketAddr>,
    /// Name of the TUN interface.
    pub iface: String,
    /// MTU of the TUN interface.
    pub mtu: usize,
    /// Optional loopback address for the web view.
    pub web: Option<SocketAddr>,
    /// Control socket path; `None` picks the default for the user (see [`default_control_path`]).
    pub control: Option<PathBuf>,
}

/// The TUN interface as a [`Device`].
pub struct TunDevice {
    dev: tun_rs::SyncDevice,
}

impl TunDevice {
    /// Creates the interface, assigns `addr/prefix` and brings it up.
    pub fn open(name: &str, addr: Ipv4Addr, prefix: u8, mtu: usize) -> Result<Self, Error> {
        let mtu = u16::try_from(mtu).map_err(|_| Error::Config("mtu too large".into()))?;
        let dev = tun_rs::DeviceBuilder::new()
            .name(name)
            .mtu(mtu)
            .ipv4(addr, prefix, None)
            .build_sync()
            .map_err(|e| Error::runtime("creating the TUN interface (needs CAP_NET_ADMIN and /dev/net/tun)", e))?;
        dev.set_nonblocking(true).map_err(|e| Error::runtime("TUN interface", e))?;
        Ok(TunDevice { dev })
    }

    /// The raw descriptor, for registering with the poller.
    pub fn raw_fd(&self) -> i32 {
        self.dev.as_raw_fd()
    }
}

impl Device for TunDevice {
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.dev.recv(buf)
    }

    fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.dev.send(packet).map(|_| ())
    }
}

/// A non-blocking UDP socket as a [`Transport`].
pub struct UdpTransport {
    sock: mio::net::UdpSocket,
}

impl UdpTransport {
    /// Binds `addr` with enlarged buffers.
    pub fn bind(addr: SocketAddr) -> Result<Self, Error> {
        let bind_err = |e| Error::runtime("binding the UDP socket", e);
        let s =
            socket2::Socket::new(socket2::Domain::for_address(addr), socket2::Type::DGRAM, None).map_err(bind_err)?;
        s.set_nonblocking(true).map_err(bind_err)?;
        // Bigger buffers absorb bursts; the kernel clamps them to its configured maximum.
        let _ = s.set_recv_buffer_size(SOCKET_BUFFER);
        let _ = s.set_send_buffer_size(SOCKET_BUFFER);
        s.bind(&addr.into()).map_err(bind_err)?;
        let std_sock: std::net::UdpSocket = s.into();
        Ok(UdpTransport { sock: mio::net::UdpSocket::from_std(std_sock) })
    }

    /// The bound address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.sock.local_addr()
    }
}

impl Transport for UdpTransport {
    fn recv_from(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.sock.recv_from(buf)
    }

    fn send_to(&mut self, data: &[u8], to: SocketAddr) -> io::Result<()> {
        self.sock.send_to(data, to).map(|_| ())
    }
}

/// Directory for the control sockets of daemons running as root.
const RUN_DIR: &str = "/run/pleiades";

/// The effective user id, read from `/proc` because the crate forbids the unsafe call that would ask directly.
fn effective_uid() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status.lines().find_map(|l| l.strip_prefix("Uid:"))?.split_whitespace().nth(1)?.parse().ok()
}

/// The directories a control socket may live in, as `(where a daemon puts it, where a client looks, in order)`.
///
/// A daemon running as root uses `/run/pleiades`, which only root can create. Any other user uses
/// `$XDG_RUNTIME_DIR`. There is no fallback to `/tmp`, where another local user could create the socket first.
fn control_dirs(root: bool, runtime: Option<PathBuf>) -> (Option<PathBuf>, Vec<PathBuf>) {
    let runtime = runtime.filter(|p| p.is_absolute());
    let system = PathBuf::from(RUN_DIR);
    if root {
        (Some(system.clone()), std::iter::once(system).chain(runtime).collect())
    } else {
        (runtime.clone(), runtime.into_iter().chain(std::iter::once(system)).collect())
    }
}

fn control_file(iface: &str) -> Result<String, Error> {
    let plain = !iface.is_empty()
        && iface.len() <= 15
        && iface.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b));
    if !plain || iface.starts_with('.') {
        return Err(Error::Config(format!("`{iface}` is not a usable interface name")));
    }
    Ok(format!("{iface}.sock"))
}

fn current_dirs() -> (Option<PathBuf>, Vec<PathBuf>) {
    control_dirs(effective_uid() == Some(0), std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from))
}

/// Where a daemon for `iface` puts its control socket when `--control` is not given.
pub fn default_control_path(iface: &str) -> Result<PathBuf, Error> {
    let file = control_file(iface)?;
    match current_dirs().0 {
        Some(dir) => Ok(dir.join(file)),
        None => Err(Error::Config(
            "$XDG_RUNTIME_DIR is not set and this is not root, so there is no safe place for the control socket: \
             pass --control PATH"
                .into(),
        )),
    }
}

/// Finds the control socket of the node running on `iface`, in the places a daemon would have put it.
pub fn find_control(iface: &str) -> Result<PathBuf, Error> {
    let file = control_file(iface)?;
    let places: Vec<PathBuf> = current_dirs().1.into_iter().map(|d| d.join(&file)).collect();
    if let Some(found) = places.iter().find(|p| std::fs::symlink_metadata(p).is_ok()) {
        return Ok(found.clone());
    }
    let looked = places.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", ");
    Err(Error::Config(format!(
        "no control socket for `{iface}` (looked in {looked}): is the node running? A node started with --control \
         needs the same flag here"
    )))
}

/// Creates `/run/pleiades` if it is missing, or checks that it can be trusted: a real directory, owned by root,
/// writable by no one else.
fn ensure_run_dir(dir: &Path) -> Result<(), Error> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0 => Ok(()),
        Ok(_) => Err(Error::Config(format!(
            "{} must be a directory owned by root that no one else can write to",
            dir.display()
        ))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new().mode(0o755).create(dir).map_err(|e| Error::io(dir, e))?;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).map_err(|e| Error::io(dir, e))
        }
        Err(e) => Err(Error::io(dir, e)),
    }
}

fn resolve_control(opts: &UpOptions) -> Result<PathBuf, Error> {
    if let Some(p) = &opts.control {
        return Ok(p.clone());
    }
    let path = default_control_path(&opts.iface)?;
    if let Some(dir) = path.parent().filter(|d| *d == Path::new(RUN_DIR)) {
        ensure_run_dir(dir)?;
    }
    Ok(path)
}

/// Writes `bytes` to `path` through a temporary file and a rename. The file and then the directory are
/// synced, so after a crash or a power cut `path` holds the old content or the new, never an empty file.
pub fn write_atomically(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let mut file = std::fs::File::create(&tmp).map_err(|e| Error::io(&tmp, e))?;
    file.write_all(bytes).and_then(|()| file.sync_all()).map_err(|e| Error::io(&tmp, e))?;
    drop(file);
    std::fs::rename(&tmp, path).map_err(|e| Error::io(path, e))?;
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    std::fs::File::open(dir).and_then(|d| d.sync_all()).map_err(|e| Error::io(dir, e))
}

/// Runs the daemon until `stop` is set or a fatal I/O error occurs.
pub fn run(opts: &UpOptions, stop: &Arc<AtomicBool>) -> Result<(), Error> {
    let secret = SecretKey::load(&opts.key)?;
    let network = NetworkKey::load(&opts.network_key)?;
    let bytes = std::fs::read(&opts.members).map_err(|e| Error::io(&opts.members, e))?;
    let list = SignedList::parse(&bytes, &network)?;
    let cfg = Config { mtu: opts.mtu, ..Config::default() };
    let clock = SystemClock::new();
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|_| Error::Entropy)?;
    let node = Node::new(cfg, secret, network, &list, clock.read(), seed)?;

    let control = resolve_control(opts)?;
    let (addr, subnet) = (node.local_addr(), node.subnet());
    let port = node_port(&node, opts.listen);
    let listen = opts.listen.unwrap_or_else(|| SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port)));
    let tun = TunDevice::open(&opts.iface, addr, subnet.prefix, opts.mtu)?;
    let mut udp = UdpTransport::bind(listen)?;
    let tun_fd = tun.raw_fd();

    let mut poll = Poll::new().map_err(|e| Error::runtime("creating the poller", e))?;
    let reg_err = |e| Error::runtime("registering with the poller", e);
    poll.registry().register(&mut udp.sock, UDP, Interest::READABLE).map_err(reg_err)?;
    poll.registry().register(&mut SourceFd(&tun_fd), TUN, Interest::READABLE).map_err(reg_err)?;

    let shared: Shared = Arc::new(Mutex::new(Arc::new(String::from("{}"))));
    let stop_web = Arc::new(AtomicBool::new(false));
    let (list_tx, list_rx) = mpsc::channel();
    let mut threads = vec![web::serve_unix(&control, Arc::clone(&shared), Arc::clone(&stop_web), list_tx)?];
    if let Some(w) = opts.web {
        let (bound, h) = web::serve_tcp(w, Arc::clone(&shared), Arc::clone(&stop_web))?;
        info!("web view on http://{bound}/");
        threads.push(h);
    }

    let name = node.snapshot(clock.read()).node.name;
    info!(
        "{name} up: {addr}/{} on {}, udp {}, list v{}, control {}",
        subnet.prefix,
        opts.iface,
        udp.local_addr().map_or_else(|_| listen.to_string(), |a| a.to_string()),
        node.list().version(),
        control.display()
    );
    let mut rt = Runtime::new(node, tun, udp, clock);
    let result = event_loop(&mut rt, &mut poll, &shared, &list_rx, &opts.members, stop);
    stop_web.store(true, Ordering::Relaxed);
    for t in threads {
        let _ = t.join();
    }
    let _ = std::fs::remove_file(&control);
    info!("stopped");
    result
}

fn node_port(node: &Node, listen: Option<SocketAddr>) -> u16 {
    if let Some(l) = listen {
        return l.port();
    }
    let me = node.list().list().by_key(node.public());
    me.and_then(|m| m.endpoint).map_or(51820, |e| e.port())
}

fn event_loop(
    rt: &mut Runtime<TunDevice, UdpTransport, SystemClock>,
    poll: &mut Poll,
    shared: &Shared,
    lists: &Receiver<web::ListRequest>,
    members: &Path,
    stop: &AtomicBool,
) -> Result<(), Error> {
    let mut events = Events::with_capacity(64);
    let mut next_snapshot = rt.clock.now();
    while !stop.load(Ordering::Relaxed) {
        // Drain everything that is ready. The cap keeps timers, snapshots and signals responsive under load.
        let mut backlog = false;
        for _ in 0..256 {
            backlog = rt.poll().map_err(|e| Error::runtime("packet loop", e))?;
            if !backlog {
                break;
            }
        }
        while let Ok((bytes, reply)) = lists.try_recv() {
            let verdict = match rt.offer_list(&bytes) {
                Ok(v) => format!("ok: now at list version {v}"),
                Err(e) => format!("error: {e}"),
            };
            let _ = reply.send(verdict);
        }
        for e in rt.take_events() {
            report(&e);
            if let Event::ListAccepted(v) = e {
                match write_atomically(members, rt.node.list().as_bytes()) {
                    Ok(()) => info!("member list v{v} saved to {}", members.display()),
                    Err(err) => warn!("could not save member list v{v}: {err}"),
                }
            }
        }
        let now = rt.clock.read();
        if now.mono >= next_snapshot {
            next_snapshot = now.mono + SNAPSHOT_EVERY;
            if let Ok(json) = serde_json::to_string(&rt.node.snapshot(now))
                && let Ok(mut g) = shared.lock()
            {
                *g = Arc::new(json);
            }
        }
        let wake = rt.node.next_timeout().min(next_snapshot);
        // The poller is edge-triggered: what the cap left behind raises no new event, so do not sleep on it.
        let sleep = if backlog { Duration::ZERO } else { wake.since(now.mono).min(MAX_SLEEP) };
        match poll.poll(&mut events, Some(sleep)) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(Error::runtime("waiting for events", e)),
        }
    }
    Ok(())
}

fn report(e: &Event) {
    match e {
        Event::PeerUp(n) => info!("peer {n} up"),
        Event::PeerDown(n) => info!("peer {n} down"),
        Event::Roamed(n, a) => info!("peer {n} is now at {a}"),
        Event::ListAccepted(v) => info!("member list v{v} accepted"),
        Event::ListRejected(why) => warn!("member list refused: {why}"),
        Event::Evicted => warn!("this node was removed from the network"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_writes_replace_the_file_and_leave_no_temporary() {
        let dir = std::env::temp_dir().join(format!("pleiades-atomic-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("members.list");
        write_atomically(&path, b"first").unwrap();
        write_atomically(&path, b"second, and longer").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second, and longer");
        let names: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names, vec![std::ffi::OsString::from("members.list")]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn p(s: &str) -> PathBuf {
        PathBuf::from(s)
    }

    #[test]
    fn root_uses_the_system_directory_and_never_tmp() {
        let (daemon, client) = control_dirs(true, Some(p("/run/user/1000")));
        assert_eq!(daemon, Some(p("/run/pleiades")));
        assert_eq!(client, [PathBuf::from("/run/pleiades"), PathBuf::from("/run/user/1000")]);
        assert_eq!(control_dirs(true, None).1, [PathBuf::from("/run/pleiades")]);
    }

    #[test]
    fn a_user_uses_the_runtime_directory_and_never_tmp() {
        let (daemon, client) = control_dirs(false, Some(p("/run/user/1000")));
        assert_eq!(daemon, Some(p("/run/user/1000")));
        assert_eq!(client, [PathBuf::from("/run/user/1000"), PathBuf::from("/run/pleiades")]);
        // Without a runtime directory a daemon has no default place; a client still looks where root's would be.
        let (daemon, client) = control_dirs(false, None);
        assert_eq!((daemon, client), (None, vec![PathBuf::from("/run/pleiades")]));
        // A relative or empty value is not a directory anyone can trust.
        assert_eq!(control_dirs(false, Some(p("tmp"))).0, None);
        assert_eq!(control_dirs(false, Some(p(""))).0, None);
    }

    #[test]
    fn interface_names_cannot_escape_the_directory() {
        assert_eq!(control_file("pleiades0").unwrap(), "pleiades0.sock");
        for bad in ["", "..", "../x", "a/b", ".hidden", "name with space", "waytoolonginterfacename"] {
            assert!(control_file(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn atomic_writes_report_a_missing_directory() {
        assert!(write_atomically(Path::new("/nonexistent-pleiades-dir/members.list"), b"x").is_err());
    }
}
