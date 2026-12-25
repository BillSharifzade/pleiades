//! Command-line interface.

use std::io::IsTerminal;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use clap::{Parser, Subcommand};

use crate::daemon::{UpOptions, find_control};
use crate::error::Error;
use crate::keys::{NetworkKey, NetworkSigner, PublicKey, SecretKey};
use crate::log::{self, Level};
use crate::membership::{Member, MemberList, SignedList, Subnet};
use crate::snapshot::Snapshot;
use crate::{daemon, render, web};

/// An encrypted mesh network.
#[derive(Parser, Debug)]
#[command(name = "pleiades", version, about, long_about = None)]
pub struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Create a key pair. Writes PATH (private, mode 0600) and PATH.pub, and prints the public key.
    Keygen {
        /// Where to write the private key.
        path: PathBuf,
        /// Create the network's signing key instead of a node key.
        #[arg(long)]
        network: bool,
    },
    /// Print the public key belonging to a private key file.
    Pubkey {
        /// The private key file.
        path: PathBuf,
        /// The file holds a network signing key.
        #[arg(long)]
        network: bool,
    },
    /// Print an unsigned member list from flags, to edit and then sign.
    Draft {
        /// Network label.
        #[arg(long, default_value = "mesh")]
        label: String,
        /// Private address range.
        #[arg(long, default_value = "10.77.0.0/24")]
        subnet: String,
        /// A member as NAME=PUBLICKEY@ADDRESS or NAME=PUBLICKEY@ADDRESS@HOST:PORT. Repeatable.
        #[arg(long = "member", value_name = "SPEC")]
        members: Vec<String>,
    },
    /// Sign a member list with the network key.
    Sign {
        /// The network signing key file.
        #[arg(long)]
        key: PathBuf,
        /// The unsigned list.
        input: PathBuf,
        /// Where to write the signed list (default: standard output).
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Use this version instead of the one in the file.
        #[arg(long)]
        version: Option<u64>,
    },
    /// Check a signed member list and show it.
    Verify {
        /// The network public key file.
        #[arg(long)]
        network_key: PathBuf,
        /// The signed list.
        list: PathBuf,
    },
    /// Join the network: create the interface and run until stopped.
    Up {
        /// This node's private key file.
        #[arg(long)]
        key: PathBuf,
        /// The network public key file.
        #[arg(long)]
        network_key: PathBuf,
        /// The signed member list. Replaced when a newer list arrives from a peer.
        #[arg(long)]
        members: PathBuf,
        /// UDP address to listen on (default: the node's endpoint port on all addresses).
        #[arg(long)]
        listen: Option<SocketAddr>,
        /// Interface name.
        #[arg(long, default_value = "pleiades0")]
        iface: String,
        /// Interface MTU.
        #[arg(long, default_value_t = 1420)]
        mtu: usize,
        /// Serve the live web view on this loopback address.
        #[arg(long, value_name = "ADDR:PORT")]
        web: Option<SocketAddr>,
        /// Control socket for `status` and `push` (default: /run/pleiades/IFACE.sock when run as root, else
        /// `$XDG_RUNTIME_DIR`/IFACE.sock).
        #[arg(long)]
        control: Option<PathBuf>,
        /// Log more: -v for handshake detail.
        #[arg(short, long, action = clap::ArgAction::Count)]
        verbose: u8,
    },
    /// Hand a signed member list to a running node. It verifies the list and passes it on to its peers.
    Push {
        /// The signed list.
        list: PathBuf,
        /// Interface name of the node to ask.
        #[arg(long, default_value = "pleiades0")]
        iface: String,
        /// Control socket (default: looked up from --iface in /run/pleiades and `$XDG_RUNTIME_DIR`).
        #[arg(long)]
        control: Option<PathBuf>,
    },
    /// Show a running node's members, latency and traffic.
    Status {
        /// Interface name of the node to ask.
        #[arg(long, default_value = "pleiades0")]
        iface: String,
        /// Control socket (default: looked up from --iface in /run/pleiades and `$XDG_RUNTIME_DIR`).
        #[arg(long)]
        control: Option<PathBuf>,
        /// Print the raw JSON.
        #[arg(long)]
        json: bool,
        /// Refresh every second.
        #[arg(short, long)]
        watch: bool,
    },
}

/// Runs the command line; returns the process exit code.
pub fn main() -> i32 {
    let cli = Cli::parse();
    match run(cli.cmd) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("pleiades: {e}");
            1
        }
    }
}

fn run(cmd: Cmd) -> Result<(), Error> {
    match cmd {
        Cmd::Keygen { path, network } => keygen(&path, network),
        Cmd::Pubkey { path, network } => {
            println!("{}", public_of(&path, network)?);
            Ok(())
        }
        Cmd::Draft { label, subnet, members } => {
            print!("{}", draft(&label, &subnet, &members)?.body());
            Ok(())
        }
        Cmd::Sign { key, input, output, version } => sign(&key, &input, output.as_deref(), version),
        Cmd::Verify { network_key, list } => verify(&network_key, &list),
        Cmd::Up { key, network_key, members, listen, iface, mtu, web, control, verbose } => {
            log::set_level(match verbose {
                0 => Level::Info,
                _ => Level::Debug,
            });
            let opts = UpOptions { key, network_key, members, listen, iface, mtu, web, control };
            let stop = Arc::new(AtomicBool::new(false));
            for sig in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
                signal_hook::flag::register(sig, Arc::clone(&stop))
                    .map_err(|e| Error::runtime("installing signal handlers", e))?;
            }
            daemon::run(&opts, &stop)
        }
        Cmd::Push { list, iface, control } => {
            let path = match control {
                Some(p) => p,
                None => find_control(&iface)?,
            };
            let bytes = std::fs::read(&list).map_err(|e| Error::io(&list, e))?;
            println!("{}", web::push_list(&path, &bytes)?);
            Ok(())
        }
        Cmd::Status { iface, control, json, watch } => {
            let path = match control {
                Some(p) => p,
                None => find_control(&iface)?,
            };
            status(&path, json, watch)
        }
    }
}

fn keygen(path: &Path, network: bool) -> Result<(), Error> {
    let public = if network {
        let s = NetworkSigner::generate()?;
        s.save(path)?;
        s.verifying_key().to_string()
    } else {
        let k = SecretKey::generate()?;
        k.save(path)?;
        k.public()?.to_string()
    };
    let mut pub_path = path.as_os_str().to_owned();
    pub_path.push(".pub");
    let pub_path = PathBuf::from(pub_path);
    std::fs::write(&pub_path, format!("{public}\n")).map_err(|e| Error::io(&pub_path, e))?;
    println!("{public}");
    Ok(())
}

fn public_of(path: &Path, network: bool) -> Result<String, Error> {
    if network {
        Ok(NetworkSigner::load(path)?.verifying_key().to_string())
    } else {
        Ok(SecretKey::load(path)?.public()?.to_string())
    }
}

/// Parses `NAME=PUBLICKEY@ADDRESS[@HOST:PORT]`.
fn parse_member(spec: &str) -> Result<Member, Error> {
    let bad = || {
        Error::Config(format!("member `{spec}`: expected NAME=PUBLICKEY@ADDRESS or NAME=PUBLICKEY@ADDRESS@HOST:PORT"))
    };
    let (name, rest) = spec.split_once('=').ok_or_else(bad)?;
    let mut parts = rest.split('@');
    let key = PublicKey::from_hex(parts.next().ok_or_else(bad)?)?;
    let addr: Ipv4Addr = parts.next().ok_or_else(bad)?.parse().map_err(|_| bad())?;
    let endpoint: Option<SocketAddrV4> = parts.next().map(|e| e.parse().map_err(|_| bad())).transpose()?;
    if parts.next().is_some() {
        return Err(bad());
    }
    Ok(Member { name: name.to_owned(), key, addr, endpoint })
}

fn draft(label: &str, subnet: &str, members: &[String]) -> Result<MemberList, Error> {
    let (base, prefix) =
        subnet.split_once('/').ok_or_else(|| Error::Config("subnet must look like 10.77.0.0/24".into()))?;
    let subnet = Subnet {
        base: base.parse().map_err(|_| Error::Config("bad subnet address".into()))?,
        prefix: prefix.parse().map_err(|_| Error::Config("bad subnet prefix".into()))?,
    };
    let mut members = members.iter().map(|m| parse_member(m)).collect::<Result<Vec<_>, _>>()?;
    members.sort_by(|a, b| a.name.cmp(&b.name));
    let list = MemberList { network: label.to_owned(), version: 1, subnet, members };
    list.validate()?;
    Ok(list)
}

fn sign(key: &Path, input: &Path, output: Option<&Path>, version: Option<u64>) -> Result<(), Error> {
    let signer = NetworkSigner::load(key)?;
    let text = std::fs::read(input).map_err(|e| Error::io(input, e))?;
    let mut list = MemberList::parse_body(&text)?;
    if let Some(v) = version {
        list.version = v;
    }
    let signed = list.sign(&signer)?;
    match output {
        Some(p) => crate::daemon::write_atomically(p, signed.as_bytes())?,
        None => print!("{}", String::from_utf8_lossy(signed.as_bytes())),
    }
    eprintln!("signed version {} with {} members", signed.version(), signed.list().members.len());
    Ok(())
}

fn verify(network_key: &Path, list: &Path) -> Result<(), Error> {
    let key = NetworkKey::load(network_key)?;
    let bytes = std::fs::read(list).map_err(|e| Error::io(list, e))?;
    let l = SignedList::parse(&bytes, &key)?;
    let l = l.list();
    println!(
        "{} v{}  {}/{}  {} members, signature valid",
        l.network,
        l.version,
        l.subnet.base,
        l.subnet.prefix,
        l.members.len()
    );
    for m in &l.members {
        println!(
            "  {:<16} {:<15} {}  {}",
            m.name,
            m.addr,
            m.key.short(),
            m.endpoint.map_or_else(|| "-".to_owned(), |e| e.to_string())
        );
    }
    Ok(())
}

fn status(path: &Path, json: bool, watch: bool) -> Result<(), Error> {
    let color = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    loop {
        let raw = web::fetch_state(path)?;
        if json {
            println!("{raw}");
        } else {
            let snap: Snapshot =
                serde_json::from_str(&raw).map_err(|e| Error::Config(format!("unreadable state: {e}")))?;
            if watch {
                print!("\x1b[2J\x1b[H");
            }
            print!("{}", render::table(&snap, color));
        }
        if !watch {
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_specs_parse() {
        let k = "ab".repeat(32);
        let m = parse_member(&format!("alice={k}@10.77.0.1@203.0.113.5:51820")).unwrap();
        assert_eq!((m.name.as_str(), m.addr.to_string()), ("alice", "10.77.0.1".into()));
        assert_eq!(m.endpoint.unwrap().port(), 51820);
        assert!(parse_member(&format!("bob={k}@10.77.0.2")).unwrap().endpoint.is_none());
        for bad in
            ["bob", "bob=zz@10.0.0.1", &format!("bob={k}"), &format!("bob={k}@x"), &format!("bob={k}@10.0.0.1@a@b")]
        {
            assert!(parse_member(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn draft_sorts_and_validates() {
        let (a, b) = ("aa".repeat(32), "bb".repeat(32));
        let l = draft("lab", "10.77.0.0/24", &[format!("zed={a}@10.77.0.9"), format!("amy={b}@10.77.0.1")]).unwrap();
        assert_eq!(l.members[0].name, "amy");
        assert!(draft("lab", "10.77.0.0/24", &[format!("amy={a}@10.99.0.1")]).is_err(), "outside subnet");
        assert!(draft("lab", "nonsense", &[]).is_err());
    }
}
