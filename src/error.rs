//! Error type for everything outside the packet path.
//!
//! The packet path never returns errors: a bad packet is counted and dropped.

use std::path::Path;

/// Errors from keys, lists, configuration and setup.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file could not be read or written.
    #[error("{path}: {source}")]
    Io {
        /// The file involved.
        path: String,
        /// The underlying error.
        source: std::io::Error,
    },
    /// A key was malformed.
    #[error("bad key: {0}")]
    BadKey(&'static str),
    /// A private key file is readable by other users.
    #[error("{0}: key file must not be readable by group or others (chmod 600)")]
    KeyPermissions(String),
    /// The system's random number generator failed.
    #[error("the system random number generator failed")]
    Entropy,
    /// A cryptographic backend was missing or misbehaved.
    #[error("crypto backend: {0}")]
    Crypto(&'static str),
    /// A member list was rejected.
    #[error("member list: {0}")]
    List(#[from] crate::membership::ListError),
    /// Configuration was inconsistent.
    #[error("{0}")]
    Config(String),
    /// A runtime I/O failure with context.
    #[error("{what}: {source}")]
    Runtime {
        /// What was being attempted.
        what: &'static str,
        /// The underlying error.
        source: std::io::Error,
    },
}

impl Error {
    /// Attaches a path to an I/O error.
    pub fn io(path: &Path, source: std::io::Error) -> Self {
        Error::Io { path: path.display().to_string(), source }
    }

    /// Attaches a description to an I/O error.
    pub fn runtime(what: &'static str, source: std::io::Error) -> Self {
        Error::Runtime { what, source }
    }
}
