use std::io;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum MieruError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("replay detected: {0}")]
    Replay(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("configuration error: {0}")]
    Config(String),
    #[error("timeout")]
    Timeout,
    #[error("session not ready")]
    NotReady,
    #[error("session closed")]
    Closed,
}

impl From<MieruError> for io::Error {
    fn from(err: MieruError) -> Self {
        match err {
            MieruError::Io(e) => e,
            MieruError::Crypto(msg) => io::Error::new(io::ErrorKind::InvalidData, msg),
            MieruError::Replay(msg) => io::Error::new(io::ErrorKind::PermissionDenied, msg),
            MieruError::Protocol(msg) => io::Error::new(io::ErrorKind::InvalidData, msg),
            MieruError::Config(msg) => io::Error::new(io::ErrorKind::InvalidInput, msg),
            MieruError::Timeout => io::Error::new(io::ErrorKind::TimedOut, "mieru timeout"),
            MieruError::NotReady => io::Error::new(io::ErrorKind::WouldBlock, "mieru not ready"),
            MieruError::Closed => io::Error::new(io::ErrorKind::BrokenPipe, "mieru closed"),
        }
    }
}
