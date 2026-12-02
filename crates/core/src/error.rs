use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("failed to read listening sockets: {0}")]
    Scan(String),
    #[error("config error in {path}: {message}")]
    Config { path: String, message: String },
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
