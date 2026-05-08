//! Crate-local error type.

use rwhois::ResponseCode;

/// Convenience alias for `Result<T, crate::Error>`.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Errors raised inside this binary's handler / source / cache layers.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Failure talking to `NetBox`.
    #[error("netbox: {0}")]
    Netbox(#[from] netbox_client::Error),

    /// Query referenced an address we couldn't parse.
    #[error("invalid address in query: {0}")]
    InvalidAddress(String),

    /// Configuration is missing or unusable.
    #[error("configuration: {0}")]
    Config(String),
}

impl Error {
    /// Map this error onto an rwhois protocol response code.
    #[must_use]
    pub fn response_code(&self) -> ResponseCode {
        match self {
            Error::Netbox(_) => ResponseCode::SERVICE_NOT_AVAILABLE,
            Error::InvalidAddress(_) => ResponseCode::INVALID_QUERY_SYNTAX,
            Error::Config(_) => ResponseCode::SERVICE_NOT_AVAILABLE,
        }
    }
}

impl From<Error> for rwhois::Error {
    fn from(value: Error) -> Self {
        let code = value.response_code();
        rwhois::Error::protocol(code, value.to_string())
    }
}
