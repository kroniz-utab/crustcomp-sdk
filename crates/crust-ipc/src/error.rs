use std::path::PathBuf;

use thiserror::Error;

/// Errors returned by `crust-ipc` transports, framing, and shared-memory ringbuffers.
#[derive(Debug, Error)]
pub enum IpcError {
    /// Wire magic bytes did not match [`crate::IPC_MAGIC`].
    #[error("invalid IPC magic header: {0:?}")]
    InvalidMagic([u8; 4]),

    /// Peer declared an incompatible `proto_major` version.
    #[error(
        "incompatible IPC protocol from '{peer}': expected major {expected_major}.{expected_minor}, found {found_major}.{found_minor}"
    )]
    IncompatibleProtocol {
        /// Local major protocol version.
        expected_major: u16,
        /// Local minor protocol version.
        expected_minor: u16,
        /// Peer major protocol version.
        found_major: u16,
        /// Peer minor protocol version.
        found_minor: u16,
        /// Peer client/plugin identifier.
        peer: String,
    },

    /// Peer client name was invalid UTF-8 or exceeded the handshake length limit.
    #[error("invalid IPC handshake client name: {0}")]
    InvalidHandshake(String),

    /// Frame payload exceeded the transport or SHM slot maximum.
    #[error("IPC frame payload size {size} exceeds limit {max}")]
    FrameTooLarge {
        /// Actual payload size in bytes.
        size: usize,
        /// Configured maximum size in bytes.
        max: usize,
    },

    /// Malformed frame header or unexpected topic.
    #[error("malformed IPC frame: {0}")]
    MalformedFrame(String),

    /// Invalid `shm://` URI.
    #[error("invalid shm:// URI '{0}'")]
    InvalidShmUri(String),

    /// Invalid or corrupt shared-memory ringbuffer header.
    #[error("corrupt shared-memory ringbuffer at {}: {reason}", path.display())]
    CorruptShm {
        /// Backing file path.
        path: PathBuf,
        /// Validation failure reason.
        reason: String,
    },

    /// TLS configuration or certificate/key parsing failure.
    #[error("TLS configuration error: {0}")]
    TlsConfig(String),

    /// JSON serialization/deserialization error on a control or event frame.
    #[error("IPC JSON codec error: {0}")]
    Json(#[from] serde_json::Error),

    /// Underlying I/O error.
    #[error("IPC I/O error: {0}")]
    Io(#[from] std::io::Error),
}
