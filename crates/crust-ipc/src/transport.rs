use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::pem::{self, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::IpcError;
use crate::protocol::{FLAG_JSON, Frame, Handshake};

/// Default read and write timeout applied to Unix Domain Sockets prior to IPC handshake.
pub const DEFAULT_UDS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);

/// Default connect, read, and write timeout applied to TLS connections prior to IPC handshake.
pub const DEFAULT_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Transport-agnostic framed IPC connection over any `std::io::{Read, Write}` stream
/// (such as `UnixStream` or `rustls::StreamOwned<..., TcpStream>`).
#[derive(Debug)]
pub struct FrameConn<S> {
    stream: S,
    /// Bytes of the frame currently being read (`[u32 len][u16 topic][u8 flags][payload]`).
    /// Kept across read errors so a timeout in mid-frame can be resumed by retrying.
    partial: Vec<u8>,
}

impl<S: Read + Write> FrameConn<S> {
    /// Wrap a connected stream in a [`FrameConn`].
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            partial: Vec::new(),
        }
    }

    /// Perform symmetric versioned handshake exchange, failing fast on `proto_major` mismatch.
    pub fn exchange_handshake(&mut self, local: &Handshake) -> Result<Handshake, IpcError> {
        exchange_handshake_over(&mut self.stream, local)
    }

    /// Write and flush a binary [`Frame`].
    pub fn send_frame(&mut self, frame: &Frame) -> Result<(), IpcError> {
        frame.write_to(&mut self.stream)
    }

    /// Read the next binary [`Frame`].
    ///
    /// If the stream times out (`WouldBlock`/`TimedOut`) or fails mid-frame, the bytes read so
    /// far are kept and the next call resumes the same frame.
    pub fn recv_frame(&mut self) -> Result<Frame, IpcError> {
        self.read_frame(false)?
            .ok_or_else(|| IpcError::Io(ErrorKind::UnexpectedEof.into()))
    }

    /// Read the next binary [`Frame`], returning `Ok(None)` on clean EOF at a frame boundary.
    ///
    /// Resumable after timeouts like [`FrameConn::recv_frame`].
    pub fn try_recv_frame(&mut self) -> Result<Option<Frame>, IpcError> {
        self.read_frame(true)
    }

    fn read_frame(&mut self, eof_ok: bool) -> Result<Option<Frame>, IpcError> {
        if !self.fill_partial(4, eof_ok)? {
            return Ok(None);
        }
        let prefix = [
            self.partial[0],
            self.partial[1],
            self.partial[2],
            self.partial[3],
        ];
        let payload_len = Frame::payload_len_from_prefix(prefix).inspect_err(|_| {
            self.partial.clear();
        })?;
        let total = 7 + payload_len;
        self.fill_partial(total, false)?;
        let mut payload = std::mem::take(&mut self.partial);
        let topic_id = u16::from_be_bytes([payload[4], payload[5]]);
        let flags = payload[6];
        payload.drain(..7);
        Ok(Some(Frame {
            topic_id,
            flags,
            payload,
        }))
    }

    /// Grow `self.partial` to exactly `target` bytes, never reading past it.
    /// Returns `Ok(false)` only for EOF with nothing buffered when `eof_ok`.
    fn fill_partial(&mut self, target: usize, eof_ok: bool) -> Result<bool, IpcError> {
        let initial = self.partial.len();
        if initial >= target {
            return Ok(true);
        }
        // Zero the tail once; re-zeroing per read made large frames quadratic.
        self.partial.resize(target, 0);
        let mut filled = initial;
        let result = loop {
            if filled == target {
                break Ok(true);
            }
            match self.stream.read(&mut self.partial[filled..]) {
                Ok(0) if filled == 0 && eof_ok => break Ok(false),
                Ok(0) => break Err(IpcError::Io(std::io::Error::from(ErrorKind::UnexpectedEof))),
                Ok(n) => filled += n,
                Err(err) if err.kind() == ErrorKind::Interrupted => {}
                // rustls reports a TCP close without close_notify as UnexpectedEof.
                Err(err) if filled == 0 && eof_ok && err.kind() == ErrorKind::UnexpectedEof => {
                    break Ok(false);
                }
                Err(err) => break Err(IpcError::Io(err)),
            }
        };
        // Keep only real bytes so a timed-out frame resumes where it stopped.
        self.partial.truncate(filled);
        result
    }

    /// Serialize `value` as JSON and send it with `FLAG_JSON`.
    pub fn send_json<T: Serialize>(&mut self, topic_id: u16, value: &T) -> Result<(), IpcError> {
        let payload = serde_json::to_vec(value)?;
        self.send_frame(&Frame {
            topic_id,
            flags: FLAG_JSON,
            payload,
        })
    }

    /// Receive the next frame and deserialize its payload as JSON.
    pub fn recv_json<T: DeserializeOwned>(&mut self) -> Result<(u16, u8, T), IpcError> {
        let frame = self.recv_frame()?;
        let parsed = serde_json::from_slice(&frame.payload)?;
        Ok((frame.topic_id, frame.flags, parsed))
    }

    /// Borrow the underlying stream.
    pub fn get_ref(&self) -> &S {
        &self.stream
    }

    /// Mutably borrow the underlying stream.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    /// Unwrap the underlying stream.
    pub fn into_inner(self) -> S {
        self.stream
    }
}

fn validate_non_zero_timeout(timeout: Duration, transport: &str) -> Result<(), IpcError> {
    if timeout.is_zero() {
        return Err(IpcError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{transport} timeout must be non-zero"),
        )));
    }
    Ok(())
}

fn exchange_handshake_over<T: Read + Write>(
    io: &mut T,
    local: &Handshake,
) -> Result<Handshake, IpcError> {
    local.write_to(io)?;
    let peer = Handshake::read_from(io)?;
    local.validate_peer(&peer)?;
    Ok(peer)
}

/// Sockets whose read/write timeouts can be re-armed between I/O calls.
trait SocketTimeouts {
    fn timeouts(&self) -> std::io::Result<(Option<Duration>, Option<Duration>)>;
    fn set_timeouts(&self, read: Option<Duration>, write: Option<Duration>) -> std::io::Result<()>;
}

macro_rules! impl_socket_timeouts {
    ($ty:ty) => {
        impl SocketTimeouts for $ty {
            fn timeouts(&self) -> std::io::Result<(Option<Duration>, Option<Duration>)> {
                Ok((self.read_timeout()?, self.write_timeout()?))
            }
            fn set_timeouts(
                &self,
                read: Option<Duration>,
                write: Option<Duration>,
            ) -> std::io::Result<()> {
                self.set_read_timeout(read)?;
                self.set_write_timeout(write)
            }
        }
    };
}
impl_socket_timeouts!(UnixStream);
impl_socket_timeouts!(TcpStream);

/// I/O adapter that, before every read/write, re-arms the socket timeouts to the time left until
/// `deadline`. Per-call socket timeouts alone let a peer that trickles one byte per interval
/// hold a handshake open indefinitely.
struct DeadlineIo<'a, S> {
    inner: &'a mut S,
    deadline: Instant,
}

impl<S: SocketTimeouts> DeadlineIo<'_, S> {
    fn arm(&self) -> std::io::Result<()> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "IPC handshake deadline exceeded",
            ));
        }
        self.inner.set_timeouts(Some(left), Some(left))
    }
}

impl<S: SocketTimeouts + Read> Read for DeadlineIo<'_, S> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.arm()?;
        self.inner.read(buf)
    }
}

impl<S: SocketTimeouts + Write> Write for DeadlineIo<'_, S> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.arm()?;
        self.inner.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.arm()?;
        self.inner.flush()
    }
}

/// Run `f` over `stream` with every I/O call bounded by the overall `deadline`, then put the
/// socket's previous read/write timeouts back (on success).
fn with_deadline<S, R>(
    stream: &mut S,
    deadline: Instant,
    f: impl FnOnce(&mut DeadlineIo<'_, S>) -> Result<R, IpcError>,
) -> Result<R, IpcError>
where
    S: SocketTimeouts,
{
    let (read, write) = stream.timeouts()?;
    let out = f(&mut DeadlineIo {
        inner: stream,
        deadline,
    })?;
    stream.set_timeouts(read, write)?;
    Ok(out)
}

fn configure_uds_timeouts(stream: &UnixStream, timeout: Duration) -> Result<(), IpcError> {
    validate_non_zero_timeout(timeout, "UDS")?;
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    Ok(())
}

pub(crate) fn peer_uid_allowed(peer_uid: libc::uid_t, local_euid: libc::uid_t) -> bool {
    peer_uid == local_euid || peer_uid == 0
}

pub(crate) fn verify_uds_peer_cred_for_euid(
    stream: &UnixStream,
    local_euid: libc::uid_t,
) -> Result<(), IpcError> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: libc::uid_t::MAX,
        gid: libc::gid_t::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `stream` is an open Unix stream socket, `cred` points to a valid
    // `libc::ucred` buffer of size `len`, and `getsockopt` populates it on success.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(IpcError::Io(std::io::Error::last_os_error()));
    }
    if (len as usize) < std::mem::size_of::<libc::ucred>() {
        return Err(IpcError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "incomplete SO_PEERCRED response",
        )));
    }
    if !peer_uid_allowed(cred.uid, local_euid) {
        return Err(IpcError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "UDS peer UID {} is not authorized for local EUID {local_euid}",
                cred.uid
            ),
        )));
    }
    Ok(())
}

/// Check `SO_PEERCRED`: allow only peers running as this process's EUID or as root. This is the
/// check `accept_uds*` performs; servers that drive the handshake themselves (e.g. over a
/// deadline-wrapped stream) must call it before reading from the peer.
pub fn verify_uds_peer_cred(stream: &UnixStream) -> Result<(), IpcError> {
    // SAFETY: `geteuid()` has no failure mode and is safe to call from any thread.
    let local_euid = unsafe { libc::geteuid() };
    verify_uds_peer_cred_for_euid(stream, local_euid)
}

/// Bind a non-blocking Unix Domain Socket listener, tightening the parent directory
/// to `0o700`, removing a *stale* socket file, and setting the socket mode to `0o600`.
///
/// Fails with `AlreadyExists` if `path` exists and is not a socket (it is left untouched), and
/// with `AddrInUse` if a live listener still answers on it. Only a socket that refuses
/// connections (left behind by a killed process) is unlinked.
pub fn bind_uds_listener(path: &Path) -> Result<UnixListener, IpcError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    }
    reclaim_stale_socket_path(path)?;
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// `UnixStream::connect` that gives up at `deadline`. std's connect blocks forever in
/// `connect(2)` when the listener's accept queue is full; here the socket is non-blocking
/// and `EAGAIN` (queue full) / `EINPROGRESS` are retried until the deadline.
fn connect_uds_until(path: &Path, deadline: Instant) -> std::io::Result<UnixStream> {
    use std::io::{Error, ErrorKind};
    let bytes = path.as_os_str().as_bytes();
    // SAFETY: an all-zero `sockaddr_un` is a valid value.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.contains(&0) || bytes.len() >= addr.sun_path.len() {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "socket path is too long or contains NUL",
        ));
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, src) in addr.sun_path.iter_mut().zip(bytes) {
        *dst = *src as libc::c_char;
    }
    let timed_out = || Error::new(ErrorKind::TimedOut, "UDS connect timed out");
    // SAFETY: plain syscall; the fd is wrapped (and closed on drop) right below.
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: `fd` is a freshly created socket owned by nothing else.
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    loop {
        // SAFETY: `addr` is a valid, NUL-terminated `sockaddr_un` and `fd` is open.
        let rc = unsafe {
            libc::connect(
                fd,
                (&raw const addr).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            break;
        }
        let err = Error::last_os_error();
        let remaining = deadline.saturating_duration_since(Instant::now());
        match err.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::EINPROGRESS) => {
                // Not produced by Linux AF_UNIX, kept for portability: wait for writability.
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                loop {
                    let left = deadline.saturating_duration_since(Instant::now());
                    let ms = left.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
                    // SAFETY: `pfd` is a valid single-element array.
                    let n = unsafe { libc::poll(&raw mut pfd, 1, ms) };
                    if n > 0 {
                        break;
                    }
                    if n == 0 || Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                        return Err(if n == 0 {
                            timed_out()
                        } else {
                            Error::last_os_error()
                        });
                    }
                }
                if let Some(e) = stream.take_error()? {
                    return Err(e);
                }
                break;
            }
            Some(libc::EAGAIN) => {
                // Unix sockets report a full accept queue as EAGAIN with nothing to poll on.
                if remaining.is_zero() {
                    return Err(timed_out());
                }
                std::thread::sleep(remaining.min(Duration::from_millis(5)));
            }
            _ => return Err(err),
        }
    }
    stream.set_nonblocking(false)?;
    Ok(stream)
}

fn reclaim_stale_socket_path(path: &Path) -> Result<(), IpcError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(IpcError::Io(err)),
    };
    if !meta.file_type().is_socket() {
        return Err(IpcError::Io(std::io::Error::new(
            ErrorKind::AlreadyExists,
            format!("{} exists and is not a socket", path.display()),
        )));
    }
    // Bounded probe: a live listener with a full accept queue must not hang us.
    match connect_uds_until(path, Instant::now() + Duration::from_millis(500)) {
        Err(err) if err.kind() == ErrorKind::ConnectionRefused => match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(IpcError::Io(err)),
        },
        _ => Err(IpcError::Io(std::io::Error::new(
            ErrorKind::AddrInUse,
            format!("{} is in use by a live listener", path.display()),
        ))),
    }
}

/// Connect to a Unix Domain Socket and complete the versioned IPC handshake
/// using [`DEFAULT_UDS_HANDSHAKE_TIMEOUT`] for pre-handshake I/O only; the returned
/// connection has no read/write timeout. Use [`connect_uds_with_timeout`] for a bounded one.
pub fn connect_uds(
    path: &Path,
    local: &Handshake,
) -> Result<(FrameConn<UnixStream>, Handshake), IpcError> {
    let (conn, peer) = connect_uds_with_timeout(path, local, DEFAULT_UDS_HANDSHAKE_TIMEOUT)?;
    // The default only guards the handshake; a long-lived connection may idle indefinitely.
    conn.stream.set_read_timeout(None)?;
    conn.stream.set_write_timeout(None)?;
    Ok((conn, peer))
}

/// Connect to a Unix Domain Socket with explicit read and write timeouts
/// configured before exchanging the versioned IPC handshake. The timeout stays on the
/// returned stream, so it also bounds later reads and writes.
pub fn connect_uds_with_timeout(
    path: &Path,
    local: &Handshake,
    timeout: Duration,
) -> Result<(FrameConn<UnixStream>, Handshake), IpcError> {
    validate_non_zero_timeout(timeout, "UDS")?;
    let deadline = Instant::now() + timeout;
    let mut stream = connect_uds_until(path, deadline)?;
    configure_uds_timeouts(&stream, timeout)?;
    let peer = with_deadline(&mut stream, deadline, |io| {
        exchange_handshake_over(io, local)
    })?;
    Ok((FrameConn::new(stream), peer))
}

/// Accept a Unix Domain Socket connection, verify `SO_PEERCRED`, and complete the
/// versioned IPC handshake, configuring [`DEFAULT_UDS_HANDSHAKE_TIMEOUT`] when
/// read/write timeouts are unset. Timeouts set here are removed again after the handshake;
/// timeouts the caller had already set remain on the stream.
pub fn accept_uds(
    mut stream: UnixStream,
    local: &Handshake,
) -> Result<(FrameConn<UnixStream>, Handshake), IpcError> {
    verify_uds_peer_cred(&stream)?;
    stream.set_nonblocking(false)?;
    let read_defaulted = stream.read_timeout()?.is_none();
    let write_defaulted = stream.write_timeout()?.is_none();
    if read_defaulted {
        stream.set_read_timeout(Some(DEFAULT_UDS_HANDSHAKE_TIMEOUT))?;
    }
    if write_defaulted {
        stream.set_write_timeout(Some(DEFAULT_UDS_HANDSHAKE_TIMEOUT))?;
    }
    let deadline = Instant::now()
        + stream
            .read_timeout()?
            .unwrap_or(DEFAULT_UDS_HANDSHAKE_TIMEOUT);
    let peer = with_deadline(&mut stream, deadline, |io| {
        exchange_handshake_over(io, local)
    })?;
    // Defaults we set only guard the handshake; timeouts the caller set stay as I/O timeouts.
    if read_defaulted {
        stream.set_read_timeout(None)?;
    }
    if write_defaulted {
        stream.set_write_timeout(None)?;
    }
    Ok((FrameConn::new(stream), peer))
}

/// Accept a Unix Domain Socket connection, verify `SO_PEERCRED`, and configure
/// explicit read and write timeouts before exchanging the versioned IPC handshake.
pub fn accept_uds_with_timeout(
    mut stream: UnixStream,
    local: &Handshake,
    timeout: Duration,
) -> Result<(FrameConn<UnixStream>, Handshake), IpcError> {
    verify_uds_peer_cred(&stream)?;
    configure_uds_timeouts(&stream, timeout)?;
    let deadline = Instant::now() + timeout;
    let peer = with_deadline(&mut stream, deadline, |io| {
        exchange_handshake_over(io, local)
    })?;
    Ok((FrameConn::new(stream), peer))
}

fn parse_certs_pem(cert_pem: &[u8], label: &str) -> Result<Vec<CertificateDer<'static>>, IpcError> {
    let certs: Vec<_> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| {
            IpcError::TlsConfig(format!("failed to parse {label} certificate PEM: {err}"))
        })?;
    if certs.is_empty() {
        return Err(IpcError::TlsConfig(format!(
            "{label} certificate PEM contained no certificates"
        )));
    }
    Ok(certs)
}

fn parse_private_key_pem(key_pem: &[u8], label: &str) -> Result<PrivateKeyDer<'static>, IpcError> {
    PrivateKeyDer::from_pem_slice(key_pem).map_err(|err| match err {
        pem::Error::NoItemsFound => {
            IpcError::TlsConfig(format!("{label} private key PEM contained no private key"))
        }
        err => IpcError::TlsConfig(format!("failed to parse {label} private key PEM: {err}")),
    })
}

fn build_root_store_from_pem(ca_pem: &[u8], label: &str) -> Result<RootCertStore, IpcError> {
    let certs = parse_certs_pem(ca_pem, label)?;
    let mut roots = RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(certs);
    if added == 0 {
        return Err(IpcError::TlsConfig(format!(
            "no valid {label} certificates found in PEM"
        )));
    }
    Ok(roots)
}

// rustls deprecates the ring provider (no post-quantum); switching backend is a separate decision.
#[allow(deprecated)]
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Build a `rustls::ServerConfig` from PEM-encoded certificate chain and private key bytes.
pub fn tls_server_config_from_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<Arc<ServerConfig>, IpcError> {
    let certs = parse_certs_pem(cert_pem, "server")?;
    let key = parse_private_key_pem(key_pem, "server")?;

    let provider = ring_provider();
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| IpcError::TlsConfig(err.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|err| IpcError::TlsConfig(err.to_string()))?;

    Ok(Arc::new(config))
}

/// Build a mutual-TLS `rustls::ServerConfig` that verifies client certificates against `client_ca_pem`.
pub fn tls_server_config_mtls(
    cert_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: &[u8],
) -> Result<Arc<ServerConfig>, IpcError> {
    let certs = parse_certs_pem(cert_pem, "server")?;
    let key = parse_private_key_pem(key_pem, "server")?;
    let client_roots = build_root_store_from_pem(client_ca_pem, "client CA")?;

    let provider = ring_provider();
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), Arc::clone(&provider))
            .build()
            .map_err(|err| {
                IpcError::TlsConfig(format!("failed to build mTLS client verifier: {err}"))
            })?;

    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| IpcError::TlsConfig(err.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|err| IpcError::TlsConfig(err.to_string()))?;

    Ok(Arc::new(config))
}

/// Build a `rustls::ClientConfig` trusting the given PEM-encoded CA/self-signed certificate(s).
pub fn tls_client_config_from_ca_pem(ca_pem: &[u8]) -> Result<Arc<ClientConfig>, IpcError> {
    let roots = build_root_store_from_pem(ca_pem, "CA")?;

    let provider = ring_provider();
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| IpcError::TlsConfig(err.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();

    Ok(Arc::new(config))
}

/// Build a mutual-TLS `rustls::ClientConfig` verifying the server against `ca_pem` and
/// authenticating the client with `client_cert_pem` / `client_key_pem`.
pub fn tls_client_config_mtls(
    ca_pem: &[u8],
    client_cert_pem: &[u8],
    client_key_pem: &[u8],
) -> Result<Arc<ClientConfig>, IpcError> {
    let roots = build_root_store_from_pem(ca_pem, "CA")?;
    let client_certs = parse_certs_pem(client_cert_pem, "client")?;
    let client_key = parse_private_key_pem(client_key_pem, "client")?;

    let provider = ring_provider();
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| IpcError::TlsConfig(err.to_string()))?
        .with_root_certificates(roots)
        .with_client_auth_cert(client_certs, client_key)
        .map_err(|err| IpcError::TlsConfig(err.to_string()))?;

    Ok(Arc::new(config))
}

fn configure_tcp_timeouts(stream: &TcpStream, timeout: Duration) -> Result<(), IpcError> {
    validate_non_zero_timeout(timeout, "TLS")?;
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    Ok(())
}

fn connect_tcp_with_timeout(addr: &str, timeout: Duration) -> Result<TcpStream, IpcError> {
    validate_non_zero_timeout(timeout, "TLS")?;
    let mut last_err = std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!("address '{addr}' resolved to no socket addresses"),
    );
    for sock_addr in addr.to_socket_addrs()? {
        match TcpStream::connect_timeout(&sock_addr, timeout) {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = err,
        }
    }
    Err(IpcError::Io(last_err))
}

/// Drive the TLS handshake and the IPC handshake together under one overall `deadline`.
fn tls_handshake_with_deadline<C, D>(
    tcp: &mut TcpStream,
    deadline: Instant,
    conn: &mut C,
    local: &Handshake,
) -> Result<Handshake, IpcError>
where
    C: std::ops::DerefMut + std::ops::Deref<Target = rustls::ConnectionCommon<D>>,
    D: rustls::SideData,
{
    with_deadline(tcp, deadline, |io| {
        exchange_handshake_over(&mut rustls::Stream::new(conn, io), local)
    })
}

fn accept_tls_inner(
    mut tcp: TcpStream,
    deadline: Instant,
    config: Arc<ServerConfig>,
    local: &Handshake,
) -> Result<
    (
        FrameConn<StreamOwned<ServerConnection, TcpStream>>,
        Handshake,
    ),
    IpcError,
> {
    let mut server_conn = ServerConnection::new(config)
        .map_err(|err| IpcError::TlsConfig(format!("TLS server handshake init failed: {err}")))?;
    let peer = tls_handshake_with_deadline(&mut tcp, deadline, &mut server_conn, local)?;
    Ok((FrameConn::new(StreamOwned::new(server_conn, tcp)), peer))
}

/// Connect to a remote TLS IPC endpoint and complete the versioned handshake over [`FrameConn`]
/// using [`DEFAULT_TLS_HANDSHAKE_TIMEOUT`] for pre-handshake I/O only; the returned connection
/// has no read/write timeout. Use [`connect_tls_with_timeout`] for a bounded one.
pub fn connect_tls(
    addr: &str,
    server_name: &str,
    config: Arc<ClientConfig>,
    local: &Handshake,
) -> Result<
    (
        FrameConn<StreamOwned<ClientConnection, TcpStream>>,
        Handshake,
    ),
    IpcError,
> {
    let (conn, peer) = connect_tls_with_timeout(
        addr,
        server_name,
        config,
        local,
        DEFAULT_TLS_HANDSHAKE_TIMEOUT,
    )?;
    // The default only guards the handshake; a long-lived connection may idle indefinitely.
    conn.stream.sock.set_read_timeout(None)?;
    conn.stream.sock.set_write_timeout(None)?;
    Ok((conn, peer))
}

/// Connect to a remote TLS IPC endpoint with explicit TCP connect, read, and write
/// timeouts configured before TLS and IPC handshake exchange. The timeout stays on the
/// returned stream, so it also bounds later reads and writes.
pub fn connect_tls_with_timeout(
    addr: &str,
    server_name: &str,
    config: Arc<ClientConfig>,
    local: &Handshake,
    timeout: Duration,
) -> Result<
    (
        FrameConn<StreamOwned<ClientConnection, TcpStream>>,
        Handshake,
    ),
    IpcError,
> {
    let deadline = Instant::now() + timeout;
    let mut tcp = connect_tcp_with_timeout(addr, timeout)?;
    configure_tcp_timeouts(&tcp, timeout)?;
    let sni = ServerName::try_from(server_name.to_string()).map_err(|err| {
        IpcError::TlsConfig(format!("invalid TLS server name '{server_name}': {err}"))
    })?;
    let mut client_conn = ClientConnection::new(config, sni)
        .map_err(|err| IpcError::TlsConfig(format!("TLS client handshake init failed: {err}")))?;
    let peer = tls_handshake_with_deadline(&mut tcp, deadline, &mut client_conn, local)?;
    Ok((FrameConn::new(StreamOwned::new(client_conn, tcp)), peer))
}

/// Accept a remote TLS TCP connection and complete the versioned handshake over [`FrameConn`],
/// configuring [`DEFAULT_TLS_HANDSHAKE_TIMEOUT`] when read/write timeouts are unset.
/// Timeouts set here are removed again after the handshake; timeouts the caller had already
/// set remain on the stream.
pub fn accept_tls(
    tcp: TcpStream,
    config: Arc<ServerConfig>,
    local: &Handshake,
) -> Result<
    (
        FrameConn<StreamOwned<ServerConnection, TcpStream>>,
        Handshake,
    ),
    IpcError,
> {
    tcp.set_nonblocking(false)?;
    let read_defaulted = tcp.read_timeout()?.is_none();
    let write_defaulted = tcp.write_timeout()?.is_none();
    if read_defaulted {
        tcp.set_read_timeout(Some(DEFAULT_TLS_HANDSHAKE_TIMEOUT))?;
    }
    if write_defaulted {
        tcp.set_write_timeout(Some(DEFAULT_TLS_HANDSHAKE_TIMEOUT))?;
    }
    let deadline = Instant::now() + tcp.read_timeout()?.unwrap_or(DEFAULT_TLS_HANDSHAKE_TIMEOUT);
    let (conn, peer) = accept_tls_inner(tcp, deadline, config, local)?;
    // Defaults we set only guard the handshake; timeouts the caller set stay as I/O timeouts.
    if read_defaulted {
        conn.stream.sock.set_read_timeout(None)?;
    }
    if write_defaulted {
        conn.stream.sock.set_write_timeout(None)?;
    }
    Ok((conn, peer))
}

/// Accept a remote TLS TCP connection with explicit read and write timeouts
/// configured before TLS and IPC handshake exchange. The timeout stays on the
/// returned stream, so it also bounds later reads and writes.
pub fn accept_tls_with_timeout(
    tcp: TcpStream,
    config: Arc<ServerConfig>,
    local: &Handshake,
    timeout: Duration,
) -> Result<
    (
        FrameConn<StreamOwned<ServerConnection, TcpStream>>,
        Handshake,
    ),
    IpcError,
> {
    configure_tcp_timeouts(&tcp, timeout)?;
    accept_tls_inner(tcp, Instant::now() + timeout, config, local)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{FLAG_JSON, TOPIC_EVENT};
    use std::net::Shutdown;

    #[test]
    fn frame_conn_try_recv_frame_returns_none_on_clean_eof() {
        let (writer_stream, reader_stream) = UnixStream::pair().expect("unix pair");
        let mut writer = FrameConn::new(writer_stream);
        let mut reader = FrameConn::new(reader_stream);

        let frame = Frame {
            topic_id: TOPIC_EVENT,
            flags: FLAG_JSON,
            payload: br#"{"op":"list_catalogs"}"#.to_vec(),
        };
        writer.send_frame(&frame).expect("send frame");
        writer
            .get_ref()
            .shutdown(Shutdown::Write)
            .expect("shutdown write");

        assert_eq!(reader.try_recv_frame().expect("first frame"), Some(frame));
        assert_eq!(reader.try_recv_frame().expect("clean eof"), None);
    }

    #[test]
    fn connect_uds_until_retries_full_accept_queue_until_a_slot_frees() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let sock = dir.path().join("q.sock");
        let listener = bind_uds_listener(&sock).expect("bind");
        // Fill the queue with std blocking connects until one would block.
        let mut pending = Vec::new();
        while let Ok(s) = connect_uds_until(&sock, Instant::now() + Duration::from_millis(50)) {
            pending.push(s);
            assert!(pending.len() < 100_000, "queue never filled");
        }
        let accepter = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            listener.accept().expect("free one slot");
            listener
        });
        let stream = connect_uds_until(&sock, Instant::now() + Duration::from_secs(20))
            .expect("connect must succeed once a slot frees");
        drop(stream);
        let _listener = accepter.join().expect("accepter");
    }
}
