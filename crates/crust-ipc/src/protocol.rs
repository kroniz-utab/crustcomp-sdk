use std::io::{Read, Write};

use crate::error::IpcError;

/// 4-byte wire magic identifying CrustComP IPC streams.
pub const IPC_MAGIC: [u8; 4] = *b"CRST";

/// Current IPC protocol major version (`ADR-0002`).
pub const IPC_PROTO_MAJOR: u16 = 1;

/// Current IPC protocol minor version (`ADR-0002`).
pub const IPC_PROTO_MINOR: u16 = 0;

/// Control request frame topic.
pub const TOPIC_CONTROL_REQ: u16 = 1;
/// Control response frame topic.
pub const TOPIC_CONTROL_RESP: u16 = 2;
/// High-throughput waveform frame topic.
pub const TOPIC_WAVEFORM: u16 = 3;
/// Parametric event frame topic.
pub const TOPIC_EVENT: u16 = 4;
/// Heartbeat/keepalive frame topic.
pub const TOPIC_HEARTBEAT: u16 = 5;

/// Empty frame flags.
pub const FLAG_NONE: u8 = 0;
/// Payload is UTF-8 JSON.
pub const FLAG_JSON: u8 = 1 << 0;
/// Frame represents an error response.
pub const FLAG_ERROR: u8 = 1 << 1;

/// Maximum peer client name length in a handshake (1 KiB).
const MAX_CLIENT_NAME_LEN: usize = 1024;

/// Maximum framed payload size on stream transports (16 MiB).
pub const MAX_FRAME_PAYLOAD_LEN: usize = 16 * 1024 * 1024;

/// Versioned IPC connection handshake exchanged before any frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handshake {
    /// Fixed 4-byte wire magic (`b"CRST"`).
    pub magic: [u8; 4],
    /// Protocol major version; mismatch fails fast.
    pub proto_major: u16,
    /// Protocol minor version; backward compatible within same major.
    pub proto_minor: u16,
    /// Connecting peer or service identifier.
    pub client_name: String,
}

impl Handshake {
    /// Construct a handshake advertising [`IPC_PROTO_MAJOR`].[`IPC_PROTO_MINOR`].
    pub fn new(client_name: impl Into<String>) -> Self {
        Self {
            magic: IPC_MAGIC,
            proto_major: IPC_PROTO_MAJOR,
            proto_minor: IPC_PROTO_MINOR,
            client_name: client_name.into(),
        }
    }

    /// Construct a handshake with an explicit protocol version (for compatibility testing).
    pub fn with_version(
        proto_major: u16,
        proto_minor: u16,
        client_name: impl Into<String>,
    ) -> Self {
        Self {
            magic: IPC_MAGIC,
            proto_major,
            proto_minor,
            client_name: client_name.into(),
        }
    }

    /// Encode and write this handshake to `writer`.
    pub fn write_to<W: Write>(&self, writer: &mut W) -> Result<(), IpcError> {
        let name_bytes = self.client_name.as_bytes();
        if name_bytes.len() > MAX_CLIENT_NAME_LEN {
            return Err(IpcError::InvalidHandshake(format!(
                "client name exceeds {MAX_CLIENT_NAME_LEN} bytes"
            )));
        }
        let name_len = name_bytes.len() as u16;
        let mut header = [0u8; 10];
        header[..4].copy_from_slice(&self.magic);
        header[4..6].copy_from_slice(&self.proto_major.to_be_bytes());
        header[6..8].copy_from_slice(&self.proto_minor.to_be_bytes());
        header[8..10].copy_from_slice(&name_len.to_be_bytes());
        writer.write_all(&header)?;
        writer.write_all(name_bytes)?;
        writer.flush()?;
        Ok(())
    }

    /// Read and decode a peer handshake from `reader`.
    pub fn read_from<R: Read>(reader: &mut R) -> Result<Self, IpcError> {
        let mut header = [0u8; 10];
        reader.read_exact(&mut header)?;
        let magic: [u8; 4] = [header[0], header[1], header[2], header[3]];
        if magic != IPC_MAGIC {
            return Err(IpcError::InvalidMagic(magic));
        }
        let proto_major = u16::from_be_bytes([header[4], header[5]]);
        let proto_minor = u16::from_be_bytes([header[6], header[7]]);
        let name_len = usize::from(u16::from_be_bytes([header[8], header[9]]));
        if name_len > MAX_CLIENT_NAME_LEN {
            return Err(IpcError::InvalidHandshake(format!(
                "peer client name length {name_len} exceeds {MAX_CLIENT_NAME_LEN}"
            )));
        }
        let mut name_buf = vec![0u8; name_len];
        reader.read_exact(&mut name_buf)?;
        let client_name = String::from_utf8(name_buf)
            .map_err(|err| IpcError::InvalidHandshake(err.to_string()))?;
        Ok(Self {
            magic,
            proto_major,
            proto_minor,
            client_name,
        })
    }

    /// Validate that `peer` matches `self.magic` and `self.proto_major`.
    pub fn validate_peer(&self, peer: &Handshake) -> Result<(), IpcError> {
        if peer.magic != IPC_MAGIC {
            return Err(IpcError::InvalidMagic(peer.magic));
        }
        if peer.proto_major != self.proto_major {
            return Err(IpcError::IncompatibleProtocol {
                expected_major: self.proto_major,
                expected_minor: self.proto_minor,
                found_major: peer.proto_major,
                found_minor: peer.proto_minor,
                peer: peer.client_name.clone(),
            });
        }
        Ok(())
    }
}

/// Binary IPC frame transported across UDS, TLS, or `shm://` rings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Logical topic identifier (`TOPIC_*`).
    pub topic_id: u16,
    /// Bitmask flags (`FLAG_*`).
    pub flags: u8,
    /// Raw frame payload.
    pub payload: Vec<u8>,
}

impl Frame {
    /// Write length-prefixed binary frame: `[u32 len][u16 topic_id][u8 flags][payload]`.
    pub fn write_to<W: Write>(&self, writer: &mut W) -> Result<(), IpcError> {
        if self.payload.len() > MAX_FRAME_PAYLOAD_LEN {
            return Err(IpcError::FrameTooLarge {
                size: self.payload.len(),
                max: MAX_FRAME_PAYLOAD_LEN,
            });
        }
        let body_len =
            u32::try_from(self.payload.len() + 3).map_err(|_| IpcError::FrameTooLarge {
                size: self.payload.len(),
                max: MAX_FRAME_PAYLOAD_LEN,
            })?;
        let mut header = [0u8; 7];
        header[..4].copy_from_slice(&body_len.to_be_bytes());
        header[4..6].copy_from_slice(&self.topic_id.to_be_bytes());
        header[6] = self.flags;
        writer.write_all(&header)?;
        writer.write_all(&self.payload)?;
        writer.flush()?;
        Ok(())
    }

    /// Read length-prefixed binary frame from `reader`.
    ///
    /// Not resumable: if `reader` fails (e.g. a read timeout) after consuming part of a frame,
    /// those bytes are lost and the stream is desynchronised. Use
    /// [`FrameConn::recv_frame`](crate::FrameConn::recv_frame), which keeps partial frames
    /// across timeouts, for streams with read timeouts.
    pub fn read_from<R: Read>(reader: &mut R) -> Result<Self, IpcError> {
        let mut len_buf = [0u8; 4];
        reader.read_exact(&mut len_buf)?;
        Self::read_frame_body(reader, len_buf)
    }

    /// Read the next frame, returning `Ok(None)` on clean EOF at a frame boundary.
    ///
    /// Not resumable, see [`Frame::read_from`].
    pub fn try_read_from<R: Read>(reader: &mut R) -> Result<Option<Self>, IpcError> {
        let mut len_buf = [0u8; 4];
        loop {
            match reader.read(&mut len_buf[..1]) {
                Ok(0) => return Ok(None),
                Ok(_) => break,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                // rustls reports a TCP close without close_notify as UnexpectedEof.
                Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
                Err(err) => return Err(IpcError::Io(err)),
            }
        }
        reader.read_exact(&mut len_buf[1..])?;
        Self::read_frame_body(reader, len_buf).map(Some)
    }

    /// Validate a big-endian body length prefix and return the payload length it implies.
    pub(crate) fn payload_len_from_prefix(len_buf: [u8; 4]) -> Result<usize, IpcError> {
        let body_len = usize::try_from(u32::from_be_bytes(len_buf))
            .map_err(|_| IpcError::MalformedFrame("frame length overflows usize".to_string()))?;
        if body_len < 3 {
            return Err(IpcError::MalformedFrame(format!(
                "frame body length {body_len} < minimum 3 bytes"
            )));
        }
        let payload_len = body_len - 3;
        if payload_len > MAX_FRAME_PAYLOAD_LEN {
            return Err(IpcError::FrameTooLarge {
                size: payload_len,
                max: MAX_FRAME_PAYLOAD_LEN,
            });
        }
        Ok(payload_len)
    }

    fn read_frame_body<R: Read>(reader: &mut R, len_buf: [u8; 4]) -> Result<Self, IpcError> {
        let payload_len = Self::payload_len_from_prefix(len_buf)?;
        let mut meta = [0u8; 3];
        reader.read_exact(&mut meta)?;
        let topic_id = u16::from_be_bytes([meta[0], meta[1]]);
        let flags = meta[2];
        let mut payload = vec![0u8; payload_len];
        reader.read_exact(&mut payload)?;
        Ok(Self {
            topic_id,
            flags,
            payload,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, ErrorKind};

    #[test]
    fn try_read_from_distinguishes_clean_eof_from_truncated_frame() {
        let frame = Frame {
            topic_id: TOPIC_EVENT,
            flags: FLAG_JSON,
            payload: br#"{"ok":true}"#.to_vec(),
        };
        let mut wire = Vec::new();
        frame.write_to(&mut wire).expect("write frame");

        let mut cursor = Cursor::new(wire.as_slice());
        assert_eq!(
            Frame::try_read_from(&mut cursor).expect("first frame"),
            Some(frame)
        );
        assert_eq!(Frame::try_read_from(&mut cursor).expect("clean eof"), None);

        for truncated_len in [1usize, 3, 4, 6, wire.len() - 1] {
            let mut truncated = Cursor::new(&wire[..truncated_len]);
            let err = Frame::try_read_from(&mut truncated)
                .expect_err("truncated frame must fail with UnexpectedEof");
            assert!(
                matches!(err, IpcError::Io(ref io_err) if io_err.kind() == ErrorKind::UnexpectedEof),
                "len={truncated_len}: expected UnexpectedEof, got {err:?}"
            );
        }
    }
}
