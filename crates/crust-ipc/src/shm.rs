use std::fs::{self, File, OpenOptions};
use std::mem::align_of;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering, fence};

use memmap2::{Mmap, MmapMut, MmapOptions};
use tempfile::NamedTempFile;

use crate::error::IpcError;
use crate::protocol::Frame;

const SHM_MAGIC: [u8; 4] = *b"CSHM";
const SHM_VERSION: u32 = 1;
const HEADER_SIZE: usize = 64;
const SLOT_HEADER_SIZE: usize = 16;
const HEADER_WRITE_SEQ_OFFSET: usize = 16;

/// Parse a `shm://<path>` URI into a filesystem path.
pub fn parse_shm_uri(uri: &str) -> Result<PathBuf, IpcError> {
    let Some(rest) = uri.strip_prefix("shm://") else {
        return Err(IpcError::InvalidShmUri(uri.to_string()));
    };
    if rest.is_empty() {
        return Err(IpcError::InvalidShmUri(uri.to_string()));
    }
    Ok(PathBuf::from(rest))
}

/// Resolve a `shm://` URI against `shm_dir`.
///
/// - Absolute URIs (`shm:///abs/path/ring.shm`) preserve the exact path untouched.
/// - Logical ring names (`shm://waveforms.shm`) resolve under `shm_dir` as a single safe filename
///   segment; traversal (`..`, `.`), multi-segment relative paths, empty names, and NUL bytes are
///   rejected.
pub fn resolve_shm_uri(uri: &str, shm_dir: &Path) -> Result<PathBuf, IpcError> {
    let Some(rest) = uri.strip_prefix("shm://") else {
        return Err(IpcError::InvalidShmUri(uri.to_string()));
    };
    if rest.is_empty() || rest.contains('\0') {
        return Err(IpcError::InvalidShmUri(uri.to_string()));
    }
    if rest.starts_with('/') {
        return Ok(PathBuf::from(rest));
    }
    if rest == "." || rest == ".." || rest.contains('/') || rest.contains('\\') {
        return Err(IpcError::InvalidShmUri(uri.to_string()));
    }
    Ok(shm_dir.join(rest))
}

fn allocate_shm_file(file: &File, total_size: u64, path: &Path) -> Result<(), IpcError> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;

        let len = libc::off_t::try_from(total_size).map_err(|_| IpcError::CorruptShm {
            path: path.to_path_buf(),
            reason: "SHM total size overflows off_t".to_string(),
        })?;
        // Use raw fallocate(2) rather than posix_fallocate(3), whose glibc fallback loops
        // zero-writing pwrite() calls on EOPNOTSUPP/ENOSYS.
        loop {
            // SAFETY: `file` owns a valid open fd; `offset = 0`, `len` fits `off_t`.
            let rc = unsafe { libc::fallocate(file.as_raw_fd(), 0, 0, len) };
            if rc == 0 {
                if file.metadata()?.len() != total_size {
                    file.set_len(total_size)?;
                }
                return Ok(());
            }
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::EOPNOTSUPP | libc::ENOSYS) => {
                    file.set_len(total_size)?;
                    return Ok(());
                }
                _ => return Err(IpcError::Io(err)),
            }
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = path;
        file.set_len(total_size)?;
        Ok(())
    }
}

/// Result of a lock-free non-blocking read from [`ShmRingReader`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadOutcome {
    /// A complete frame was copied out cleanly.
    Frame(Frame),
    /// Reader is caught up with writer head.
    Empty,
    /// Writer wrapped around faster than reader; cursor resynchronized with `missed` frames skipped.
    ///
    /// Contract: a real overrun always reports `missed >= 1`; `missed == 0` means only that the
    /// writer recreated the ring (restart) and the number of lost frames is unknown. Consumers
    /// (e.g. seedcrust `crust-recordstream`) rely on this to detect writer restarts.
    OverrunGap {
        /// Number of frames skipped to resynchronize.
        missed: u64,
    },
}

fn slot_stride_for(slot_data_capacity: u32, path: &Path) -> Result<usize, IpcError> {
    let cap = usize::try_from(slot_data_capacity).map_err(|_| IpcError::CorruptShm {
        path: path.to_path_buf(),
        reason: "slot_data_capacity overflows usize".to_string(),
    })?;
    let raw = SLOT_HEADER_SIZE
        .checked_add(cap)
        .and_then(|v| v.checked_add(7))
        .ok_or_else(|| IpcError::CorruptShm {
            path: path.to_path_buf(),
            reason: "slot stride calculation overflowed".to_string(),
        })?;
    Ok(raw & !7)
}

fn expected_shm_len(slot_count: u32, slot_stride: usize, path: &Path) -> Result<usize, IpcError> {
    let count = usize::try_from(slot_count).map_err(|_| IpcError::CorruptShm {
        path: path.to_path_buf(),
        reason: "slot_count overflows usize".to_string(),
    })?;
    let slots_bytes = count
        .checked_mul(slot_stride)
        .ok_or_else(|| IpcError::CorruptShm {
            path: path.to_path_buf(),
            reason: "SHM slot table size overflowed".to_string(),
        })?;
    HEADER_SIZE
        .checked_add(slots_bytes)
        .ok_or_else(|| IpcError::CorruptShm {
            path: path.to_path_buf(),
            reason: "SHM total size overflowed".to_string(),
        })
}

fn slot_offset(idx: usize, slot_stride: usize, path: &Path) -> Result<usize, IpcError> {
    idx.checked_mul(slot_stride)
        .and_then(|off| HEADER_SIZE.checked_add(off))
        .ok_or_else(|| IpcError::CorruptShm {
            path: path.to_path_buf(),
            reason: "SHM slot offset overflowed".to_string(),
        })
}

fn committed_tag(seq: u64) -> u64 {
    seq.saturating_add(1).saturating_mul(2)
}

fn writing_tag(seq: u64) -> u64 {
    seq.saturating_mul(2).saturating_add(1)
}

fn atomic_u64_ref<'a>(
    bytes: &'a [u8],
    offset: usize,
    path: &Path,
) -> Result<&'a AtomicU64, IpcError> {
    let end = offset
        .checked_add(std::mem::size_of::<AtomicU64>())
        .ok_or_else(|| IpcError::CorruptShm {
            path: path.to_path_buf(),
            reason: "atomic offset overflowed".to_string(),
        })?;
    if end > bytes.len() {
        return Err(IpcError::CorruptShm {
            path: path.to_path_buf(),
            reason: "atomic offset out of bounds".to_string(),
        });
    }
    // SAFETY: `offset` is bounds-checked within `bytes`, so `bytes.as_ptr().add(offset)`
    // stays within the mapped allocation.
    let ptr = unsafe { bytes.as_ptr().add(offset) };
    if !(ptr as usize).is_multiple_of(align_of::<AtomicU64>()) {
        return Err(IpcError::CorruptShm {
            path: path.to_path_buf(),
            reason: "unaligned AtomicU64 offset in mmap".to_string(),
        });
    }
    // SAFETY: `ptr` is bounds-checked within `bytes`, properly 8-byte aligned,
    // and valid for the lifetime `'a` of the immutable mmap borrow.
    Ok(unsafe { &*(ptr as *const AtomicU64) })
}

/// Single-writer `mmap`-backed circular ringbuffer (typically under `CrustRoot::shm_dir()` or `var/run/`).
///
/// Writers never block on slow or crashed readers; slot generation tags (`AtomicU64`)
/// let readers detect overwrites lock-free.
pub struct ShmRingWriter {
    path: PathBuf,
    mmap: MmapMut,
    slot_count: u32,
    slot_data_capacity: u32,
    slot_stride: usize,
    next_seq: u64,
}

impl ShmRingWriter {
    /// Create or reinitialize a shared-memory ringbuffer file with `slot_count` slots.
    pub fn create(
        path: impl AsRef<Path>,
        slot_count: u32,
        slot_data_capacity: u32,
    ) -> Result<Self, IpcError> {
        let path = path.as_ref().to_path_buf();
        if slot_count < 2 || slot_data_capacity == 0 {
            return Err(IpcError::CorruptShm {
                path,
                reason: "slot_count must be >= 2 and slot_data_capacity > 0".to_string(),
            });
        }
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        fs::create_dir_all(parent)?;

        let slot_stride = slot_stride_for(slot_data_capacity, &path)?;
        let total_size = expected_shm_len(slot_count, slot_stride, &path)?;
        let total_size_u64 = u64::try_from(total_size).map_err(|_| IpcError::CorruptShm {
            path: path.clone(),
            reason: "SHM total size overflows u64".to_string(),
        })?;

        // Initialize a fresh temp file in the target directory, then atomically rename it over
        // `path` so active readers keep their existing inode without SIGBUS.
        let tmp = NamedTempFile::new_in(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        allocate_shm_file(tmp.as_file(), total_size_u64, &path)?;

        // SAFETY: `tmp` was just allocated to `total_size` and is exclusively initialized here
        // before being atomically persisted to `path`.
        let mut mmap = unsafe { MmapOptions::new().len(total_size).map_mut(tmp.as_file())? };
        // Fresh file pages beyond the header already read as zero (tag 0 is never valid);
        // zero only the 64-byte header without msync/fsync startup write amplification.
        mmap[0..HEADER_SIZE].fill(0);
        mmap[0..4].copy_from_slice(&SHM_MAGIC);
        mmap[4..8].copy_from_slice(&SHM_VERSION.to_le_bytes());
        mmap[8..12].copy_from_slice(&slot_count.to_le_bytes());
        mmap[12..16].copy_from_slice(&slot_data_capacity.to_le_bytes());
        tmp.persist(&path).map_err(|err| err.error)?;

        Ok(Self {
            path,
            mmap,
            slot_count,
            slot_data_capacity,
            slot_stride,
            next_seq: 0,
        })
    }

    /// Write a frame into the next ring slot without blocking, returning its sequence number.
    pub fn write_frame(&mut self, frame: &Frame) -> Result<u64, IpcError> {
        let max = self.slot_data_capacity as usize;
        if frame.payload.len() > max {
            return Err(IpcError::FrameTooLarge {
                size: frame.payload.len(),
                max,
            });
        }

        let seq = self.next_seq;
        let idx = (seq % u64::from(self.slot_count)) as usize;
        let slot_off = slot_offset(idx, self.slot_stride, &self.path)?;

        // 1. Mark slot as in-progress with odd generation tag
        atomic_u64_ref(&self.mmap, slot_off, &self.path)?
            .store(writing_tag(seq), Ordering::Release);
        fence(Ordering::Release);

        // 2. Write slot metadata + payload
        let payload_len = frame.payload.len() as u32;
        self.mmap[slot_off + 8..slot_off + 10].copy_from_slice(&frame.topic_id.to_le_bytes());
        self.mmap[slot_off + 10] = frame.flags;
        self.mmap[slot_off + 11] = 0;
        self.mmap[slot_off + 12..slot_off + 16].copy_from_slice(&payload_len.to_le_bytes());
        let data_start =
            slot_off
                .checked_add(SLOT_HEADER_SIZE)
                .ok_or_else(|| IpcError::CorruptShm {
                    path: self.path.clone(),
                    reason: "SHM payload start offset overflowed".to_string(),
                })?;
        let data_end =
            data_start
                .checked_add(frame.payload.len())
                .ok_or_else(|| IpcError::CorruptShm {
                    path: self.path.clone(),
                    reason: "SHM payload end offset overflowed".to_string(),
                })?;
        self.mmap[data_start..data_end].copy_from_slice(&frame.payload);

        // 3. Publish slot commit tag and advance global write sequence
        atomic_u64_ref(&self.mmap, slot_off, &self.path)?
            .store(committed_tag(seq), Ordering::Release);
        atomic_u64_ref(&self.mmap, HEADER_WRITE_SEQ_OFFSET, &self.path)?
            .store(seq + 1, Ordering::Release);

        self.next_seq = seq + 1;
        Ok(seq)
    }

    /// Current committed sequence count written so far.
    pub fn write_seq(&self) -> u64 {
        self.next_seq
    }
}

/// Lock-free read-only `mmap` consumer attached to a [`ShmRingWriter`] backing file.
pub struct ShmRingReader {
    path: PathBuf,
    mmap: Mmap,
    slot_count: u32,
    slot_data_capacity: u32,
    slot_stride: usize,
    next_seq: u64,
    overrun_headroom: u32,
    /// `(st_dev, st_ino)` of the mapped file, to notice when a restarted writer replaces it.
    file_id: (u64, u64),
}

#[cfg(unix)]
fn file_id(meta: &fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

#[cfg(not(unix))]
fn file_id(_meta: &fs::Metadata) -> (u64, u64) {
    (0, 0)
}

impl ShmRingReader {
    /// Open an existing `mmap` ringbuffer file read-only (`PROT_READ | MAP_SHARED`).
    ///
    /// On Unix, opens with `O_NOFOLLOW` so symlinks at the ringbuffer path are rejected atomically.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, IpcError> {
        let path = path.as_ref().to_path_buf();
        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&path)?
        };
        #[cfg(not(unix))]
        let file = File::open(&path)?;
        let file_id = file_id(&file.metadata()?);
        // SAFETY: Reader opens the backing file read-only and synchronizes all slot accesses
        // via atomic release/acquire sequence tags.
        let mmap = unsafe { MmapOptions::new().map(&file)? };
        if mmap.len() < HEADER_SIZE {
            return Err(IpcError::CorruptShm {
                path,
                reason: "file smaller than 64-byte SHM header".to_string(),
            });
        }
        if mmap[0..4] != SHM_MAGIC {
            return Err(IpcError::CorruptShm {
                path,
                reason: "invalid SHM magic".to_string(),
            });
        }
        let version = u32::from_le_bytes([mmap[4], mmap[5], mmap[6], mmap[7]]);
        if version != SHM_VERSION {
            return Err(IpcError::CorruptShm {
                path,
                reason: format!("unsupported SHM version {version}"),
            });
        }
        let slot_count = u32::from_le_bytes([mmap[8], mmap[9], mmap[10], mmap[11]]);
        let slot_data_capacity = u32::from_le_bytes([mmap[12], mmap[13], mmap[14], mmap[15]]);
        if slot_count < 2 || slot_data_capacity == 0 {
            return Err(IpcError::CorruptShm {
                path,
                reason: "invalid slot geometry".to_string(),
            });
        }
        let slot_stride = slot_stride_for(slot_data_capacity, &path)?;
        let expected_len = expected_shm_len(slot_count, slot_stride, &path)?;
        if mmap.len() < expected_len {
            return Err(IpcError::CorruptShm {
                path,
                reason: format!(
                    "truncated SHM file: {} bytes < expected {expected_len}",
                    mmap.len()
                ),
            });
        }

        let head = atomic_u64_ref(&mmap, HEADER_WRITE_SEQ_OFFSET, &path)?.load(Ordering::Acquire);
        let start_seq = head.saturating_sub(u64::from(slot_count));

        Ok(Self {
            path,
            mmap,
            slot_count,
            slot_data_capacity,
            slot_stride,
            next_seq: start_seq,
            overrun_headroom: 0,
            file_id,
        })
    }

    /// Configure overrun recovery headroom in slots (clamped to [`Self::slot_count`]).
    pub fn with_overrun_headroom(mut self, slots: u32) -> Self {
        self.set_overrun_headroom(slots);
        self
    }

    /// Update overrun recovery headroom in slots (clamped to [`Self::slot_count`]).
    pub fn set_overrun_headroom(&mut self, slots: u32) {
        self.overrun_headroom = slots.min(self.slot_count);
    }

    /// Configured overrun recovery headroom in slots.
    pub fn overrun_headroom(&self) -> u32 {
        self.overrun_headroom
    }

    /// Total number of slots in the backing ringbuffer.
    pub fn slot_count(&self) -> u32 {
        self.slot_count
    }

    /// Atomically load the writer's committed head sequence number.
    pub fn head_seq(&self) -> Result<u64, IpcError> {
        Ok(
            atomic_u64_ref(&self.mmap, HEADER_WRITE_SEQ_OFFSET, &self.path)?
                .load(Ordering::Acquire),
        )
    }

    /// Advance the reader cursor monotonically to the writer's current head sequence.
    pub fn seek_to_head(&mut self) -> Result<u64, IpcError> {
        let head = self.head_seq()?;
        self.next_seq = head.max(self.next_seq);
        Ok(self.next_seq)
    }

    fn overrun_reset_seq(&self, head: u64) -> u64 {
        let cap = u64::from(self.slot_count);
        let retain = cap.saturating_sub(u64::from(self.overrun_headroom).min(cap));
        head.saturating_sub(retain)
            .max(self.next_seq.saturating_add(1))
    }

    fn recover_overrun(&mut self) -> Result<ReadOutcome, IpcError> {
        let new_head = self.head_seq()?;
        let new_next = self.overrun_reset_seq(new_head);
        let missed = new_next.saturating_sub(self.next_seq);
        self.next_seq = new_next;
        Ok(ReadOutcome::OverrunGap { missed })
    }

    fn recover_or_corrupt(
        &mut self,
        slot_off: usize,
        expected: u64,
        reason: impl Into<String>,
    ) -> Result<ReadOutcome, IpcError> {
        fence(Ordering::Acquire);
        let slot_seq_atomic = atomic_u64_ref(&self.mmap, slot_off, &self.path)?;
        if slot_seq_atomic.load(Ordering::Acquire) != expected {
            return self.recover_overrun();
        }
        Err(IpcError::CorruptShm {
            path: self.path.clone(),
            reason: reason.into(),
        })
    }

    /// Once caught up, switch to a ring file that a restarted writer renamed over `path`.
    ///
    /// Returns `OverrunGap { missed: 0 }` on switch: frames lost between the old writer's last
    /// commit and the new ring are not countable here, so consumers must reconcile by their
    /// payload sequence (e.g. backfill) exactly as for any other gap.
    fn follow_replaced_writer(&mut self) -> Result<ReadOutcome, IpcError> {
        // A missing or unreadable path means the writer is mid-restart: keep the current mapping.
        let Ok(meta) = fs::symlink_metadata(&self.path) else {
            return Ok(ReadOutcome::Empty);
        };
        if file_id(&meta) == self.file_id {
            return Ok(ReadOutcome::Empty);
        }
        let headroom = self.overrun_headroom;
        *self = Self::open(&self.path)?.with_overrun_headroom(headroom);
        Ok(ReadOutcome::OverrunGap { missed: 0 })
    }

    /// Attempt to read the next frame without blocking or acquiring locks.
    ///
    /// When caught up on a ring whose writer has since recreated the file at the same path,
    /// the reader transparently reattaches to the new ring and reports `OverrunGap`.
    pub fn try_read(&mut self) -> Result<ReadOutcome, IpcError> {
        let head = self.head_seq()?;
        if self.next_seq >= head {
            return self.follow_replaced_writer();
        }

        let cap = u64::from(self.slot_count);
        if head - self.next_seq > cap {
            let new_next = self.overrun_reset_seq(head);
            let missed = new_next.saturating_sub(self.next_seq);
            self.next_seq = new_next;
            return Ok(ReadOutcome::OverrunGap { missed });
        }

        let seq = self.next_seq;
        let idx = (seq % cap) as usize;
        let slot_off = slot_offset(idx, self.slot_stride, &self.path)?;
        let pre_tag = atomic_u64_ref(&self.mmap, slot_off, &self.path)?.load(Ordering::Acquire);

        let expected = committed_tag(seq);
        if pre_tag != expected {
            return self.recover_overrun();
        }

        let topic_id = u16::from_le_bytes([self.mmap[slot_off + 8], self.mmap[slot_off + 9]]);
        let flags = self.mmap[slot_off + 10];
        let payload_len = u32::from_le_bytes([
            self.mmap[slot_off + 12],
            self.mmap[slot_off + 13],
            self.mmap[slot_off + 14],
            self.mmap[slot_off + 15],
        ]) as usize;

        if payload_len > self.slot_data_capacity as usize {
            return self.recover_or_corrupt(
                slot_off,
                expected,
                format!("slot payload length {payload_len} exceeds capacity"),
            );
        }

        let Some(data_start) = slot_off.checked_add(SLOT_HEADER_SIZE) else {
            return Err(IpcError::CorruptShm {
                path: self.path.clone(),
                reason: "slot payload start offset overflowed".to_string(),
            });
        };
        let Some(data_end) = data_start.checked_add(payload_len) else {
            return self.recover_or_corrupt(
                slot_off,
                expected,
                "slot payload end offset overflowed",
            );
        };
        let Some(payload_slice) = self.mmap.get(data_start..data_end) else {
            return self.recover_or_corrupt(slot_off, expected, "slot payload range out of bounds");
        };
        let payload = payload_slice.to_vec();

        fence(Ordering::Acquire);
        if atomic_u64_ref(&self.mmap, slot_off, &self.path)?.load(Ordering::Acquire) != expected {
            return self.recover_overrun();
        }

        self.next_seq = seq + 1;
        Ok(ReadOutcome::Frame(Frame {
            topic_id,
            flags,
            payload,
        }))
    }

    /// Next sequence number this reader expects to consume.
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{FLAG_NONE, TOPIC_WAVEFORM};
    use tempfile::TempDir;

    #[test]
    fn single_slot_contention_recovers_oldest_valid_slot_instead_of_discarding_buffer() {
        let dir = TempDir::new().expect("tempdir");
        let shm_path = dir.path().join("race.shm");

        let mut writer = ShmRingWriter::create(&shm_path, 8, 64).expect("create");
        for i in 0..8u32 {
            writer
                .write_frame(&Frame {
                    topic_id: TOPIC_WAVEFORM,
                    flags: FLAG_NONE,
                    payload: format!("pkt-{i}").into_bytes(),
                })
                .expect("write");
        }

        let mut reader = ShmRingReader::open(&shm_path).expect("open");
        assert_eq!(reader.next_seq(), 0);

        // Simulate writer beginning to overwrite slot 0 (seq = 8) while head is still 8:
        // slots 1..8 remain intact and must not be discarded.
        let slot0_off = slot_offset(0, writer.slot_stride, &shm_path).expect("slot 0 offset");
        atomic_u64_ref(&writer.mmap, slot0_off, &shm_path)
            .expect("slot 0 atomic")
            .store(writing_tag(8), Ordering::Release);

        assert_eq!(
            reader.try_read().expect("overrun gap"),
            ReadOutcome::OverrunGap { missed: 1 }
        );
        assert_eq!(reader.next_seq(), 1);

        for i in 1..8u32 {
            match reader.try_read().expect("read surviving slot") {
                ReadOutcome::Frame(frame) => {
                    assert_eq!(frame.payload, format!("pkt-{i}").as_bytes());
                }
                other => panic!("expected pkt-{i}, got {other:?}"),
            }
        }
        assert_eq!(reader.try_read().expect("caught up"), ReadOutcome::Empty);
    }

    #[test]
    fn overrun_headroom_prevents_zero_slack_thrashing() {
        let dir = TempDir::new().expect("tempdir");
        let shm_path = dir.path().join("thrash.shm");
        let mut writer = ShmRingWriter::create(&shm_path, 8, 64).expect("create");
        let mut zero_slack_reader = ShmRingReader::open(&shm_path).expect("open zero-slack");
        let mut headroom_reader = ShmRingReader::open(&shm_path)
            .expect("open headroom")
            .with_overrun_headroom(4);

        for i in 0..12u32 {
            writer
                .write_frame(&Frame {
                    topic_id: TOPIC_WAVEFORM,
                    flags: FLAG_NONE,
                    payload: format!("pkt-{i}").into_bytes(),
                })
                .expect("write");
        }

        assert_eq!(
            zero_slack_reader.try_read().expect("zero-slack overrun"),
            ReadOutcome::OverrunGap { missed: 4 }
        );
        assert_eq!(
            headroom_reader.try_read().expect("headroom overrun"),
            ReadOutcome::OverrunGap { missed: 8 }
        );

        // 1 concurrent write immediately re-triggers OverrunGap on headroom=0.
        writer
            .write_frame(&Frame {
                topic_id: TOPIC_WAVEFORM,
                flags: FLAG_NONE,
                payload: b"pkt-12".to_vec(),
            })
            .expect("concurrent write 12");
        assert_eq!(
            zero_slack_reader
                .try_read()
                .expect("zero-slack thrashes immediately"),
            ReadOutcome::OverrunGap { missed: 1 }
        );

        // Up to 4 concurrent writes (12..16) are absorbed cleanly with headroom=4.
        for i in 13..16u32 {
            writer
                .write_frame(&Frame {
                    topic_id: TOPIC_WAVEFORM,
                    flags: FLAG_NONE,
                    payload: format!("pkt-{i}").into_bytes(),
                })
                .expect("concurrent write");
        }

        for i in 8..16u32 {
            match headroom_reader.try_read().expect("read surviving frame") {
                ReadOutcome::Frame(f) => assert_eq!(f.payload, format!("pkt-{i}").as_bytes()),
                other => panic!("expected pkt-{i}, got {other:?}"),
            }
        }
        assert_eq!(
            headroom_reader.try_read().expect("caught up"),
            ReadOutcome::Empty
        );
    }

    #[test]
    fn overrun_headroom_clamps_to_slot_count_and_skips_to_head() {
        let dir = TempDir::new().expect("tempdir");
        let shm_path = dir.path().join("clamp.shm");
        let mut writer = ShmRingWriter::create(&shm_path, 8, 64).expect("create");

        let mut reader = ShmRingReader::open(&shm_path)
            .expect("open")
            .with_overrun_headroom(100);
        assert_eq!(reader.slot_count(), 8);
        assert_eq!(reader.overrun_headroom(), 8);

        reader.set_overrun_headroom(3);
        assert_eq!(reader.overrun_headroom(), 3);
        reader.set_overrun_headroom(8);
        assert_eq!(reader.overrun_headroom(), 8);

        for i in 0..12u32 {
            writer
                .write_frame(&Frame {
                    topic_id: TOPIC_WAVEFORM,
                    flags: FLAG_NONE,
                    payload: format!("pkt-{i}").into_bytes(),
                })
                .expect("write");
        }

        assert_eq!(
            reader.try_read().expect("clamped overrun"),
            ReadOutcome::OverrunGap { missed: 12 }
        );
        assert_eq!(reader.next_seq(), 12);
        assert_eq!(
            reader.try_read().expect("empty at head"),
            ReadOutcome::Empty
        );

        writer
            .write_frame(&Frame {
                topic_id: TOPIC_WAVEFORM,
                flags: FLAG_NONE,
                payload: b"pkt-12".to_vec(),
            })
            .expect("write post-overrun");
        match reader.try_read().expect("read post-overrun") {
            ReadOutcome::Frame(f) => assert_eq!(f.payload, b"pkt-12"),
            other => panic!("expected pkt-12, got {other:?}"),
        }
    }

    #[test]
    fn recover_overrun_honors_nonzero_overrun_headroom() {
        let dir = TempDir::new().expect("tempdir");
        let shm_path = dir.path().join("recover_headroom.shm");
        let mut writer = ShmRingWriter::create(&shm_path, 8, 64).expect("create");
        for i in 0..8u32 {
            writer
                .write_frame(&Frame {
                    topic_id: TOPIC_WAVEFORM,
                    flags: FLAG_NONE,
                    payload: format!("pkt-{i}").into_bytes(),
                })
                .expect("write");
        }

        let mut reader = ShmRingReader::open(&shm_path)
            .expect("open")
            .with_overrun_headroom(4);

        // Simulate writer beginning to overwrite slot 0 (seq = 8) before header head advances.
        let slot0_off = slot_offset(0, writer.slot_stride, &shm_path).expect("slot 0 offset");
        atomic_u64_ref(&writer.mmap, slot0_off, &shm_path)
            .expect("slot 0 atomic")
            .store(writing_tag(8), Ordering::Release);

        assert_eq!(
            reader.try_read().expect("recover overrun"),
            ReadOutcome::OverrunGap { missed: 4 }
        );
        assert_eq!(reader.next_seq(), 4);

        for i in 4..8u32 {
            match reader.try_read().expect("read surviving slot") {
                ReadOutcome::Frame(frame) => {
                    assert_eq!(frame.payload, format!("pkt-{i}").as_bytes());
                }
                other => panic!("expected pkt-{i}, got {other:?}"),
            }
        }
        assert_eq!(reader.try_read().expect("caught up"), ReadOutcome::Empty);
    }

    #[test]
    fn reader_follows_writer_restart_with_overrun_gap_then_new_frames() {
        let dir = TempDir::new().expect("tempdir");
        let shm_path = dir.path().join("restart-follow.shm");
        let frame = |s: &str| Frame {
            topic_id: TOPIC_WAVEFORM,
            flags: FLAG_NONE,
            payload: s.as_bytes().to_vec(),
        };

        let mut writer = ShmRingWriter::create(&shm_path, 8, 64).expect("create");
        writer.write_frame(&frame("old-0")).expect("write old-0");
        let mut reader = ShmRingReader::open(&shm_path).expect("open");
        assert_eq!(
            reader.try_read().expect("old-0"),
            ReadOutcome::Frame(frame("old-0"))
        );
        writer.write_frame(&frame("old-1")).expect("write old-1");

        // Writer process restarts: it recreates the ring file at the same path.
        drop(writer);
        let mut writer = ShmRingWriter::create(&shm_path, 8, 64).expect("recreate");
        writer.write_frame(&frame("new-0")).expect("write new-0");
        writer.write_frame(&frame("new-1")).expect("write new-1");

        // Frames already published in the old ring are drained first.
        assert_eq!(
            reader.try_read().expect("old-1"),
            ReadOutcome::Frame(frame("old-1"))
        );
        // Then the reader reports the discontinuity and follows the new ring.
        assert_eq!(
            reader.try_read().expect("restart gap"),
            ReadOutcome::OverrunGap { missed: 0 }
        );
        assert_eq!(
            reader.try_read().expect("new-0"),
            ReadOutcome::Frame(frame("new-0"))
        );
        assert_eq!(
            reader.try_read().expect("new-1"),
            ReadOutcome::Frame(frame("new-1"))
        );
        assert_eq!(reader.try_read().expect("caught up"), ReadOutcome::Empty);

        // While the writer is between unlink and recreate, the reader keeps its mapping.
        fs::remove_file(&shm_path).expect("unlink");
        assert_eq!(reader.try_read().expect("no file"), ReadOutcome::Empty);
    }

    #[test]
    fn head_seq_and_seek_to_head_advance_monotonically() {
        let dir = TempDir::new().expect("tempdir");
        let shm_path = dir.path().join("seek.shm");
        let mut writer = ShmRingWriter::create(&shm_path, 8, 64).expect("create");
        let mut reader = ShmRingReader::open(&shm_path).expect("open");

        assert_eq!(reader.slot_count(), 8);
        assert_eq!(reader.overrun_headroom(), 0);
        assert_eq!(reader.head_seq().expect("initial head"), 0);
        assert_eq!(reader.seek_to_head().expect("seek empty"), 0);

        for i in 0..5u32 {
            writer
                .write_frame(&Frame {
                    topic_id: TOPIC_WAVEFORM,
                    flags: FLAG_NONE,
                    payload: format!("pkt-{i}").into_bytes(),
                })
                .expect("write");
        }
        assert_eq!(reader.head_seq().expect("head after 5"), 5);
        assert_eq!(reader.next_seq(), 0);

        assert_eq!(reader.seek_to_head().expect("seek to 5"), 5);
        assert_eq!(reader.next_seq(), 5);
        assert_eq!(
            reader.try_read().expect("empty after seek"),
            ReadOutcome::Empty
        );
        // Repeating seek_to_head with no new writes stays monotonic at 5.
        assert_eq!(reader.seek_to_head().expect("monotonic seek"), 5);

        writer
            .write_frame(&Frame {
                topic_id: TOPIC_WAVEFORM,
                flags: FLAG_NONE,
                payload: b"pkt-5".to_vec(),
            })
            .expect("write pkt-5");
        assert_eq!(reader.head_seq().expect("head after 6"), 6);
        match reader.try_read().expect("read pkt-5") {
            ReadOutcome::Frame(f) => assert_eq!(f.payload, b"pkt-5"),
            other => panic!("expected pkt-5, got {other:?}"),
        }
        assert_eq!(reader.try_read().expect("caught up"), ReadOutcome::Empty);
    }

    #[cfg(target_os = "linux")]
    fn read_proc_self_io_write_bytes() -> Option<u64> {
        let content = fs::read_to_string("/proc/self/io").ok()?;
        for line in content.lines() {
            if let Some(val) = line.strip_prefix("write_bytes:") {
                return val.trim().parse::<u64>().ok();
            }
        }
        None
    }

    #[cfg(target_os = "linux")]
    fn is_tmpfs_path(path: &Path) -> bool {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statfs(c_path.as_ptr(), &mut st) } != 0 {
            return false;
        }
        #[allow(clippy::unnecessary_cast)]
        {
            (st.f_type as u64) == (libc::TMPFS_MAGIC as u64)
        }
    }

    #[cfg(target_os = "linux")]
    fn dir_supports_fallocate(dir: &Path) -> bool {
        use std::os::fd::AsRawFd;
        let Ok(probe) = NamedTempFile::new_in(dir) else {
            return false;
        };
        // SAFETY: `probe` holds an open temporary file descriptor.
        let rc = unsafe { libc::fallocate(probe.as_file().as_raw_fd(), 0, 0, 4096) };
        rc == 0
    }

    #[cfg(unix)]
    #[test]
    fn shm_reader_open_rejects_symlink() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().expect("tempdir");
        let shm_path = dir.path().join("real.shm");
        let _writer = ShmRingWriter::create(&shm_path, 4, 64).expect("create");
        let link_path = dir.path().join("link.shm");
        symlink(&shm_path, &link_path).expect("create symlink");

        let err = match ShmRingReader::open(&link_path) {
            Ok(_) => panic!("ShmRingReader::open must reject symlink"),
            Err(err) => err,
        };
        assert!(
            matches!(err, IpcError::Io(ref io_err) if io_err.raw_os_error() == Some(libc::ELOOP)),
            "expected ELOOP on symlink open, got {err:?}"
        );
    }

    #[test]
    fn shm_create_avoids_startup_write_amplification_and_reserves_clean_ring() {
        // Place temp dir next to the test binary (typically ext4 in target/) when possible
        // so write_bytes amplification on disk-backed filesystems is exercised directly.
        let dir = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(tempfile::tempdir_in))
            .and_then(Result::ok)
            .unwrap_or_else(|| TempDir::new().expect("tempdir"));
        let shm_path = dir.path().join("startup_16mib.shm");

        let slot_count = 4096u32;
        let slot_cap = 4096u32;
        let expected_stride = slot_stride_for(slot_cap, &shm_path).expect("stride");
        let expected_len = expected_shm_len(slot_count, expected_stride, &shm_path).expect("len");

        #[cfg(target_os = "linux")]
        let write_bytes_before = read_proc_self_io_write_bytes();

        let mut writer =
            ShmRingWriter::create(&shm_path, slot_count, slot_cap).expect("create 16 MiB ring");

        #[cfg(target_os = "linux")]
        if let (Some(before), Some(after)) = (write_bytes_before, read_proc_self_io_write_bytes()) {
            let delta = after.saturating_sub(before);
            if !is_tmpfs_path(dir.path()) {
                assert!(
                    delta < 1024 * 1024,
                    "creating a ~16 MiB SHM ring triggered {delta} write_bytes (startup write amplification)"
                );
            }
        }

        let meta = fs::metadata(&shm_path).expect("metadata");
        assert_eq!(meta.len(), expected_len as u64);

        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
            #[cfg(target_os = "linux")]
            if dir_supports_fallocate(dir.path()) {
                assert!(
                    meta.blocks().saturating_mul(512) >= expected_len as u64,
                    "expected fallocate to reserve backing blocks (st_blocks={}, expected_len={expected_len})",
                    meta.blocks()
                );
            }
        }

        // Unwritten slot tags must read as 0.
        for idx in [0usize, 1, 2048, 4095] {
            let off = slot_offset(idx, writer.slot_stride, &shm_path).expect("slot off");
            let tag = atomic_u64_ref(&writer.mmap, off, &shm_path)
                .expect("tag ref")
                .load(Ordering::Acquire);
            assert_eq!(tag, 0, "unwritten slot {idx} tag must be 0");
        }

        let mut reader = ShmRingReader::open(&shm_path).expect("open reader");
        assert_eq!(reader.try_read().expect("empty"), ReadOutcome::Empty);

        writer
            .write_frame(&Frame {
                topic_id: TOPIC_WAVEFORM,
                flags: FLAG_NONE,
                payload: b"hello-shm".to_vec(),
            })
            .expect("write frame");
        match reader.try_read().expect("read frame") {
            ReadOutcome::Frame(f) => assert_eq!(f.payload, b"hello-shm"),
            other => panic!("expected frame, got {other:?}"),
        }
    }

    #[test]
    fn resolve_shm_uri_handles_absolute_logical_and_rejects_unsafe_paths() {
        let shm_dir = Path::new("/dev/shm/crustcomp-1000-0123456789abcdef");

        assert_eq!(
            resolve_shm_uri("shm:///opt/crustcomp/var/run/waveforms.shm", shm_dir)
                .expect("absolute uri"),
            PathBuf::from("/opt/crustcomp/var/run/waveforms.shm")
        );
        assert_eq!(
            resolve_shm_uri("shm://waveforms.shm", shm_dir).expect("logical ring"),
            shm_dir.join("waveforms.shm")
        );

        for bad in [
            "uds:///tmp/a.sock",
            "shm://",
            "shm://.",
            "shm://..",
            "shm://../escape",
            "shm://sub/file.shm",
            "shm://sub\\file.shm",
            "shm://ring\0name.shm",
            "shm:///abs/bad\0.shm",
        ] {
            let err = resolve_shm_uri(bad, shm_dir)
                .expect_err(&format!("expected InvalidShmUri for {bad:?}"));
            assert!(
                matches!(err, IpcError::InvalidShmUri(_)),
                "expected InvalidShmUri for {bad:?}, got {err:?}"
            );
        }
    }
}
