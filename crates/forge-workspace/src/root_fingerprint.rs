//! Canonical physical root-identity observation for Forge Workspaces.
//!
//! A Workspace root is bound to a persistent filesystem volume identity plus
//! its directory inode rather than to volatile runtime `st_dev` mount numbers.
//! On macOS APFS, `st_dev` can shift across reboots when disk enumeration order
//! changes even though the underlying APFS Volume UUID and directory inode are
//! unchanged. This module is the single authority for deriving both:
//! - stable v2 fingerprints (`BLAKE3` over versioned domain separator,
//!   persistent volume identity, and 64-bit little-endian inode), and
//! - legacy v1 fingerprints (`[st_dev_le || st_ino_le]`) solely for read-only
//!   inspection and fail-closed continuity verification of pre-v79 databases.

use std::fs;
use std::io;
use std::os::fd::BorrowedFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use forge_domain::WorkspaceRootFingerprint;
use rustix::fs::{FileType, Mode, OFlags, fstat, open};
use rustix::io::Errno;
use thiserror::Error;

const STABLE_V2_UUID_DOMAIN: &[u8] = b"heterarchy-forge:workspace-root-fingerprint:v2:uuid\0";
const STABLE_V2_FSID_DOMAIN: &[u8] = b"heterarchy-forge:workspace-root-fingerprint:v2:fsid\0";
const STABLE_V2_DEV_DOMAIN: &[u8] = b"heterarchy-forge:workspace-root-fingerprint:v2:dev\0";

/// Stored discriminant for the stable volume identity persisted in schema v79+.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i64)]
pub enum VolumeIdentityKind {
    /// 16-byte persistent filesystem/volume UUID (macOS `IOMedia` UUID, Linux `/dev/disk/by-uuid`).
    VolumeUuid = 1,
    /// 8-byte persistent filesystem `f_fsid` (Linux block/virtual filesystems without a block UUID).
    LinuxFsId = 2,
    /// 8-byte ephemeral runtime device number (Linux synthetic filesystems whose `f_fsid` is zero).
    EphemeralDevice = 3,
}

impl VolumeIdentityKind {
    pub const fn as_i64(self) -> i64 {
        self as i64
    }

    pub const fn from_i64(value: i64) -> Option<Self> {
        match value {
            1 => Some(Self::VolumeUuid),
            2 => Some(Self::LinuxFsId),
            3 => Some(Self::EphemeralDevice),
            _ => None,
        }
    }
}

/// Authoritative volume identity captured for a Workspace root directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VolumeIdentity {
    VolumeUuid([u8; 16]),
    LinuxFsId([u8; 8]),
    EphemeralDevice(u64),
}

impl VolumeIdentity {
    pub const fn kind(&self) -> VolumeIdentityKind {
        match self {
            Self::VolumeUuid(_) => VolumeIdentityKind::VolumeUuid,
            Self::LinuxFsId(_) => VolumeIdentityKind::LinuxFsId,
            Self::EphemeralDevice(_) => VolumeIdentityKind::EphemeralDevice,
        }
    }

    /// Encode the volume identity bytes for durable persistence in `workspace_root_binding`.
    pub fn to_stored_bytes(&self) -> Vec<u8> {
        match self {
            Self::VolumeUuid(bytes) => bytes.to_vec(),
            Self::LinuxFsId(bytes) => bytes.to_vec(),
            Self::EphemeralDevice(device) => device.to_le_bytes().to_vec(),
        }
    }

    /// Decode a persisted `(kind, bytes)` pair, rejecting nil UUIDs, zero Linux fsid, and wrong widths.
    pub fn from_stored(kind: VolumeIdentityKind, bytes: &[u8]) -> Option<Self> {
        match kind {
            VolumeIdentityKind::VolumeUuid => {
                let raw: [u8; 16] = bytes.try_into().ok()?;
                if raw == [0_u8; 16] {
                    return None;
                }
                Some(Self::VolumeUuid(raw))
            }
            VolumeIdentityKind::LinuxFsId => {
                let raw: [u8; 8] = bytes.try_into().ok()?;
                if raw == [0_u8; 8] {
                    return None;
                }
                Some(Self::LinuxFsId(raw))
            }
            VolumeIdentityKind::EphemeralDevice => {
                let raw: [u8; 8] = bytes.try_into().ok()?;
                Some(Self::EphemeralDevice(u64::from_le_bytes(raw)))
            }
        }
    }
}

/// Atomic observation of a Workspace root's stable v2 identity and legacy v1 fingerprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ObservedRootBinding {
    volume: VolumeIdentity,
    inode: u64,
    stable: WorkspaceRootFingerprint,
    legacy: WorkspaceRootFingerprint,
}

impl ObservedRootBinding {
    pub const fn volume(&self) -> VolumeIdentity {
        self.volume
    }

    pub const fn inode(&self) -> u64 {
        self.inode
    }

    pub const fn stable_fingerprint(&self) -> WorkspaceRootFingerprint {
        self.stable
    }

    pub const fn legacy_fingerprint(&self) -> WorkspaceRootFingerprint {
        self.legacy
    }
}

/// Typed failures while observing a Workspace root's physical identity.
#[derive(Debug, Error)]
pub enum RootFingerprintError {
    #[error("failed to read Workspace root fingerprint metadata {path}")]
    ReadMetadata {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("Workspace fingerprint root is a symlink: {0}")]
    RootIsSymlink(PathBuf),
    #[error("Workspace fingerprint root is not a directory: {0}")]
    RootNotDirectory(PathBuf),
    #[error("Workspace fingerprint root moved: stored={stored}, observed={observed}")]
    RootMoved { stored: PathBuf, observed: PathBuf },
    #[error("failed to open Workspace root {path}")]
    OpenRoot {
        path: PathBuf,
        #[source]
        source: Errno,
    },
    #[error("failed to inspect Workspace root descriptor {path}")]
    InspectDescriptor {
        path: PathBuf,
        #[source]
        source: Errno,
    },
    #[error("failed to inspect Workspace filesystem metadata {path}")]
    InspectFilesystem {
        path: PathBuf,
        #[source]
        source: Errno,
    },
    #[error("persistent volume identity is unavailable for Workspace root {path}: {detail}")]
    VolumeIdentityUnavailable { path: PathBuf, detail: String },
}

/// Derive the legacy v1 `[st_dev_le || st_ino_le]` fingerprint (pre-v79 schemas only).
pub fn derive_legacy_root_fingerprint(device: u64, inode: u64) -> WorkspaceRootFingerprint {
    let mut bytes = [0_u8; 16];
    bytes[..8].copy_from_slice(&device.to_le_bytes());
    bytes[8..].copy_from_slice(&inode.to_le_bytes());
    WorkspaceRootFingerprint::from_bytes(bytes)
}

/// Derive the canonical stable v2 16-byte fingerprint from persistent volume identity + inode.
pub fn derive_stable_root_fingerprint(
    volume: &VolumeIdentity,
    inode: u64,
) -> WorkspaceRootFingerprint {
    let mut hasher = blake3::Hasher::new();
    match volume {
        VolumeIdentity::VolumeUuid(uuid_bytes) => {
            hasher.update(STABLE_V2_UUID_DOMAIN);
            hasher.update(uuid_bytes);
        }
        VolumeIdentity::LinuxFsId(fsid_bytes) => {
            hasher.update(STABLE_V2_FSID_DOMAIN);
            hasher.update(fsid_bytes);
        }
        VolumeIdentity::EphemeralDevice(device) => {
            hasher.update(STABLE_V2_DEV_DOMAIN);
            hasher.update(&device.to_le_bytes());
        }
    }
    hasher.update(&inode.to_le_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest.as_bytes()[..16]);
    if bytes == [0_u8; 16] {
        bytes[0] = 1;
    }
    WorkspaceRootFingerprint::from_bytes(bytes)
}

/// Observe a canonical Workspace root's stable v2 fingerprint from its path.
pub fn observe_root_fingerprint(
    workspace_root: &Path,
) -> Result<WorkspaceRootFingerprint, RootFingerprintError> {
    observe_root_binding(workspace_root).map(|binding| binding.stable_fingerprint())
}

/// Observe a canonical Workspace root's complete physical binding (v2 + legacy v1) from its path.
pub fn observe_root_binding(
    workspace_root: &Path,
) -> Result<ObservedRootBinding, RootFingerprintError> {
    let metadata = fs::symlink_metadata(workspace_root).map_err(|source| {
        RootFingerprintError::ReadMetadata {
            path: workspace_root.to_path_buf(),
            source,
        }
    })?;
    if metadata.file_type().is_symlink() {
        return Err(RootFingerprintError::RootIsSymlink(
            workspace_root.to_path_buf(),
        ));
    }
    if !metadata.is_dir() {
        return Err(RootFingerprintError::RootNotDirectory(
            workspace_root.to_path_buf(),
        ));
    }
    let observed_root =
        fs::canonicalize(workspace_root).map_err(|source| RootFingerprintError::ReadMetadata {
            path: workspace_root.to_path_buf(),
            source,
        })?;
    if observed_root != workspace_root {
        return Err(RootFingerprintError::RootMoved {
            stored: workspace_root.to_path_buf(),
            observed: observed_root,
        });
    }

    let root_fd = open(
        workspace_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|source| RootFingerprintError::OpenRoot {
        path: workspace_root.to_path_buf(),
        source,
    })?;
    let binding = observe_root_binding_from_fd(std::os::fd::AsFd::as_fd(&root_fd), workspace_root)?;
    let expected_legacy = derive_legacy_root_fingerprint(metadata.dev(), metadata.ino());
    if binding.legacy_fingerprint() != expected_legacy {
        return Err(RootFingerprintError::VolumeIdentityUnavailable {
            path: workspace_root.to_path_buf(),
            detail: "Workspace root changed while observing physical identity".to_owned(),
        });
    }
    Ok(binding)
}

/// Observe a Workspace root's stable v2 fingerprint directly from an already-open directory fd.
pub fn observe_root_fingerprint_from_fd(
    fd: BorrowedFd<'_>,
    workspace_root: &Path,
) -> Result<WorkspaceRootFingerprint, RootFingerprintError> {
    observe_root_binding_from_fd(fd, workspace_root).map(|binding| binding.stable_fingerprint())
}

/// Observe a Workspace root's complete physical binding directly from an open directory fd.
pub fn observe_root_binding_from_fd(
    fd: BorrowedFd<'_>,
    workspace_root: &Path,
) -> Result<ObservedRootBinding, RootFingerprintError> {
    let descriptor = fstat(fd).map_err(|source| RootFingerprintError::InspectDescriptor {
        path: workspace_root.to_path_buf(),
        source,
    })?;
    if !FileType::from_raw_mode(descriptor.st_mode).is_dir() {
        return Err(RootFingerprintError::RootNotDirectory(
            workspace_root.to_path_buf(),
        ));
    }
    #[cfg(target_os = "linux")]
    let device = descriptor.st_dev;
    #[cfg(not(target_os = "linux"))]
    let device = u64::try_from(descriptor.st_dev).map_err(|_| {
        RootFingerprintError::VolumeIdentityUnavailable {
            path: workspace_root.to_path_buf(),
            detail: "descriptor st_dev was negative".to_owned(),
        }
    })?;
    let inode = descriptor.st_ino;

    let volume = platform::observe_volume_identity(fd, device, workspace_root)?;
    let stable = derive_stable_root_fingerprint(&volume, inode);
    let legacy = derive_legacy_root_fingerprint(device, inode);
    Ok(ObservedRootBinding {
        volume,
        inode,
        stable,
        legacy,
    })
}

/// Parse a canonical 36-byte hyphenated UUID (`8-4-4-4-12`), rejecting invalid syntax or nil.
fn parse_uuid_bytes(raw: &str) -> Option<[u8; 16]> {
    let bytes = raw.as_bytes();
    if bytes.len() != 36
        || bytes[8] != b'-'
        || bytes[13] != b'-'
        || bytes[18] != b'-'
        || bytes[23] != b'-'
    {
        return None;
    }
    let mut out = [0_u8; 16];
    let mut src = 0_usize;
    for slot in &mut out {
        if matches!(src, 8 | 13 | 18 | 23) {
            src += 1;
        }
        let high = decode_hex_nibble(bytes[src])?;
        let low = decode_hex_nibble(bytes[src + 1])?;
        *slot = (high << 4) | low;
        src += 2;
    }
    if out == [0_u8; 16] {
        return None;
    }
    Some(out)
}

fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use std::collections::{BTreeMap, HashMap};
    use std::ffi::OsStr;
    use std::fs;
    use std::io::Read;
    use std::os::fd::BorrowedFd;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::sync::{Mutex, OnceLock};
    use std::thread;
    use std::time::{Duration, Instant};

    use rustix::fs::fstatfs;

    use super::{RootFingerprintError, VolumeIdentity, parse_uuid_bytes};

    const MACOS_IOREG_PROGRAM: &str = "/usr/sbin/ioreg";
    const MAX_IOREG_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
    const IOREG_TIMEOUT: Duration = Duration::from_secs(5);
    const MAX_MOUNT_CACHE_ENTRIES: usize = 64;
    const MAX_PLIST_NESTING: usize = 64;

    #[derive(Debug, Clone, PartialEq, Eq, Hash)]
    struct MacMountCacheKey {
        device: u64,
        bsd_name: String,
        mount_point: Vec<u8>,
        fs_type: Vec<u8>,
        blocks: u64,
        block_size: u32,
        mount_root_ino: u64,
        mount_root_ctime: i64,
        mount_root_ctime_nsec: i64,
    }

    fn mount_cache() -> &'static Mutex<HashMap<MacMountCacheKey, [u8; 16]>> {
        static CACHE: OnceLock<Mutex<HashMap<MacMountCacheKey, [u8; 16]>>> = OnceLock::new();
        CACHE.get_or_init(|| Mutex::new(HashMap::new()))
    }

    pub(super) fn observe_volume_identity(
        fd: BorrowedFd<'_>,
        device: u64,
        workspace_root: &Path,
    ) -> Result<VolumeIdentity, RootFingerprintError> {
        let statfs = fstatfs(fd).map_err(|source| RootFingerprintError::InspectFilesystem {
            path: workspace_root.to_path_buf(),
            source,
        })?;
        let mount_from = c_char_array_to_bytes(&statfs.f_mntfromname);
        let mount_point = c_char_array_to_bytes(&statfs.f_mntonname);
        let fs_type = c_char_array_to_bytes(&statfs.f_fstypename);

        let bsd_name = parse_bsd_device_name(&mount_from).ok_or_else(|| {
            RootFingerprintError::VolumeIdentityUnavailable {
                path: workspace_root.to_path_buf(),
                detail: "filesystem mount source is not a local BSD disk device".to_owned(),
            }
        })?;
        let mount_root_meta = fs::symlink_metadata(Path::new(OsStr::from_bytes(&mount_point)))
            .map_err(|source| RootFingerprintError::ReadMetadata {
                path: workspace_root.to_path_buf(),
                source,
            })?;
        if mount_root_meta.dev() != device {
            return Err(RootFingerprintError::VolumeIdentityUnavailable {
                path: workspace_root.to_path_buf(),
                detail: "mount point device diverged from open Workspace root descriptor"
                    .to_owned(),
            });
        }

        let cache_key = MacMountCacheKey {
            device,
            bsd_name: bsd_name.to_owned(),
            mount_point,
            fs_type,
            blocks: statfs.f_blocks,
            block_size: statfs.f_bsize,
            mount_root_ino: mount_root_meta.ino(),
            mount_root_ctime: mount_root_meta.ctime(),
            mount_root_ctime_nsec: mount_root_meta.ctime_nsec(),
        };

        if let Ok(guard) = mount_cache().lock()
            && let Some(uuid) = guard.get(&cache_key)
        {
            return Ok(VolumeIdentity::VolumeUuid(*uuid));
        }

        let plist_bytes = query_ioreg_iomedia_plist(workspace_root)?;
        let volumes = parse_iomedia_uuids(&plist_bytes).map_err(|detail| {
            RootFingerprintError::VolumeIdentityUnavailable {
                path: workspace_root.to_path_buf(),
                detail,
            }
        })?;
        let uuid = volumes.get(bsd_name).copied().ok_or_else(|| {
            RootFingerprintError::VolumeIdentityUnavailable {
                path: workspace_root.to_path_buf(),
                detail: format!("IOMedia UUID was not found for BSD device {bsd_name}"),
            }
        })?;

        if let Ok(mut guard) = mount_cache().lock() {
            if guard.len() >= MAX_MOUNT_CACHE_ENTRIES {
                guard.clear();
            }
            guard.insert(cache_key, uuid);
        }
        Ok(VolumeIdentity::VolumeUuid(uuid))
    }

    fn c_char_array_to_bytes(raw: &[std::ffi::c_char]) -> Vec<u8> {
        raw.iter()
            .take_while(|&&byte| byte != 0)
            .map(|&byte| byte.to_ne_bytes()[0])
            .collect()
    }

    pub(super) fn parse_bsd_device_name(mount_from: &[u8]) -> Option<&str> {
        let text = std::str::from_utf8(mount_from).ok()?;
        let rest = text.strip_prefix("/dev/")?;
        if rest.is_empty()
            || !rest
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return None;
        }
        Some(rest)
    }

    fn query_ioreg_iomedia_plist(workspace_root: &Path) -> Result<Vec<u8>, RootFingerprintError> {
        let mut child = Command::new(MACOS_IOREG_PROGRAM)
            .args(["-r", "-c", "IOMedia", "-d", "2", "-a"])
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/bin")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| RootFingerprintError::VolumeIdentityUnavailable {
                path: workspace_root.to_path_buf(),
                detail: format!("failed to launch {MACOS_IOREG_PROGRAM}: {error}"),
            })?;

        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(RootFingerprintError::VolumeIdentityUnavailable {
                path: workspace_root.to_path_buf(),
                detail: "ioreg stdout pipe was unavailable".to_owned(),
            });
        };

        let reader = thread::spawn(move || -> Result<Vec<u8>, String> {
            let mut buffer = Vec::new();
            let mut limited = stdout.take((MAX_IOREG_OUTPUT_BYTES + 1) as u64);
            limited
                .read_to_end(&mut buffer)
                .map_err(|error| format!("failed to read ioreg output: {error}"))?;
            if buffer.len() > MAX_IOREG_OUTPUT_BYTES {
                return Err(format!(
                    "ioreg output exceeded {MAX_IOREG_OUTPUT_BYTES} bytes"
                ));
            }
            Ok(buffer)
        });

        let deadline = Instant::now() + IOREG_TIMEOUT;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(5)),
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(RootFingerprintError::VolumeIdentityUnavailable {
                        path: workspace_root.to_path_buf(),
                        detail: "ioreg timed out while querying IOMedia UUIDs".to_owned(),
                    });
                }
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(RootFingerprintError::VolumeIdentityUnavailable {
                        path: workspace_root.to_path_buf(),
                        detail: format!("failed waiting for ioreg: {error}"),
                    });
                }
            }
        };

        let output = reader
            .join()
            .map_err(|_| RootFingerprintError::VolumeIdentityUnavailable {
                path: workspace_root.to_path_buf(),
                detail: "ioreg reader thread panicked".to_owned(),
            })?
            .map_err(|detail| RootFingerprintError::VolumeIdentityUnavailable {
                path: workspace_root.to_path_buf(),
                detail,
            })?;

        if !status.success() {
            return Err(RootFingerprintError::VolumeIdentityUnavailable {
                path: workspace_root.to_path_buf(),
                detail: format!("ioreg exited with status {status}"),
            });
        }
        Ok(output)
    }

    #[derive(Debug, Default)]
    struct DictFrame {
        pending_key: Option<String>,
        bsd_name: Option<String>,
        uuid: Option<String>,
    }

    #[derive(Debug)]
    enum PlistContainer {
        Array,
        Dict(DictFrame),
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ActiveScalar {
        Key,
        String,
        Other,
    }

    /// Parse exact `(BSD Name -> non-nil UUID)` bindings from `ioreg -r -c IOMedia -d 2 -a` XML.
    pub(super) fn parse_iomedia_uuids(
        plist_xml: &[u8],
    ) -> Result<BTreeMap<String, [u8; 16]>, String> {
        let text = std::str::from_utf8(plist_xml)
            .map_err(|_| "ioreg plist is not valid UTF-8".to_owned())?;
        let bytes = text.as_bytes();
        let mut cursor = 0_usize;
        let mut stack: Vec<PlistContainer> = Vec::new();
        let mut scalar: Option<(ActiveScalar, usize)> = None;
        let mut bindings: BTreeMap<String, [u8; 16]> = BTreeMap::new();

        while cursor < bytes.len() {
            let Some(open_offset) = text[cursor..].find('<') else {
                break;
            };
            let tag_start = cursor + open_offset;
            let Some(close_offset) = text[tag_start..].find('>') else {
                return Err("unterminated XML tag in ioreg plist".to_owned());
            };
            let tag_end = tag_start + close_offset;
            let raw_tag = text[tag_start + 1..tag_end].trim();
            cursor = tag_end + 1;

            if raw_tag.is_empty() || raw_tag.starts_with('?') || raw_tag.starts_with('!') {
                continue;
            }

            if let Some(closing) = raw_tag.strip_prefix('/') {
                handle_closing_tag(
                    closing.trim(),
                    text,
                    tag_start,
                    &mut stack,
                    &mut scalar,
                    &mut bindings,
                )?;
                continue;
            }

            let self_closing = raw_tag.ends_with('/');
            let tag_name = raw_tag
                .trim_end_matches('/')
                .split_whitespace()
                .next()
                .unwrap_or("");

            if self_closing {
                match tag_name {
                    "dict" | "array" | "true" | "false" | "string" | "integer" | "real"
                    | "data" | "date" => consume_dict_key(&mut stack),
                    _ => {}
                }
                continue;
            }

            handle_opening_tag(tag_name, cursor, &mut stack, &mut scalar)?;
        }

        if !stack.is_empty() || scalar.is_some() {
            return Err("truncated XML structure in ioreg plist".to_owned());
        }
        Ok(bindings)
    }

    fn handle_closing_tag(
        name: &str,
        text: &str,
        tag_start: usize,
        stack: &mut Vec<PlistContainer>,
        scalar: &mut Option<(ActiveScalar, usize)>,
        bindings: &mut BTreeMap<String, [u8; 16]>,
    ) -> Result<(), String> {
        match name {
            "dict" => {
                let Some(PlistContainer::Dict(frame)) = stack.pop() else {
                    return Err("mismatched </dict> in ioreg plist".to_owned());
                };
                record_dict_frame(bindings, frame)?;
            }
            "array" => {
                if !matches!(stack.pop(), Some(PlistContainer::Array)) {
                    return Err("mismatched </array> in ioreg plist".to_owned());
                }
            }
            "key" => {
                let Some((ActiveScalar::Key, start)) = scalar.take() else {
                    return Err("mismatched </key> in ioreg plist".to_owned());
                };
                let key_text = unescape_xml(&text[start..tag_start]);
                if let Some(PlistContainer::Dict(frame)) = stack.last_mut() {
                    frame.pending_key = Some(key_text);
                }
            }
            "string" => {
                let Some((ActiveScalar::String, start)) = scalar.take() else {
                    return Err("mismatched </string> in ioreg plist".to_owned());
                };
                let value_text = unescape_xml(&text[start..tag_start]);
                if let Some(PlistContainer::Dict(frame)) = stack.last_mut()
                    && let Some(key) = frame.pending_key.take()
                {
                    if key == "BSD Name" {
                        frame.bsd_name = Some(value_text);
                    } else if key == "UUID" {
                        frame.uuid = Some(value_text);
                    }
                }
            }
            "integer" | "real" | "data" | "date" => {
                let _ = scalar.take();
                consume_dict_key(stack);
            }
            "plist" => {}
            _ => {
                let _ = scalar.take();
            }
        }
        Ok(())
    }

    fn handle_opening_tag(
        tag_name: &str,
        cursor: usize,
        stack: &mut Vec<PlistContainer>,
        scalar: &mut Option<(ActiveScalar, usize)>,
    ) -> Result<(), String> {
        match tag_name {
            "dict" => {
                consume_dict_key(stack);
                if stack.len() >= MAX_PLIST_NESTING {
                    return Err("ioreg plist nesting exceeded bound".to_owned());
                }
                stack.push(PlistContainer::Dict(DictFrame::default()));
            }
            "array" => {
                consume_dict_key(stack);
                if stack.len() >= MAX_PLIST_NESTING {
                    return Err("ioreg plist nesting exceeded bound".to_owned());
                }
                stack.push(PlistContainer::Array);
            }
            "key" => *scalar = Some((ActiveScalar::Key, cursor)),
            "string" => *scalar = Some((ActiveScalar::String, cursor)),
            "integer" | "real" | "data" | "date" => *scalar = Some((ActiveScalar::Other, cursor)),
            _ => {}
        }
        Ok(())
    }

    fn consume_dict_key(stack: &mut [PlistContainer]) {
        if let Some(PlistContainer::Dict(frame)) = stack.last_mut() {
            frame.pending_key = None;
        }
    }

    fn record_dict_frame(
        bindings: &mut BTreeMap<String, [u8; 16]>,
        frame: DictFrame,
    ) -> Result<(), String> {
        let (Some(bsd_name), Some(raw_uuid)) = (frame.bsd_name, frame.uuid) else {
            return Ok(());
        };
        let Some(bytes) = parse_uuid_bytes(raw_uuid.trim()) else {
            return Ok(());
        };
        if let Some(existing) = bindings.get(&bsd_name)
            && existing != &bytes
        {
            return Err(format!(
                "conflicting IOMedia UUIDs reported for BSD device {bsd_name}"
            ));
        }
        bindings.insert(bsd_name, bytes);
        Ok(())
    }

    pub(super) fn unescape_xml(raw: &str) -> String {
        if !raw.contains('&') {
            return raw.to_owned();
        }
        raw.replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&amp;", "&")
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::collections::HashMap;
    use std::fs;
    use std::os::fd::BorrowedFd;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    use std::sync::{Mutex, OnceLock};

    use rustix::fs::fstatvfs;

    use super::{RootFingerprintError, VolumeIdentity, parse_uuid_bytes};

    const MAX_MOUNT_CACHE_ENTRIES: usize = 64;
    const MAX_UUID_DIR_ENTRIES: usize = 1024;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    struct LinuxMountCacheKey {
        device: u64,
        fsid: [u8; 8],
    }

    fn mount_cache() -> &'static Mutex<HashMap<LinuxMountCacheKey, VolumeIdentity>> {
        static CACHE: OnceLock<Mutex<HashMap<LinuxMountCacheKey, VolumeIdentity>>> =
            OnceLock::new();
        CACHE.get_or_init(|| Mutex::new(HashMap::new()))
    }

    pub(super) fn observe_volume_identity(
        fd: BorrowedFd<'_>,
        device: u64,
        workspace_root: &Path,
    ) -> Result<VolumeIdentity, RootFingerprintError> {
        let statvfs = fstatvfs(fd).map_err(|source| RootFingerprintError::InspectFilesystem {
            path: workspace_root.to_path_buf(),
            source,
        })?;
        let fsid = statvfs.f_fsid.to_le_bytes();

        let cache_key = LinuxMountCacheKey { device, fsid };
        if let Ok(guard) = mount_cache().lock()
            && let Some(identity) = guard.get(&cache_key)
        {
            return Ok(*identity);
        }

        let resolved = if let Some(uuid) = lookup_block_device_uuid(device) {
            VolumeIdentity::VolumeUuid(uuid)
        } else if fsid != [0_u8; 8] {
            VolumeIdentity::LinuxFsId(fsid)
        } else {
            VolumeIdentity::EphemeralDevice(device)
        };

        if let Ok(mut guard) = mount_cache().lock() {
            if guard.len() >= MAX_MOUNT_CACHE_ENTRIES {
                guard.clear();
            }
            guard.insert(cache_key, resolved);
        }
        Ok(resolved)
    }

    fn lookup_block_device_uuid(device: u64) -> Option<[u8; 16]> {
        let entries = fs::read_dir("/dev/disk/by-uuid").ok()?;
        let mut matched: Option<[u8; 16]> = None;
        for entry in entries.take(MAX_UUID_DIR_ENTRIES) {
            let Ok(entry) = entry else {
                continue;
            };
            let Ok(meta) = fs::metadata(entry.path()) else {
                continue;
            };
            if meta.rdev() != device {
                continue;
            }
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let Some(bytes) = parse_uuid_bytes(name_str) else {
                continue;
            };
            if let Some(previous) = matched
                && previous != bytes
            {
                return None;
            }
            matched = Some(bytes);
        }
        matched
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::MetadataExt;

    use uuid::Uuid;

    use super::{
        VolumeIdentity, VolumeIdentityKind, derive_legacy_root_fingerprint,
        derive_stable_root_fingerprint, observe_root_binding, observe_root_fingerprint,
        parse_uuid_bytes,
    };

    #[test]
    fn stable_v2_fingerprint_is_deterministic_nonzero_and_independent_of_st_dev() {
        let volume_a = VolumeIdentity::VolumeUuid([0x4B; 16]);
        let volume_b = VolumeIdentity::VolumeUuid([0xF9; 16]);
        let inode = 336_427_876_u64;

        let fp_a = derive_stable_root_fingerprint(&volume_a, inode);
        let fp_a_again = derive_stable_root_fingerprint(&volume_a, inode);
        let fp_b = derive_stable_root_fingerprint(&volume_b, inode);
        let fp_other_ino = derive_stable_root_fingerprint(&volume_a, inode + 1);
        let legacy_dev1 = derive_legacy_root_fingerprint(16_777_231, inode);
        let legacy_dev2 = derive_legacy_root_fingerprint(16_777_232, inode);

        assert_eq!(fp_a, fp_a_again);
        assert_ne!(fp_a.into_bytes(), [0_u8; 16]);
        assert_ne!(fp_a, fp_b);
        assert_ne!(fp_a, fp_other_ino);
        assert_ne!(fp_a, legacy_dev1);
        assert_ne!(legacy_dev1, legacy_dev2);
    }

    #[test]
    fn volume_identity_storage_round_trip_rejects_nil_uuid_and_wrong_lengths() {
        let uuid = VolumeIdentity::VolumeUuid([0x11; 16]);
        assert_eq!(
            VolumeIdentity::from_stored(uuid.kind(), &uuid.to_stored_bytes()),
            Some(uuid)
        );
        assert_eq!(
            VolumeIdentity::from_stored(VolumeIdentityKind::VolumeUuid, &[0_u8; 16]),
            None
        );
        assert_eq!(
            VolumeIdentity::from_stored(VolumeIdentityKind::VolumeUuid, &[0x11; 8]),
            None
        );
        let fsid = VolumeIdentity::LinuxFsId([1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(
            VolumeIdentity::from_stored(fsid.kind(), &fsid.to_stored_bytes()),
            Some(fsid)
        );
        assert_eq!(
            VolumeIdentity::from_stored(VolumeIdentityKind::LinuxFsId, &[0_u8; 8]),
            None
        );
        assert_eq!(
            VolumeIdentity::from_stored(VolumeIdentityKind::LinuxFsId, &[1; 16]),
            None
        );
    }

    #[test]
    fn parse_uuid_bytes_accepts_canonical_hyphenated_and_rejects_malformed_or_nil()
    -> Result<(), Box<dyn std::error::Error>> {
        let upper = "2E065182-F4F1-491C-B9B5-1434D0A61686";
        let lower = "2e065182-f4f1-491c-b9b5-1434d0a61686";
        let expected = Uuid::parse_str(upper)?.into_bytes();
        assert_eq!(parse_uuid_bytes(upper), Some(expected));
        assert_eq!(parse_uuid_bytes(lower), Some(expected));
        assert_eq!(
            parse_uuid_bytes("00000000-0000-0000-0000-000000000000"),
            None
        );
        assert_eq!(parse_uuid_bytes("2E065182F4F1491CB9B51434D0A61686"), None);
        assert_eq!(
            parse_uuid_bytes("2E065182-F4F1-491C-B9B5-1434D0A6168"),
            None
        );
        assert_eq!(
            parse_uuid_bytes("2E065182-F4F1-491C-B9B5-1434D0A616860"),
            None
        );
        assert_eq!(
            parse_uuid_bytes("2E065182_F4F1-491C-B9B5-1434D0A61686"),
            None
        );
        assert_eq!(
            parse_uuid_bytes("2E065182-F4F1-491C-B9B5-1434D0A6168G"),
            None
        );
        Ok(())
    }

    #[test]
    fn observed_binding_preserves_stable_fingerprint_across_same_volume_rename()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = fs::canonicalize(std::env::temp_dir())?
            .join(format!("heterarchy-forge-root-fp-{}", Uuid::now_v7()));
        let original = base.join("before");
        let moved = base.join("after");
        let copied = base.join("copy");
        fs::create_dir_all(&original)?;
        fs::create_dir_all(&copied)?;

        let before_binding = observe_root_binding(&original)?;
        let before_meta = fs::symlink_metadata(&original)?;
        assert_eq!(before_binding.inode(), before_meta.ino());
        assert_eq!(
            before_binding.legacy_fingerprint(),
            derive_legacy_root_fingerprint(before_meta.dev(), before_meta.ino())
        );
        #[cfg(target_os = "macos")]
        assert_eq!(
            before_binding.volume().kind(),
            VolumeIdentityKind::VolumeUuid
        );

        fs::rename(&original, &moved)?;
        let after_fp = observe_root_fingerprint(&moved)?;
        let copy_fp = observe_root_fingerprint(&copied)?;
        assert_eq!(before_binding.stable_fingerprint(), after_fp);
        assert_ne!(before_binding.stable_fingerprint(), copy_fp);

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_ioreg_plist_parser_isolates_nested_dicts_and_rejects_conflicts()
    -> Result<(), Box<dyn std::error::Error>> {
        let sample = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<array>
  <dict>
    <key>BSD Name</key><string>disk3s1</string>
    <key>UUID</key><string>2E065182-F4F1-491C-B9B5-1434D0A61686</string>
    <key>IORegistryEntryChildren</key>
    <array>
      <dict>
        <key>BSD Name</key><string>disk3s1s1</string>
        <key>UUID</key><string>345B4784-CF7E-4416-9B7C-DCD40E45DEC6</string>
        <key>Writable</key><false/>
      </dict>
    </array>
  </dict>
  <dict>
    <key>BSD Name</key><string>disk3s5</string>
    <key>UUID</key><string>4B16A924-DBF5-4321-80D0-A95DFFE9BD0E</string>
  </dict>
  <dict>
    <key>BSD Name</key><string>disk9</string>
    <key>UUID</key><string>00000000-0000-0000-0000-000000000000</string>
  </dict>
</array>
</plist>"#;
        let parsed = super::platform::parse_iomedia_uuids(sample)?;
        assert_eq!(
            parsed.get("disk3s1"),
            Some(&Uuid::parse_str("2E065182-F4F1-491C-B9B5-1434D0A61686")?.into_bytes())
        );
        assert_eq!(
            parsed.get("disk3s1s1"),
            Some(&Uuid::parse_str("345B4784-CF7E-4416-9B7C-DCD40E45DEC6")?.into_bytes())
        );
        assert_eq!(
            parsed.get("disk3s5"),
            Some(&Uuid::parse_str("4B16A924-DBF5-4321-80D0-A95DFFE9BD0E")?.into_bytes())
        );
        assert!(!parsed.contains_key("disk9"));

        let conflicting = br"<plist><array>
          <dict><key>BSD Name</key><string>disk3s5</string><key>UUID</key><string>4B16A924-DBF5-4321-80D0-A95DFFE9BD0E</string></dict>
          <dict><key>BSD Name</key><string>disk3s5</string><key>UUID</key><string>F9B0FF0F-1EC0-454F-9A19-ABC07BBF8592</string></dict>
        </array></plist>";
        assert!(super::platform::parse_iomedia_uuids(conflicting).is_err());
        assert_eq!(
            super::platform::parse_bsd_device_name(b"/dev/disk3s5"),
            Some("disk3s5")
        );
        assert_eq!(
            super::platform::parse_bsd_device_name(b"map auto_home"),
            None
        );
        assert_eq!(
            super::platform::unescape_xml("&amp;lt;&lt;&gt;&quot;&apos;&amp;"),
            "&lt;<>\"'&"
        );
        Ok(())
    }
}
