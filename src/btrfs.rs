//! Read-only Linux Btrfs discovery, without FIEMAP address assumptions.
//!
//! TREE_SEARCH_V2 headers and LOGICAL_INO_V2 containers are native endian;
//! packed on-disk items are little endian. Transaction windows select the last
//! COW transaction of the *containing leaf*, not an item's creation generation.
//! Windows are inclusive. Never advance a window from an individual result's
//! generation: finish its key cursor first, including all keys in that generation.
//!
//! Searches and backrefs are live observations, not a filesystem snapshot. Even
//! equal FS_INFO generations before/after a call do not exclude concurrent writes
//! in the current transaction. Revalidate references before reading or deduping.
//! Privileged searches normally require CAP_SYS_ADMIN. No V1 ioctl fallback,
//! writes, filesystem sync, networking, or path opening is performed here.

use anyhow::{Context, Result, bail, ensure};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::mem::size_of;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;

const EXTENT_TREE: u64 = 2;
const EXTENT_ITEM: u8 = 168;
const EXTENT_DATA: u8 = 108;
const EXTENT_FLAG_DATA: u64 = 1;
const EXTENT_FLAG_TREE_BLOCK: u64 = 2;
const GENERATION_FLAG: u64 = 1 << 1;
const IGNORE_OFFSET: u64 = 1;
const MAX_BUFFER_BYTES: usize = 16 * 1024 * 1024;
const MAX_RESULTS: u32 = 65_536;
const MAX_SCANNED_ITEMS: u32 = 1_048_576;
const MAX_SEARCH_CALLS: u32 = 1024;
const SEARCH_HEADER_BYTES: usize = 32;
const CONTAINER_HEADER_BYTES: usize = 16;
const CURSOR_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TransactionWindow {
    /// Inclusive metadata-leaf transaction bounds, NOT extent creation bounds.
    pub min: u64,
    pub max: u64,
}

impl TransactionWindow {
    pub const ALL: Self = Self {
        min: 0,
        max: u64::MAX,
    };

    fn validate(self) -> Result<()> {
        ensure!(self.min <= self.max, "transaction window min exceeds max");
        Ok(())
    }

    fn contains(self, transid: u64) -> bool {
        self.min <= transid && transid <= self.max
    }
}

/// The actual 136-bit Btrfs key order. Type is 8 bits on disk, although the
/// ioctl expands it to u32. The derived ordering is deliberately field order.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
pub struct SearchKey {
    pub objectid: u64,
    pub item_type: u8,
    pub offset: u64,
}

impl SearchKey {
    pub fn successor(self) -> Option<Self> {
        if let Some(offset) = self.offset.checked_add(1) {
            Some(Self { offset, ..self })
        } else if let Some(item_type) = self.item_type.checked_add(1) {
            Some(Self {
                item_type,
                offset: 0,
                ..self
            })
        } else {
            self.objectid.checked_add(1).map(|objectid| Self {
                objectid,
                item_type: 0,
                offset: 0,
            })
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SearchScope {
    DataAllocations,
    /// root_id must be explicit and nonzero; zero has fd-relative UAPI meaning.
    FileExtents {
        root_id: u64,
        inode: u64,
    },
}

impl SearchScope {
    fn bounds(&self) -> Result<(u64, SearchKey, SearchKey)> {
        Ok(match *self {
            Self::DataAllocations => (
                EXTENT_TREE,
                SearchKey {
                    objectid: 0,
                    item_type: EXTENT_ITEM,
                    offset: 0,
                },
                SearchKey {
                    objectid: u64::MAX,
                    item_type: EXTENT_ITEM,
                    offset: u64::MAX,
                },
            ),
            Self::FileExtents { root_id, inode } => {
                ensure!(
                    root_id != 0 && inode >= 256,
                    "explicit root ID and inode >= 256 required"
                );
                (
                    root_id,
                    SearchKey {
                        objectid: inode,
                        item_type: EXTENT_DATA,
                        offset: 0,
                    },
                    SearchKey {
                        objectid: inode,
                        item_type: EXTENT_DATA,
                        offset: u64::MAX,
                    },
                )
            }
        })
    }
}

/// Persist this together with your processed batch. `next_key` is inclusive.
/// Scope, FSID and transaction-window checks prevent accidental cross-scan reuse;
/// this is a position in a live tree, not a pinned tree/snapshot or authorization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SearchCursor {
    pub version: u32,
    pub fsid: [u8; 16],
    pub scope: SearchScope,
    pub transactions: TransactionWindow,
    pub next_key: SearchKey,
}

/// All budgets apply to one call; an incomplete batch can be resumed. Buffer
/// allocation includes a small fixed ioctl prefix in addition to buffer_bytes.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema)]
pub struct SearchLimits {
    pub max_results: u32,
    /// Includes unwanted types, which occur inside lexicographic search ranges.
    pub max_scanned_items: u32,
    /// TREE_SEARCH_V2 calls, including EOVERFLOW retries; excludes identity calls.
    pub max_search_calls: u32,
    pub buffer_bytes: u32,
}

impl Default for SearchLimits {
    fn default() -> Self {
        Self {
            max_results: 256,
            max_scanned_items: 4096,
            max_search_calls: 32,
            buffer_bytes: 128 * 1024,
        }
    }
}

impl SearchLimits {
    fn validate(self) -> Result<()> {
        ensure!(
            (1..=MAX_RESULTS).contains(&self.max_results),
            "result limit outside 1..={MAX_RESULTS}"
        );
        ensure!(
            (1..=MAX_SCANNED_ITEMS).contains(&self.max_scanned_items),
            "scanned-item limit outside 1..={MAX_SCANNED_ITEMS}"
        );
        ensure!(
            (1..=MAX_SEARCH_CALLS).contains(&self.max_search_calls),
            "search-call limit outside 1..={MAX_SEARCH_CALLS}"
        );
        ensure!(
            (4096..=MAX_BUFFER_BYTES).contains(&(self.buffer_bytes as usize)),
            "buffer limit outside 4096..={MAX_BUFFER_BYTES}"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FsInfo {
    pub fsid: [u8; 16],
    /// FS_INFO's current filesystem generation, requested explicitly.
    pub generation: u64,
    pub sectorsize: u32,
    pub nodesize: u32,
    pub clone_alignment: u32,
}

/// A DATA allocation from an EXTENT_ITEM in tree 2. Allocation addresses are
/// filesystem-logical bytenrs, never physical device addresses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AllocationExtent {
    pub allocation_bytenr: u64,
    pub disk_length: u64,
    /// Item creation generation, distinct from leaf_transid.
    pub generation: u64,
    pub leaf_transid: u64,
    /// Extent item backref count; not necessarily LOGICAL_INO's triple count.
    pub references: u64,
    pub flags: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AllocationBatch {
    pub fs_info: FsInfo,
    pub extents: Vec<AllocationExtent>,
    pub next_cursor: Option<SearchCursor>,
    /// True only after exhausting the key range, never inferred from a short page.
    pub complete: bool,
    pub scanned_items: u32,
    pub search_calls: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LogicalReference {
    pub inode: u64,
    /// Kernel-returned file extent offset. Revalidate against the current item;
    /// it is not an allocation address or a decompressed allocation offset.
    pub file_offset: u64,
    pub root_id: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema)]
pub struct ReferenceLimits {
    pub max_references: u32,
    /// LOGICAL_INO_V2 has a kernel cap of 16 MiB. No pagination exists.
    pub buffer_bytes: u32,
}

impl Default for ReferenceLimits {
    fn default() -> Self {
        Self {
            max_references: 4096,
            buffer_bytes: 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FileExtentKind {
    Inline,
    Regular,
    Preallocated,
    Hole,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AllocationRange {
    pub allocation_bytenr: u64,
    /// Full on-disk allocation size, not the length visible in this file.
    pub disk_length: u64,
}

/// One packed FILE_EXTENT_ITEM. Implicit holes have no item and are not emitted.
/// File reference ranges may include sector padding beyond i_size; this module
/// does not read the inode item or trim ranges to EOF.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FileExtent {
    pub root_id: u64,
    pub inode: u64,
    pub file_offset: u64,
    pub reference_length: u64,
    pub kind: FileExtentKind,
    pub allocation: Option<AllocationRange>,
    /// Offset within the allocation's *decompressed* stream. With compression,
    /// adding this to allocation_bytenr does NOT yield a storage address.
    pub decompressed_offset: u64,
    /// ram_bytes: full uncompressed allocation size/upper bound, not ref length.
    pub ram_bytes: u64,
    pub generation: u64,
    pub leaf_transid: u64,
    /// 0 = none, 1 = zlib, 2 = lzo, 3 = zstd. Unknown values are preserved.
    pub compression: u8,
    pub encryption: u8,
    pub other_encoding: u16,
    /// Present for inline items, without copying their payload into the result.
    pub inline_payload_bytes: Option<u32>,
}

impl FileExtent {
    /// The referenced byte range in filesystem-logical storage, only for
    /// unencoded allocated items. Preallocated bytes are not initialized data.
    pub fn unencoded_storage_range(&self) -> Option<AllocationRange> {
        if self.compression != 0 || self.encryption != 0 || self.other_encoding != 0 {
            return None;
        }
        let allocation = self.allocation?;
        let end = self
            .decompressed_offset
            .checked_add(self.reference_length)?;
        if end > allocation.disk_length {
            return None;
        }
        Some(AllocationRange {
            allocation_bytenr: allocation
                .allocation_bytenr
                .checked_add(self.decompressed_offset)?,
            disk_length: self.reference_length,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FileExtentBatch {
    pub fs_info: FsInfo,
    pub extents: Vec<FileExtent>,
    pub next_cursor: Option<SearchCursor>,
    pub complete: bool,
    pub scanned_items: u32,
    pub search_calls: u32,
}

/// Request FS_INFO generation support and reject kernels that do not report it.
pub fn fs_info(file: &File) -> Result<FsInfo> {
    let mut args = FsInfoArgs {
        flags: GENERATION_FLAG,
        ..Default::default()
    };
    ioctl_struct(file, FS_INFO, &mut args).context("BTRFS_IOC_FS_INFO")?;
    ensure!(
        args.flags & GENERATION_FLAG != 0 && args.generation != 0,
        "kernel did not supply FS_INFO generation"
    );
    ensure!(
        args.sectorsize.is_power_of_two() && args.nodesize.is_power_of_two(),
        "invalid filesystem block sizes"
    );
    ensure!(
        args.nodesize >= args.sectorsize,
        "nodesize smaller than sectorsize"
    );
    Ok(FsInfo {
        fsid: args.fsid,
        generation: args.generation,
        sectorsize: args.sectorsize,
        nodesize: args.nodesize,
        clone_alignment: args.clone_alignment,
    })
}

/// Return the subvolume/root containing this fd, using treeid=0, objectid=256.
pub fn root_id(file: &File) -> Result<u64> {
    let mut args = InoLookupArgs {
        treeid: 0,
        objectid: 256,
        name: [0; 4080],
    };
    ioctl_struct(file, INO_LOOKUP, &mut args).context("BTRFS_IOC_INO_LOOKUP")?;
    ensure!(args.treeid != 0, "INO_LOOKUP returned zero root ID");
    Ok(args.treeid)
}

/// Bounded allocation inventory, including allocations with no visible refs.
/// Explicitly filters item type and DATA flags in userspace: min/max_type are
/// endpoints of a lexicographic interval, not a predicate for each objectid.
/// Unsupported extent-tree-v2 and remap-tree formats fail closed.
pub fn allocation_batch(
    file: &File,
    cursor: Option<&SearchCursor>,
    transactions: TransactionWindow,
    limits: SearchLimits,
) -> Result<AllocationBatch> {
    limits.validate()?;
    transactions.validate()?;
    check_supported_features(file)?;
    let info = fs_info(file)?;
    let batch = scan(
        file,
        &info,
        SearchScope::DataAllocations,
        cursor,
        transactions,
        limits,
        parse_allocation,
    )?;
    Ok(AllocationBatch {
        fs_info: info,
        extents: batch.items,
        next_cursor: batch.cursor,
        complete: batch.complete,
        scanned_items: batch.scanned,
        search_calls: batch.calls,
    })
}

/// Enumerate the FILE_EXTENT_ITEMs of an explicit (root,inode). To resolve
/// references, use TransactionWindow::ALL: a reference's leaf may be older than
/// the allocation-inventory window. ENOENT is an error, not an empty complete
/// result (a subvolume may have disappeared during enumeration).
pub fn file_extent_batch(
    file: &File,
    root_id: u64,
    inode: u64,
    cursor: Option<&SearchCursor>,
    transactions: TransactionWindow,
    limits: SearchLimits,
) -> Result<FileExtentBatch> {
    limits.validate()?;
    transactions.validate()?;
    check_supported_features(file)?;
    let info = fs_info(file)?;
    let scope = SearchScope::FileExtents { root_id, inode };
    let batch = scan(file, &info, scope, cursor, transactions, limits, |item| {
        if item.key.item_type != EXTENT_DATA || item.key.objectid != inode {
            return Ok(None);
        }
        parse_file_extent(root_id, item).map(Some)
    })?;
    Ok(FileExtentBatch {
        fs_info: info,
        extents: batch.items,
        next_cursor: batch.cursor,
        complete: batch.complete,
        scanned_items: batch.scanned,
        search_calls: batch.calls,
    })
}

/// Return every kernel backref triple using LOGICAL_INO_V2 + IGNORE_OFFSET.
/// `allocation_bytenr` must be the allocation start, not an interior address.
/// There is no partial-success mode: missed elements/bytes or caller-cap excess
/// fail the entire call. A successful empty list is possible for orphaned or
/// concurrently removed extents. No reference count equality is assumed.
pub fn logical_references(
    file: &File,
    allocation_bytenr: u64,
    limits: ReferenceLimits,
) -> Result<Vec<LogicalReference>> {
    ensure!(allocation_bytenr != 0, "allocation start must be nonzero");
    ensure!(
        (1..=MAX_RESULTS).contains(&limits.max_references),
        "reference limit outside 1..={MAX_RESULTS}"
    );
    ensure!(
        (CONTAINER_HEADER_BYTES + 24..=MAX_BUFFER_BYTES).contains(&(limits.buffer_bytes as usize)),
        "invalid logical reference buffer size"
    );
    // Allocate only enough for the caller's count cap. A larger caller buffer
    // cannot cause silent acceptance of more references than requested.
    let bytes = (limits.buffer_bytes as usize)
        .min(CONTAINER_HEADER_BYTES + limits.max_references as usize * 24);
    // Round DOWN to u64 alignment so args.size exactly matches allocated memory.
    let mut buffer = vec![0_u64; bytes / 8];
    let mut args = LogicalInoArgs {
        logical: allocation_bytenr,
        size: (buffer.len() * 8) as u64,
        reserved: [0; 3],
        flags: IGNORE_OFFSET,
        inodes: buffer.as_mut_ptr() as usize as u64,
    };
    ioctl_struct(file, LOGICAL_INO_V2, &mut args)
        .context("BTRFS_IOC_LOGICAL_INO_V2 (IGNORE_OFFSET)")?;
    parse_references(words_as_bytes(&buffer), limits.max_references)
}

/// Return all inode paths relative to the subvolume containing `file`.
///
/// Results preserve Unix filename bytes. Absolute paths, empty paths and `..`
/// components fail the entire call, as do partial results or exceeded caps.
/// `max_paths` is 1..=65,536; `buffer_bytes` is 32..=16 MiB. The effective
/// buffer is rounded down to u64 alignment and capped at a conservative 4 KiB
/// to avoid kernel-version-dependent INO_PATHS size clamping. No retry or
/// partial-success mode is provided; an inode with too many/long paths fails.
///
/// This performs no path opening or root authorization. The caller must supply
/// a descriptor in its authorized subvolume, open returned paths beneath its
/// authorized directory, and recheck root ID, inode and extent mapping. Paths
/// are live observations and may change immediately after this ioctl.
pub fn inode_paths(
    file: &File,
    inode: u64,
    max_paths: u32,
    buffer_bytes: u32,
) -> Result<Vec<PathBuf>> {
    ensure!(inode >= 256, "invalid Btrfs inode number");
    ensure!(
        (1..=MAX_RESULTS).contains(&max_paths),
        "path limit outside 1..={MAX_RESULTS}"
    );
    ensure!(
        (32..=MAX_BUFFER_BYTES).contains(&(buffer_bytes as usize)),
        "invalid inode path buffer size"
    );
    let mut buffer = vec![0_u64; (buffer_bytes as usize).min(4096) / 8];
    let mut args = InoPathArgs {
        inum: inode,
        size: (buffer.len() * 8) as u64,
        reserved: [0; 4],
        fspath: buffer.as_mut_ptr() as usize as u64,
    };
    ioctl_struct(file, INO_PATHS, &mut args).context("BTRFS_IOC_INO_PATHS")?;
    // Parse our allocation, never a pointer returned in the ioctl arguments.
    parse_inode_paths(words_as_bytes(&buffer), max_paths)
}

/// Re-read the exact item named by a backref, checking allocation start and full
/// disk length. Uses all leaf transactions; no allocation generation is used as
/// a reference lookup filter. Concurrent disappearance/replacement is an error.
/// This verifies an observation, not stability until a subsequent operation.
pub fn resolve_reference(
    file: &File,
    allocation: &AllocationExtent,
    reference: &LogicalReference,
) -> Result<FileExtent> {
    ensure!(
        allocation.allocation_bytenr != 0 && allocation.disk_length != 0,
        "invalid allocation"
    );
    ensure!(
        reference.root_id != 0 && reference.inode >= 256,
        "invalid logical reference"
    );
    check_supported_features(file)?;
    let key = SearchKey {
        objectid: reference.inode,
        item_type: EXTENT_DATA,
        offset: reference.file_offset,
    };
    let mut calls = 0;
    let limits = SearchLimits {
        max_results: 1,
        max_scanned_items: 1,
        ..Default::default()
    };
    let page = search_page(
        file,
        reference.root_id,
        (key, key),
        TransactionWindow::ALL,
        1,
        limits,
        &mut calls,
    )?;
    let item = page
        .first()
        .context("reference's file extent item disappeared")?;
    let extent = parse_file_extent(reference.root_id, item)?;
    ensure!(
        extent.allocation
            == Some(AllocationRange {
                allocation_bytenr: allocation.allocation_bytenr,
                disk_length: allocation.disk_length,
            }),
        "reference no longer maps to the requested allocation"
    );
    Ok(extent)
}

// UAPI memory is repr(C), not packed. Disk items are parsed byte-by-byte below.
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct SearchKeyArgs {
    tree_id: u64,
    min_objectid: u64,
    max_objectid: u64,
    min_offset: u64,
    max_offset: u64,
    min_transid: u64,
    max_transid: u64,
    min_type: u32,
    max_type: u32,
    nr_items: u32,
    unused: u32,
    unused1: u64,
    unused2: u64,
    unused3: u64,
    unused4: u64,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct SearchArgsV2 {
    key: SearchKeyArgs,
    buf_size: u64,
}

#[cfg(test)]
#[repr(C)]
#[derive(Default)]
struct SearchHeader {
    transid: u64,
    objectid: u64,
    offset: u64,
    item_type: u32,
    len: u32,
}

#[repr(C)]
struct FsInfoArgs {
    max_id: u64,
    num_devices: u64,
    fsid: [u8; 16],
    nodesize: u32,
    sectorsize: u32,
    clone_alignment: u32,
    csum_type: u16,
    csum_size: u16,
    flags: u64,
    generation: u64,
    metadata_uuid: [u8; 16],
    reserved: [u8; 944],
}

impl Default for FsInfoArgs {
    fn default() -> Self {
        Self {
            max_id: 0,
            num_devices: 0,
            fsid: [0; 16],
            nodesize: 0,
            sectorsize: 0,
            clone_alignment: 0,
            csum_type: 0,
            csum_size: 0,
            flags: 0,
            generation: 0,
            metadata_uuid: [0; 16],
            reserved: [0; 944],
        }
    }
}

#[repr(C)]
struct InoLookupArgs {
    treeid: u64,
    objectid: u64,
    name: [u8; 4080],
}

#[repr(C)]
struct InoPathArgs {
    inum: u64,
    size: u64,
    reserved: [u64; 4],
    fspath: u64,
}

#[repr(C)]
struct LogicalInoArgs {
    logical: u64,
    size: u64,
    reserved: [u64; 3],
    flags: u64,
    inodes: u64,
}

#[repr(C)]
#[derive(Default)]
struct FeatureFlags {
    compat: u64,
    compat_ro: u64,
    incompat: u64,
}

// libc encodes ioctl direction/size using the target architecture's convention.
const TREE_SEARCH_V2: libc::c_ulong = libc::_IOWR::<SearchArgsV2>(0x94, 17) as libc::c_ulong;
const INO_LOOKUP: libc::c_ulong = libc::_IOWR::<InoLookupArgs>(0x94, 18) as libc::c_ulong;
const FS_INFO: libc::c_ulong = libc::_IOR::<FsInfoArgs>(0x94, 31) as libc::c_ulong;
const INO_PATHS: libc::c_ulong = libc::_IOWR::<InoPathArgs>(0x94, 35) as libc::c_ulong;
const LOGICAL_INO_V2: libc::c_ulong = libc::_IOWR::<LogicalInoArgs>(0x94, 59) as libc::c_ulong;
const GET_FEATURES: libc::c_ulong = libc::_IOR::<FeatureFlags>(0x94, 57) as libc::c_ulong;

// Keep raw syscalls and pointer conversions isolated. Typed callers ensure the
// ioctl's complete writable allocation and any nested output buffer stay alive.
fn ioctl_struct<T>(file: &File, request: libc::c_ulong, args: &mut T) -> io::Result<()> {
    // SAFETY: Each private call site pairs a UAPI request with its repr(C) args.
    let result = unsafe { libc::ioctl(file.as_raw_fd(), request as _, args as *mut T) };
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn ioctl_search(file: &File, words: &mut [u64]) -> io::Result<()> {
    debug_assert!(words.len() * 8 >= size_of::<SearchArgsV2>());
    // SAFETY: u64 allocation supplies UAPI alignment and the entire variable
    // buffer size; the caller initialized the prefix before entering the kernel.
    let result = unsafe { libc::ioctl(file.as_raw_fd(), TREE_SEARCH_V2 as _, words.as_mut_ptr()) };
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn words_as_bytes(words: &[u64]) -> &[u8] {
    // SAFETY: Every byte of an initialized u64 is initialized. Same allocation
    // and lifetime, with weaker alignment, no mutation through this view.
    unsafe { std::slice::from_raw_parts(words.as_ptr().cast::<u8>(), std::mem::size_of_val(words)) }
}

fn search_prefix(words: &mut [u64]) -> &mut SearchArgsV2 {
    assert!(words.len() * 8 >= size_of::<SearchArgsV2>());
    // SAFETY: Sufficient size/alignment, initialized integer-only repr(C) prefix;
    // the exclusive view cannot outlive or alias the mutable slice borrow.
    unsafe { &mut *words.as_mut_ptr().cast::<SearchArgsV2>() }
}

fn check_supported_features(file: &File) -> Result<()> {
    let mut args = FeatureFlags::default();
    ioctl_struct(file, GET_FEATURES, &mut args).context("BTRFS_IOC_GET_FEATURES")?;
    // Tree 2 alone cannot represent multiple extent roots; remapped allocations
    // require remap-tree resolution not implemented by this discovery module.
    ensure!(
        args.incompat & ((1 << 13) | (1 << 17)) == 0,
        "extent-tree-v2/remap-tree discovery is unsupported"
    );
    Ok(())
}

struct SearchItem {
    key: SearchKey,
    leaf_transid: u64,
    data: Vec<u8>,
}

struct ScanBatch<T> {
    items: Vec<T>,
    cursor: Option<SearchCursor>,
    complete: bool,
    scanned: u32,
    calls: u32,
}

fn initial_key(
    fsid: [u8; 16],
    scope: &SearchScope,
    cursor: Option<&SearchCursor>,
    transactions: TransactionWindow,
) -> Result<SearchKey> {
    let (_, lower, upper) = scope.bounds()?;
    let Some(cursor) = cursor else {
        return Ok(lower);
    };
    ensure!(
        cursor.version == CURSOR_VERSION,
        "unsupported search cursor version"
    );
    ensure!(cursor.fsid == fsid, "cursor belongs to another filesystem");
    ensure!(
        &cursor.scope == scope,
        "cursor belongs to another search scope"
    );
    ensure!(
        cursor.transactions == transactions,
        "cursor transaction window changed"
    );
    ensure!(
        lower <= cursor.next_key && cursor.next_key <= upper,
        "cursor outside search interval"
    );
    Ok(cursor.next_key)
}

fn scan<T>(
    file: &File,
    info: &FsInfo,
    scope: SearchScope,
    cursor: Option<&SearchCursor>,
    transactions: TransactionWindow,
    limits: SearchLimits,
    mut parse: impl FnMut(&SearchItem) -> Result<Option<T>>,
) -> Result<ScanBatch<T>> {
    scan_with(
        info,
        scope,
        cursor,
        transactions,
        limits,
        |tree, lower, upper, count, calls| {
            search_page(
                file,
                tree,
                (lower, upper),
                transactions,
                count,
                limits,
                calls,
            )
        },
        &mut parse,
    )
}

// Callback makes pagination testable without a mounted filesystem or privileges.
fn scan_with<T>(
    info: &FsInfo,
    scope: SearchScope,
    cursor: Option<&SearchCursor>,
    transactions: TransactionWindow,
    limits: SearchLimits,
    mut fetch: impl FnMut(u64, SearchKey, SearchKey, u32, &mut u32) -> Result<Vec<SearchItem>>,
    mut parse: impl FnMut(&SearchItem) -> Result<Option<T>>,
) -> Result<ScanBatch<T>> {
    limits.validate()?;
    transactions.validate()?;
    let (tree, _, upper) = scope.bounds()?;
    let mut next = Some(initial_key(info.fsid, &scope, cursor, transactions)?);
    let mut items = Vec::new();
    let mut scanned = 0;
    let mut calls = 0;
    let mut complete = false;
    while let Some(lower) = next {
        if items.len() >= limits.max_results as usize
            || scanned >= limits.max_scanned_items
            || calls >= limits.max_search_calls
        {
            break;
        }
        // At most remaining result budget: even if every item matches there is
        // no need to throw away prefetched keys or hide unprocessed results.
        let count =
            (limits.max_scanned_items - scanned).min(limits.max_results - items.len() as u32);
        let page = fetch(tree, lower, upper, count, &mut calls)?;
        if page.is_empty() {
            complete = true;
            next = None;
            break;
        }
        validate_page(&page, lower, upper, transactions, count)?;
        for item in &page {
            scanned += 1;
            if let Some(value) = parse(item)? {
                items.push(value);
            }
            next = item.key.successor().filter(|key| *key <= upper);
        }
        if next.is_none() {
            complete = true;
        }
    }
    let cursor = next.map(|next_key| SearchCursor {
        version: CURSOR_VERSION,
        fsid: info.fsid,
        scope,
        transactions,
        next_key,
    });
    Ok(ScanBatch {
        items,
        cursor,
        complete,
        scanned,
        calls,
    })
}

fn search_page(
    file: &File,
    tree: u64,
    bounds: (SearchKey, SearchKey),
    transactions: TransactionWindow,
    count: u32,
    limits: SearchLimits,
    calls: &mut u32,
) -> Result<Vec<SearchItem>> {
    let (lower, upper) = bounds;
    let cap = limits.buffer_bytes as usize;
    let mut bytes = cap.min(64 * 1024);
    loop {
        ensure!(
            *calls < limits.max_search_calls,
            "search retry exhausted ioctl budget; cursor was not advanced"
        );
        let prefix_bytes = size_of::<SearchArgsV2>();
        let mut words = vec![0_u64; (prefix_bytes + bytes).div_ceil(8)];
        *search_prefix(&mut words) = SearchArgsV2 {
            key: SearchKeyArgs {
                tree_id: tree,
                min_objectid: lower.objectid,
                max_objectid: upper.objectid,
                min_offset: lower.offset,
                max_offset: upper.offset,
                min_transid: transactions.min,
                max_transid: transactions.max,
                min_type: u32::from(lower.item_type),
                max_type: u32::from(upper.item_type),
                nr_items: count,
                ..Default::default()
            },
            buf_size: bytes as u64,
        };
        *calls += 1;
        match ioctl_search(file, &mut words) {
            Ok(()) => {
                let returned = search_prefix(&mut words).key.nr_items;
                ensure!(
                    returned <= count,
                    "kernel returned more search items than requested"
                );
                let items = parse_search_buffer(
                    &words_as_bytes(&words)[prefix_bytes..prefix_bytes + bytes],
                    returned,
                )?;
                validate_page(&items, lower, upper, transactions, count)?;
                return Ok(items);
            }
            Err(error) if error.raw_os_error() == Some(libc::EOVERFLOW) => {
                let needed = usize::try_from(search_prefix(&mut words).buf_size)
                    .context("search item size cannot fit usize")?;
                ensure!(
                    needed > bytes,
                    "TREE_SEARCH_V2 overflow without a larger required size"
                );
                ensure!(
                    needed <= cap,
                    "search item requires {needed} bytes, exceeding buffer cap {cap}"
                );
                bytes = needed;
            }
            Err(error) => return Err(error).context("BTRFS_IOC_TREE_SEARCH_V2"),
        }
    }
}

fn validate_page(
    items: &[SearchItem],
    lower: SearchKey,
    upper: SearchKey,
    transactions: TransactionWindow,
    count: u32,
) -> Result<()> {
    ensure!(
        items.len() <= count as usize,
        "search result exceeds requested item count"
    );
    let mut previous = None;
    for item in items {
        ensure!(
            lower <= item.key && item.key <= upper,
            "search returned key outside requested interval"
        );
        ensure!(
            transactions.contains(item.leaf_transid),
            "search returned leaf outside transaction window"
        );
        if let Some(previous) = previous {
            ensure!(
                item.key > previous,
                "search keys are not strictly increasing"
            );
        }
        previous = Some(item.key);
    }
    Ok(())
}

fn take<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N]> {
    let end = offset.checked_add(N).context("parser offset overflow")?;
    bytes
        .get(offset..end)
        .context("truncated Btrfs item or ioctl buffer")?
        .try_into()
        .context("invalid field length")
}

fn ne_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_ne_bytes(take(bytes, offset)?))
}
fn ne_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_ne_bytes(take(bytes, offset)?))
}
fn le_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(take(bytes, offset)?))
}

fn parse_search_buffer(bytes: &[u8], count: u32) -> Result<Vec<SearchItem>> {
    ensure!(
        count as usize <= bytes.len() / SEARCH_HEADER_BYTES,
        "search count cannot fit in buffer"
    );
    let mut items = Vec::with_capacity(count as usize);
    let mut position = 0_usize;
    for _ in 0..count {
        let header_end = position
            .checked_add(SEARCH_HEADER_BYTES)
            .context("search header overflow")?;
        let header = bytes
            .get(position..header_end)
            .context("truncated search header")?;
        let len = ne_u32(header, 28)? as usize;
        let end = header_end
            .checked_add(len)
            .context("search item length overflow")?;
        let data = bytes
            .get(header_end..end)
            .context("truncated search item payload")?;
        let item_type = u8::try_from(ne_u32(header, 24)?)
            .context("search type exceeds on-disk u8 key range")?;
        items.push(SearchItem {
            key: SearchKey {
                objectid: ne_u64(header, 8)?,
                item_type,
                offset: ne_u64(header, 16)?,
            },
            leaf_transid: ne_u64(header, 0)?,
            data: data.to_vec(),
        });
        position = end; // Packed stream: no padding to align the next header.
    }
    Ok(items)
}

fn parse_allocation(item: &SearchItem) -> Result<Option<AllocationExtent>> {
    if item.key.item_type != EXTENT_ITEM {
        return Ok(None);
    }
    ensure!(item.data.len() >= 24, "truncated or obsolete extent item");
    let references = le_u64(&item.data, 0)?;
    let generation = le_u64(&item.data, 8)?;
    let flags = le_u64(&item.data, 16)?;
    if flags & EXTENT_FLAG_DATA == 0 {
        return Ok(None);
    }
    ensure!(
        flags & EXTENT_FLAG_TREE_BLOCK == 0,
        "extent marked as both data and metadata"
    );
    ensure!(
        item.key.objectid != 0 && item.key.offset != 0,
        "zero allocation address/length"
    );
    item.key
        .objectid
        .checked_add(item.key.offset)
        .context("allocation range overflows")?;
    ensure!(
        references != 0,
        "data allocation has zero extent reference count"
    );
    Ok(Some(AllocationExtent {
        allocation_bytenr: item.key.objectid,
        disk_length: item.key.offset,
        generation,
        leaf_transid: item.leaf_transid,
        references,
        flags,
    }))
}

fn parse_references(bytes: &[u8], max_references: u32) -> Result<Vec<LogicalReference>> {
    let bytes_left = ne_u32(bytes, 0)? as usize;
    let bytes_missing = ne_u32(bytes, 4)?;
    let count = ne_u32(bytes, 8)? as usize;
    let missed = ne_u32(bytes, 12)?;
    ensure!(
        bytes_missing == 0 && missed == 0,
        "partial LOGICAL_INO_V2 result: {bytes_missing} missing bytes, {missed} missed elements"
    );
    ensure!(
        count.is_multiple_of(3),
        "LOGICAL_INO_V2 element count is not a triple count"
    );
    ensure!(
        count / 3 <= max_references as usize,
        "logical references exceed caller cap"
    );
    let used = count
        .checked_mul(8)
        .and_then(|n| n.checked_add(CONTAINER_HEADER_BYTES))
        .context("logical result size overflow")?;
    ensure!(used <= bytes.len(), "truncated logical references");
    ensure!(
        bytes_left == bytes.len() - used,
        "inconsistent logical container byte count"
    );
    let mut refs = Vec::with_capacity(count / 3);
    for position in (CONTAINER_HEADER_BYTES..used).step_by(24) {
        let reference = LogicalReference {
            inode: ne_u64(bytes, position)?,
            file_offset: ne_u64(bytes, position + 8)?,
            root_id: ne_u64(bytes, position + 16)?,
        };
        ensure!(
            reference.inode >= 256 && reference.root_id != 0,
            "invalid logical inode/root triple"
        );
        refs.push(reference);
    }
    Ok(refs)
}

fn parse_inode_paths(bytes: &[u8], max_paths: u32) -> Result<Vec<PathBuf>> {
    let bytes_left = ne_u32(bytes, 0)? as usize;
    let bytes_missing = ne_u32(bytes, 4)?;
    let count = ne_u32(bytes, 8)? as usize;
    let missed = ne_u32(bytes, 12)?;
    ensure!(
        bytes_missing == 0 && missed == 0,
        "partial INO_PATHS result: {bytes_missing} missing bytes, {missed} missed paths"
    );
    ensure!(count <= max_paths as usize, "inode paths exceed caller cap");
    let table_end = count
        .checked_mul(8)
        .and_then(|size| CONTAINER_HEADER_BYTES.checked_add(size))
        .context("inode path offset table size overflow")?;
    let strings_start = table_end
        .checked_add(bytes_left)
        .context("inode path byte count overflow")?;
    ensure!(
        strings_start <= bytes.len(),
        "truncated inode path container"
    );
    let mut ranges = Vec::with_capacity(count);
    let mut paths = Vec::with_capacity(count);
    for index in 0..count {
        // Kernel offsets are relative to val[], not to the container, and are
        // not userspace pointers. Never dereference them as addresses.
        let offset = usize::try_from(ne_u64(bytes, CONTAINER_HEADER_BYTES + index * 8)?)
            .context("inode path offset does not fit usize")?;
        let start = CONTAINER_HEADER_BYTES
            .checked_add(offset)
            .context("inode path offset overflow")?;
        ensure!(
            start >= strings_start && start < bytes.len(),
            "inode path offset outside string storage"
        );
        let length = bytes[start..]
            .iter()
            .position(|byte| *byte == 0)
            .context("unterminated inode path")?;
        let name = &bytes[start..start + length];
        ensure!(
            !name.is_empty()
                && name[0] != b'/'
                && !name.split(|byte| *byte == b'/').any(|part| part == b".."),
            "inode path must be nonempty, relative and contain no parent component"
        );
        ranges.push((start, start + length + 1));
        paths.push(PathBuf::from(OsString::from_vec(name.to_vec())));
    }
    // INO_PATHS packs strings backwards from the buffer end. The gap between
    // the offset table and packed strings must be exactly bytes_left; reject
    // overlap, duplicate offsets and inconsistent reported accounting.
    ranges.sort_unstable();
    let mut end = strings_start;
    for (start, next_end) in ranges {
        ensure!(start == end, "inconsistent inode path string storage");
        end = next_end;
    }
    ensure!(
        end == bytes.len(),
        "inconsistent inode path container byte count"
    );
    Ok(paths)
}

fn parse_file_extent(root_id: u64, item: &SearchItem) -> Result<FileExtent> {
    ensure!(item.key.item_type == EXTENT_DATA, "not a file extent item");
    let bytes = &item.data;
    ensure!(bytes.len() >= 21, "truncated file extent prefix");
    let generation = le_u64(bytes, 0)?;
    let ram_bytes = le_u64(bytes, 8)?;
    let compression = bytes[16];
    let encryption = bytes[17];
    let other_encoding = u16::from_le_bytes(take(bytes, 18)?);
    let extent_type = bytes[20];
    let mut extent = FileExtent {
        root_id,
        inode: item.key.objectid,
        file_offset: item.key.offset,
        reference_length: 0,
        kind: FileExtentKind::Inline,
        allocation: None,
        decompressed_offset: 0,
        ram_bytes,
        generation,
        leaf_transid: item.leaf_transid,
        compression,
        encryption,
        other_encoding,
        inline_payload_bytes: None,
    };
    match extent_type {
        0 => {
            ensure!(ram_bytes > 0, "zero-length inline extent");
            let payload = bytes.len() - 21;
            ensure!(payload > 0, "missing inline extent payload");
            if compression == 0 && encryption == 0 && other_encoding == 0 {
                ensure!(
                    payload as u64 == ram_bytes,
                    "unencoded inline payload differs from ram_bytes"
                );
            }
            extent.reference_length = ram_bytes;
            extent.inline_payload_bytes =
                Some(u32::try_from(payload).context("inline payload too large")?);
        }
        1 | 2 => {
            ensure!(
                bytes.len() == 53,
                "invalid regular/preallocated extent item size"
            );
            let bytenr = le_u64(bytes, 21)?;
            let disk_length = le_u64(bytes, 29)?;
            let offset = le_u64(bytes, 37)?;
            let length = le_u64(bytes, 45)?;
            ensure!(length > 0, "zero-length file extent reference");
            let end = offset
                .checked_add(length)
                .context("decompressed reference range overflows")?;
            extent.decompressed_offset = offset;
            extent.reference_length = length;
            if bytenr == 0 {
                ensure!(
                    extent_type == 1
                        && disk_length == 0
                        && compression == 0
                        && encryption == 0
                        && other_encoding == 0,
                    "invalid explicit hole extent"
                );
                extent.kind = FileExtentKind::Hole;
            } else {
                ensure!(disk_length > 0, "allocated extent has zero disk length");
                ensure!(
                    ram_bytes > 0 && end <= ram_bytes,
                    "reference exceeds decompressed allocation bound"
                );
                bytenr
                    .checked_add(disk_length)
                    .context("disk allocation range overflows")?;
                if compression == 0 && encryption == 0 && other_encoding == 0 {
                    ensure!(
                        end <= disk_length,
                        "unencoded reference exceeds disk allocation"
                    );
                }
                if extent_type == 2 {
                    ensure!(
                        compression == 0 && encryption == 0 && other_encoding == 0,
                        "encoded preallocation unsupported"
                    );
                    extent.kind = FileExtentKind::Preallocated;
                } else {
                    extent.kind = FileExtentKind::Regular;
                }
                extent.allocation = Some(AllocationRange {
                    allocation_bytenr: bytenr,
                    disk_length,
                });
            }
        }
        _ => bail!("unsupported file extent item type {extent_type}"),
    }
    extent
        .file_offset
        .checked_add(extent.reference_length)
        .context("file reference range overflows")?;
    Ok(extent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::offset_of;

    fn header(key: SearchKey, transid: u64, payload: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(transid.to_ne_bytes());
        bytes.extend(key.objectid.to_ne_bytes());
        bytes.extend(key.offset.to_ne_bytes());
        bytes.extend(u32::from(key.item_type).to_ne_bytes());
        bytes.extend((payload.len() as u32).to_ne_bytes());
        bytes.extend(payload);
        bytes
    }

    fn allocation_item(bytenr: u64, leaf: u64, generation: u64) -> SearchItem {
        let mut data = Vec::new();
        data.extend(2_u64.to_le_bytes());
        data.extend(generation.to_le_bytes());
        data.extend(EXTENT_FLAG_DATA.to_le_bytes());
        SearchItem {
            key: SearchKey {
                objectid: bytenr,
                item_type: EXTENT_ITEM,
                offset: 4096,
            },
            leaf_transid: leaf,
            data,
        }
    }

    fn file_item(compression: u8, offset: u64, length: u64) -> SearchItem {
        let mut data = Vec::new();
        data.extend(7_u64.to_le_bytes());
        data.extend(128_000_u64.to_le_bytes());
        data.extend([compression, 0, 0, 0, 1]);
        data.extend(1_048_576_u64.to_le_bytes());
        data.extend(65_536_u64.to_le_bytes());
        data.extend(offset.to_le_bytes());
        data.extend(length.to_le_bytes());
        SearchItem {
            key: SearchKey {
                objectid: 300,
                item_type: EXTENT_DATA,
                offset: 8192,
            },
            leaf_transid: 100,
            data,
        }
    }

    fn info() -> FsInfo {
        FsInfo {
            fsid: [1; 16],
            generation: 99,
            sectorsize: 4096,
            nodesize: 16384,
            clone_alignment: 4096,
        }
    }

    #[test]
    fn uapi_layouts() {
        assert_eq!(size_of::<SearchKeyArgs>(), 104);
        assert_eq!(offset_of!(SearchKeyArgs, min_type), 56);
        assert_eq!(offset_of!(SearchKeyArgs, nr_items), 64);
        assert_eq!(size_of::<SearchArgsV2>(), 112);
        assert_eq!(offset_of!(SearchArgsV2, buf_size), 104);
        assert_eq!(size_of::<SearchHeader>(), 32);
        assert_eq!(offset_of!(SearchHeader, item_type), 24);
        assert_eq!(size_of::<FsInfoArgs>(), 1024);
        assert_eq!(offset_of!(FsInfoArgs, sectorsize), 36);
        assert_eq!(offset_of!(FsInfoArgs, flags), 48);
        assert_eq!(offset_of!(FsInfoArgs, generation), 56);
        assert_eq!(size_of::<InoLookupArgs>(), 4096);
        assert_eq!(offset_of!(InoLookupArgs, name), 16);
        assert_eq!(size_of::<InoPathArgs>(), 56);
        assert_eq!(offset_of!(InoPathArgs, size), 8);
        assert_eq!(offset_of!(InoPathArgs, reserved), 16);
        assert_eq!(offset_of!(InoPathArgs, fspath), 48);
        assert_eq!(size_of::<LogicalInoArgs>(), 56);
        assert_eq!(offset_of!(LogicalInoArgs, flags), 40);
        assert_eq!(offset_of!(LogicalInoArgs, inodes), 48);
        assert_eq!(size_of::<FeatureFlags>(), 24);
        // asm-generic encoding, used by this development host (x86_64).
        #[cfg(target_arch = "x86_64")]
        {
            assert_eq!(TREE_SEARCH_V2, 0xc070_9411);
            assert_eq!(INO_LOOKUP, 0xd000_9412);
            assert_eq!(FS_INFO, 0x8400_941f);
            assert_eq!(INO_PATHS, 0xc038_9423);
            assert_eq!(LOGICAL_INO_V2, 0xc038_943b);
            assert_eq!(GET_FEATURES, 0x8018_9439);
        }
    }

    fn path_container(paths: &[&[u8]], gap: usize) -> Vec<u8> {
        let table_end = CONTAINER_HEADER_BYTES + paths.len() * 8;
        let total = table_end + gap + paths.iter().map(|path| path.len() + 1).sum::<usize>();
        let mut bytes = vec![0_u8; total];
        bytes[0..4].copy_from_slice(&(gap as u32).to_ne_bytes());
        bytes[8..12].copy_from_slice(&(paths.len() as u32).to_ne_bytes());
        let mut end = total;
        for (index, path) in paths.iter().enumerate() {
            end -= path.len() + 1;
            bytes[end..end + path.len()].copy_from_slice(path);
            let slot = CONTAINER_HEADER_BYTES + index * 8;
            bytes[slot..slot + 8]
                .copy_from_slice(&((end - CONTAINER_HEADER_BYTES) as u64).to_ne_bytes());
        }
        bytes
    }

    #[test]
    fn inode_paths_use_val_relative_offsets_and_preserve_non_utf8() {
        use std::os::unix::ffi::OsStrExt;
        let names: &[&[u8]] = &[b"dir/name", &[b'x', 255], b"another/hardlink"];
        let bytes = path_container(names, 31);
        let paths = parse_inode_paths(&bytes, 3).unwrap();
        for (path, name) in paths.iter().zip(names) {
            assert_eq!(path.as_os_str().as_bytes(), *name);
        }
        assert!(parse_inode_paths(&bytes, 2).is_err());
        assert!(
            parse_inode_paths(&path_container(&[], 48), 1)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            parse_inode_paths(&path_container(&[b"."], 0), 1).unwrap(),
            vec![PathBuf::from(".")]
        );
    }

    #[test]
    fn inode_paths_reject_partial_results_and_invalid_accounting() {
        let bytes = path_container(&[b"one", b"two"], 17);
        for field in [4, 12] {
            let mut invalid = bytes.clone();
            invalid[field..field + 4].copy_from_slice(&1_u32.to_ne_bytes());
            assert!(parse_inode_paths(&invalid, 2).is_err());
        }
        for field in [0, 8] {
            let mut invalid = bytes.clone();
            invalid[field..field + 4].copy_from_slice(&u32::MAX.to_ne_bytes());
            assert!(parse_inode_paths(&invalid, 2).is_err());
        }
        let mut invalid = bytes.clone();
        invalid[0..4].copy_from_slice(&16_u32.to_ne_bytes());
        assert!(parse_inode_paths(&invalid, 2).is_err());
        for length in 0..bytes.len() {
            assert!(parse_inode_paths(&bytes[..length], 2).is_err());
        }
    }

    #[test]
    fn inode_paths_reject_pointer_offsets_overlap_and_missing_terminator() {
        let bytes = path_container(&[b"one", b"two"], 8);
        for offset in [0, 8, 16, bytes.len() as u64, u64::MAX] {
            let mut invalid = bytes.clone();
            invalid[16..24].copy_from_slice(&offset.to_ne_bytes());
            assert!(parse_inode_paths(&invalid, 2).is_err());
        }
        let mut duplicate = bytes.clone();
        duplicate[16..24].copy_from_slice(&bytes[24..32]);
        assert!(parse_inode_paths(&duplicate, 2).is_err());
        let mut unterminated = path_container(&[b"one"], 0);
        *unterminated.last_mut().unwrap() = b'x';
        assert!(parse_inode_paths(&unterminated, 1).is_err());
    }

    #[test]
    fn inode_paths_reject_absolute_empty_and_parent_components() {
        for name in [
            b"".as_slice(),
            b"/absolute",
            b"..",
            b"../name",
            b"dir/../name",
            b"dir/..",
            b"//root",
        ] {
            assert!(parse_inode_paths(&path_container(&[name], 0), 1).is_err());
        }
        assert!(parse_inode_paths(&path_container(&[b"dir/.../name"], 0), 1).is_ok());
    }

    #[test]
    fn successor_uses_full_136_bit_key() {
        let key = SearchKey {
            objectid: 7,
            item_type: 168,
            offset: 5,
        };
        assert_eq!(key.successor(), Some(SearchKey { offset: 6, ..key }));
        assert_eq!(
            SearchKey {
                offset: u64::MAX,
                ..key
            }
            .successor(),
            Some(SearchKey {
                item_type: 169,
                offset: 0,
                ..key
            })
        );
        assert_eq!(
            SearchKey {
                item_type: 255,
                offset: u64::MAX,
                ..key
            }
            .successor(),
            Some(SearchKey {
                objectid: 8,
                item_type: 0,
                offset: 0
            })
        );
        assert_eq!(
            SearchKey {
                objectid: u64::MAX,
                item_type: 255,
                offset: u64::MAX
            }
            .successor(),
            None
        );
    }

    #[test]
    fn native_headers_little_endian_items_and_unaligned_stream() {
        let item = allocation_item(0x0102_0304_0506_0708, 0x1112_1314, 0x2122_2324);
        let mut stream = header(
            SearchKey {
                objectid: 1,
                item_type: 42,
                offset: 0,
            },
            1,
            &[0],
        );
        stream.extend(header(item.key, item.leaf_transid, &item.data));
        let parsed = parse_search_buffer(&stream, 2).unwrap();
        let extent = parse_allocation(&parsed[1]).unwrap().unwrap();
        assert_eq!(extent.allocation_bytenr, 0x0102_0304_0506_0708);
        assert_eq!(extent.generation, 0x2122_2324);
        assert_eq!(extent.leaf_transid, 0x1112_1314);
        assert!(parse_allocation(&parsed[0]).unwrap().is_none());
    }

    #[test]
    fn rejects_truncated_and_invalid_search_results() {
        let item = allocation_item(4096, 10, 1);
        let bytes = header(item.key, item.leaf_transid, &item.data);
        for n in 0..bytes.len() {
            assert!(parse_search_buffer(&bytes[..n], 1).is_err());
        }
        assert!(parse_search_buffer(&bytes, 2).is_err());
        let mut invalid_type = bytes.clone();
        invalid_type[24..28].copy_from_slice(&256_u32.to_ne_bytes());
        assert!(parse_search_buffer(&invalid_type, 1).is_err());
        let duplicate = vec![allocation_item(4096, 10, 1), allocation_item(4096, 10, 1)];
        let (_, low, high) = SearchScope::DataAllocations.bounds().unwrap();
        assert!(validate_page(&duplicate, low, high, TransactionWindow::ALL, 2).is_err());
        assert!(
            validate_page(
                &duplicate[..1],
                low,
                high,
                TransactionWindow { min: 11, max: 20 },
                1
            )
            .is_err()
        );
    }

    #[test]
    fn compressed_reference_does_not_add_decompressed_offset_to_storage() {
        let extent = parse_file_extent(5, &file_item(3, 70_000, 20_000)).unwrap();
        assert_eq!(
            extent.allocation,
            Some(AllocationRange {
                allocation_bytenr: 1_048_576,
                disk_length: 65_536
            })
        );
        assert_eq!(extent.file_offset, 8192);
        assert_eq!(extent.reference_length, 20_000);
        assert_eq!(extent.decompressed_offset, 70_000);
        assert_eq!(extent.ram_bytes, 128_000);
        assert!(extent.unencoded_storage_range().is_none());
        assert_eq!(extent.generation, 7);
        assert_eq!(extent.leaf_transid, 100);
    }

    #[test]
    fn unencoded_sliced_extent_has_separate_allocation_and_storage_range() {
        let extent = parse_file_extent(5, &file_item(0, 4096, 8192)).unwrap();
        assert_eq!(extent.allocation.unwrap().allocation_bytenr, 1_048_576);
        assert_eq!(
            extent.unencoded_storage_range(),
            Some(AllocationRange {
                allocation_bytenr: 1_052_672,
                disk_length: 8192
            })
        );
        assert!(parse_file_extent(5, &file_item(0, 65_000, 4096)).is_err());
        assert!(parse_file_extent(5, &file_item(3, u64::MAX, 4096)).is_err());
        assert!(parse_file_extent(5, &file_item(3, 127_000, 4096)).is_err());
    }

    #[test]
    fn inline_preallocated_and_explicit_hole() {
        let mut item = file_item(0, 0, 4096);
        item.data[20] = 2;
        assert_eq!(
            parse_file_extent(5, &item).unwrap().kind,
            FileExtentKind::Preallocated
        );
        item.data[20] = 1;
        item.data[21..37].fill(0);
        assert_eq!(
            parse_file_extent(5, &item).unwrap().kind,
            FileExtentKind::Hole
        );
        assert!(parse_file_extent(5, &item).unwrap().allocation.is_none());
        item.data.truncate(21);
        item.data[8..16].copy_from_slice(&3_u64.to_le_bytes());
        item.data[20] = 0;
        item.data.extend([9, 8, 7]);
        let inline = parse_file_extent(5, &item).unwrap();
        assert_eq!(inline.reference_length, 3);
        assert_eq!(inline.inline_payload_bytes, Some(3));
        assert!(inline.allocation.is_none());
        item.data.pop();
        assert!(parse_file_extent(5, &item).is_err());
    }

    #[test]
    fn rejects_truncated_file_extent_items() {
        let mut item = file_item(3, 4096, 8192);
        for len in 0..53 {
            let tail = item.data.split_off(len);
            assert!(parse_file_extent(5, &item).is_err());
            item.data.extend(tail);
        }
        item.data[20] = 99;
        assert!(parse_file_extent(5, &item).is_err());
    }

    fn reference_buffer() -> Vec<u8> {
        let mut bytes = vec![0; 64];
        bytes[0..4].copy_from_slice(&24_u32.to_ne_bytes());
        bytes[8..12].copy_from_slice(&3_u32.to_ne_bytes());
        bytes[16..24].copy_from_slice(&300_u64.to_ne_bytes());
        bytes[24..32].copy_from_slice(&8192_u64.to_ne_bytes());
        bytes[32..40].copy_from_slice(&5_u64.to_ne_bytes());
        bytes
    }

    #[test]
    fn native_reference_triples_and_partial_result_rejection() {
        let bytes = reference_buffer();
        assert_eq!(
            parse_references(&bytes, 1).unwrap(),
            vec![LogicalReference {
                inode: 300,
                file_offset: 8192,
                root_id: 5
            }]
        );
        assert!(parse_references(&bytes, 0).is_err());
        for field in [4, 12] {
            let mut partial = bytes.clone();
            partial[field..field + 4].copy_from_slice(&1_u32.to_ne_bytes());
            assert!(parse_references(&partial, 10).is_err());
        }
        let mut bad_count = bytes.clone();
        bad_count[8..12].copy_from_slice(&4_u32.to_ne_bytes());
        assert!(parse_references(&bad_count, 10).is_err());
        for len in 0..40 {
            assert!(parse_references(&bytes[..len], 10).is_err());
        }
        let mut impossible_left = bytes.clone();
        impossible_left[0..4].copy_from_slice(&0_u32.to_ne_bytes());
        assert!(parse_references(&impossible_left, 10).is_err());
    }

    #[test]
    fn pagination_keeps_all_keys_in_same_generation_and_filters_other_types() {
        let limits = SearchLimits {
            max_results: 1,
            ..Default::default()
        };
        let transactions = TransactionWindow { min: 100, max: 100 };
        let mut cursor = None;
        let mut found = Vec::new();
        for iteration in 0..4 {
            let page = scan_with(
                &info(),
                SearchScope::DataAllocations,
                cursor.as_ref(),
                transactions,
                limits,
                |_, lower, upper, count, calls| {
                    *calls += 1;
                    let mut unrelated = allocation_item(4096, 100, 2);
                    unrelated.key.item_type = 169;
                    unrelated.data.clear();
                    Ok(vec![
                        allocation_item(4096, 100, 7),
                        unrelated,
                        allocation_item(8192, 100, 7),
                    ]
                    .into_iter()
                    .filter(|item| lower <= item.key && item.key <= upper)
                    .take(count as usize)
                    .collect())
                },
                parse_allocation,
            )
            .unwrap();
            found.extend(page.items);
            cursor = page.cursor;
            if page.complete {
                assert_eq!(iteration, 2);
                break;
            }
            assert!(cursor.is_some());
            assert_eq!(cursor.as_ref().unwrap().transactions, transactions);
        }
        assert!(cursor.is_none());
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].generation, 7);
        assert_eq!(found[1].generation, 7);
        assert_eq!(found[0].leaf_transid, 100);
        assert_eq!(found[1].leaf_transid, 100);
        assert_eq!(found[1].allocation_bytenr, 8192);
    }

    #[test]
    fn scan_budget_advances_past_unwanted_items_without_false_completion() {
        let limits = SearchLimits {
            max_scanned_items: 1,
            ..Default::default()
        };
        let batch = scan_with(
            &info(),
            SearchScope::DataAllocations,
            None,
            TransactionWindow::ALL,
            limits,
            |_, _, _, _, calls| {
                *calls += 1;
                let mut item = allocation_item(4096, 100, 7);
                item.key.item_type = 169;
                Ok(vec![item])
            },
            parse_allocation,
        )
        .unwrap();
        assert!(batch.items.is_empty());
        assert!(!batch.complete);
        assert_eq!(batch.scanned, 1);
        assert_eq!(
            batch.cursor.unwrap().next_key,
            SearchKey {
                objectid: 4096,
                item_type: 169,
                offset: 4097
            }
        );
    }

    #[test]
    fn cursor_binds_identity_scope_and_transaction_window() {
        let scope = SearchScope::DataAllocations;
        let cursor = SearchCursor {
            version: CURSOR_VERSION,
            fsid: info().fsid,
            scope: scope.clone(),
            transactions: TransactionWindow::ALL,
            next_key: SearchKey {
                objectid: 4096,
                item_type: EXTENT_ITEM,
                offset: 5,
            },
        };
        assert_eq!(
            initial_key(info().fsid, &scope, Some(&cursor), TransactionWindow::ALL).unwrap(),
            cursor.next_key
        );
        assert!(initial_key([2; 16], &scope, Some(&cursor), TransactionWindow::ALL).is_err());
        assert!(
            initial_key(
                info().fsid,
                &scope,
                Some(&cursor),
                TransactionWindow { min: 1, max: 2 }
            )
            .is_err()
        );
        assert!(
            initial_key(
                info().fsid,
                &SearchScope::FileExtents {
                    root_id: 5,
                    inode: 300
                },
                Some(&cursor),
                TransactionWindow::ALL
            )
            .is_err()
        );
        let serialized = serde_json::to_string(&cursor).unwrap();
        assert_eq!(
            serde_json::from_str::<SearchCursor>(&serialized).unwrap(),
            cursor
        );
        let mut bad = cursor.clone();
        bad.version += 1;
        assert!(initial_key(info().fsid, &scope, Some(&bad), TransactionWindow::ALL).is_err());
    }

    #[test]
    fn terminal_key_completes_without_wrap_or_extra_fetch() {
        let (_, _, upper) = SearchScope::DataAllocations.bounds().unwrap();
        let batch = scan_with(
            &info(),
            SearchScope::DataAllocations,
            None,
            TransactionWindow::ALL,
            SearchLimits::default(),
            |_, _, _, _, calls| {
                *calls += 1;
                assert_eq!(*calls, 1);
                Ok(vec![SearchItem {
                    key: upper,
                    leaf_transid: 1,
                    data: Vec::new(),
                }])
            },
            |_| Ok(Some(())),
        )
        .unwrap();
        assert!(batch.complete);
        assert!(batch.cursor.is_none());
        assert_eq!(batch.items.len(), 1);
        assert_eq!(batch.calls, 1);
    }

    #[test]
    fn call_budget_returns_resumable_position_after_short_page() {
        let limits = SearchLimits {
            max_search_calls: 1,
            ..Default::default()
        };
        let batch = scan_with(
            &info(),
            SearchScope::DataAllocations,
            None,
            TransactionWindow::ALL,
            limits,
            |_, _, _, _, calls| {
                *calls += 1;
                Ok(vec![allocation_item(4096, 100, 7)])
            },
            parse_allocation,
        )
        .unwrap();
        assert!(!batch.complete);
        assert_eq!(batch.calls, 1);
        assert_eq!(batch.items.len(), 1);
        assert_eq!(
            batch.cursor.unwrap().next_key,
            SearchKey {
                objectid: 4096,
                item_type: EXTENT_ITEM,
                offset: 4097
            }
        );
    }

    #[test]
    fn allocation_parser_rejects_truncation_conflicting_flags_and_overflow() {
        let mut item = allocation_item(4096, 100, 7);
        for len in 0..24 {
            let tail = item.data.split_off(len);
            assert!(parse_allocation(&item).is_err());
            item.data.extend(tail);
        }
        item.data[16..24]
            .copy_from_slice(&(EXTENT_FLAG_DATA | EXTENT_FLAG_TREE_BLOCK).to_le_bytes());
        assert!(parse_allocation(&item).is_err());
        item.data[16..24].copy_from_slice(&EXTENT_FLAG_TREE_BLOCK.to_le_bytes());
        assert!(parse_allocation(&item).unwrap().is_none());
        item.data[16..24].copy_from_slice(&EXTENT_FLAG_DATA.to_le_bytes());
        item.key.objectid = u64::MAX;
        assert!(parse_allocation(&item).is_err());
    }

    #[test]
    fn transaction_bounds_are_inclusive_and_caps_are_strict() {
        let window = TransactionWindow { min: 7, max: 7 };
        assert!(window.contains(7));
        assert!(!window.contains(6));
        assert!(!window.contains(8));
        assert!(TransactionWindow { min: 8, max: 7 }.validate().is_err());
        assert!(
            SearchLimits {
                buffer_bytes: u32::MAX,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            SearchLimits {
                max_results: 0,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            SearchLimits {
                max_search_calls: MAX_SEARCH_CALLS + 1,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
    }
}
