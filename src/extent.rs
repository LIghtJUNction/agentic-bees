//! Bounded, read-only work discovery for one complete, caller-authorized subvolume.
//! A frozen leaf-transaction window is a live-tree scan, not snapshot isolation.
//! Tasks cover visible file ranges; they make no all-reference reclamation claim.

use crate::btrfs::{
    self, AllocationExtent, AllocationRange, FileExtent, FileExtentKind, SearchCursor, SearchKey,
    SearchLimits, SearchScope, TransactionWindow,
};
use crate::engine::{self, Identity};
use anyhow::{Context, Result, ensure};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    fs::File,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Component, Path, PathBuf},
};

const MAX_TASKS: usize = 4096;
const MAX_ALLOCATIONS: usize = 32;
const MAX_REFRESH_SEARCH_CALLS: u32 = 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Skipped {
    pub outside_root: u64,
    pub unsupported: u64,
    pub empty_range: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExtentState {
    pub fsid: [u8; 16],
    pub root_id: u64,
    pub transactions: TransactionWindow,
    pub cursor: Option<SearchCursor>,
    pub allocations: VecDeque<AllocationExtent>,
    pub tasks: VecDeque<ExtentTask>,
    pub discovery_complete: bool,
    pub sectorsize: u32,
    /// Bound on first next_task call; never used to open the authorized root.
    pub root_path: Option<PathBuf>,
    pub skipped: Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExtentTask {
    pub path: PathBuf,
    pub offset: u64,
    pub length: u64,
    pub identity: Identity,
    pub mapping: FileExtent,
    pub allocation: AllocationExtent,
    /// Opening always uses this relative path beneath the supplied root fd.
    pub relative_path: PathBuf,
    pub scope_path: PathBuf,
    pub scope_fsid: [u8; 16],
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", content = "task", rename_all = "snake_case")]
pub enum Discovery {
    Task(Box<ExtentTask>),
    More,
    Complete,
}

pub fn begin(root: &File) -> Result<ExtentState> {
    require_root(root)?;
    let info = btrfs::fs_info(root)?;
    ensure!(
        info.sectorsize.is_power_of_two(),
        "invalid filesystem sectorsize"
    );
    Ok(ExtentState {
        fsid: info.fsid,
        root_id: btrfs::root_id(root)?,
        transactions: TransactionWindow {
            min: 0,
            max: info.generation,
        },
        cursor: None,
        allocations: VecDeque::new(),
        tasks: VecDeque::new(),
        discovery_complete: false,
        sectorsize: info.sectorsize,
        root_path: None,
        skipped: Skipped::default(),
    })
}

/// At most one inventory page (32 allocations/128 items/4 search calls) and one
/// allocation's complete bounded references per call. More means resume, never
/// exhaustion. Errors preserve the allocation being resolved for caller retry.
/// Reference/path cap exhaustion and permission errors fail the entire call.
pub fn next_task(root: &File, root_path: &Path, state: &mut ExtentState) -> Result<Discovery> {
    check_state(root, root_path, state)?;
    if let Some(task) = state.tasks.front() {
        validate(root, task)?;
        return Ok(Discovery::Task(Box::new(
            state.tasks.pop_front().expect("checked front"),
        )));
    }
    if state.allocations.is_empty() && !state.discovery_complete {
        let batch = btrfs::allocation_batch(
            root,
            state.cursor.as_ref(),
            state.transactions,
            SearchLimits {
                max_results: MAX_ALLOCATIONS as u32,
                max_scanned_items: 128,
                max_search_calls: 4,
                buffer_bytes: 128 * 1024,
            },
        )?;
        ensure!(
            batch.fs_info.fsid == state.fsid,
            "filesystem changed during inventory"
        );
        ensure!(
            batch.extents.len() <= MAX_ALLOCATIONS,
            "allocation queue exceeds cap"
        );
        ensure!(
            batch.complete == batch.next_cursor.is_none(),
            "inconsistent inventory completion"
        );
        state.cursor = batch.next_cursor;
        state.discovery_complete = batch.complete;
        state.allocations = batch.extents.into();
    }
    if let Some(allocation) = state.allocations.front() {
        let (tasks, skipped) = discover_allocation(root, root_path, state, allocation)?;
        state.skipped.outside_root = state
            .skipped
            .outside_root
            .checked_add(skipped.outside_root)
            .context("skip counter overflow")?;
        state.skipped.unsupported = state
            .skipped
            .unsupported
            .checked_add(skipped.unsupported)
            .context("skip counter overflow")?;
        state.skipped.empty_range = state
            .skipped
            .empty_range
            .checked_add(skipped.empty_range)
            .context("skip counter overflow")?;
        state.allocations.pop_front();
        state.tasks = tasks;
        if let Some(task) = state.tasks.front() {
            validate(root, task)?;
            return Ok(Discovery::Task(Box::new(
                state.tasks.pop_front().expect("checked front"),
            )));
        }
    }
    if state.discovery_complete && state.allocations.is_empty() && state.tasks.is_empty() {
        Ok(Discovery::Complete)
    } else {
        Ok(Discovery::More)
    }
}

fn discover_allocation(
    root: &File,
    root_path: &Path,
    state: &ExtentState,
    allocation: &AllocationExtent,
) -> Result<(VecDeque<ExtentTask>, Skipped)> {
    let references = btrfs::logical_references(
        root,
        allocation.allocation_bytenr,
        btrfs::ReferenceLimits {
            max_references: MAX_TASKS as u32,
            buffer_bytes: 16 + MAX_TASKS as u32 * 24,
        },
    )?;
    let mut tasks = VecDeque::new();
    let mut skipped = Skipped::default();
    let mut path_count = 0_usize;
    for reference in references {
        if reference.root_id != state.root_id {
            skipped.outside_root += 1;
            continue;
        }
        let mapping = btrfs::resolve_reference(root, allocation, &reference)?;
        if !supported(&mapping) {
            skipped.unsupported += 1;
            continue;
        }
        let paths = btrfs::inode_paths(root, reference.inode, MAX_TASKS as u32, 4096)?;
        path_count = path_count
            .checked_add(paths.len())
            .context("path count overflow")?;
        ensure!(
            path_count <= MAX_TASKS,
            "per-allocation path enumeration exceeds cap"
        );
        let relative_path = paths
            .first()
            .context("reference inode has no accessible path")?
            .clone();
        relative(&relative_path)?;
        let file = engine::open_beneath(root, &relative_path, false, false)?;
        ensure!(
            btrfs::root_id(&file)? == state.root_id,
            "path crosses authorized subvolume"
        );
        if !file.metadata()?.is_file() {
            skipped.unsupported += 1;
            continue;
        }
        let identity = Identity::read(&file)?;
        ensure!(
            identity.inode == reference.inode,
            "inode path changed during discovery"
        );
        let current = btrfs::resolve_reference(&file, allocation, &reference)?;
        ensure!(
            current == mapping,
            "extent mapping changed during discovery"
        );
        ensure!(
            Identity::read(&file)? == identity,
            "file changed during extent lookup"
        );
        let Some((offset, length)) = range(&mapping, identity.size, state.sectorsize)? else {
            skipped.empty_range += 1;
            continue;
        };
        ensure!(tasks.len() < MAX_TASKS, "task queue exceeds cap");
        tasks.push_back(ExtentTask {
            path: root_path.join(&relative_path),
            offset,
            length,
            identity,
            mapping,
            allocation: allocation.clone(),
            relative_path,
            scope_path: root_path.to_path_buf(),
            scope_fsid: state.fsid,
        });
    }
    Ok((tasks, skipped))
}

/// Reopen beneath the authorized root fd and recheck identity, root and exact
/// FILE_EXTENT_ITEM. This is an observation, not a lock against later writes.
pub fn validate(root: &File, task: &ExtentTask) -> Result<()> {
    require_root(root)?;
    let info = btrfs::fs_info(root)?;
    ensure!(info.fsid == task.scope_fsid, "task filesystem mismatch");
    ensure!(
        btrfs::root_id(root)? == task.mapping.root_id,
        "task root mismatch"
    );
    task_shape(task, info.sectorsize)?;
    let file = engine::open_beneath(root, &task.relative_path, false, false)?;
    ensure!(
        btrfs::root_id(&file)? == task.mapping.root_id,
        "path crosses authorized subvolume"
    );
    ensure!(
        Identity::read(&file)? == task.identity,
        "task file identity changed"
    );
    let current = btrfs::resolve_reference(
        &file,
        &task.allocation,
        &btrfs::LogicalReference {
            inode: task.identity.inode,
            file_offset: task.mapping.file_offset,
            root_id: task.mapping.root_id,
        },
    )?;
    ensure!(current == task.mapping, "task extent mapping changed");
    ensure!(
        Identity::read(&file)? == task.identity,
        "task identity changed during mapping lookup"
    );
    Ok(())
}

/// Reobserve queued logical ranges after a caller-confirmed successful apply.
/// Only the task queue changes; the original inventory window/cursor remain frozen.
/// Any identity change, coverage gap, unsupported replacement or cap error leaves
/// the entire state unchanged. This observation does not lock out later writes.
/// At most 4096 replacement tasks and 1024 TREE_SEARCH_V2 calls per invocation.
pub fn refresh_after_apply(root: &File, state: &mut ExtentState) -> Result<()> {
    let mut refreshed = state.clone();
    let root_path = refreshed.root_path.clone();
    if let Some(root_path) = root_path {
        check_state(root, &root_path, &mut refreshed)?;
    } else {
        ensure!(
            refreshed.tasks.is_empty() && refreshed.allocations.is_empty(),
            "unbound discovery state contains queued work"
        );
        require_root(root)?;
        let info = btrfs::fs_info(root)?;
        ensure!(
            info.fsid == refreshed.fsid
                && btrfs::root_id(root)? == refreshed.root_id
                && info.sectorsize == refreshed.sectorsize
                && refreshed.transactions.min == 0
                && refreshed.transactions.max <= info.generation
                && refreshed.cursor.is_none()
                && !refreshed.discovery_complete,
            "invalid unbound discovery state"
        );
    }
    let mut budget = RefreshBudget::default();
    let mut tasks = VecDeque::new();
    for task in &refreshed.tasks {
        for replacement in refresh_task_with_budget(root, task, &mut budget)? {
            ensure!(tasks.len() < MAX_TASKS, "refreshed task queue exceeds cap");
            tasks.push_back(replacement);
        }
    }
    refreshed.tasks = tasks;
    *state = refreshed;
    Ok(())
}

#[derive(Default)]
struct RefreshBudget {
    search_calls: u32,
}

impl RefreshBudget {
    fn limits(&self, results: u32) -> Result<SearchLimits> {
        ensure!(
            self.search_calls < MAX_REFRESH_SEARCH_CALLS,
            "refresh search-call budget exhausted"
        );
        Ok(SearchLimits {
            max_results: results,
            max_scanned_items: results,
            max_search_calls: 1,
            buffer_bytes: 128 * 1024,
        })
    }

    fn record(&mut self, calls: u32) -> Result<()> {
        ensure!(calls == 1, "unexpected refresh search-call count");
        self.search_calls = self
            .search_calls
            .checked_add(calls)
            .context("refresh search-call count overflow")?;
        ensure!(
            self.search_calls <= MAX_REFRESH_SEARCH_CALLS,
            "refresh search-call budget exhausted"
        );
        Ok(())
    }
}

fn all_cursor(task: &ExtentTask, scope: SearchScope, next_key: SearchKey) -> SearchCursor {
    SearchCursor {
        version: 1,
        fsid: task.scope_fsid,
        scope,
        transactions: TransactionWindow::ALL,
        next_key,
    }
}

fn refresh_task_with_budget(
    root: &File,
    task: &ExtentTask,
    budget: &mut RefreshBudget,
) -> Result<Vec<ExtentTask>> {
    require_root(root)?;
    let info = btrfs::fs_info(root)?;
    ensure!(
        info.fsid == task.scope_fsid && btrfs::root_id(root)? == task.mapping.root_id,
        "refresh filesystem/root mismatch"
    );
    task_shape(task, info.sectorsize)?;
    let file = engine::open_beneath(root, &task.relative_path, false, false)?;
    ensure!(
        btrfs::root_id(&file)? == task.mapping.root_id
            && btrfs::fs_info(&file)?.fsid == task.scope_fsid,
        "refresh path crosses authorized filesystem/subvolume"
    );
    ensure!(
        Identity::read(&file)? == task.identity,
        "refresh file identity changed"
    );
    let end = task
        .offset
        .checked_add(task.length)
        .context("task range overflow")?;
    let mut covered = task.offset;
    let mut cursor = None;
    let mut tasks = Vec::new();
    while covered < end {
        let batch = btrfs::file_extent_batch(
            &file,
            task.mapping.root_id,
            task.identity.inode,
            cursor.as_ref(),
            TransactionWindow::ALL,
            budget.limits(128)?,
        )?;
        budget.record(batch.search_calls)?;
        ensure!(
            batch.fs_info.fsid == task.scope_fsid,
            "refresh filesystem changed"
        );
        ensure!(
            batch.complete == batch.next_cursor.is_none(),
            "inconsistent refresh completion"
        );
        for mapping in batch.extents {
            if mapping.file_offset >= end {
                break;
            }
            let mapping_end = mapping
                .file_offset
                .checked_add(mapping.reference_length)
                .context("refreshed mapping range overflow")?;
            if mapping_end <= task.offset {
                continue;
            }
            let (offset, length) = replacement_range(task, &mapping, covered, info.sectorsize)?;
            ensure!(tasks.len() < MAX_TASKS, "refreshed task queue exceeds cap");
            let allocation = current_allocation(&file, task, &mapping, budget)?;
            let replacement = ExtentTask {
                offset,
                length,
                mapping,
                allocation,
                ..task.clone()
            };
            task_shape(&replacement, info.sectorsize)?;
            tasks.push(replacement);
            covered = offset + length;
        }
        ensure!(
            covered == end || !batch.complete,
            "refreshed mappings leave a gap"
        );
        if covered != end {
            let next = batch.next_cursor.context("missing refresh cursor")?;
            ensure!(
                next.next_key.offset < end,
                "refreshed mappings leave an uncovered tail"
            );
            if let Some(previous) = &cursor {
                ensure!(
                    next.next_key > previous.next_key,
                    "refresh cursor did not advance"
                );
            }
            cursor = Some(next);
        }
    }
    // Exact single-key reobservations provide the same mapping/allocation proof
    // as resolve_reference, while exposing search_calls for the aggregate cap.
    for replacement in &tasks {
        let cursor = all_cursor(
            task,
            SearchScope::FileExtents {
                root_id: task.mapping.root_id,
                inode: task.identity.inode,
            },
            SearchKey {
                objectid: task.identity.inode,
                item_type: 108,
                offset: replacement.mapping.file_offset,
            },
        );
        let batch = btrfs::file_extent_batch(
            &file,
            task.mapping.root_id,
            task.identity.inode,
            Some(&cursor),
            TransactionWindow::ALL,
            budget.limits(1)?,
        )?;
        budget.record(batch.search_calls)?;
        ensure!(
            batch.fs_info.fsid == task.scope_fsid
                && batch.extents.as_slice() == std::slice::from_ref(&replacement.mapping),
            "refreshed mapping changed during lookup"
        );
    }
    ensure!(
        Identity::read(&file)? == task.identity,
        "refresh identity changed during mapping lookup"
    );
    Ok(tasks)
}

fn replacement_range(
    task: &ExtentTask,
    mapping: &FileExtent,
    covered: u64,
    sector: u32,
) -> Result<(u64, u64)> {
    ensure!(supported(mapping), "unsupported replacement mapping");
    ensure!(
        mapping.root_id == task.mapping.root_id && mapping.inode == task.identity.inode,
        "replacement mapping scope mismatch"
    );
    let task_end = task
        .offset
        .checked_add(task.length)
        .context("task range overflow")?;
    let mapping_end = mapping
        .file_offset
        .checked_add(mapping.reference_length)
        .context("replacement mapping range overflow")?;
    let offset = mapping.file_offset.max(task.offset);
    let end = mapping_end.min(task_end);
    ensure!(
        offset == covered && end > offset,
        "replacement mappings overlap or leave a gap"
    );
    task_range(mapping, task.identity.size, sector, offset, end - offset)?;
    Ok((offset, end - offset))
}

fn current_allocation(
    file: &File,
    task: &ExtentTask,
    mapping: &FileExtent,
    budget: &mut RefreshBudget,
) -> Result<AllocationExtent> {
    let allocation = mapping
        .allocation
        .as_ref()
        .context("mapping has no allocation")?;
    let cursor = all_cursor(
        task,
        SearchScope::DataAllocations,
        SearchKey {
            objectid: allocation.allocation_bytenr,
            item_type: 168,
            offset: allocation.disk_length,
        },
    );
    let batch = btrfs::allocation_batch(
        file,
        Some(&cursor),
        TransactionWindow::ALL,
        budget.limits(1)?,
    )?;
    budget.record(batch.search_calls)?;
    ensure!(
        batch.fs_info.fsid == task.scope_fsid,
        "refresh allocation filesystem mismatch"
    );
    let current = batch
        .extents
        .into_iter()
        .next()
        .context("refreshed allocation disappeared")?;
    ensure!(
        current.allocation_bytenr == allocation.allocation_bytenr
            && current.disk_length == allocation.disk_length,
        "refreshed allocation does not match exact key"
    );
    allocation_shape(&current, TransactionWindow::ALL)?;
    Ok(current)
}

fn require_root(root: &File) -> Result<()> {
    let metadata = root.metadata()?;
    ensure!(
        metadata.is_dir() && metadata.ino() == 256,
        "extent discovery requires a complete Btrfs subvolume root (inode 256)"
    );
    Ok(())
}

fn relative(path: &Path) -> Result<()> {
    ensure!(
        !path.as_os_str().is_empty() && !path.as_os_str().as_bytes().contains(&0),
        "invalid relative path"
    );
    ensure!(
        path.components()
            .all(|component| matches!(component, Component::Normal(_))),
        "expected a relative path with no parent or dot components"
    );
    Ok(())
}

fn absolute(path: &Path) -> Result<()> {
    ensure!(
        path.is_absolute() && !path.as_os_str().as_bytes().contains(&0),
        "expected absolute scope path"
    );
    ensure!(
        !path
            .components()
            .any(|component| matches!(component, Component::ParentDir)),
        "scope path contains parent component"
    );
    Ok(())
}

fn supported(mapping: &FileExtent) -> bool {
    mapping.kind == FileExtentKind::Regular
        && mapping.allocation.is_some()
        && mapping.reference_length > 0
        && mapping.compression <= 3
        && mapping.encryption == 0
        && mapping.other_encoding == 0
}

fn range(mapping: &FileExtent, size: u64, sector: u32) -> Result<Option<(u64, u64)>> {
    ensure!(sector.is_power_of_two(), "invalid sector size");
    ensure!(supported(mapping), "unsupported file extent");
    let sector = u64::from(sector);
    let end = mapping
        .file_offset
        .checked_add(mapping.reference_length)
        .context("file extent range overflow")?
        .min(size);
    let offset = mapping
        .file_offset
        .checked_add(sector - 1)
        .context("aligned range overflow")?
        / sector
        * sector;
    let end = end / sector * sector;
    Ok((end > offset).then(|| (offset, end - offset)))
}

fn task_range(
    mapping: &FileExtent,
    size: u64,
    sector: u32,
    offset: u64,
    length: u64,
) -> Result<()> {
    let (start, available) = range(mapping, size, sector)?.context("task has no aligned range")?;
    let end = offset.checked_add(length).context("task range overflow")?;
    ensure!(
        length > 0
            && offset.is_multiple_of(u64::from(sector))
            && length.is_multiple_of(u64::from(sector))
            && offset >= start
            && end <= start + available,
        "task range outside aligned mapping/EOF"
    );
    Ok(())
}

fn allocation_shape(allocation: &AllocationExtent, window: TransactionWindow) -> Result<()> {
    ensure!(
        allocation.allocation_bytenr != 0
            && allocation.disk_length != 0
            && allocation.references != 0
            && allocation.flags & 1 != 0
            && allocation.flags & 2 == 0,
        "invalid queued data allocation"
    );
    allocation
        .allocation_bytenr
        .checked_add(allocation.disk_length)
        .context("allocation range overflow")?;
    ensure!(
        (window.min..=window.max).contains(&allocation.leaf_transid),
        "queued allocation outside transaction window"
    );
    Ok(())
}

fn task_shape(task: &ExtentTask, sector: u32) -> Result<()> {
    absolute(&task.scope_path)?;
    relative(&task.relative_path)?;
    ensure!(
        task.path == task.scope_path.join(&task.relative_path),
        "task path escapes recorded scope"
    );
    ensure!(
        task.identity.inode >= 256
            && task.identity.inode == task.mapping.inode
            && task.mapping.root_id != 0,
        "task inode/root mismatch"
    );
    ensure!(
        task.mapping.allocation
            == Some(AllocationRange {
                allocation_bytenr: task.allocation.allocation_bytenr,
                disk_length: task.allocation.disk_length
            }),
        "task allocation mismatch"
    );
    allocation_shape(&task.allocation, TransactionWindow::ALL)?;
    let decompressed_end = task
        .mapping
        .decompressed_offset
        .checked_add(task.mapping.reference_length)
        .context("decompressed range overflow")?;
    ensure!(
        decompressed_end <= task.mapping.ram_bytes,
        "mapping exceeds decompressed allocation"
    );
    if task.mapping.compression == 0 {
        ensure!(
            decompressed_end <= task.allocation.disk_length,
            "mapping exceeds allocation"
        );
    }
    task_range(
        &task.mapping,
        task.identity.size,
        sector,
        task.offset,
        task.length,
    )?;
    Ok(())
}

fn check_state(root: &File, root_path: &Path, state: &mut ExtentState) -> Result<()> {
    require_root(root)?;
    absolute(root_path)?;
    let info = btrfs::fs_info(root)?;
    ensure!(
        info.fsid == state.fsid && btrfs::root_id(root)? == state.root_id,
        "discovery filesystem/root changed"
    );
    ensure!(
        state.transactions.min == 0 && state.transactions.max <= info.generation,
        "invalid frozen transaction window"
    );
    ensure!(
        state.sectorsize.is_power_of_two() && state.sectorsize == info.sectorsize,
        "discovery sector size mismatch"
    );
    ensure!(
        state.allocations.len() <= MAX_ALLOCATIONS && state.tasks.len() <= MAX_TASKS,
        "discovery queues exceed caps"
    );
    if let Some(cursor) = &state.cursor {
        ensure!(
            !state.discovery_complete
                && cursor.version == 1
                && cursor.fsid == state.fsid
                && cursor.scope == SearchScope::DataAllocations
                && cursor.transactions == state.transactions,
            "discovery cursor mismatch"
        );
        ensure!(
            cursor.next_key
                >= SearchKey {
                    objectid: 0,
                    item_type: 168,
                    offset: 0
                }
                && cursor.next_key
                    <= SearchKey {
                        objectid: u64::MAX,
                        item_type: 168,
                        offset: u64::MAX
                    },
            "discovery cursor outside allocation key range"
        );
    } else {
        ensure!(
            state.discovery_complete || (state.allocations.is_empty() && state.tasks.is_empty()),
            "missing discovery cursor"
        );
    }
    if let Some(bound_path) = &state.root_path {
        ensure!(bound_path == root_path, "discovery scope path changed");
    }
    for allocation in &state.allocations {
        allocation_shape(allocation, state.transactions)?;
    }
    for task in &state.tasks {
        ensure!(
            task.scope_fsid == state.fsid
                && task.mapping.root_id == state.root_id
                && task.scope_path == root_path,
            "queued task scope mismatch"
        );
        // Refreshed tasks can reference allocations created by our successful
        // apply after the frozen discovery window. Pending inventory stays frozen.
        allocation_shape(&task.allocation, TransactionWindow::ALL)?;
        task_shape(task, state.sectorsize)?;
    }
    state.root_path = Some(root_path.to_path_buf());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mapping() -> FileExtent {
        FileExtent {
            root_id: 256,
            inode: 300,
            file_offset: 4096,
            reference_length: 8192,
            kind: FileExtentKind::Regular,
            allocation: Some(AllocationRange {
                allocation_bytenr: 1048576,
                disk_length: 4096,
            }),
            decompressed_offset: 16384,
            ram_bytes: 65536,
            generation: 1,
            leaf_transid: 2,
            compression: 3,
            encryption: 0,
            other_encoding: 0,
            inline_payload_bytes: None,
        }
    }

    #[test]
    fn clip_compressed_ranges_at_eof_without_storage_arithmetic() {
        let item = mapping();
        assert_eq!(range(&item, 10000, 4096).unwrap(), Some((4096, 4096)));
        assert_eq!(range(&item, 4096, 4096).unwrap(), None);
        let mut item = item;
        item.file_offset = 4097;
        assert_eq!(range(&item, 16000, 4096).unwrap(), Some((8192, 4096)));
        item.file_offset = u64::MAX;
        assert!(range(&item, u64::MAX, 4096).is_err());
    }

    #[test]
    fn resumed_task_accepts_aligned_subranges_only() {
        let item = mapping();
        assert!(task_range(&item, 12288, 4096, 8192, 4096).is_ok());
        assert!(task_range(&item, 12288, 4096, 4096, 8192).is_ok());
        for (offset, length) in [
            (8193, 4096),
            (8192, 4095),
            (0, 4096),
            (12288, 4096),
            (8192, 0),
            (u64::MAX, 4096),
        ] {
            assert!(task_range(&item, 12288, 4096, offset, length).is_err());
        }
    }

    #[test]
    fn reject_unsupported_kinds_and_encodings() {
        for kind in [
            FileExtentKind::Inline,
            FileExtentKind::Hole,
            FileExtentKind::Preallocated,
        ] {
            let mut item = mapping();
            item.kind = kind;
            assert!(!supported(&item));
        }
        let mut item = mapping();
        item.compression = 4;
        assert!(!supported(&item));
        item.compression = 0;
        item.encryption = 1;
        assert!(!supported(&item));
        assert!(range(&mapping(), 10000, 0).is_err());
    }

    #[test]
    fn paths_are_scoped_and_preserve_unix_bytes() {
        use std::{ffi::OsString, os::unix::ffi::OsStringExt};
        for path in ["", ".", "..", "../x", "a/../x", "/absolute"] {
            assert!(relative(Path::new(path)).is_err());
        }
        assert!(relative(Path::new("a/file")).is_ok());
        assert!(relative(Path::new(&OsString::from_vec(vec![b'x', 255]))).is_ok());
        assert!(absolute(Path::new("/a/../x")).is_err());
        assert!(absolute(Path::new("relative")).is_err());
    }

    fn task() -> ExtentTask {
        ExtentTask {
            path: PathBuf::from("/scope/file"),
            offset: 4096,
            length: 8192,
            identity: Identity {
                device: 1,
                inode: 300,
                size: 16384,
                mtime: 1,
                mtime_nsec: 0,
                ctime: 1,
                ctime_nsec: 0,
            },
            mapping: mapping(),
            allocation: AllocationExtent {
                allocation_bytenr: 1048576,
                disk_length: 4096,
                generation: 3,
                leaf_transid: 4,
                references: 1,
                flags: 1,
            },
            relative_path: PathBuf::from("file"),
            scope_path: PathBuf::from("/scope"),
            scope_fsid: [1; 16],
        }
    }

    #[test]
    fn refresh_splits_remaining_interval_and_clips_new_mapping_boundaries() {
        let mut task = task();
        task.offset = 8192;
        task.length = 4096;
        let mut current = mapping();
        current.file_offset = 0;
        current.reference_length = 16384;
        assert_eq!(
            replacement_range(&task, &current, 8192, 4096).unwrap(),
            (8192, 4096)
        );
        task.offset = 4096;
        task.length = 8192;
        current.file_offset = 4096;
        current.reference_length = 4096;
        assert_eq!(
            replacement_range(&task, &current, 4096, 4096).unwrap(),
            (4096, 4096)
        );
        current.file_offset = 8192;
        current.reference_length = 8192;
        assert_eq!(
            replacement_range(&task, &current, 8192, 4096).unwrap(),
            (8192, 4096)
        );
    }

    #[test]
    fn refresh_rejects_gaps_overlaps_unaligned_and_unsupported_replacements() {
        let task = task();
        for (offset, length, covered) in [
            (8192, 4096, 4096),
            (4096, 8192, 8192),
            (4096, 4095, 4096),
            (u64::MAX, 4096, 4096),
        ] {
            let mut current = mapping();
            current.file_offset = offset;
            current.reference_length = length;
            assert!(replacement_range(&task, &current, covered, 4096).is_err());
        }
        let mut current = mapping();
        current.kind = FileExtentKind::Hole;
        assert!(replacement_range(&task, &current, 4096, 4096).is_err());
        current = mapping();
        current.inode += 1;
        assert!(replacement_range(&task, &current, 4096, 4096).is_err());
    }

    #[test]
    fn refreshed_task_allows_actual_allocation_newer_than_inventory() {
        let task = task();
        assert!(allocation_shape(&task.allocation, TransactionWindow { min: 0, max: 2 }).is_err());
        assert!(task_shape(&task, 4096).is_ok());
        let mut inconsistent = task;
        inconsistent.allocation.disk_length *= 2;
        assert!(task_shape(&inconsistent, 4096).is_err());
    }

    #[test]
    fn refresh_budget_stops_before_1025th_search() {
        let mut budget = RefreshBudget::default();
        for _ in 0..MAX_REFRESH_SEARCH_CALLS {
            assert_eq!(budget.limits(1).unwrap().max_search_calls, 1);
            budget.record(1).unwrap();
        }
        assert!(budget.limits(1).is_err());
        assert!(RefreshBudget::default().record(2).is_err());
    }

    #[test]
    fn schema_and_state_round_trip() {
        let state = ExtentState {
            fsid: [1; 16],
            root_id: 256,
            transactions: TransactionWindow { min: 0, max: 42 },
            cursor: None,
            allocations: VecDeque::new(),
            tasks: VecDeque::new(),
            discovery_complete: false,
            sectorsize: 4096,
            root_path: None,
            skipped: Skipped::default(),
        };
        let value = serde_json::to_value(&state).unwrap();
        let decoded: ExtentState = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(decoded.transactions, state.transactions);
        assert_eq!(serde_json::to_value(decoded).unwrap(), value);
        assert!(serde_json::to_value(schemars::schema_for!(ExtentState)).is_ok());
        assert!(serde_json::to_value(schemars::schema_for!(Discovery)).is_ok());
    }
}
