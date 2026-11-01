use anyhow::{Context, Result, bail, ensure};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const BTRFS_MAGIC: libc::c_long = 0x9123683e;
const MAX_BLOCK: u64 = 1024 * 1024;
pub(crate) const MAX_SCAN_BYTES: u64 = 64 * 1024 * 1024 * 1024;
const MAX_CANDIDATES: usize = 65_536;

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScanOptions {
    pub root: PathBuf,
    pub max_files: usize,
    pub max_bytes: u64,
    pub max_seconds: u64,
    pub block_size: u64,
    pub after: Option<PathBuf>,
    /// Use allocation-tree discovery; requires privilege and a subvolume-root scope.
    #[serde(default)]
    pub extent_scan: bool,
}

#[cfg(test)]
impl ScanOptions {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            max_files: 10_000,
            max_bytes: 256 * 1024 * 1024,
            max_seconds: 30,
            block_size: 128 * 1024,
            after: None,
            extent_scan: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub device: u64,
    pub inode: u64,
    pub size: u64,
    pub mtime: i64,
    pub mtime_nsec: i64,
    pub ctime: i64,
    pub ctime_nsec: i64,
}

impl Identity {
    pub(crate) fn read(file: &File) -> Result<Self> {
        let m = file.metadata()?;
        ensure!(m.is_file(), "not a regular file");
        Ok(Self {
            device: m.dev(),
            inode: m.ino(),
            size: m.len(),
            mtime: m.mtime(),
            mtime_nsec: m.mtime_nsec(),
            ctime: m.ctime(),
            ctime_nsec: m.ctime_nsec(),
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileRange {
    pub path: PathBuf,
    pub offset: u64,
    pub identity: Identity,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    pub source: FileRange,
    pub destination: FileRange,
    pub length: u64,
    pub blake3: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IndexEntry {
    pub hash: String,
    pub length: u64,
    pub range: FileRange,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub version: u32,
    pub root: PathBuf,
    pub block_size: u64,
    pub files_examined: usize,
    pub bytes_hashed: u64,
    pub entries_examined: usize,
    pub complete: bool,
    pub stop_reason: String,
    pub next_after: Option<PathBuf>,
    pub warnings: Vec<String>,
    pub candidates: Vec<Candidate>,
    #[serde(default)]
    pub index: Vec<IndexEntry>,
    #[serde(default)]
    pub resume_file: Option<PathBuf>,
    #[serde(default)]
    pub resume_offset: u64,
    #[serde(default)]
    pub resume_identity: Option<Identity>,
    #[serde(default)]
    pub extent_state: Option<crate::extent::ExtentState>,
    #[serde(default)]
    pub persistent_index_entries: u64,
}

pub(crate) fn directory(path: &Path) -> Result<File> {
    Ok(OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?)
}

// openat2 pins resolution beneath the root, including every intermediate component.
pub(crate) fn open_beneath(
    root: &File,
    relative: &Path,
    writable: bool,
    is_dir: bool,
) -> Result<File> {
    ensure!(!relative.is_absolute(), "expected a relative path");
    let name = if relative.as_os_str().is_empty() {
        Path::new(".")
    } else {
        relative
    };
    let name = CString::new(name.as_os_str().as_bytes())?;
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    let how = OpenHow {
        flags: ((if writable {
            libc::O_RDWR
        } else {
            libc::O_RDONLY
        }) | libc::O_CLOEXEC
            | libc::O_NONBLOCK
            | if is_dir { libc::O_DIRECTORY } else { 0 }) as u64,
        mode: 0,
        resolve: 0x08 | 0x04, // RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS
    };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            name.as_ptr(),
            &how,
            size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("openat2 beneath scan root");
    }
    Ok(unsafe { File::from_raw_fd(fd as i32) })
}

fn statfs(file: &File) -> Result<libc::statfs> {
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error()).context("fstatfs");
    }
    Ok(unsafe { stat.assume_init() })
}

fn check_btrfs(file: &File) -> Result<()> {
    ensure!(
        statfs(file)?.f_type == BTRFS_MAGIC,
        "Btrfs filesystem required"
    );
    Ok(())
}

pub fn inspect(path: &Path) -> Result<Value> {
    let path = fs::canonicalize(path)?;
    let file = File::open(&path)?;
    let stat = statfs(&file)?;
    Ok(json!({
        "path": path, "btrfs": stat.f_type == BTRFS_MAGIC,
        "block_size": stat.f_bsize,
        "available_bytes": stat.f_bavail.saturating_mul(stat.f_bsize as u64),
        "total_bytes": stat.f_blocks.saturating_mul(stat.f_bsize as u64),
        "automatic_scanning": false, "mutation_requires_explicit_apply": true,
    }))
}

fn read_range(file: &mut File, offset: u64, length: u64) -> Result<Vec<u8>> {
    ensure!(length > 0 && length <= MAX_BLOCK, "invalid range length");
    file.seek(SeekFrom::Start(offset))?;
    let mut buffer = vec![0; length as usize];
    file.read_exact(&mut buffer)?;
    Ok(buffer)
}

fn hash_range(file: &mut File, offset: u64, length: u64) -> Result<String> {
    Ok(blake3::hash(&read_range(file, offset, length)?)
        .to_hex()
        .to_string())
}

fn nonoverlapping(source: &FileRange, destination: &FileRange, length: u64) -> bool {
    source.identity.device != destination.identity.device
        || source.identity.inode != destination.identity.inode
        || source
            .offset
            .checked_add(length)
            .is_some_and(|end| end <= destination.offset)
        || destination
            .offset
            .checked_add(length)
            .is_some_and(|end| end <= source.offset)
}

fn verified_source(root: &File, root_path: &Path, range: &FileRange, bytes: &[u8]) -> bool {
    let check = || -> Result<bool> {
        let mut file = open_beneath(root, range.path.strip_prefix(root_path)?, false, false)?;
        if Identity::read(&file)? != range.identity {
            return Ok(false);
        }
        let equal = read_range(&mut file, range.offset, bytes.len() as u64)? == bytes;
        Ok(equal && Identity::read(&file)? == range.identity)
    };
    check().unwrap_or(false)
}

fn append_match(
    candidates: &mut Vec<Candidate>,
    hasher: &mut blake3::Hasher,
    source: FileRange,
    destination: FileRange,
    bytes: &[u8],
    max_length: u64,
) {
    let length = bytes.len() as u64;
    if let Some(previous) = candidates.last_mut() {
        let combined = previous.length + length;
        if previous.source.path == source.path
            && previous.source.identity == source.identity
            && previous.destination.path == destination.path
            && previous.destination.identity == destination.identity
            && previous.source.offset + previous.length == source.offset
            && previous.destination.offset + previous.length == destination.offset
            && combined <= max_length
            && nonoverlapping(&previous.source, &previous.destination, combined)
        {
            hasher.update(bytes);
            previous.length = combined;
            previous.blake3 = hasher.finalize().to_hex().to_string();
            return;
        }
    }
    *hasher = blake3::Hasher::new();
    hasher.update(bytes);
    candidates.push(Candidate {
        source,
        destination,
        length,
        blake3: hasher.finalize().to_hex().to_string(),
    });
}

fn cow_data(file: &File) -> Result<bool> {
    let mut flags: libc::c_long = 0;
    if unsafe { libc::ioctl(file.as_raw_fd(), 0x8008_6601 as libc::c_ulong, &mut flags) } < 0 {
        return Err(std::io::Error::last_os_error()).context("FS_IOC_GETFLAGS");
    }
    Ok(flags & 0x0080_0000 == 0) // FS_NOCOW_FL
}

fn warning(plan: &mut Plan, message: String) {
    if plan.warnings.len() < 100 {
        plan.warnings.push(message);
    }
}

pub fn scan(options: ScanOptions) -> Result<Plan> {
    scan_continue(options, None)
}

pub fn scan_continue(options: ScanOptions, previous: Option<Plan>) -> Result<Plan> {
    scan_internal(options, previous, None)
}

pub fn scan_indexed(
    options: ScanOptions,
    previous: Option<Plan>,
    store: &mut crate::index::Store,
) -> Result<Plan> {
    store.bind_root(&fs::canonicalize(&options.root)?)?;
    let result = scan_internal(options, previous, Some(store));
    store.flush()?;
    let mut plan = result?;
    plan.persistent_index_entries = store.count()?;
    Ok(plan)
}

fn scan_internal(
    mut options: ScanOptions,
    previous: Option<Plan>,
    mut store: Option<&mut crate::index::Store>,
) -> Result<Plan> {
    ensure!(
        options.max_files > 0 && options.max_files <= 1_000_000,
        "max_files must be 1..=1000000"
    );
    ensure!(
        options.max_bytes >= options.block_size && options.max_bytes <= MAX_SCAN_BYTES,
        "max_bytes must be at least block_size and at most 64GiB per invocation"
    );
    ensure!(
        options.max_seconds > 0 && options.max_seconds <= 3600,
        "max_seconds must be 1..=3600"
    );
    ensure!(
        options.block_size >= 4096
            && options.block_size <= MAX_BLOCK
            && options.block_size.is_multiple_of(4096),
        "block_size must be a multiple of 4096 in 4096..=1048576"
    );
    let root = fs::canonicalize(&options.root)?;
    let root_file = directory(&root)?;
    check_btrfs(&root_file)?;
    let device = root_file.metadata()?.dev();
    let sector = statfs(&root_file)?.f_bsize as u64;
    ensure!(
        options.block_size.is_multiple_of(sector),
        "block_size must be aligned to filesystem block size {sector}"
    );
    if let Some(after) = &options.after {
        ensure!(
            after.is_absolute() && after.starts_with(&root),
            "after must be an absolute path within root"
        );
    }
    let mut hashes: BTreeMap<(String, u64), FileRange> = BTreeMap::new();
    let mut resume_file = None;
    let mut resume_offset = 0;
    let mut resume_identity = None;
    let mut extent_state = None;
    if let Some(previous) = previous {
        ensure!(
            previous.extent_state.is_some() == options.extent_scan,
            "resume discovery mode changed"
        );
        extent_state = if previous.complete {
            None
        } else {
            previous.extent_state
        };
        ensure!(
            previous.version == 1
                && previous.root == root
                && previous.block_size == options.block_size,
            "resume plan must match root, version and block size"
        );
        ensure!(
            previous.index.len() <= MAX_CANDIDATES,
            "resume index too large"
        );
        options.after = previous.next_after;
        resume_file = previous.resume_file;
        resume_offset = previous.resume_offset;
        resume_identity = previous.resume_identity;
        if let Some(path) = &resume_file {
            ensure!(
                path.is_absolute() && path.starts_with(&root),
                "resume file outside root"
            );
        }
        ensure!(
            resume_offset.is_multiple_of(sector),
            "unaligned resume offset"
        );
        for entry in previous.index {
            ensure!(
                entry.range.path.is_absolute()
                    && entry.range.path.starts_with(&root)
                    && entry.length > 0
                    && entry.length <= options.block_size
                    && entry.length.is_multiple_of(sector)
                    && entry.range.offset.is_multiple_of(sector)
                    && entry
                        .range
                        .offset
                        .checked_add(entry.length)
                        .is_some_and(|end| end <= entry.range.identity.size)
                    && entry.hash.len() == 64
                    && entry.hash.bytes().all(|b| b.is_ascii_hexdigit()),
                "invalid resume index"
            );
            hashes.insert((entry.hash, entry.length), entry.range);
        }
    }
    if let Some(after) = &options.after {
        ensure!(
            after.is_absolute() && after.starts_with(&root),
            "after must be an absolute path within root"
        );
    }
    let mut plan = Plan {
        version: 1,
        root: root.clone(),
        block_size: options.block_size,
        files_examined: 0,
        bytes_hashed: 0,
        entries_examined: 0,
        complete: true,
        stop_reason: "complete".into(),
        next_after: None,
        warnings: vec![],
        candidates: vec![],
        index: vec![],
        resume_file: None,
        resume_offset: 0,
        resume_identity: None,
        extent_state: None,
        persistent_index_entries: 0,
    };
    let start = Instant::now();
    if options.extent_scan {
        ensure!(
            options.after.is_none(),
            "extent scanning owns its cursor; --after is unsupported"
        );
        return scan_extents(&root_file, &options, plan, hashes, extent_state, store);
    }
    let mut pending = BTreeSet::from([root.clone()]);
    let mut inodes = HashSet::new();
    let mut last = options.after.clone();
    while let Some(path) = pending.pop_first() {
        if options
            .after
            .as_ref()
            .is_some_and(|after| path <= *after && !after.starts_with(&path))
        {
            continue;
        }
        let reason = if start.elapsed() >= Duration::from_secs(options.max_seconds) {
            Some("time_budget")
        } else if plan.entries_examined >= options.max_files.saturating_mul(16).max(4096) {
            Some("entry_budget")
        } else if plan.files_examined >= options.max_files {
            Some("file_budget")
        } else if plan.bytes_hashed >= options.max_bytes {
            Some("byte_budget")
        } else if plan.candidates.len() >= MAX_CANDIDATES {
            Some("candidate_budget")
        } else {
            None
        };
        if let Some(reason) = reason {
            plan.complete = false;
            plan.stop_reason = reason.into();
            break;
        }
        plan.entries_examined += 1;
        let relative = path.strip_prefix(&root)?;
        let opened = open_beneath(&root_file, relative, false, false);
        let mut file = match opened {
            Ok(file) => file,
            Err(e) => {
                warning(&mut plan, format!("{}: {e:#}", path.display()));
                continue;
            }
        };
        let metadata = file.metadata()?;
        if metadata.dev() != device {
            continue;
        }
        if metadata.is_dir() {
            let entries = fs::read_dir(format!("/proc/self/fd/{}", file.as_raw_fd()));
            match entries {
                Ok(entries) => {
                    for entry in entries {
                        if pending.len() >= 100_000 {
                            bail!(
                                "directory frontier exceeds 100000 entries; scan a narrower root"
                            );
                        }
                        ensure!(
                            start.elapsed() < Duration::from_secs(options.max_seconds),
                            "directory enumeration exceeded time budget; scan a narrower root"
                        );
                        match entry {
                            Ok(entry) => {
                                pending.insert(path.join(entry.file_name()));
                            }
                            Err(e) => warning(&mut plan, format!("{}: {e}", path.display())),
                        }
                    }
                }
                Err(e) => warning(&mut plan, format!("{}: {e}", path.display())),
            }
            continue;
        }
        if options.after.as_ref().is_some_and(|after| path <= *after) {
            continue;
        }
        if !metadata.is_file() {
            last = Some(path);
            continue;
        }
        plan.files_examined += 1;
        let identity = Identity::read(&file)?;
        match cow_data(&file) {
            Ok(true) => {}
            Ok(false) => {
                warning(&mut plan, format!("{}: NOCOW data skipped", path.display()));
                last = Some(path);
                continue;
            }
            Err(error) => {
                warning(&mut plan, format!("{}: {error:#}", path.display()));
                last = Some(path);
                continue;
            }
        }
        if !inodes.insert((identity.device, identity.inode)) {
            last = Some(path);
            continue;
        }
        let candidate_start = plan.candidates.len();
        let mut match_hasher = blake3::Hasher::new();
        let mut inserted = BTreeSet::new();
        let mut offset =
            if resume_file.as_ref() == Some(&path) && resume_identity.as_ref() == Some(&identity) {
                resume_offset.min(identity.size)
            } else {
                0
            };
        while offset < identity.size {
            let length = sector.min(identity.size - offset);
            if start.elapsed() >= Duration::from_secs(options.max_seconds)
                || plan.candidates.len() >= MAX_CANDIDATES
                || length > options.max_bytes - plan.bytes_hashed
            {
                if Identity::read(&file)? != identity {
                    plan.candidates.truncate(candidate_start);
                    for key in inserted {
                        hashes.remove(&key);
                    }
                    offset = 0;
                }
                plan.complete = false;
                plan.stop_reason = "time_byte_or_candidate_budget".into();
                plan.next_after = last;
                plan.resume_file = Some(path);
                plan.resume_offset = offset;
                plan.resume_identity = Some(identity);
                return Ok(finish_index(plan, hashes));
            }
            let buffer = match read_range(&mut file, offset, length) {
                Ok(buffer) => buffer,
                Err(e) => {
                    warning(&mut plan, format!("{}: {e:#}", path.display()));
                    break;
                }
            };
            plan.bytes_hashed += length;
            // Tail bytes are hashed for accounting but only aligned ranges are deduped.
            if length.is_multiple_of(sector) {
                let range = FileRange {
                    path: path.clone(),
                    offset,
                    identity: identity.clone(),
                };
                if let Some(key) = match_anchor(
                    &root_file,
                    &mut plan,
                    &mut hashes,
                    store.as_deref_mut(),
                    &mut match_hasher,
                    range,
                    &buffer,
                )? {
                    inserted.insert(key);
                    // Evicted anchors cannot require rollback; bound per-file bookkeeping.
                    if inserted.len() > MAX_CANDIDATES * 2 {
                        inserted.retain(|key| hashes.contains_key(key));
                    }
                }
            }
            offset += length;
        }
        if Identity::read(&file)? != identity || offset != identity.size {
            plan.candidates.truncate(candidate_start);
            for key in inserted {
                hashes.remove(&key);
            }
            warning(
                &mut plan,
                format!(
                    "{}: changed or unreadable during scan; discarded",
                    path.display()
                ),
            );
        }
        last = Some(path);
    }
    if !plan.complete {
        plan.next_after = last;
    }
    Ok(finish_index(plan, hashes))
}

fn match_anchor(
    root: &File,
    plan: &mut Plan,
    hashes: &mut BTreeMap<(String, u64), FileRange>,
    store: Option<&mut crate::index::Store>,
    hasher: &mut blake3::Hasher,
    range: FileRange,
    buffer: &[u8],
) -> Result<Option<(String, u64)>> {
    let length = buffer.len() as u64;
    let key = (blake3::hash(buffer).to_hex().to_string(), length);
    let mut source = hashes.get(&key).cloned().filter(|source| {
        nonoverlapping(source, &range, length) && verified_source(root, &plan.root, source, buffer)
    });
    let mut store = store;
    if source.is_none()
        && let Some(index) = store.as_deref_mut()
        && let Some(hint) = index.get(&key.0, length)?
    {
        if nonoverlapping(&hint, &range, length) && verified_source(root, &plan.root, &hint, buffer)
        {
            source = Some(hint);
        } else {
            index.remove(&key.0, length)?;
        }
    }
    let continuation = plan.candidates.last().and_then(|previous| {
        if previous.destination.path != range.path
            || previous.destination.offset + previous.length != range.offset
            || previous.length + length > plan.block_size
        {
            return None;
        }
        let mut next = previous.source.clone();
        next.offset += previous.length;
        let combined = previous.length + length;
        (next
            .offset
            .checked_add(length)
            .is_some_and(|end| end <= next.identity.size)
            && nonoverlapping(&previous.source, &previous.destination, combined)
            && verified_source(root, &plan.root, &next, buffer))
        .then_some(next)
    });
    if let Some(source) = continuation.or(source) {
        append_match(
            &mut plan.candidates,
            hasher,
            source,
            range,
            buffer,
            plan.block_size,
        );
        Ok(None)
    } else {
        if hashes.len() >= MAX_CANDIDATES {
            hashes.pop_first();
        }
        if let Some(index) = store {
            index.insert(&key.0, length, &range)?;
        }
        hashes.insert(key.clone(), range);
        Ok(Some(key))
    }
}

fn scan_extents(
    root: &File,
    options: &ScanOptions,
    mut plan: Plan,
    mut hashes: BTreeMap<(String, u64), FileRange>,
    state: Option<crate::extent::ExtentState>,
    mut store: Option<&mut crate::index::Store>,
) -> Result<Plan> {
    let mut state = match state {
        Some(state) => state,
        None => crate::extent::begin(root)?,
    };
    let sector = statfs(root)?.f_bsize as u64;
    let start = Instant::now();
    let mut hasher = blake3::Hasher::new();
    loop {
        if plan.files_examined >= options.max_files
            || plan.bytes_hashed >= options.max_bytes
            || plan.entries_examined >= options.max_files.saturating_mul(16).max(4096)
            || plan.candidates.len() >= MAX_CANDIDATES
            || start.elapsed() >= Duration::from_secs(options.max_seconds)
        {
            plan.complete = false;
            plan.stop_reason = "extent_batch_budget".into();
            break;
        }
        plan.entries_examined += 1;
        let mut task = match crate::extent::next_task(root, &plan.root, &mut state)? {
            crate::extent::Discovery::Complete => break,
            crate::extent::Discovery::More => continue,
            crate::extent::Discovery::Task(task) => *task,
        };
        crate::extent::validate(root, &task)?;
        let mut file = open_beneath(root, task.path.strip_prefix(&plan.root)?, false, false)?;
        if !cow_data(&file)? {
            warning(
                &mut plan,
                format!("{}: NOCOW extent skipped", task.path.display()),
            );
            continue;
        }
        plan.files_examined += 1;
        let candidate_start = plan.candidates.len();
        while task.length >= sector {
            if plan.bytes_hashed + sector > options.max_bytes
                || plan.candidates.len() >= MAX_CANDIDATES
                || start.elapsed() >= Duration::from_secs(options.max_seconds)
            {
                crate::extent::validate(root, &task)?;
                state.tasks.push_front(task);
                plan.complete = false;
                plan.stop_reason = "extent_range_budget".into();
                plan.extent_state = Some(state);
                return Ok(finish_index(plan, hashes));
            }
            let bytes = read_range(&mut file, task.offset, sector)?;
            plan.bytes_hashed += sector;
            let range = FileRange {
                path: task.path.clone(),
                offset: task.offset,
                identity: task.identity.clone(),
            };
            match_anchor(
                root,
                &mut plan,
                &mut hashes,
                store.as_deref_mut(),
                &mut hasher,
                range,
                &bytes,
            )?;
            task.offset += sector;
            task.length -= sector;
        }
        if Identity::read(&file)? != task.identity {
            plan.candidates.truncate(candidate_start);
            bail!("file changed during extent scan; checkpoint was not advanced");
        }
    }
    plan.extent_state = Some(state);
    Ok(finish_index(plan, hashes))
}

fn finish_index(mut plan: Plan, hashes: BTreeMap<(String, u64), FileRange>) -> Plan {
    plan.index = hashes
        .into_iter()
        .map(|((hash, length), range)| IndexEntry {
            hash,
            length,
            range,
        })
        .collect();
    plan.index
        .sort_by(|a, b| a.hash.cmp(&b.hash).then(a.length.cmp(&b.length)));
    plan
}

// Linux UAPI linux/fs.h: one destination in struct file_dedupe_range.
#[repr(C)]
#[derive(Default)]
struct DedupeInfo {
    dest_fd: i64,
    dest_offset: u64,
    bytes_deduped: u64,
    status: i32,
    reserved: u32,
}
#[repr(C)]
#[derive(Default)]
struct DedupeRange {
    src_offset: u64,
    src_length: u64,
    dest_count: u16,
    reserved1: u16,
    reserved2: u32,
    info: DedupeInfo,
}

pub fn refresh_after_apply(plan: &mut Plan) -> Result<()> {
    if let Some(state) = &mut plan.extent_state {
        let root = directory(&plan.root)?;
        crate::extent::refresh_after_apply(&root, state)?;
    }
    Ok(())
}

pub fn apply(plan: &Plan) -> Result<Value> {
    ensure!(plan.version == 1, "unsupported plan version");
    ensure!(
        plan.candidates.len() <= MAX_CANDIDATES,
        "too many candidates"
    );
    let canonical = fs::canonicalize(&plan.root)?;
    ensure!(canonical == plan.root, "plan root must be canonical");
    let root = directory(&canonical)?;
    check_btrfs(&root)?;
    let sector = statfs(&root)?.f_bsize as u64;
    let mut results = vec![];
    let mut bytes = 0u64;
    for candidate in &plan.candidates {
        let result = apply_one(&root, &canonical, candidate, sector);
        match result {
            Ok((count, status)) => { bytes += count; results.push(json!({"source": candidate.source.path, "destination": candidate.destination.path, "source_offset": candidate.source.offset, "destination_offset": candidate.destination.offset, "bytes_deduped": count, "status": status})); }
            Err(e) => results.push(json!({"source": candidate.source.path, "destination": candidate.destination.path, "status": "error", "error": format!("{e:#}")})),
        }
    }
    let errors = results.iter().filter(|v| v["status"] == "error").count();
    Ok(
        json!({"bytes_deduped": bytes, "errors": errors, "results": results, "note": "bytes_deduped is kernel-processed logical bytes, not measured physical disk savings"}),
    )
}

fn apply_one(
    root: &File,
    root_path: &Path,
    candidate: &Candidate,
    sector: u64,
) -> Result<(u64, &'static str)> {
    ensure!(
        candidate.length > 0
            && candidate.length <= MAX_BLOCK
            && candidate.length.is_multiple_of(sector),
        "invalid aligned range length"
    );
    ensure!(
        candidate.source.offset.is_multiple_of(sector)
            && candidate.destination.offset.is_multiple_of(sector),
        "unaligned offset"
    );
    let mut source = open_beneath(
        root,
        candidate
            .source
            .path
            .strip_prefix(root_path)
            .context("source outside root")?,
        false,
        false,
    )?;
    let mut destination = open_beneath(
        root,
        candidate
            .destination
            .path
            .strip_prefix(root_path)
            .context("destination outside root")?,
        true,
        false,
    )?;
    let source_id = Identity::read(&source)?;
    let destination_id = Identity::read(&destination)?;
    ensure!(
        cow_data(&source)? && cow_data(&destination)?,
        "NOCOW ranges cannot be deduplicated"
    );
    ensure!(
        source_id == candidate.source.identity && destination_id == candidate.destination.identity,
        "stale plan: file identity changed; rescan"
    );
    ensure!(
        source_id.device == destination_id.device,
        "ranges must be on the same device/subvolume"
    );
    ensure!(
        nonoverlapping(&candidate.source, &candidate.destination, candidate.length),
        "same-inode ranges must not overlap"
    );
    for (range, identity) in [
        (&candidate.source, &source_id),
        (&candidate.destination, &destination_id),
    ] {
        ensure!(
            range
                .offset
                .checked_add(candidate.length)
                .is_some_and(|end| end <= identity.size),
            "range outside file"
        );
    }
    ensure!(
        hash_range(&mut source, candidate.source.offset, candidate.length)? == candidate.blake3
            && hash_range(
                &mut destination,
                candidate.destination.offset,
                candidate.length
            )? == candidate.blake3,
        "content changed; rescan"
    );
    ensure!(
        Identity::read(&source)? == source_id && Identity::read(&destination)? == destination_id,
        "file changed during content validation; rescan"
    );
    let mut processed = 0;
    while processed < candidate.length {
        let remaining = candidate.length - processed;
        let mut request = DedupeRange {
            src_offset: candidate.source.offset + processed,
            src_length: remaining,
            dest_count: 1,
            info: DedupeInfo {
                dest_fd: destination.as_raw_fd() as i64,
                dest_offset: candidate.destination.offset + processed,
                ..Default::default()
            },
            ..Default::default()
        };
        // _IOWR(0x94, 54, struct file_dedupe_range), whose header is 24 bytes.
        if unsafe {
            libc::ioctl(
                source.as_raw_fd(),
                0xc018_9436 as libc::c_ulong,
                &mut request,
            )
        } < 0
        {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("FIDEDUPERANGE after {processed} logical bytes"));
        }
        match request.info.status {
            0 => {
                let count = request.info.bytes_deduped;
                ensure!(
                    count > 0 && count <= remaining && count.is_multiple_of(sector),
                    "invalid kernel dedupe progress after {processed} bytes"
                );
                processed += count;
            }
            1 => return Ok((processed, "differs")),
            status if status < 0 => bail!(
                "FIDEDUPERANGE destination after {processed} bytes: {}",
                std::io::Error::from_raw_os_error(-status)
            ),
            status => bail!("unexpected FIDEDUPERANGE status {status}"),
        }
    }
    Ok((processed, "same"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn ioctl_layout_matches_linux_uapi() {
        assert_eq!(size_of::<DedupeInfo>(), 32);
        assert_eq!(size_of::<DedupeRange>(), 56);
        assert_eq!(std::mem::offset_of!(DedupeRange, info), 24);
    }

    #[test]
    fn beneath_rejects_escape_and_symlinks() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = directory(dir.path())?;
        File::create(dir.path().join("file"))?.write_all(b"safe")?;
        std::os::unix::fs::symlink("file", dir.path().join("link"))?;
        assert!(open_beneath(&root, Path::new("file"), false, false).is_ok());
        assert!(open_beneath(&root, Path::new("link"), false, false).is_err());
        assert!(open_beneath(&root, Path::new("../outside"), false, false).is_err());
        Ok(())
    }

    #[test]
    fn matching_coalesces_verified_contiguous_anchors() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("data");
        let contents: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
        File::create(&path)?.write_all(&contents)?;
        let identity = Identity::read(&File::open(&path)?)?;
        let root = directory(dir.path())?;
        let range = FileRange {
            path,
            offset: 0,
            identity,
        };
        assert!(verified_source(
            &root,
            dir.path(),
            &range,
            &contents[..4096]
        ));
        assert!(!verified_source(&root, dir.path(), &range, &[0; 4096]));
        let mut candidates = vec![];
        let mut hasher = blake3::Hasher::new();
        let mut destination = range.clone();
        destination.identity.inode += 1;
        append_match(
            &mut candidates,
            &mut hasher,
            range.clone(),
            destination.clone(),
            &contents[..4096],
            8192,
        );
        let mut next_source = range.clone();
        next_source.offset = 4096;
        destination.offset = 4096;
        append_match(
            &mut candidates,
            &mut hasher,
            next_source,
            destination,
            &contents[4096..],
            8192,
        );
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].length, 8192);
        assert_eq!(
            candidates[0].blake3,
            blake3::hash(&contents).to_hex().to_string()
        );
        let mut adjacent = range.clone();
        adjacent.offset = 4096;
        assert!(nonoverlapping(&range, &adjacent, 4096));
        assert!(!nonoverlapping(&range, &adjacent, 8192));
        Ok(())
    }

    #[test]
    fn large_byte_budgets_pass_validation_but_over_limit_is_rejected() {
        let mut options = ScanOptions::new(PathBuf::from("/definitely-missing-agentic-bees-test"));
        options.max_bytes = MAX_SCAN_BYTES;
        let error = scan(options.clone()).expect_err("missing root must fail");
        assert!(
            !error.to_string().contains("max_bytes"),
            "64 GiB should pass budget validation: {error:#}"
        );
        options.max_bytes = MAX_SCAN_BYTES + 1;
        let error = scan(options).expect_err("over-limit byte budget must fail");
        assert!(error.to_string().contains("max_bytes"));
    }

    #[test]
    fn invalid_budget_is_rejected() {
        let mut options = ScanOptions::new(PathBuf::from("/"));
        options.max_bytes = 0;
        assert!(scan(options).is_err());
    }
}
