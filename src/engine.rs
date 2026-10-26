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
    fn read(file: &File) -> Result<Self> {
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
}

fn directory(path: &Path) -> Result<File> {
    Ok(OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?)
}

// openat2 pins resolution beneath the root, including every intermediate component.
fn open_beneath(root: &File, relative: &Path, writable: bool, is_dir: bool) -> Result<File> {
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

fn hash_range(file: &mut File, offset: u64, length: u64) -> Result<String> {
    ensure!(length > 0 && length <= MAX_BLOCK, "invalid range length");
    file.seek(SeekFrom::Start(offset))?;
    let mut buffer = vec![0; length as usize];
    file.read_exact(&mut buffer)?;
    Ok(blake3::hash(&buffer).to_hex().to_string())
}

fn warning(plan: &mut Plan, message: String) {
    if plan.warnings.len() < 100 {
        plan.warnings.push(message);
    }
}

pub fn scan(options: ScanOptions) -> Result<Plan> {
    scan_continue(options, None)
}

pub fn scan_continue(mut options: ScanOptions, previous: Option<Plan>) -> Result<Plan> {
    ensure!(
        options.max_files > 0 && options.max_files <= 1_000_000,
        "max_files must be 1..=1000000"
    );
    ensure!(
        options.max_bytes >= options.block_size && options.max_bytes <= 1024 * 1024 * 1024,
        "max_bytes must be at least block_size and at most 1GiB per invocation"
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
    if let Some(previous) = previous {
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
            resume_offset.is_multiple_of(options.block_size),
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
    };
    let start = Instant::now();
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
        if !inodes.insert((identity.device, identity.inode)) {
            last = Some(path);
            continue;
        }
        let candidate_start = plan.candidates.len();
        let mut inserted = vec![];
        let mut offset =
            if resume_file.as_ref() == Some(&path) && resume_identity.as_ref() == Some(&identity) {
                resume_offset.min(identity.size)
            } else {
                0
            };
        while offset < identity.size {
            let length = options.block_size.min(identity.size - offset);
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
            let hash = match hash_range(&mut file, offset, length) {
                Ok(hash) => hash,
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
                let key = (hash.clone(), length);
                let source = hashes.get(&key).cloned().filter(|source| {
                    source
                        .path
                        .strip_prefix(&root)
                        .ok()
                        .and_then(|relative| open_beneath(&root_file, relative, false, false).ok())
                        .and_then(|file| Identity::read(&file).ok())
                        .is_some_and(|current| current == source.identity)
                });
                if let Some(source) = source {
                    if source.identity.inode != identity.inode
                        || source.identity.device != identity.device
                    {
                        plan.candidates.push(Candidate {
                            source,
                            destination: range,
                            length,
                            blake3: hash,
                        });
                    }
                } else {
                    if hashes.len() >= MAX_CANDIDATES {
                        hashes.pop_first();
                    }
                    hashes.insert(key.clone(), range);
                    inserted.push(key);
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
        source_id == candidate.source.identity && destination_id == candidate.destination.identity,
        "stale plan: file identity changed; rescan"
    );
    ensure!(
        source_id.device == destination_id.device,
        "ranges must be on the same device/subvolume"
    );
    ensure!(
        source_id.inode != destination_id.inode,
        "same inode is not a deduplication candidate"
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
    fn invalid_budget_is_rejected() {
        let mut options = ScanOptions::new(PathBuf::from("/"));
        options.max_bytes = 0;
        assert!(scan(options).is_err());
    }
}
