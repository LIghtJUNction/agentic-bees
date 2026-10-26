//! Persistent BLAKE3 anchor hints. Hits never prove that bytes still match:
//! callers must reopen, check identity and compare bytes before using an anchor.
//! The caller must keep the database outside the scanned tree.

use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags, OptionalExtension, limits::Limit, params};
use std::{
    ffi::{CString, OsStr, OsString},
    fs::{self, File, Metadata, OpenOptions},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::{Component, Path, PathBuf},
    time::Duration,
};

use crate::engine::{FileRange, Identity};

const SECTOR: u64 = 4096;
const MAX_BLOCK: u64 = 1024 * 1024;
const MAX_PATH_BYTES: usize = 64 * 1024;
const MAX_PENDING: usize = 4096;
const APPLICATION_ID: i64 = 0x41424231;
const SCHEMA_VERSION: i64 = 2;
const FORMAT: &str = "blake3:normalized-files:v2:4096:1048576";

/// One process owns a database at a time, including between transactions.
/// SQLite uses an 8 MiB page cache and eight cached statements; anchors stay
/// on disk. At most 4,096 mutations share a transaction. Call `flush` at scan
/// or checkpoint boundaries to report errors. Drop only makes a best-effort
/// flush; losing hints cannot affect cursor safety. The `.lock` file is kept
/// permanently so another opener cannot replace the locked inode.
pub struct Store {
    // Declaration order closes SQLite before releasing the retained flock.
    connection: Connection,
    root: Option<PathBuf>,
    pending: usize,
    // Only one file identity is cached; consecutive sectors avoid file queries.
    last_file: Option<(PathBuf, Identity, i64)>,
    _database: File,
    _parent: File,
    _lock: File,
}

impl Store {
    /// Creates missing directories with mode 0700; existing permissions must
    /// already be private. Every path component must be free of symlinks.
    pub fn open(path: &Path) -> Result<Self> {
        let path = absolute_path(path)?;
        let parent_path = path.parent().context("database needs a parent directory")?;
        let name = path.file_name().context("database needs a file name")?;
        let parent = private_parent(parent_path)?;
        let lock_name = suffix(name, ".lock");
        let lock = private_file(&parent, &lock_name)?;
        ensure!(
            unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
            "anchor database is already locked: {}",
            std::io::Error::last_os_error()
        );
        validate_named_file(&parent, &lock_name, &lock)?;
        let database = private_file(&parent, name)?;
        for ending in ["-journal", "-wal", "-shm"] {
            validate_optional_file(&parent, &suffix(name, ending))?;
        }
        // Validate the entire named path as well as the pinned directory/file
        // descriptors before letting SQLite resolve its own path.
        validate_parent_path(parent_path, &parent)?;
        validate_named_file(&parent, name, &database)?;
        let connection = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .context("open SQLite anchor database")?;
        validate_parent_path(parent_path, &parent)?;
        validate_named_file(&parent, name, &database)?;
        validate_named_path(&path, &database)?;
        for ending in ["-journal", "-wal", "-shm"] {
            validate_optional_file(&parent, &suffix(name, ending))?;
        }
        connection.busy_timeout(Duration::ZERO)?;
        connection.set_prepared_statement_cache_capacity(8);
        connection.set_limit(Limit::SQLITE_LIMIT_LENGTH, (MAX_PATH_BYTES + 4096) as i32)?;
        connection.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, 16 * 1024)?;
        connection.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)?;
        connection.execute_batch(
            "PRAGMA trusted_schema=OFF;
             PRAGMA foreign_keys=ON;
             PRAGMA mmap_size=0;
             PRAGMA cache_size=-8192;
             PRAGMA temp_store=FILE;
             PRAGMA synchronous=NORMAL;",
        )?;
        let journal: String =
            connection.query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0))?;
        ensure!(journal == "delete", "rollback journal mode required");
        connection.execute_batch("PRAGMA journal_size_limit=0;")?;
        initialize_schema(&connection)?;
        validate_parent_path(parent_path, &parent)?;
        validate_named_file(&parent, name, &database)?;
        Ok(Self {
            connection,
            root: None,
            pending: 0,
            last_file: None,
            _database: database,
            _parent: parent,
            _lock: lock,
        })
    }

    /// Bind the database to one canonical absolute directory, across reopens.
    /// This must be called in each session before lookups or mutations.
    pub fn bind_root(&mut self, root: &Path) -> Result<()> {
        let root = fs::canonicalize(root).context("canonicalize anchor root")?;
        ensure!(
            root.is_absolute() && root.is_dir(),
            "anchor root must be a directory"
        );
        let bytes = root.as_os_str().as_bytes();
        ensure!(bytes.len() <= MAX_PATH_BYTES, "anchor root is too long");
        self.flush()?;
        self.connection.execute_batch("BEGIN IMMEDIATE")?;
        let result = (|| -> Result<()> {
            let stored: Option<Vec<u8>> = self
                .connection
                .query_row("SELECT value FROM metadata WHERE key='root'", [], |r| {
                    r.get(0)
                })
                .optional()?;
            if let Some(stored) = stored {
                ensure!(
                    stored == bytes,
                    "anchor database belongs to a different scan root"
                );
            } else {
                let count: i64 =
                    self.connection
                        .query_row("SELECT count(*) FROM anchors", [], |r| r.get(0))?;
                ensure!(count == 0, "unbound anchor database contains entries");
                self.connection
                    .execute("INSERT INTO metadata(key,value) VALUES('root',?1)", [bytes])?;
            }
            self.connection.execute_batch("COMMIT")?;
            Ok(())
        })();
        if result.is_err() {
            let _ = self.connection.execute_batch("ROLLBACK");
        }
        result?;
        self.root = Some(root);
        Ok(())
    }

    pub fn get(&self, hash: &str, length: u64) -> Result<Option<FileRange>> {
        let hash = checked_key(hash, length)?;
        self.require_root()?;
        let range = self.connection.prepare_cached(
            "SELECT f.path,a.offset,f.device,f.inode,f.size,f.mtime,f.mtime_nsec,f.ctime,f.ctime_nsec
             FROM anchors a JOIN files f ON f.id=a.file_id WHERE a.hash=?1 AND a.length=?2"
        )?.query_row(params![&hash[..], length], |row| {
            let path: Vec<u8> = row.get(0)?;
            Ok(FileRange {
                path: PathBuf::from(OsStr::from_bytes(&path)),
                offset: row.get::<_, i64>(1)? as u64,
                identity: Identity {
                    device: row.get::<_, i64>(2)? as u64,
                    inode: row.get::<_, i64>(3)? as u64,
                    size: row.get::<_, i64>(4)? as u64,
                    mtime: row.get(5)?, mtime_nsec: row.get(6)?,
                    ctime: row.get(7)?, ctime_nsec: row.get(8)?,
                },
            })
        }).optional()?;
        if let Some(range) = &range {
            self.check_range(range, length)?;
        }
        Ok(range)
    }

    pub fn insert(&mut self, hash: &str, length: u64, range: &FileRange) -> Result<()> {
        let hash = checked_key(hash, length)?;
        self.check_range(range, length)?;
        self.begin_mutation()?;
        let file_id = self.file_id(range)?;
        self.connection.prepare_cached(
            "INSERT INTO anchors(hash,length,file_id,offset) VALUES(?1,?2,?3,?4)
             ON CONFLICT(hash,length) DO UPDATE SET file_id=excluded.file_id,offset=excluded.offset"
        )?.execute(params![&hash[..], length, file_id, range.offset as i64])?;
        self.finish_mutation()
    }

    pub fn remove(&mut self, hash: &str, length: u64) -> Result<()> {
        let hash = checked_key(hash, length)?;
        self.require_root()?;
        self.begin_mutation()?;
        self.connection
            .prepare_cached("DELETE FROM anchors WHERE hash=?1 AND length=?2")?
            .execute(params![&hash[..], length])?;
        self.finish_mutation()
    }

    /// Commit pending hints. If commit fails, the transaction is rolled back;
    /// the error is returned and subsequent operations may start a new batch.
    pub fn flush(&mut self) -> Result<()> {
        if !self.connection.is_autocommit()
            && let Err(error) = self.connection.execute_batch("COMMIT")
        {
            let _ = self.connection.execute_batch("ROLLBACK");
            self.pending = 0;
            self.last_file = None;
            return Err(error).context("commit anchor hints");
        }
        self.pending = 0;
        Ok(())
    }

    /// Includes this session's pending inserts/removals; never loads all rows.
    pub fn count(&self) -> Result<u64> {
        Ok(self
            .connection
            .query_row("SELECT count(*) FROM anchors", [], |r| r.get(0))?)
    }

    fn require_root(&self) -> Result<&Path> {
        self.root
            .as_deref()
            .context("bind_root must be called before using anchor hints")
    }

    fn check_range(&self, range: &FileRange, length: u64) -> Result<()> {
        let root = self.require_root()?;
        ensure!(range.path.is_absolute(), "anchor path must be absolute");
        let bytes = range.path.as_os_str().as_bytes();
        ensure!(
            bytes.len() <= MAX_PATH_BYTES && !bytes.contains(&0),
            "invalid or oversized anchor path"
        );
        ensure!(
            !range
                .path
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir)),
            "anchor path must not contain dot components"
        );
        let relative = range
            .path
            .strip_prefix(root)
            .context("anchor is outside the bound root")?;
        ensure!(
            !relative.as_os_str().is_empty(),
            "anchor must name a file beneath the root"
        );
        ensure!(
            range.offset.is_multiple_of(SECTOR),
            "anchor offset must be sector aligned"
        );
        let end = range
            .offset
            .checked_add(length)
            .context("anchor range overflows")?;
        ensure!(
            end <= range.identity.size,
            "anchor range exceeds recorded file size"
        );
        Ok(())
    }

    fn file_id(&mut self, range: &FileRange) -> Result<i64> {
        if let Some((path, identity, id)) = &self.last_file
            && path == &range.path
            && identity == &range.identity
        {
            return Ok(*id);
        }
        let identity = &range.identity;
        // Reinterpret unsigned stat fields as signed SQLite integers, retaining
        // all 64 bits (notably inode/device values above i64::MAX).
        let values = params![
            range.path.as_os_str().as_bytes(),
            identity.device as i64,
            identity.inode as i64,
            identity.size as i64,
            identity.mtime,
            identity.mtime_nsec,
            identity.ctime,
            identity.ctime_nsec,
        ];
        self.connection
            .prepare_cached(
                "INSERT INTO files(path,device,inode,size,mtime,mtime_nsec,ctime,ctime_nsec)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8)
             ON CONFLICT(path,device,inode,size,mtime,mtime_nsec,ctime,ctime_nsec) DO NOTHING",
            )?
            .execute(values)?;
        let id = self
            .connection
            .prepare_cached(
                "SELECT id FROM files WHERE path=?1 AND device=?2 AND inode=?3 AND size=?4
             AND mtime=?5 AND mtime_nsec=?6 AND ctime=?7 AND ctime_nsec=?8",
            )?
            .query_row(values, |row| row.get(0))?;
        self.last_file = Some((range.path.clone(), identity.clone(), id));
        Ok(id)
    }

    fn begin_mutation(&mut self) -> Result<()> {
        if self.connection.is_autocommit() {
            self.pending = 0;
            // SQLite may automatically roll back on I/O errors. Never reuse an
            // id cached by a transaction that could have been rolled back.
            self.last_file = None;
            self.connection.execute_batch("BEGIN IMMEDIATE")?;
        }
        Ok(())
    }

    fn finish_mutation(&mut self) -> Result<()> {
        self.pending += 1;
        if self.pending >= MAX_PENDING {
            self.flush()?;
        }
        Ok(())
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

fn initialize_schema(connection: &Connection) -> Result<()> {
    let application: i64 = connection.query_row("PRAGMA application_id", [], |r| r.get(0))?;
    let version: i64 = connection.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if application == 0 && version == 0 {
        let objects: i64 = connection.query_row(
            "SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'",
            [],
            |r| r.get(0),
        )?;
        ensure!(objects == 0, "refusing an unrelated SQLite database");
        connection.execute_batch(
            "BEGIN IMMEDIATE;
             CREATE TABLE metadata(key TEXT PRIMARY KEY, value BLOB NOT NULL) WITHOUT ROWID;
             CREATE TABLE files(
                 id INTEGER PRIMARY KEY,
                 path BLOB NOT NULL CHECK(typeof(path)='blob' AND length(path) BETWEEN 1 AND 65536),
                 device INTEGER NOT NULL, inode INTEGER NOT NULL, size INTEGER NOT NULL,
                 mtime INTEGER NOT NULL, mtime_nsec INTEGER NOT NULL,
                 ctime INTEGER NOT NULL, ctime_nsec INTEGER NOT NULL,
                 UNIQUE(path,device,inode,size,mtime,mtime_nsec,ctime,ctime_nsec)
             );
             CREATE TABLE anchors(
                 hash BLOB NOT NULL CHECK(typeof(hash)='blob' AND length(hash)=32),
                 length INTEGER NOT NULL CHECK(length BETWEEN 4096 AND 1048576 AND length%4096=0),
                 file_id INTEGER NOT NULL REFERENCES files(id),
                 offset INTEGER NOT NULL CHECK(typeof(offset)='integer' AND offset%4096=0),
                 PRIMARY KEY(hash,length)
             ) WITHOUT ROWID;",
        )?;
        connection.execute(
            "INSERT INTO metadata(key,value) VALUES('format',?1)",
            [FORMAT.as_bytes()],
        )?;
        connection.pragma_update(None, "application_id", APPLICATION_ID)?;
        connection.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        connection.execute_batch("COMMIT")?;
    } else {
        ensure!(
            application == APPLICATION_ID,
            "wrong anchor database application id"
        );
        ensure!(
            version == SCHEMA_VERSION,
            "unsupported anchor database schema version"
        );
    }
    let format: Vec<u8> =
        connection.query_row("SELECT value FROM metadata WHERE key='format'", [], |r| {
            r.get(0)
        })?;
    ensure!(
        format == FORMAT.as_bytes(),
        "unsupported anchor hint format"
    );
    // Also check the expected columns before exposing the store.
    connection.prepare(
        "SELECT a.hash,a.length,a.file_id,a.offset,f.path,f.device,f.inode,f.size,
         f.mtime,f.mtime_nsec,f.ctime,f.ctime_nsec FROM anchors a JOIN files f ON f.id=a.file_id LIMIT 0"
    )?;
    Ok(())
}

fn checked_key(hash: &str, length: u64) -> Result<[u8; 32]> {
    ensure!(
        hash.len() == 64 && hash.bytes().all(|c| c.is_ascii_hexdigit()),
        "BLAKE3 hash must contain exactly 64 hexadecimal characters"
    );
    ensure!(
        (SECTOR..=MAX_BLOCK).contains(&length) && length.is_multiple_of(SECTOR),
        "anchor length must be 4096..=1048576 and sector aligned"
    );
    let mut key = [0; 32];
    for (byte, pair) in key.iter_mut().zip(hash.as_bytes().as_chunks::<2>().0) {
        let nibble = |c: u8| {
            if c.is_ascii_digit() {
                c - b'0'
            } else {
                c.to_ascii_lowercase() - b'a' + 10
            }
        };
        *byte = (nibble(pair[0]) << 4) | nibble(pair[1]);
    }
    Ok(key)
}

fn absolute_path(path: &Path) -> Result<PathBuf> {
    ensure!(!path.as_os_str().is_empty(), "empty database path");
    ensure!(
        !path.components().any(|c| matches!(c, Component::ParentDir)),
        "database path must not contain parent components"
    );
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    ensure!(path.file_name().is_some(), "database needs a file name");
    Ok(path)
}

fn suffix(name: &OsStr, ending: &str) -> OsString {
    let mut result = name.to_os_string();
    result.push(ending);
    result
}

fn c_name(name: &OsStr) -> Result<CString> {
    CString::new(name.as_bytes()).context("path contains a NUL byte")
}

fn open_at(parent: &File, name: &OsStr, flags: i32, mode: libc::mode_t) -> Result<File> {
    let name = c_name(name)?;
    let descriptor = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            mode,
        )
    };
    if descriptor < 0 {
        return Err(std::io::Error::last_os_error()).context("open private anchor path");
    }
    Ok(unsafe { File::from_raw_fd(descriptor) })
}

fn directory_path(path: &Path, create: bool) -> Result<File> {
    ensure!(path.is_absolute(), "expected an absolute directory path");
    let mut directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open("/")?;
    for component in path.components() {
        let name = match component {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(name) => name,
            _ => anyhow::bail!("invalid directory component"),
        };
        if create {
            let name_c = c_name(name)?;
            let result = unsafe { libc::mkdirat(directory.as_raw_fd(), name_c.as_ptr(), 0o700) };
            if result != 0 {
                let error = std::io::Error::last_os_error();
                ensure!(
                    error.kind() == std::io::ErrorKind::AlreadyExists,
                    "create private directory: {error}"
                );
            }
        }
        directory = open_at(&directory, name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
    }
    Ok(directory)
}

fn private_parent(path: &Path) -> Result<File> {
    let directory = directory_path(path, true)?;
    validate_parent(&directory.metadata()?)?;
    Ok(directory)
}

fn validate_parent(metadata: &Metadata) -> Result<()> {
    ensure!(
        metadata.is_dir()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o7777 == 0o700,
        "anchor parent must be an owned directory with mode 0700"
    );
    Ok(())
}

fn validate_file(metadata: &Metadata) -> Result<()> {
    ensure!(
        metadata.is_file()
            && metadata.nlink() == 1
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o7777 == 0o600,
        "anchor files must be owned regular single-link files with mode 0600"
    );
    Ok(())
}

fn same_file(left: &Metadata, right: &Metadata) -> Result<()> {
    ensure!(
        left.dev() == right.dev() && left.ino() == right.ino(),
        "anchor path changed during open"
    );
    Ok(())
}

fn private_file(parent: &File, name: &OsStr) -> Result<File> {
    let file = match open_at(
        parent,
        name,
        libc::O_RDWR | libc::O_NONBLOCK | libc::O_CREAT | libc::O_EXCL,
        0o600,
    ) {
        Ok(file) => file,
        Err(error) => {
            let exists = error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::AlreadyExists);
            if !exists {
                return Err(error);
            }
            open_at(parent, name, libc::O_RDWR | libc::O_NONBLOCK, 0)?
        }
    };
    validate_file(&file.metadata()?)?;
    validate_named_file(parent, name, &file)?;
    Ok(file)
}

fn validate_named_file(parent: &File, name: &OsStr, file: &File) -> Result<()> {
    let named = open_at(parent, name, libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
    let actual = file.metadata()?;
    let metadata = named.metadata()?;
    validate_file(&actual)?;
    validate_file(&metadata)?;
    same_file(&actual, &metadata)
}

fn validate_optional_file(parent: &File, name: &OsStr) -> Result<()> {
    match open_at(parent, name, libc::O_RDONLY | libc::O_NONBLOCK, 0) {
        Ok(file) => validate_file(&file.metadata()?),
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            Ok(())
        }
        Err(error) => Err(error),
    }
}

fn validate_parent_path(path: &Path, parent: &File) -> Result<()> {
    let named = directory_path(path, false)?;
    validate_parent(&named.metadata()?)?;
    same_file(&parent.metadata()?, &named.metadata()?)
}

fn validate_named_path(path: &Path, file: &File) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    validate_file(&metadata)?;
    same_file(&file.metadata()?, &metadata)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Identity;
    use std::os::unix::fs::{PermissionsExt, symlink};

    const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn setup() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        fs::create_dir(&root).unwrap();
        let path = temp.path().join("state/anchors.sqlite");
        (temp, root, path)
    }

    fn range(root: &Path) -> FileRange {
        FileRange {
            path: root.join("file"),
            offset: 0,
            identity: Identity {
                device: 1,
                inode: 2,
                size: 2 * MAX_BLOCK,
                mtime: 1,
                mtime_nsec: 0,
                ctime: 1,
                ctime_nsec: 0,
            },
        }
    }

    #[test]
    fn persistence_upsert_remove_and_case_normalization() {
        let (_temp, root, path) = setup();
        let mut anchor = range(&root);
        let mut store = Store::open(&path).unwrap();
        store.bind_root(&root).unwrap();
        assert!(store.get(HASH, SECTOR).unwrap().is_none());
        store.insert(HASH, SECTOR, &anchor).unwrap();
        anchor.offset = SECTOR;
        store.insert(&HASH.to_uppercase(), SECTOR, &anchor).unwrap();
        store.insert(HASH, 2 * SECTOR, &anchor).unwrap();
        assert_eq!(store.count().unwrap(), 2);
        store.flush().unwrap();
        drop(store);
        let mut store = Store::open(&path).unwrap();
        store.bind_root(&root).unwrap();
        assert_eq!(store.get(HASH, SECTOR).unwrap().unwrap().offset, SECTOR);
        assert_eq!(
            store.get(HASH, 2 * SECTOR).unwrap().unwrap().path,
            anchor.path
        );
        store.remove(HASH, SECTOR).unwrap();
        store.remove(HASH, SECTOR).unwrap();
        assert_eq!(store.count().unwrap(), 1);
        store.flush().unwrap();
        drop(store);
        let mut store = Store::open(&path).unwrap();
        store.bind_root(&root).unwrap();
        assert!(store.get(HASH, SECTOR).unwrap().is_none());
        assert_eq!(store.count().unwrap(), 1);
    }

    #[test]
    fn immutable_file_identities_and_unix_paths_round_trip() {
        let (_temp, root, path) = setup();
        let mut store = Store::open(&path).unwrap();
        store.bind_root(&root).unwrap();
        let mut original = range(&root);
        original.path = root.join(OsStr::from_bytes(b"raw-\xff-name"));
        original.identity.device = u64::MAX;
        original.identity.inode = u64::MAX - 1;
        original.identity.size = u64::MAX;
        original.identity.mtime = -123;
        original.offset = (i64::MAX as u64 + 1) + SECTOR;
        let first = format!("{:064x}", 11);
        let second = format!("{:064x}", 12);
        store.insert(&first, SECTOR, &original).unwrap();
        let mut changed = original.clone();
        changed.identity.ctime_nsec += 1;
        changed.offset += SECTOR;
        store.insert(&second, SECTOR, &changed).unwrap();
        // Evict the one-file cache and reuse an already recorded identity.
        store.insert(HASH, SECTOR, &original).unwrap();
        let files: u64 = store
            .connection
            .query_row("SELECT count(*) FROM files", [], |r| r.get(0))
            .unwrap();
        assert_eq!(files, 2);
        store.flush().unwrap();
        drop(store);
        let mut store = Store::open(&path).unwrap();
        store.bind_root(&root).unwrap();
        for (hash, expected) in [
            (&first[..], &original),
            (&second[..], &changed),
            (HASH, &original),
        ] {
            let found = store.get(hash, SECTOR).unwrap().unwrap();
            assert_eq!(
                found.path.as_os_str().as_bytes(),
                expected.path.as_os_str().as_bytes()
            );
            assert_eq!(found.identity, expected.identity);
            assert_eq!(found.offset, expected.offset);
        }
    }

    #[test]
    fn normalized_storage_keeps_per_sector_cost_small() {
        let (_temp, root, path) = setup();
        let mut store = Store::open(&path).unwrap();
        store.bind_root(&root).unwrap();
        let mut anchor = range(&root);
        let count = 20_000u64;
        anchor.identity.size = count * SECTOR;
        for n in 0..count {
            anchor.offset = n * SECTOR;
            let hash = blake3::hash(&n.to_le_bytes()).to_hex().to_string();
            store.insert(&hash, SECTOR, &anchor).unwrap();
        }
        store.flush().unwrap();
        assert_eq!(store.count().unwrap(), count);
        let files: u64 = store
            .connection
            .query_row("SELECT count(*) FROM files", [], |r| r.get(0))
            .unwrap();
        assert_eq!(files, 1);
        let bytes = fs::metadata(&path).unwrap().len();
        println!(
            "normalized anchor database: {bytes} bytes / {count} sectors = {:.1} bytes/anchor",
            bytes as f64 / count as f64
        );
        // Broad regression bound: catches accidental repeated FileRange JSON,
        // while leaving room for SQLite page fill and platform differences.
        assert!(
            bytes < count * 100,
            "unexpected per-anchor storage: {bytes}"
        );
    }

    #[test]
    fn v1_database_is_rejected_without_migration() {
        let (_temp, _root, path) = setup();
        let store = Store::open(&path).unwrap();
        store
            .connection
            .pragma_update(None, "user_version", 1)
            .unwrap();
        drop(store);
        assert!(Store::open(&path).is_err());
        let connection = Connection::open(&path).unwrap();
        let version: i64 = connection
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, 1);
    }

    #[test]
    fn explicit_root_binding_survives_reopen() {
        let (temp, root, path) = setup();
        let other = temp.path().join("other");
        fs::create_dir(&other).unwrap();
        let mut store = Store::open(&path).unwrap();
        assert!(store.insert(HASH, SECTOR, &range(&root)).is_err());
        assert!(store.get(HASH, SECTOR).is_err());
        assert!(store.remove(HASH, SECTOR).is_err());
        store.bind_root(&root.join(".")).unwrap();
        store.bind_root(&root).unwrap();
        assert!(store.bind_root(&other).is_err());
        drop(store);
        let mut store = Store::open(&path).unwrap();
        assert!(store.bind_root(&other).is_err());
        store.bind_root(&root).unwrap();
        assert!(store.insert(HASH, SECTOR, &range(&other)).is_err());
    }

    #[test]
    fn validates_keys_lengths_ranges_and_path_limit() {
        let (_temp, root, path) = setup();
        let mut store = Store::open(&path).unwrap();
        store.bind_root(&root).unwrap();
        let anchor = range(&root);
        for hash in ["", "aa", &"g".repeat(64), &"é".repeat(32)] {
            assert!(store.insert(hash, SECTOR, &anchor).is_err());
            assert!(store.get(hash, SECTOR).is_err());
            assert!(store.remove(hash, SECTOR).is_err());
        }
        for length in [0, 1, SECTOR - 1, SECTOR + 1, MAX_BLOCK + SECTOR, u64::MAX] {
            assert!(store.insert(HASH, length, &anchor).is_err());
            assert!(store.get(HASH, length).is_err());
            assert!(store.remove(HASH, length).is_err());
        }
        store.insert(HASH, MAX_BLOCK, &anchor).unwrap();
        let mut invalid = anchor.clone();
        invalid.offset = 1;
        assert!(store.insert(HASH, SECTOR, &invalid).is_err());
        invalid.offset = u64::MAX - SECTOR + 1;
        invalid.identity.size = u64::MAX;
        assert!(store.insert(HASH, SECTOR, &invalid).is_err());
        invalid = anchor.clone();
        invalid.identity.size = SECTOR - 1;
        assert!(store.insert(HASH, SECTOR, &invalid).is_err());
        invalid = anchor.clone();
        invalid.path = root.join("../escaped");
        assert!(store.insert(HASH, SECTOR, &invalid).is_err());
        invalid.path = PathBuf::from("relative");
        assert!(store.insert(HASH, SECTOR, &invalid).is_err());
        invalid.path = root.join("x".repeat(MAX_PATH_BYTES));
        assert!(store.insert(HASH, SECTOR, &invalid).is_err());
        assert_eq!(store.count().unwrap(), 1);
    }

    #[test]
    fn bounded_transactions_and_drop_commit() {
        let (_temp, root, path) = setup();
        let mut store = Store::open(&path).unwrap();
        store.bind_root(&root).unwrap();
        let anchor = range(&root);
        for n in 0..MAX_PENDING {
            store.insert(&format!("{n:064x}"), SECTOR, &anchor).unwrap();
        }
        assert!(store.connection.is_autocommit());
        assert_eq!(store.count().unwrap(), MAX_PENDING as u64);
        store.insert(HASH, SECTOR, &anchor).unwrap();
        assert!(!store.connection.is_autocommit());
        drop(store);
        let mut store = Store::open(&path).unwrap();
        store.bind_root(&root).unwrap();
        assert_eq!(store.count().unwrap(), MAX_PENDING as u64 + 1);
        let mode: String = store
            .connection
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode, "delete");
        assert!(!path.with_file_name("anchors.sqlite-wal").exists());
    }

    #[test]
    fn rejects_symlink_components_database_lock_and_sidecars() {
        let (temp, _root, path) = setup();
        drop(Store::open(&path).unwrap());
        let actual_parent = path.parent().unwrap();
        let link = temp.path().join("link");
        symlink(actual_parent, &link).unwrap();
        assert!(Store::open(&link.join("anchors.sqlite")).is_err());
        fs::remove_file(&path).unwrap();
        let target = actual_parent.join("target");
        fs::write(&target, []).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&target, &path).unwrap();
        assert!(Store::open(&path).is_err());
        fs::remove_file(&path).unwrap();
        let lock = actual_parent.join("anchors.sqlite.lock");
        fs::remove_file(&lock).unwrap();
        symlink(&target, &lock).unwrap();
        assert!(Store::open(&path).is_err());
        fs::remove_file(&lock).unwrap();
        for ending in ["-journal", "-wal", "-shm"] {
            let sidecar = actual_parent.join(format!("anchors.sqlite{ending}"));
            symlink(&target, &sidecar).unwrap();
            assert!(Store::open(&path).is_err());
            fs::remove_file(sidecar).unwrap();
        }
    }

    #[test]
    fn rejects_public_parent_public_database_hardlinks_and_nonregular_files() {
        let (_temp, _root, path) = setup();
        drop(Store::open(&path).unwrap());
        let parent = path.parent().unwrap();
        fs::set_permissions(parent, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Store::open(&path).is_err());
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Store::open(&path).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let hardlink = parent.join("hardlink");
        fs::hard_link(&path, &hardlink).unwrap();
        assert!(Store::open(&path).is_err());
        fs::remove_file(hardlink).unwrap();
        fs::remove_file(&path).unwrap();
        let fifo = c_name(path.as_os_str()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(Store::open(&path).is_err());
    }

    #[test]
    fn exclusive_lock_is_held_between_transactions() {
        let (_temp, root, path) = setup();
        let mut store = Store::open(&path).unwrap();
        store.bind_root(&root).unwrap();
        assert!(Store::open(&path).is_err());
        store.insert(HASH, SECTOR, &range(&root)).unwrap();
        store.flush().unwrap();
        assert!(Store::open(&path).is_err());
        drop(store);
        assert!(Store::open(&path).is_ok());
    }

    #[test]
    fn rejects_unrelated_schema_and_revalidates_stored_ranges() {
        let (_temp, root, path) = setup();
        let mut store = Store::open(&path).unwrap();
        store.bind_root(&root).unwrap();
        store.insert(HASH, SECTOR, &range(&root)).unwrap();
        store.flush().unwrap();
        let key = checked_key(HASH, SECTOR).unwrap();
        store
            .connection
            .execute(
                "UPDATE anchors SET offset=?1 WHERE hash=?2",
                params![(4 * MAX_BLOCK) as i64, &key[..]],
            )
            .unwrap();
        assert!(store.get(HASH, SECTOR).is_err());
        store
            .connection
            .pragma_update(None, "user_version", 999)
            .unwrap();
        drop(store);
        assert!(Store::open(&path).is_err());
    }
}
