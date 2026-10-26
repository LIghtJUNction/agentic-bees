//! MCP stdio transport for the filesystem engine, using the official rmcp SDK.
//!
//! The host supplies the allowed directories and the separate mutation permission
//! to [`serve`]. Client-provided roots and tool arguments cannot grant permission.
//! All input paths must be absolute and exist; symlinks are resolved before the
//! engine receives them. Canonicalization is not a filesystem sandbox: the engine
//! must also protect traversal and file opens against concurrent symlink changes.
//! Keep the host's logging on stderr; stdout belongs exclusively to rmcp.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, bail};
use rmcp::{
    ServerHandler, ServiceExt,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, ContentBlock, Implementation, ServerCapabilities, ServerConfig},
    schemars::JsonSchema,
    service::QuitReason,
    tool, tool_handler, tool_router,
};
use serde::Deserialize;
use serde_json::Value;

use crate::engine::{self, Plan, ScanOptions};

/// Run the MCP server until stdin closes or the SDK terminates the connection.
///
/// `roots` must contain at least one existing directory. They are canonicalized
/// once at startup. Pass `false` for the normal read-only mode; only a host that
/// explicitly opts into mutation should pass `true`. The apply tool remains
/// discoverable in read-only mode but every invocation is denied.
///
/// Requires a Tokio runtime. This function installs no global logger and prints
/// no banners. Startup/transport failures are returned for the host to report on
/// stderr; tool failures are returned over MCP and diagnosed on stderr.
pub async fn serve(
    roots: Vec<PathBuf>,
    enable_apply: bool,
    enable_inventory: bool,
) -> anyhow::Result<()> {
    let mut server = BeesServer::new(roots, enable_apply)?;
    Arc::get_mut(&mut server.authorization)
        .expect("unshared policy")
        .enable_inventory = enable_inventory;
    let running = server
        .serve(rmcp::transport::stdio())
        .await
        .context("initialize MCP stdio server")?;
    match running.waiting().await.context("join MCP stdio server")? {
        QuitReason::JoinError(error) => Err(error).context("MCP service task failed"),
        _ => Ok(()),
    }
}

#[derive(Clone)]
struct BeesServer {
    authorization: Arc<Authorization>,
    tool_router: ToolRouter<Self>,
}

impl BeesServer {
    fn new(roots: Vec<PathBuf>, enable_apply: bool) -> anyhow::Result<Self> {
        Ok(Self {
            authorization: Arc::new(Authorization::new(roots, enable_apply)?),
            tool_router: Self::tool_router(),
        })
    }
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct InspectArguments {
    /// Absolute existing path inside one of the host's allowed roots.
    path: PathBuf,
}

#[derive(Deserialize, JsonSchema)]
struct ScanArguments {
    #[serde(flatten)]
    options: ScanOptions,
    /// Optional complete Plan from a previous bounded scan, including its index.
    #[serde(default)]
    resume: Option<Plan>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ApplyArguments {
    /// The complete Plan object returned by scan, not a JSON-encoded string.
    plan: Plan,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct AllocationArguments {
    path: PathBuf,
    #[serde(default)]
    cursor: Option<crate::btrfs::SearchCursor>,
    transactions: crate::btrfs::TransactionWindow,
    limits: crate::btrfs::SearchLimits,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ExtentArguments {
    path: PathBuf,
    #[serde(default)]
    cursor: Option<crate::btrfs::SearchCursor>,
    limits: crate::btrfs::SearchLimits,
}

#[tool_router]
impl BeesServer {
    #[tool(
        name = "allocations",
        description = "Read a bounded filesystem allocation-tree inventory using TREE_SEARCH_V2. Requires kernel permission. The authorized path selects a filesystem; results contain filesystem-wide addresses and counters, not file contents or paths. Does not authorize mutation. Resume with next_cursor and the same transaction window.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn allocations(
        &self,
        Parameters(args): Parameters<AllocationArguments>,
    ) -> CallToolResult {
        let authorization = Arc::clone(&self.authorization);
        run_engine(move || {
            let path = authorization.path(&args.path)?;
            let file = std::fs::File::open(path)?;
            anyhow::ensure!(
                authorization.enable_inventory,
                "filesystem inventory is disabled: host must launch with --enable-inventory"
            );
            let batch = crate::btrfs::allocation_batch(
                &file,
                args.cursor.as_ref(),
                args.transactions,
                args.limits,
            )?;
            Ok(serde_json::to_value(batch)?)
        })
        .await
    }

    #[tool(
        name = "extents",
        description = "Read file extent items for one host-authorized file, reporting allocation identity, compression and reference offsets. Requires kernel TREE_SEARCH_V2 permission. Does not deduplicate or change data.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn extents(&self, Parameters(args): Parameters<ExtentArguments>) -> CallToolResult {
        let authorization = Arc::clone(&self.authorization);
        run_engine(move || {
            use std::os::unix::fs::MetadataExt;
            let path = authorization.path(&args.path)?;
            let file = std::fs::File::open(path)?;
            let root_id = crate::btrfs::root_id(&file)?;
            let batch = crate::btrfs::file_extent_batch(
                &file,
                root_id,
                file.metadata()?.ino(),
                args.cursor.as_ref(),
                crate::btrfs::TransactionWindow::ALL,
                args.limits,
            )?;
            Ok(serde_json::to_value(batch)?)
        })
        .await
    }

    #[tool(
        name = "inspect",
        description = "Read filesystem information for an existing absolute path inside a host-authorized root. Does not deduplicate or modify files.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn inspect(&self, Parameters(args): Parameters<InspectArguments>) -> CallToolResult {
        let authorization = Arc::clone(&self.authorization);
        run_engine(move || {
            let path = authorization.path(&args.path)?;
            engine::inspect(&path)
        })
        .await
    }

    #[tool(
        name = "scan",
        description = "Read files under an authorized absolute root with the supplied scan limits and return the complete Plan as JSON tool content and structuredContent. Does not apply deduplication or modify files. An optional after cursor must also be an existing authorized absolute path. Pass a previous Plan in the optional resume field to continue bounded scanning with its hash index; all resumed paths are reauthorized.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn scan(&self, Parameters(args): Parameters<ScanArguments>) -> CallToolResult {
        let authorization = Arc::clone(&self.authorization);
        run_engine(move || {
            let ScanArguments {
                mut options,
                mut resume,
            } = args;
            options.root = authorization.directory(&options.root)?;
            anyhow::ensure!(
                !options.extent_scan || authorization.enable_inventory,
                "extent scanning requires host --enable-inventory"
            );
            if let Some(after) = &mut options.after {
                *after = authorization.path(after)?;
                anyhow::ensure!(
                    after.starts_with(&options.root),
                    "after must be inside the scan root"
                );
            }
            let mut plan = if let Some(previous) = &mut resume {
                authorization
                    .resume_plan(previous)
                    .context("authorize resumed scan plan")?;
                anyhow::ensure!(
                    previous.root == options.root,
                    "resume plan root must match scan root"
                );
                engine::scan_continue(options, resume)?
            } else {
                engine::scan(options)?
            };
            // Do not return a plan containing paths outside the host's policy,
            // even if the engine accidentally traversed an escaping symlink.
            authorization.plan(&mut plan)?;
            serde_json::to_value(plan).context("serialize scan plan")
        })
        .await
    }

    #[tool(
        name = "apply",
        description = "Apply a submitted Plan object using filesystem deduplication ioctls. This mutates destination file extent mappings and can partially succeed before an error. Requires separate host launch permission enable_apply=true; read-only servers reject every call. The plan root and every source and destination path must resolve inside a host-authorized root.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn apply(&self, Parameters(mut args): Parameters<ApplyArguments>) -> CallToolResult {
        let authorization = Arc::clone(&self.authorization);
        run_engine(move || {
            authorization.require_apply()?;
            authorization.plan(&mut args.plan)?;
            engine::apply(&args.plan)
        })
        .await
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for BeesServer {
    fn get_info(&self) -> ServerConfig {
        let permission = if self.authorization.enable_apply {
            "Apply is enabled by the host and can mutate destination extent mappings."
        } else {
            "Read-only mode: apply is disabled by the host."
        };
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                "agentic-bees",
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(format!(
                "Inspect and scan read files. Scan returns a Plan object for apply. \
                 Only existing absolute paths inside the host's allowed roots are accepted. \
                 Client roots do not extend this permission. {permission}"
            ))
    }
}

/// Keep blocking filesystem operations off the async protocol runtime. Execution
/// failures are MCP tool errors, while SDK argument validation remains a protocol
/// error. Neither branch writes anything to stdout.
async fn run_engine(
    operation: impl FnOnce() -> anyhow::Result<Value> + Send + 'static,
) -> CallToolResult {
    match tokio::task::spawn_blocking(operation).await {
        Ok(Ok(value)) => CallToolResult::structured(value),
        result => {
            let message = match result {
                Ok(Err(error)) => format!("{error:#}"),
                Err(error) => format!("engine task failed: {error}"),
                Ok(Ok(_)) => unreachable!(),
            };
            eprintln!("agentic-bees MCP: {message}");
            CallToolResult::error(vec![ContentBlock::text(message)])
        }
    }
}

struct Authorization {
    roots: Vec<PathBuf>,
    enable_apply: bool,
    enable_inventory: bool,
}

impl Authorization {
    fn new(roots: Vec<PathBuf>, enable_apply: bool) -> anyhow::Result<Self> {
        anyhow::ensure!(!roots.is_empty(), "at least one allowed root is required");
        let mut canonical_roots = Vec::with_capacity(roots.len());
        for root in roots {
            anyhow::ensure!(root.is_absolute(), "allowed roots must be absolute");
            let canonical = root
                .canonicalize()
                .with_context(|| format!("canonicalize allowed root {}", root.display()))?;
            anyhow::ensure!(
                canonical.is_dir(),
                "allowed root is not a directory: {}",
                root.display()
            );
            if !canonical_roots.contains(&canonical) {
                canonical_roots.push(canonical);
            }
        }
        Ok(Self {
            roots: canonical_roots,
            enable_apply,
            enable_inventory: false,
        })
    }

    fn require_apply(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.enable_apply,
            "apply is disabled: the host must launch with enable_apply=true"
        );
        Ok(())
    }

    fn path(&self, path: &Path) -> anyhow::Result<PathBuf> {
        anyhow::ensure!(
            path.is_absolute(),
            "tool paths must be absolute: {}",
            path.display()
        );
        let canonical = path
            .canonicalize()
            .with_context(|| format!("canonicalize path {}", path.display()))?;
        if !self.roots.iter().any(|root| canonical.starts_with(root)) {
            bail!("path is outside the allowed roots: {}", path.display());
        }
        Ok(canonical)
    }

    fn directory(&self, path: &Path) -> anyhow::Result<PathBuf> {
        let canonical = self.path(path)?;
        anyhow::ensure!(
            canonical.is_dir(),
            "path is not a directory: {}",
            path.display()
        );
        Ok(canonical)
    }

    fn resume_hint(&self, path: &Path, root: &Path) -> anyhow::Result<()> {
        use std::path::Component;
        anyhow::ensure!(
            path.is_absolute() && self.roots.iter().any(|allowed| path.starts_with(allowed)),
            "resume hint is outside the allowed roots"
        );
        anyhow::ensure!(path.starts_with(root), "resume hint outside scan root");
        let mut prefix = PathBuf::new();
        for component in path.components() {
            anyhow::ensure!(
                !matches!(component, Component::ParentDir | Component::CurDir),
                "invalid resume hint component"
            );
            prefix.push(component);
            match std::fs::symlink_metadata(&prefix) {
                Ok(metadata) => anyhow::ensure!(
                    !metadata.file_type().is_symlink(),
                    "resume hints must not contain symlinks"
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    fn resume_plan(&self, plan: &mut Plan) -> anyhow::Result<()> {
        plan.root = self.directory(&plan.root)?;
        for path in plan.next_after.iter().chain(plan.resume_file.iter()) {
            self.resume_hint(path, &plan.root)?;
        }
        for entry in &plan.index {
            self.resume_hint(&entry.range.path, &plan.root)?;
        }
        for candidate in &plan.candidates {
            self.resume_hint(&candidate.source.path, &plan.root)?;
            self.resume_hint(&candidate.destination.path, &plan.root)?;
        }
        self.extent_paths(plan)?;
        // Previous candidates are not consumed by continuation; stale hints are revalidated by the engine.
        plan.candidates.clear();
        Ok(())
    }

    fn extent_paths(&self, plan: &Plan) -> anyhow::Result<()> {
        if let Some(state) = &plan.extent_state {
            anyhow::ensure!(
                self.enable_inventory,
                "extent state requires host --enable-inventory"
            );
            if let Some(root) = &state.root_path {
                anyhow::ensure!(root == &plan.root, "extent state root changed");
            }
            anyhow::ensure!(
                state.tasks.len() <= 4096 && state.allocations.len() <= 32,
                "extent queue exceeds bounds"
            );
            for task in &state.tasks {
                self.resume_hint(&task.path, &plan.root)?;
                anyhow::ensure!(
                    task.scope_path == plan.root
                        && task.path == plan.root.join(&task.relative_path),
                    "extent task root changed"
                );
            }
        }
        Ok(())
    }

    fn plan(&self, plan: &mut Plan) -> anyhow::Result<()> {
        plan.root = self.directory(&plan.root).context("authorize plan root")?;
        self.extent_paths(plan)?;
        if let Some(after) = &mut plan.next_after {
            *after = self.path(after).context("authorize plan next_after")?;
            anyhow::ensure!(
                after.starts_with(&plan.root),
                "next_after must be inside the plan root"
            );
        }
        if let Some(resume_file) = &mut plan.resume_file {
            *resume_file = self
                .path(resume_file)
                .context("authorize plan resume_file")?;
            anyhow::ensure!(
                resume_file.starts_with(&plan.root),
                "resume_file must be inside the plan root"
            );
        }
        for (index, entry) in plan.index.iter_mut().enumerate() {
            entry.range.path = self
                .path(&entry.range.path)
                .with_context(|| format!("authorize index entry {index}"))?;
        }
        for (index, candidate) in plan.candidates.iter_mut().enumerate() {
            candidate.source.path = self
                .path(&candidate.source.path)
                .with_context(|| format!("authorize candidate {index} source"))?;
            candidate.destination.path = self
                .path(&candidate.destination.path)
                .with_context(|| format!("authorize candidate {index} destination"))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    struct Fixture {
        _temp: TempDir,
        root: PathBuf,
        outside: PathBuf,
        policy: Authorization,
    }

    impl Fixture {
        fn new() -> Self {
            let temp = tempfile::tempdir().unwrap();
            let base = temp.path().canonicalize().unwrap();
            let root = base.join("allowed");
            let outside = base.join("allowed-sibling");
            std::fs::create_dir(&root).unwrap();
            std::fs::create_dir(&outside).unwrap();
            let policy = Authorization::new(vec![root.clone()], false).unwrap();
            Self {
                _temp: temp,
                root,
                outside,
                policy,
            }
        }

        fn file(&self, directory: &Path, name: &str) -> PathBuf {
            let path = directory.join(name);
            std::fs::write(&path, b"test").unwrap();
            path
        }
    }

    #[test]
    fn deleted_resume_hints_preserve_scope_and_reject_symlinks() {
        let f = Fixture::new();
        let missing = f.root.join("removed/file");
        assert!(f.policy.resume_hint(&missing, &f.root).is_ok());
        assert!(
            f.policy
                .resume_hint(&f.outside.join("missing"), &f.root)
                .is_err()
        );
        assert!(
            f.policy
                .resume_hint(&f.root.join("../allowed/file"), &f.root)
                .is_err()
        );
        std::os::unix::fs::symlink(&f.outside, f.root.join("link")).unwrap();
        assert!(
            f.policy
                .resume_hint(&f.root.join("link/missing"), &f.root)
                .is_err()
        );
    }

    #[test]
    fn roots_are_explicit_existing_directories() {
        let f = Fixture::new();
        assert!(Authorization::new(vec![], false).is_err());
        assert!(Authorization::new(vec![PathBuf::from(".")], false).is_err());
        assert!(Authorization::new(vec![f.root.join("missing")], false).is_err());
        let file = f.file(&f.root, "file");
        assert!(Authorization::new(vec![file], false).is_err());
        let policy = Authorization::new(vec![f.root.clone(), f.root.clone()], false).unwrap();
        assert_eq!(policy.roots, vec![f.root]);
    }

    #[test]
    fn canonical_paths_stay_inside_component_boundaries() {
        let f = Fixture::new();
        let file = f.file(&f.root, "file");
        assert_eq!(f.policy.path(&file).unwrap(), file);
        assert_eq!(f.policy.path(&f.root).unwrap(), f.root);
        assert!(f.policy.path(&f.file(&f.outside, "file")).is_err());
        assert!(
            f.policy
                .path(&f.root.join("../allowed-sibling/file"))
                .is_err()
        );
        assert!(f.policy.path(Path::new("file")).is_err());
        assert!(f.policy.path(&f.root.join("missing")).is_err());
        assert!(f.policy.directory(&file).is_err());
    }

    #[test]
    fn multiple_explicit_roots_are_allowed() {
        let f = Fixture::new();
        let policy = Authorization::new(vec![f.root.clone(), f.outside.clone()], false).unwrap();
        assert!(policy.path(&f.file(&f.root, "source")).is_ok());
        assert!(policy.path(&f.file(&f.outside, "destination")).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn escaping_file_and_directory_symlinks_are_rejected() {
        use std::os::unix::fs::symlink;
        let f = Fixture::new();
        let outside_file = f.file(&f.outside, "file");
        symlink(&outside_file, f.root.join("file-link")).unwrap();
        symlink(&f.outside, f.root.join("dir-link")).unwrap();
        assert!(f.policy.path(&f.root.join("file-link")).is_err());
        assert!(f.policy.path(&f.root.join("dir-link/file")).is_err());
        assert!(f.policy.directory(&f.root.join("dir-link")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn internal_symlinks_are_resolved_and_broken_symlinks_rejected() {
        use std::os::unix::fs::symlink;
        let f = Fixture::new();
        let file = f.file(&f.root, "file");
        symlink(&file, f.root.join("internal")).unwrap();
        symlink(f.outside.join("missing"), f.root.join("broken")).unwrap();
        assert_eq!(f.policy.path(&f.root.join("internal")).unwrap(), file);
        assert!(f.policy.path(&f.root.join("broken")).is_err());
    }

    #[test]
    fn apply_permission_is_host_controlled() {
        let f = Fixture::new();
        assert!(f.policy.require_apply().is_err());
        let policy = Authorization::new(vec![f.root], true).unwrap();
        assert!(policy.require_apply().is_ok());
    }

    #[tokio::test]
    async fn read_only_server_denies_apply_before_engine_execution() {
        let f = Fixture::new();
        let server = BeesServer::new(vec![f.root], false).unwrap();
        // The gate is independent of whether a caller can construct a valid Plan.
        let policy = Arc::clone(&server.authorization);
        let result = run_engine(move || {
            policy.require_apply()?;
            panic!("read-only server must not execute apply");
        })
        .await;
        assert_eq!(result.is_error, Some(true));
        assert!(
            serde_json::to_string(&result)
                .unwrap()
                .contains("apply is disabled")
        );
    }

    fn plan(root: &Path, source: &Path, destination: &Path) -> Plan {
        // Deserialize the public wire format, including engine-owned metadata.
        // Authorization must not rely on a caller supplying truthful identities.
        let identity = serde_json::json!({
            "device": 0, "inode": 0, "size": 4096,
            "mtime": 0, "mtime_nsec": 0, "ctime": 0, "ctime_nsec": 0
        });
        serde_json::from_value(serde_json::json!({
            "version": 1, "root": root, "block_size": 4096,
            "files_examined": 2, "bytes_hashed": 8192, "entries_examined": 3,
            "complete": true, "stop_reason": "complete", "next_after": null,
            "warnings": [],
            "candidates": [{
                "source": {"path": source, "offset": 0, "identity": identity},
                "destination": {"path": destination, "offset": 0, "identity": identity},
                "length": 4096, "blake3": "0".repeat(64)
            }]
        }))
        .unwrap()
    }

    #[test]
    fn submitted_plan_checks_root_and_every_source_and_destination() {
        let f = Fixture::new();
        let source = f.file(&f.root, "source");
        let destination = f.file(&f.root, "destination");
        let outside = f.file(&f.outside, "outside");
        let mut valid = plan(&f.root, &source, &destination);
        assert!(f.policy.plan(&mut valid).is_ok());
        assert!(
            f.policy
                .plan(&mut plan(&f.outside, &source, &destination))
                .is_err()
        );
        assert!(
            f.policy
                .plan(&mut plan(&f.root, &outside, &destination))
                .is_err()
        );
        assert!(
            f.policy
                .plan(&mut plan(&f.root, &source, &outside))
                .is_err()
        );
        let mut cursor_escape = plan(&f.root, &source, &destination);
        cursor_escape.next_after = Some(outside.clone());
        assert!(f.policy.plan(&mut cursor_escape).is_err());
        let mut resume_escape = plan(&f.root, &source, &destination);
        resume_escape.resume_file = Some(outside.clone());
        assert!(f.policy.plan(&mut resume_escape).is_err());
        let mut index_escape = plan(&f.root, &source, &destination);
        index_escape.index.push(crate::engine::IndexEntry {
            hash: "0".repeat(64),
            length: 4096,
            range: plan(&f.root, &outside, &destination)
                .candidates
                .pop()
                .unwrap()
                .source,
        });
        assert!(f.policy.plan(&mut index_escape).is_err());
        // A safe first candidate must not mask an unauthorized later candidate.
        for source_escape in [true, false] {
            let mut submitted = plan(&f.root, &source, &destination);
            let extra = plan(
                &f.root,
                if source_escape { &outside } else { &source },
                if source_escape {
                    &destination
                } else {
                    &outside
                },
            )
            .candidates
            .pop()
            .unwrap();
            submitted.candidates.push(extra);
            let error = f.policy.plan(&mut submitted).unwrap_err();
            assert!(format!("{error:#}").contains("candidate 1"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn submitted_plan_rejects_symlink_escapes_at_every_path_position() {
        use std::os::unix::fs::symlink;
        let f = Fixture::new();
        let source = f.file(&f.root, "source");
        let destination = f.file(&f.root, "destination");
        let outside = f.file(&f.outside, "outside");
        let file_link = f.root.join("file-link");
        let directory_link = f.root.join("directory-link");
        symlink(&outside, &file_link).unwrap();
        symlink(&f.outside, &directory_link).unwrap();
        assert!(
            f.policy
                .plan(&mut plan(&directory_link, &source, &destination))
                .is_err()
        );
        assert!(
            f.policy
                .plan(&mut plan(&f.root, &file_link, &destination))
                .is_err()
        );
        assert!(
            f.policy
                .plan(&mut plan(&f.root, &source, &file_link))
                .is_err()
        );
        assert!(
            f.policy
                .plan(&mut plan(&f.root, &source, &directory_link.join("outside")))
                .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn submitted_plan_passes_canonical_paths_to_engine() {
        use std::os::unix::fs::symlink;
        let f = Fixture::new();
        let source = f.file(&f.root, "source");
        let destination = f.file(&f.root, "destination");
        let root_link = f.root.join("root-link");
        let source_link = f.root.join("source-link");
        let destination_link = f.root.join("destination-link");
        symlink(&f.root, &root_link).unwrap();
        symlink(&source, &source_link).unwrap();
        symlink(&destination, &destination_link).unwrap();
        let mut submitted = plan(&root_link, &source_link, &destination_link);
        f.policy.plan(&mut submitted).unwrap();
        assert_eq!(submitted.root, f.root);
        assert_eq!(submitted.candidates[0].source.path, source);
        assert_eq!(submitted.candidates[0].destination.path, destination);
    }

    #[tokio::test]
    async fn apply_tool_checks_host_permission_and_paths_before_engine() {
        let f = Fixture::new();
        let source = f.file(&f.root, "source");
        let destination = f.file(&f.root, "destination");
        let outside = f.file(&f.outside, "outside");
        let server = BeesServer::new(vec![f.root.clone()], false).unwrap();
        let result = server
            .apply(Parameters(ApplyArguments {
                plan: plan(&f.root, &source, &destination),
            }))
            .await;
        assert_eq!(result.is_error, Some(true));
        assert!(
            serde_json::to_string(&result)
                .unwrap()
                .contains("apply is disabled")
        );

        let server = BeesServer::new(vec![f.root.clone()], true).unwrap();
        for source_escape in [true, false] {
            let result = server
                .apply(Parameters(ApplyArguments {
                    plan: plan(
                        &f.root,
                        if source_escape { &outside } else { &source },
                        if source_escape {
                            &destination
                        } else {
                            &outside
                        },
                    ),
                }))
                .await;
            assert_eq!(result.is_error, Some(true));
            let text = serde_json::to_string(&result).unwrap();
            assert!(text.contains("outside the allowed roots"));
            assert!(!text.contains("Btrfs filesystem required"));
        }
    }

    #[tokio::test]
    async fn inspect_and_scan_reject_unauthorized_arguments() {
        let f = Fixture::new();
        let server = BeesServer::new(vec![f.root.clone()], false).unwrap();
        let result = server
            .inspect(Parameters(InspectArguments {
                path: f.outside.clone(),
            }))
            .await;
        assert_eq!(result.is_error, Some(true));
        assert!(
            serde_json::to_string(&result)
                .unwrap()
                .contains("outside the allowed roots")
        );
        let result = server
            .scan(Parameters(ScanArguments {
                options: ScanOptions::new(f.outside.clone()),
                resume: None,
            }))
            .await;
        assert_eq!(result.is_error, Some(true));
        assert!(
            serde_json::to_string(&result)
                .unwrap()
                .contains("outside the allowed roots")
        );
        let mut options = ScanOptions::new(f.root.clone());
        options.after = Some(f.file(&f.outside, "cursor"));
        let result = server
            .scan(Parameters(ScanArguments {
                options,
                resume: None,
            }))
            .await;
        assert_eq!(result.is_error, Some(true));
        assert!(
            serde_json::to_string(&result)
                .unwrap()
                .contains("outside the allowed roots")
        );
    }

    #[test]
    fn scan_arguments_parse_flat_options_and_optional_plan() {
        let f = Fixture::new();
        let source = f.file(&f.root, "source");
        let destination = f.file(&f.root, "destination");
        let mut value = serde_json::to_value(ScanOptions::new(f.root.clone())).unwrap();
        let args: ScanArguments = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(args.options.root, f.root);
        assert!(args.resume.is_none());
        value["resume"] = serde_json::to_value(plan(&f.root, &source, &destination)).unwrap();
        let args: ScanArguments = serde_json::from_value(value).unwrap();
        assert_eq!(args.resume.unwrap().candidates[0].source.path, source);
    }

    #[tokio::test]
    async fn resumed_scan_reauthorizes_plan_before_engine() {
        let f = Fixture::new();
        let source = f.file(&f.root, "source");
        let destination = f.file(&f.root, "destination");
        let outside = f.file(&f.outside, "outside");
        let server = BeesServer::new(vec![f.root.clone()], false).unwrap();
        for submitted in [
            plan(&f.outside, &source, &destination),
            plan(&f.root, &outside, &destination),
            plan(&f.root, &source, &outside),
        ] {
            let result = server
                .scan(Parameters(ScanArguments {
                    options: ScanOptions::new(f.root.clone()),
                    resume: Some(submitted),
                }))
                .await;
            assert_eq!(result.is_error, Some(true));
            assert!(
                serde_json::to_string(&result)
                    .unwrap()
                    .contains("outside the allowed roots")
            );
        }
        // Two allowed roots do not allow a Plan for one to resume the other.
        let server = BeesServer::new(vec![f.root.clone(), f.outside.clone()], false).unwrap();
        let result = server
            .scan(Parameters(ScanArguments {
                options: ScanOptions::new(f.root.clone()),
                resume: Some(plan(&f.outside, &outside, &outside)),
            }))
            .await;
        assert_eq!(result.is_error, Some(true));
        assert!(
            serde_json::to_string(&result)
                .unwrap()
                .contains("resume plan root must match")
        );
    }

    #[tokio::test]
    async fn inventory_requires_separate_host_permission() {
        let f = Fixture::new();
        let server = BeesServer::new(vec![f.root.clone()], true).unwrap();
        let result = server
            .allocations(Parameters(AllocationArguments {
                path: f.root,
                cursor: None,
                transactions: crate::btrfs::TransactionWindow::ALL,
                limits: Default::default(),
            }))
            .await;
        assert_eq!(result.is_error, Some(true));
        assert!(
            serde_json::to_string(&result)
                .unwrap()
                .contains("inventory is disabled")
        );
    }

    #[test]
    fn tools_advertise_mutation_and_object_schemas() {
        let f = Fixture::new();
        let server = BeesServer::new(vec![f.root], false).unwrap();
        let tools = server.tool_router.list_all();
        assert_eq!(tools.len(), 5);
        for tool in tools {
            let annotations = tool.annotations.as_ref().unwrap();
            assert_eq!(annotations.read_only_hint, Some(tool.name != "apply"));
            if tool.name == "apply" {
                assert_eq!(annotations.destructive_hint, Some(true));
                assert!(tool.input_schema["properties"].get("plan").is_some());
                assert!(
                    tool.input_schema["properties"]
                        .get("enable_apply")
                        .is_none()
                );
            }
        }
    }

    #[tokio::test]
    async fn successful_json_is_returned_as_text_and_structured_content() {
        let expected = serde_json::json!({"root": "/example", "candidates": []});
        let value = expected.clone();
        let result = run_engine(move || Ok(value)).await;
        assert_eq!(result.is_error, Some(false));
        assert_eq!(result.structured_content, Some(expected.clone()));
        let content = serde_json::to_value(&result.content).unwrap();
        let decoded: Value = serde_json::from_str(content[0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(decoded, expected);
    }
}
