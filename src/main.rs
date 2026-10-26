mod btrfs;
mod engine;
mod extent;
mod index;
mod jev;
mod mcp;
mod service;

use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand};
use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Parser)]
#[command(version, about = "Agent-directed Btrfs deduplication")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct ScanArgs {
    root: PathBuf,
    #[arg(long, default_value_t = 10000)]
    max_files: usize,
    #[arg(long, default_value_t = 268435456)]
    max_bytes: u64,
    #[arg(long, default_value_t = 30)]
    max_seconds: u64,
    #[arg(long, default_value_t = 131072)]
    block_size: u64,
    #[arg(long)]
    after: Option<PathBuf>,
    /// Resume a previously saved plan, retaining its bounded hash index.
    #[arg(long)]
    resume: Option<PathBuf>,
    /// Discover allocations and references instead of walking pathnames.
    #[arg(long)]
    extent_scan: bool,
}
impl ScanArgs {
    fn options(&self) -> engine::ScanOptions {
        engine::ScanOptions {
            root: self.root.clone(),
            max_files: self.max_files,
            max_bytes: self.max_bytes,
            max_seconds: self.max_seconds,
            block_size: self.block_size,
            after: self.after.clone(),
            extent_scan: self.extent_scan,
        }
    }
}

#[derive(Subcommand)]
enum Command {
    Inspect {
        path: PathBuf,
    },
    Scan {
        #[command(flatten)]
        scan: ScanArgs,
        /// Save the complete plan atomically; stdout still receives JSON.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Persistent anchor database in an existing private directory outside ROOT.
        #[arg(long)]
        index: Option<PathBuf>,
    },
    Apply {
        plan: PathBuf,
    },
    /// Ask Jev for advice using aggregate statistics only; never executes advice.
    Decide {
        plan: PathBuf,
    },
    /// Deterministic repeated scanning; applying requires --apply.
    Run {
        #[command(flatten)]
        scan: ScanArgs,
        #[arg(long)]
        state: PathBuf,
        #[arg(long, default_value_t = 1)]
        cycles: u32,
        #[arg(long, default_value_t = 60)]
        interval: u64,
        #[arg(long)]
        apply: bool,
    },
    /// Explicit foreground service with durable checkpoints and control requests.
    Service {
        #[command(subcommand)]
        command: ServiceCommand,
    },
    /// Read a bounded Btrfs allocation-tree inventory (requires kernel privilege).
    Allocations {
        path: PathBuf,
        #[arg(long)]
        cursor: Option<PathBuf>,
        #[arg(long, default_value_t = 0)]
        min_transaction: u64,
        #[arg(long, default_value_t = u64::MAX)]
        max_transaction: u64,
        #[arg(long, default_value_t = 256)]
        max_results: u32,
        /// Resolve every allocation backref; no paths are opened or mutated.
        #[arg(long)]
        references: bool,
    },
    /// Read file extent mappings, including compression and allocation identity.
    Extents {
        path: PathBuf,
        #[arg(long)]
        cursor: Option<PathBuf>,
        #[arg(long, default_value_t = 256)]
        max_results: u32,
    },
    Mcp {
        #[arg(long, required = true)]
        root: Vec<PathBuf>,
        #[arg(long)]
        enable_apply: bool,
        /// Allow filesystem-wide allocation metadata inventory through MCP.
        #[arg(long)]
        enable_inventory: bool,
    },
}

#[derive(Subcommand)]
enum ServiceCommand {
    Start {
        #[command(flatten)]
        scan: ScanArgs,
        #[arg(long)]
        state_dir: PathBuf,
        /// Apply each batch within the explicitly chosen scope.
        #[arg(long)]
        apply: bool,
        /// Run until stopped instead of the default single batch.
        #[arg(long, conflicts_with_all = ["max_batches", "max_passes"])]
        continuous: bool,
        #[arg(long)]
        max_batches: Option<u64>,
        #[arg(long)]
        max_passes: Option<u64>,
        #[arg(long, default_value_t = 1)]
        batch_interval: u64,
        #[arg(long, default_value_t = 60)]
        pass_interval: u64,
        #[arg(long)]
        bytes_per_second: Option<u64>,
        #[arg(long)]
        max_load_average: Option<f64>,
    },
    Status {
        state_dir: PathBuf,
    },
    Pause {
        state_dir: PathBuf,
    },
    Resume {
        state_dir: PathBuf,
    },
    Stop {
        state_dir: PathBuf,
    },
    Plan {
        state_dir: PathBuf,
    },
}

fn load_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let mut contents = Vec::new();
    fs::File::open(path)?
        .take(64 * 1024 * 1024 + 1)
        .read_to_end(&mut contents)?;
    ensure!(contents.len() <= 64 * 1024 * 1024, "JSON exceeds 64 MiB");
    serde_json::from_slice(&contents).context("decode JSON")
}

fn load_plan(path: &Path) -> Result<engine::Plan> {
    let mut contents = Vec::new();
    fs::File::open(path)?
        .take(64 * 1024 * 1024 + 1)
        .read_to_end(&mut contents)?;
    ensure!(contents.len() <= 64 * 1024 * 1024, "plan exceeds 64 MiB");
    serde_json::from_slice(&contents).context("decode plan")
}

fn save_plan(path: &Path, plan: &engine::Plan) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    let contents = serde_json::to_vec(plan)?;
    ensure!(
        contents.len() < 64 * 1024 * 1024,
        "plan exceeds 64 MiB; use a narrower scan root"
    );
    temporary.write_all(&contents)?;
    temporary.write_all(b"\n")?;
    temporary.as_file().sync_all()?;
    temporary.persist(path).map_err(|e| e.error)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

fn print(value: &impl serde::Serialize) -> Result<()> {
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    serde_json::to_writer(&mut out, value)?;
    writeln!(out)?;
    Ok(())
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let protocol = matches!(cli.command, Command::Mcp { .. });
    match execute(cli).await {
        Ok(true) => {}
        Ok(false) => std::process::exit(1),
        Err(error) => {
            if !protocol {
                let _ = print(&json!({"error": format!("{error:#}")}));
            }
            eprintln!("agentic-bees: {error:#}");
            std::process::exit(1);
        }
    }
}

fn outside_scan(root: &Path, path: &Path) -> Result<()> {
    let root = root.canonicalize()?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let destination = parent
        .canonicalize()?
        .join(path.file_name().context("expected a file path")?);
    ensure!(
        !destination.starts_with(&root),
        "plan and state files must be outside the scanned root"
    );
    if let Ok(metadata) = fs::symlink_metadata(path) {
        ensure!(
            !metadata.file_type().is_symlink(),
            "plan and state paths must not be symlinks"
        );
    }
    Ok(())
}

async fn execute(cli: Cli) -> Result<bool> {
    match cli.command {
        Command::Inspect { path } => print(&engine::inspect(&path)?)?,
        Command::Scan {
            scan,
            output,
            index,
        } => {
            if let Some(path) = &output {
                outside_scan(&scan.root, path)?;
            }
            if let Some(path) = &scan.resume {
                outside_scan(&scan.root, path)?;
            }
            let previous = scan.resume.as_deref().map(load_plan).transpose()?;
            let plan = if let Some(path) = index {
                outside_scan(&scan.root, &path)?;
                let mut store = index::Store::open(&path)?;
                engine::scan_indexed(scan.options(), previous, &mut store)?
            } else {
                engine::scan_continue(scan.options(), previous)?
            };
            if let Some(path) = output {
                save_plan(&path, &plan)?;
            }
            print(&plan)?;
        }
        Command::Decide { plan } => {
            let state = serde_json::to_value(load_plan(&plan)?)?;
            print(&jev::decide(state).await?)?;
        }
        Command::Apply { plan } => {
            let result = engine::apply(&load_plan(&plan)?)?;
            print(&result)?;
            return Ok(result["errors"].as_u64() == Some(0));
        }
        Command::Run {
            scan,
            state,
            cycles,
            interval,
            apply,
        } => {
            ensure!(cycles > 0, "cycles must be positive");
            ensure!(
                scan.resume.is_none() && scan.after.is_none(),
                "run resumes through --state; do not supply --resume or --after"
            );
            outside_scan(&scan.root, &state)?;
            let mut lock_name = state.as_os_str().to_os_string();
            lock_name.push(".lock");
            let lock_path = PathBuf::from(lock_name);
            outside_scan(&scan.root, &lock_path)?;
            use std::os::unix::fs::OpenOptionsExt;
            let lock = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .custom_flags(libc::O_NOFOLLOW)
                .open(lock_path)?;
            ensure!(
                unsafe {
                    libc::flock(
                        std::os::fd::AsRawFd::as_raw_fd(&lock),
                        libc::LOCK_EX | libc::LOCK_NB,
                    )
                } == 0,
                "another run owns this state"
            );
            let mut previous = if state.exists() {
                Some(load_plan(&state)?)
            } else {
                None
            };
            for cycle in 0..cycles {
                let mut options = scan.options();
                if let Some(plan) = &mut previous {
                    if plan.complete {
                        plan.next_after = None;
                        plan.resume_file = None;
                        plan.resume_offset = 0;
                        plan.resume_identity = None;
                    }
                    options.after = plan.next_after.clone();
                }
                let mut plan = engine::scan_continue(options, previous.take())?;
                save_plan(&state, &plan)?;
                let applied: Value = if apply {
                    engine::apply(&plan)?
                } else {
                    Value::Null
                };
                print(
                    &json!({"cycle": cycle + 1, "complete": plan.complete, "stop_reason": plan.stop_reason, "files_examined": plan.files_examined, "bytes_hashed": plan.bytes_hashed, "candidates": plan.candidates.len(), "state": state, "apply": applied}),
                )?;
                if apply && applied["errors"].as_u64() != Some(0) {
                    return Ok(false);
                }
                if apply {
                    engine::refresh_after_apply(&mut plan)?;
                    save_plan(&state, &plan)?;
                }
                previous = Some(plan);
                if cycle + 1 < cycles {
                    tokio::time::sleep(Duration::from_secs(interval)).await;
                }
            }
        }
        Command::Service { command } => match command {
            ServiceCommand::Start {
                scan,
                state_dir,
                apply,
                continuous,
                max_batches,
                max_passes,
                batch_interval,
                pass_interval,
                bytes_per_second,
                max_load_average,
            } => {
                ensure!(
                    scan.resume.is_none() && scan.after.is_none(),
                    "service owns continuation; use its state directory"
                );
                let mut config = service::ServiceConfig::new(scan.options(), state_dir);
                config.enabled = true;
                config.auto_apply = apply;
                config.allow_continuous = continuous;
                config.max_batches = if continuous || max_passes.is_some() {
                    max_batches
                } else {
                    Some(max_batches.unwrap_or(1))
                };
                config.max_passes = max_passes;
                config.batch_interval = Duration::from_secs(batch_interval);
                config.pass_interval = Duration::from_secs(pass_interval);
                config.bytes_per_second = bytes_per_second;
                config.max_load_average = max_load_average;
                let result = tokio::task::spawn_blocking(move || service::run(config)).await??;
                print(&result)?;
                return Ok(result.phase != service::Phase::Failed);
            }
            ServiceCommand::Status { state_dir } => print(&service::status(&state_dir)?)?,
            ServiceCommand::Plan { state_dir } => print(&service::saved_plan(&state_dir)?)?,
            ServiceCommand::Pause { state_dir } => print(&service::request_control(
                &state_dir,
                service::Control::Pause,
            )?)?,
            ServiceCommand::Resume { state_dir } => print(&service::request_control(
                &state_dir,
                service::Control::Resume,
            )?)?,
            ServiceCommand::Stop { state_dir } => print(&service::request_control(
                &state_dir,
                service::Control::Stop,
            )?)?,
        },
        Command::Allocations {
            path,
            cursor,
            min_transaction,
            max_transaction,
            max_results,
            references,
        } => {
            let file = fs::File::open(path)?;
            let cursor: Option<btrfs::SearchCursor> =
                cursor.as_deref().map(load_json).transpose()?;
            let batch = btrfs::allocation_batch(
                &file,
                cursor.as_ref(),
                btrfs::TransactionWindow {
                    min: min_transaction,
                    max: max_transaction,
                },
                btrfs::SearchLimits {
                    max_results,
                    ..Default::default()
                },
            )?;
            if references {
                let mut resolved = Vec::new();
                for allocation in &batch.extents {
                    let refs = btrfs::logical_references(
                        &file,
                        allocation.allocation_bytenr,
                        Default::default(),
                    )?;
                    let extents = refs
                        .iter()
                        .map(|reference| btrfs::resolve_reference(&file, allocation, reference))
                        .collect::<Result<Vec<_>>>()?;
                    resolved.push(json!({"allocation_bytenr": allocation.allocation_bytenr, "references": refs, "file_extents": extents}));
                }
                print(&json!({"batch": batch, "resolved": resolved}))?;
            } else {
                print(&batch)?;
            }
        }
        Command::Extents {
            path,
            cursor,
            max_results,
        } => {
            use std::os::unix::fs::MetadataExt;
            let file = fs::File::open(path)?;
            let root_id = btrfs::root_id(&file)?;
            let cursor: Option<btrfs::SearchCursor> =
                cursor.as_deref().map(load_json).transpose()?;
            let batch = btrfs::file_extent_batch(
                &file,
                root_id,
                file.metadata()?.ino(),
                cursor.as_ref(),
                btrfs::TransactionWindow::ALL,
                btrfs::SearchLimits {
                    max_results,
                    ..Default::default()
                },
            )?;
            let storage: Vec<_> = batch
                .extents
                .iter()
                .map(btrfs::FileExtent::unencoded_storage_range)
                .collect();
            print(&json!({"batch": batch, "unencoded_storage_ranges": storage}))?;
        }
        Command::Mcp {
            root,
            enable_apply,
            enable_inventory,
        } => mcp::serve(root, enable_apply, enable_inventory).await?,
    }
    Ok(true)
}
