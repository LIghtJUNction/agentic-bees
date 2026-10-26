mod engine;
mod jev;
mod mcp;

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
    Mcp {
        #[arg(long, required = true)]
        root: Vec<PathBuf>,
        #[arg(long)]
        enable_apply: bool,
    },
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
        Command::Scan { scan, output } => {
            if let Some(path) = &output {
                outside_scan(&scan.root, path)?;
            }
            if let Some(path) = &scan.resume {
                outside_scan(&scan.root, path)?;
            }
            let previous = scan.resume.as_deref().map(load_plan).transpose()?;
            let plan = engine::scan_continue(scan.options(), previous)?;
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
                let plan = engine::scan_continue(options, previous.take())?;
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
                previous = Some(plan);
                if cycle + 1 < cycles {
                    tokio::time::sleep(Duration::from_secs(interval)).await;
                }
            }
        }
        Command::Mcp { root, enable_apply } => mcp::serve(root, enable_apply).await?,
    }
    Ok(true)
}
