//! Explicitly enabled, mechanical scanning service; no startup installation or model calls.
//!
//! CLI integration: construct `ServiceConfig::new`, explicitly set `enabled`, and call
//! `run` on a blocking thread. Set `auto_apply` separately to authorize application.
//! `None` for both invocation limits additionally requires `allow_continuous = true`.
//! Control calls enqueue one durable request; `status().acknowledged_control` confirms
//! its receipt at a batch boundary. A stopped service needs another explicit `run`.
//! A failed checkpoint is deliberately sticky: stop it, inspect `saved_plan`, and use
//! a fresh state directory for a manual rescan rather than silently skipping work.
//!
//! The state directory must be absolute, outside the canonical scan root, owned by
//! the effective user, and mode 0700. Its parents must exist. Symlinks and `..` in
//! state paths are rejected. State files are private regular files, accessed relative
//! to a pinned directory descriptor. Do not remove/replace lock files while in use.
//! State must reside on a local filesystem supporting flock, atomic rename and fsync.
//!
//! SIGINT/SIGTERM handlers are process-wide and restored on return. Only one `run`
//! may exist in a process; callers must not replace these handlers during `run`.
//! Shutdown/pause waits for the current scan-and-apply batch, whose engine budgets
//! must therefore be chosen appropriately. Throughput is average scan-byte pacing
//! between batches, not an instantaneous I/O limit (apply also reads data).

use crate::engine::{self, Plan, ScanOptions};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{
    ffi::CString,
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicI32, Ordering},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const VERSION: u32 = 1;
const CHECKPOINT: &str = "checkpoint.json";
const CONTROL: &str = "control.json";
const MAX_CHECKPOINT: u64 = 64 * 1024 * 1024;
const MAX_CONTROL: u64 = 4096;
const TICK: Duration = Duration::from_millis(250);
static SERVICE_ACTIVE: AtomicBool = AtomicBool::new(false);
static STOP_SIGNAL: AtomicI32 = AtomicI32::new(0);

#[derive(Clone, Debug)]
pub struct ServiceConfig {
    pub scan: ScanOptions,
    pub state_dir: PathBuf,
    pub enabled: bool,
    pub auto_apply: bool,
    /// Opt in explicitly when neither finite invocation limit is set.
    pub allow_continuous: bool,
    /// Successful batches in this invocation, including recovered pending work.
    pub max_batches: Option<u64>,
    /// Complete passes in this invocation; an interrupted pass counts on completion.
    pub max_passes: Option<u64>,
    pub batch_interval: Duration,
    pub pass_interval: Duration,
    pub bytes_per_second: Option<u64>,
    /// One-minute system load, checked before scanning or replaying an apply.
    pub max_load_average: Option<f64>,
    pub load_retry_interval: Duration,
}

impl ServiceConfig {
    /// Safe defaults: disabled, scan-only, at most one batch.
    pub fn new(scan: ScanOptions, state_dir: PathBuf) -> Self {
        Self {
            scan,
            state_dir,
            enabled: false,
            auto_apply: false,
            allow_continuous: false,
            max_batches: Some(1),
            max_passes: None,
            batch_interval: Duration::from_secs(1),
            pass_interval: Duration::from_secs(60),
            bytes_per_second: None,
            max_load_average: None,
            load_retry_interval: Duration::from_secs(5),
        }
    }

    fn validate(&mut self) -> Result<RootIdentity> {
        ensure!(self.enabled, "service requires explicit enabled=true");
        ensure!(
            self.allow_continuous || self.max_batches.is_some() || self.max_passes.is_some(),
            "unbounded service requires allow_continuous=true"
        );
        ensure!(
            self.max_batches != Some(0) && self.max_passes != Some(0),
            "limits must be positive"
        );
        ensure!(
            self.bytes_per_second != Some(0),
            "bytes_per_second must be positive"
        );
        if let Some(load) = self.max_load_average {
            ensure!(
                load.is_finite() && load > 0.0,
                "max_load_average must be finite and positive"
            );
        }
        ensure!(
            !self.load_retry_interval.is_zero(),
            "load_retry_interval must be positive"
        );
        ensure!(
            self.scan.after.is_none(),
            "service owns its cursor; scan.after must be None"
        );
        ensure!(
            (1..=1_000_000).contains(&self.scan.max_files),
            "invalid max_files"
        );
        ensure!(
            (1..=3600).contains(&self.scan.max_seconds),
            "invalid max_seconds"
        );
        ensure!(
            (4096..=1024 * 1024).contains(&self.scan.block_size)
                && self.scan.block_size.is_multiple_of(4096),
            "invalid block_size"
        );
        ensure!(
            self.scan.max_bytes >= self.scan.block_size
                && self.scan.max_bytes <= crate::engine::MAX_SCAN_BYTES,
            "invalid max_bytes"
        );
        self.scan.root = self
            .scan
            .root
            .canonicalize()
            .context("canonicalize scan root")?;
        let root = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&self.scan.root)
            .context("open scan root")?;
        let metadata = root.metadata()?;
        validate_state_path(&self.state_dir)?;
        ensure!(
            !self.state_dir.starts_with(&self.scan.root),
            "state directory must be outside scan root"
        );
        Ok(RootIdentity {
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Control {
    Pause,
    Resume,
    Stop,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ControlRequest {
    pub id: u64,
    pub command: Control,
    pub requested_at: u64,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Running,
    Scanning,
    Applying,
    Waiting,
    Paused,
    Stopping,
    Stopped,
    Failed,
    Interrupted,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Counters {
    pub batches_scanned: u64,
    pub batches_completed: u64,
    pub passes_completed: u64,
    pub files_examined: u64,
    pub entries_examined: u64,
    pub bytes_hashed: u64,
    pub candidates: u64,
    /// Kernel-processed logical bytes, not measured physical disk savings.
    pub bytes_deduped: u64,
    pub apply_errors: u64,
}

impl Counters {
    fn scanned(&mut self, plan: &Plan) {
        self.batches_scanned = self.batches_scanned.saturating_add(1);
        self.files_examined = self
            .files_examined
            .saturating_add(plan.files_examined as u64);
        self.entries_examined = self
            .entries_examined
            .saturating_add(plan.entries_examined as u64);
        self.bytes_hashed = self.bytes_hashed.saturating_add(plan.bytes_hashed);
        self.candidates = self.candidates.saturating_add(plan.candidates.len() as u64);
    }
    fn completed(&mut self, complete: bool, bytes: u64) {
        self.batches_completed = self.batches_completed.saturating_add(1);
        self.passes_completed = self.passes_completed.saturating_add(u64::from(complete));
        self.bytes_deduped = self.bytes_deduped.saturating_add(bytes);
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchSummary {
    pub complete: bool,
    pub stop_reason: String,
    pub files_examined: usize,
    pub bytes_hashed: u64,
    pub candidates: usize,
    pub warnings: usize,
    pub bytes_deduped: u64,
    pub apply_errors: u64,
}

impl BatchSummary {
    fn from_plan(plan: &Plan) -> Self {
        Self {
            complete: plan.complete,
            stop_reason: bounded(&plan.stop_reason, 256),
            files_examined: plan.files_examined,
            bytes_hashed: plan.bytes_hashed,
            candidates: plan.candidates.len(),
            warnings: plan.warnings.len(),
            bytes_deduped: 0,
            apply_errors: 0,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceStatus {
    pub version: u32,
    pub root: PathBuf,
    /// Probed from flock by `status`; persisted values are only a snapshot.
    pub active: bool,
    pub pid: Option<u32>,
    pub phase: Phase,
    pub auto_apply: bool,
    pub paused: bool,
    pub stop_requested: bool,
    pub pending_plan: bool,
    pub acknowledged_control: Option<ControlRequest>,
    pub totals: Counters,
    pub session: Counters,
    pub last_batch: Option<BatchSummary>,
    pub stop_reason: Option<String>,
    pub wait_reason: Option<String>,
    pub last_error: Option<String>,
    pub updated_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct RootIdentity {
    device: u64,
    inode: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    version: u32,
    scan: ScanOptions,
    root_identity: RootIdentity,
    status: ServiceStatus,
    /// Last successfully processed cursor. Never replaced by a failed apply.
    cursor: Option<Plan>,
    /// Written and fsynced before apply. Replayed after a crash, never skipped.
    pending: Option<Plan>,
}

impl Checkpoint {
    fn new(config: &ServiceConfig, root_identity: RootIdentity) -> Self {
        Self {
            version: VERSION,
            scan: config.scan.clone(),
            root_identity,
            status: ServiceStatus {
                version: VERSION,
                root: config.scan.root.clone(),
                active: true,
                pid: Some(std::process::id()),
                phase: Phase::Running,
                auto_apply: config.auto_apply,
                paused: false,
                stop_requested: false,
                pending_plan: false,
                acknowledged_control: None,
                totals: Counters::default(),
                session: Counters::default(),
                last_batch: None,
                stop_reason: None,
                wait_reason: None,
                last_error: None,
                updated_at: now(),
            },
            cursor: None,
            pending: None,
        }
    }
    fn save(&mut self, state: &StateDir) -> Result<()> {
        self.status.pending_plan = self.pending.is_some();
        self.status.updated_at = now();
        state.replace(CHECKPOINT, self, MAX_CHECKPOINT)
    }
    fn validate(&self) -> Result<()> {
        ensure!(
            self.version == VERSION && self.status.version == VERSION,
            "unsupported service checkpoint version"
        );
        ensure!(
            self.scan.root == self.status.root && self.scan.after.is_none(),
            "inconsistent checkpoint root/cursor"
        );
        ensure!(
            self.status.pending_plan == self.pending.is_some(),
            "inconsistent pending state"
        );
        ensure!(
            self.status
                .last_error
                .as_ref()
                .is_none_or(|s| s.len() <= 2048)
                && self
                    .status
                    .stop_reason
                    .as_ref()
                    .is_none_or(|s| s.len() <= 256)
                && self
                    .status
                    .wait_reason
                    .as_ref()
                    .is_none_or(|s| s.len() <= 256)
                && self
                    .status
                    .last_batch
                    .as_ref()
                    .is_none_or(|b| b.stop_reason.len() <= 256),
            "oversized status text"
        );
        for plan in self.cursor.iter().chain(self.pending.iter()) {
            validate_plan(plan, &self.scan)?;
        }
        Ok(())
    }
}

/// Runs synchronously until a limit, stop, signal or failure. Engine failures are
/// returned as `Ok(status)` with `phase == Failed`; configuration/I/O failures are Err.
/// After an I/O failure, persisted state is authoritative; do not assume work applied.
pub fn run(mut config: ServiceConfig) -> Result<ServiceStatus> {
    config.validate()?;
    let _directory = StateDir::open(&config.state_dir, true)?;
    let mut index = crate::index::Store::open(&config.state_dir.join("anchors.sqlite"))?;
    run_with(
        config,
        |options, previous| engine::scan_indexed(options, previous, &mut index),
        engine::apply,
    )
}

/// Read a bounded snapshot without taking the service's exclusive lock. If its
/// process disappeared, report Interrupted (or retain terminal Stopped/Failed).
pub fn status(state_dir: &Path) -> Result<ServiceStatus> {
    let state = StateDir::open(state_dir, false)?;
    let mut checkpoint = state.checkpoint()?.context("service has no checkpoint")?;
    checkpoint.status.active = state.service_active()?;
    if !checkpoint.status.active {
        checkpoint.status.pid = None;
        if !matches!(checkpoint.status.phase, Phase::Stopped | Phase::Failed) {
            checkpoint.status.phase = Phase::Interrupted;
            checkpoint.status.stop_reason = Some("service_not_running".into());
        }
    }
    Ok(checkpoint.status)
}

/// Latest complete plan, preferring unresolved pending work. This does not authorize apply.
pub fn saved_plan(state_dir: &Path) -> Result<Option<Plan>> {
    let state = StateDir::open(state_dir, false)?;
    let checkpoint = state.checkpoint()?.context("service has no checkpoint")?;
    Ok(checkpoint.pending.or(checkpoint.cursor))
}

/// Enqueue one request. A second request is rejected until the first is durably
/// acknowledged; callers may poll status. Without a running service it stays queued.
pub fn request_control(state_dir: &Path, command: Control) -> Result<ControlRequest> {
    let state = StateDir::open(state_dir, false)?;
    let _lock = state.lock("control.lock")?;
    let checkpoint = state.checkpoint()?.context("service has no checkpoint")?;
    let previous: Option<ControlRequest> = state.read(CONTROL, MAX_CONTROL)?;
    let acknowledged = checkpoint
        .status
        .acknowledged_control
        .as_ref()
        .map_or(0, |r| r.id);
    if let Some(request) = &previous {
        ensure!(
            request.id <= acknowledged,
            "a control request is still awaiting acknowledgement"
        );
    }
    let id = previous
        .as_ref()
        .map_or(acknowledged, |r| r.id.max(acknowledged))
        .checked_add(1)
        .context("control sequence exhausted")?;
    let request = ControlRequest {
        id,
        command,
        requested_at: now(),
    };
    state.replace(CONTROL, &request, MAX_CONTROL)?;
    Ok(request)
}

fn run_with<S, A>(config: ServiceConfig, scan: S, apply: A) -> Result<ServiceStatus>
where
    S: FnMut(ScanOptions, Option<Plan>) -> Result<Plan>,
    A: FnMut(&Plan) -> Result<Value>,
{
    run_with_refresh(config, scan, apply, engine::refresh_after_apply)
}

fn run_with_refresh<S, A, R>(
    mut config: ServiceConfig,
    mut scan: S,
    mut apply: A,
    mut refresh: R,
) -> Result<ServiceStatus>
where
    S: FnMut(ScanOptions, Option<Plan>) -> Result<Plan>,
    A: FnMut(&Plan) -> Result<Value>,
    R: FnMut(&mut Plan) -> Result<()>,
{
    let identity = config.validate()?;
    let state = StateDir::open(&config.state_dir, true)?;
    let _lock = state
        .lock("service.lock")
        .context("another service may own this state directory")?;
    let _signals = SignalGuard::install()?;
    let mut checkpoint = match state.checkpoint()? {
        Some(checkpoint) => {
            ensure!(
                checkpoint.root_identity == identity,
                "scan root identity changed; use a fresh state directory"
            );
            ensure!(
                serde_json::to_value(&checkpoint.scan)? == serde_json::to_value(&config.scan)?,
                "scan configuration changed; use a fresh state directory"
            );
            ensure!(
                checkpoint.status.auto_apply == config.auto_apply,
                "auto_apply changed; use a fresh state directory"
            );
            checkpoint
        }
        None => Checkpoint::new(&config, identity),
    };
    // An explicit new invocation may continue a normally stopped checkpoint, but a
    // crash after acknowledging stop must still honor that acknowledgement.
    if checkpoint.status.phase == Phase::Stopped {
        checkpoint.status.stop_requested = false;
    }
    checkpoint.status.active = true;
    checkpoint.status.pid = Some(std::process::id());
    checkpoint.status.session = Counters::default();
    checkpoint.status.stop_reason = None;
    checkpoint.status.wait_reason = None;
    if checkpoint.status.last_error.is_none() {
        checkpoint.status.phase = if checkpoint.status.stop_requested {
            Phase::Stopping
        } else if checkpoint.status.paused {
            Phase::Paused
        } else {
            Phase::Running
        };
    }
    checkpoint.save(&state)?;

    loop {
        observe(&state, &mut checkpoint)?;
        if checkpoint.status.last_error.is_some() {
            return finish(
                &state,
                &mut checkpoint,
                Phase::Failed,
                "failure_requires_manual_rescan",
            );
        }
        if checkpoint.status.stop_requested {
            let reason = checkpoint
                .status
                .stop_reason
                .clone()
                .unwrap_or_else(|| "control_stop".into());
            return finish(&state, &mut checkpoint, Phase::Stopped, &reason);
        }
        if config
            .max_batches
            .is_some_and(|n| checkpoint.status.session.batches_completed >= n)
        {
            return finish(&state, &mut checkpoint, Phase::Stopped, "max_batches");
        }
        if config
            .max_passes
            .is_some_and(|n| checkpoint.status.session.passes_completed >= n)
        {
            return finish(&state, &mut checkpoint, Phase::Stopped, "max_passes");
        }
        if checkpoint.status.paused {
            thread::sleep(TICK);
            continue;
        }
        if let Some(maximum) = config.max_load_average {
            let load = match load_average() {
                Ok(load) => load,
                Err(error) => return fail(&state, &mut checkpoint, "load_check_failed", error),
            };
            if load > maximum {
                wait(
                    &state,
                    &mut checkpoint,
                    config.load_retry_interval,
                    "load_average",
                )?;
                continue;
            }
        }
        let started = Instant::now();
        if checkpoint.pending.is_none() {
            checkpoint.status.phase = Phase::Scanning;
            checkpoint.status.wait_reason = None;
            checkpoint.save(&state)?;
            let previous = checkpoint
                .cursor
                .as_ref()
                .filter(|plan| !plan.complete)
                .cloned();
            let plan = match scan(config.scan.clone(), previous) {
                Ok(plan) => plan,
                Err(error) => return fail(&state, &mut checkpoint, "scan_failed", error),
            };
            if let Err(error) = validate_plan(&plan, &config.scan) {
                return fail(&state, &mut checkpoint, "invalid_scan_plan", error);
            }
            checkpoint.status.totals.scanned(&plan);
            checkpoint.status.session.scanned(&plan);
            checkpoint.status.last_batch = Some(BatchSummary::from_plan(&plan));
            checkpoint.pending = Some(plan);
            // This fsync and its parent fsync MUST succeed before any application.
            checkpoint.save(&state)?;
        }
        let mut bytes_deduped = 0;
        if config.auto_apply {
            checkpoint.status.phase = Phase::Applying;
            checkpoint.save(&state)?;
            let result = apply(checkpoint.pending.as_ref().expect("pending plan"));
            let result = result.and_then(|report| {
                let errors = report
                    .get("errors")
                    .and_then(Value::as_u64)
                    .context("apply report missing errors count")?;
                let bytes = report
                    .get("bytes_deduped")
                    .and_then(Value::as_u64)
                    .context("apply report missing bytes_deduped count")?;
                let differs =
                    report
                        .get("results")
                        .and_then(Value::as_array)
                        .map_or(0, |results| {
                            results
                                .iter()
                                .filter(|result| result["status"] == "differs")
                                .count() as u64
                        });
                Ok((errors.saturating_add(differs), bytes))
            });
            match result {
                Ok((0, bytes)) => bytes_deduped = bytes,
                Ok((errors, bytes)) => {
                    record_apply_failure(&mut checkpoint, errors, bytes);
                    return fail(
                        &state,
                        &mut checkpoint,
                        "apply_failed",
                        anyhow::anyhow!(
                            "apply reported {errors} errors; pending plan retained; inspect/rescan manually"
                        ),
                    );
                }
                Err(error) => {
                    record_apply_failure(&mut checkpoint, 1, 0);
                    return fail(&state, &mut checkpoint, "apply_failed", error);
                }
            }
        }
        // Refresh can partially mutate discovery state before failing. Keep the
        // original durable pending work until refresh and cursor commit succeed.
        let mut plan = checkpoint.pending.as_ref().expect("pending plan").clone();
        if config.auto_apply
            && let Err(error) = refresh(&mut plan)
        {
            record_apply_failure(&mut checkpoint, 1, bytes_deduped);
            return fail(&state, &mut checkpoint, "post_apply_refresh_failed", error);
        }
        checkpoint.pending = None;
        let bytes_hashed = plan.bytes_hashed;
        let complete = plan.complete;
        checkpoint.status.totals.completed(complete, bytes_deduped);
        checkpoint.status.session.completed(complete, bytes_deduped);
        if let Some(summary) = &mut checkpoint.status.last_batch {
            summary.bytes_deduped = bytes_deduped;
        }
        checkpoint.cursor = Some(plan);
        checkpoint.status.phase = Phase::Running;
        checkpoint.save(&state)?;
        // Read controls/signals after completing the entire batch, before any delay.
        observe(&state, &mut checkpoint)?;
        let reached_limit = config
            .max_batches
            .is_some_and(|n| checkpoint.status.session.batches_completed >= n)
            || config
                .max_passes
                .is_some_and(|n| checkpoint.status.session.passes_completed >= n);
        if checkpoint.status.stop_requested || reached_limit {
            continue;
        }
        let rate_delay = config.bytes_per_second.map_or(Duration::ZERO, |rate| {
            let target = Duration::from_secs(bytes_hashed / rate)
                + Duration::from_nanos(
                    ((bytes_hashed % rate) as u128 * 1_000_000_000 / rate as u128) as u64,
                );
            target.saturating_sub(started.elapsed())
        });
        let interval = if complete {
            config.pass_interval
        } else {
            config.batch_interval
        };
        // The configured interval is time after the batch; throughput debt overlaps it.
        let delay = rate_delay.max(interval);
        if !delay.is_zero() {
            wait(
                &state,
                &mut checkpoint,
                delay,
                if rate_delay > interval {
                    "throughput"
                } else {
                    "interval"
                },
            )?;
        }
    }
}

fn record_apply_failure(checkpoint: &mut Checkpoint, errors: u64, bytes: u64) {
    for counters in [
        &mut checkpoint.status.totals,
        &mut checkpoint.status.session,
    ] {
        counters.apply_errors = counters.apply_errors.saturating_add(errors);
        counters.bytes_deduped = counters.bytes_deduped.saturating_add(bytes);
    }
    if let Some(summary) = &mut checkpoint.status.last_batch {
        summary.apply_errors = errors;
        summary.bytes_deduped = bytes;
    }
}

fn observe(state: &StateDir, checkpoint: &mut Checkpoint) -> Result<()> {
    let mut changed = false;
    if let Some(request) = state.read::<ControlRequest>(CONTROL, MAX_CONTROL)? {
        let acknowledged = checkpoint
            .status
            .acknowledged_control
            .as_ref()
            .map_or(0, |r| r.id);
        if request.id > acknowledged {
            match request.command {
                Control::Pause => checkpoint.status.paused = true,
                Control::Resume => checkpoint.status.paused = false,
                Control::Stop => {
                    checkpoint.status.stop_requested = true;
                    checkpoint.status.stop_reason = Some("control_stop".into());
                }
            }
            checkpoint.status.acknowledged_control = Some(request);
            changed = true;
        }
    }
    let signal = STOP_SIGNAL.load(Ordering::SeqCst);
    if signal != 0 && !checkpoint.status.stop_requested {
        checkpoint.status.stop_requested = true;
        checkpoint.status.stop_reason = Some(
            if signal == libc::SIGINT {
                "sigint"
            } else {
                "sigterm"
            }
            .into(),
        );
        changed = true;
    }
    if changed {
        checkpoint.status.phase = if checkpoint.status.stop_requested {
            Phase::Stopping
        } else if checkpoint.status.paused {
            Phase::Paused
        } else if checkpoint.status.wait_reason.is_some() {
            Phase::Waiting
        } else {
            Phase::Running
        };
        checkpoint.save(state)?;
    }
    Ok(())
}

fn wait(
    state: &StateDir,
    checkpoint: &mut Checkpoint,
    delay: Duration,
    reason: &str,
) -> Result<()> {
    checkpoint.status.phase = if checkpoint.status.paused {
        Phase::Paused
    } else {
        Phase::Waiting
    };
    checkpoint.status.wait_reason = Some(reason.into());
    checkpoint.save(state)?;
    let started = Instant::now();
    loop {
        observe(state, checkpoint)?;
        if checkpoint.status.stop_requested {
            break;
        }
        if !checkpoint.status.paused && started.elapsed() >= delay {
            break;
        }
        let remaining = if checkpoint.status.paused {
            TICK
        } else {
            delay.saturating_sub(started.elapsed()).min(TICK)
        };
        thread::sleep(remaining);
    }
    checkpoint.status.wait_reason = None;
    checkpoint.status.phase = if checkpoint.status.stop_requested {
        Phase::Stopping
    } else if checkpoint.status.paused {
        Phase::Paused
    } else {
        Phase::Running
    };
    checkpoint.save(state)
}

fn finish(
    state: &StateDir,
    checkpoint: &mut Checkpoint,
    phase: Phase,
    reason: &str,
) -> Result<ServiceStatus> {
    checkpoint.status.phase = phase;
    checkpoint.status.stop_reason = Some(bounded(reason, 256));
    checkpoint.status.wait_reason = None;
    checkpoint.status.active = false;
    checkpoint.status.pid = None;
    checkpoint.save(state)?;
    Ok(checkpoint.status.clone())
}

fn fail(
    state: &StateDir,
    checkpoint: &mut Checkpoint,
    reason: &str,
    error: anyhow::Error,
) -> Result<ServiceStatus> {
    checkpoint.status.last_error = Some(bounded(&format!("{error:#}"), 2048));
    // A failing batch is also a boundary: acknowledge queued controls and
    // signals while retaining Failed as the terminal phase and its cause.
    observe(state, checkpoint)?;
    finish(state, checkpoint, Phase::Failed, reason)
}

fn validate_plan(plan: &Plan, scan: &ScanOptions) -> Result<()> {
    ensure!(
        plan.version == 1 && plan.root == scan.root && plan.block_size == scan.block_size,
        "plan must match scan root, version and block size"
    );
    ensure!(
        plan.index.len() <= 65_536 && plan.candidates.len() <= 65_536 && plan.warnings.len() <= 100,
        "plan exceeds engine collection bounds"
    );
    let beneath = |path: &Path| -> bool {
        path.is_absolute()
            && path.starts_with(&scan.root)
            && !path.components().any(|c| matches!(c, Component::ParentDir))
    };
    for path in plan.next_after.iter().chain(plan.resume_file.iter()) {
        ensure!(beneath(path), "plan cursor escapes scan root");
    }
    for entry in &plan.index {
        ensure!(beneath(&entry.range.path), "plan index escapes scan root");
    }
    for candidate in &plan.candidates {
        ensure!(
            beneath(&candidate.source.path) && beneath(&candidate.destination.path),
            "plan candidate escapes scan root"
        );
    }
    Ok(())
}

fn load_average() -> Result<f64> {
    let mut load = 0.0f64;
    ensure!(
        unsafe { libc::getloadavg(&mut load, 1) } == 1,
        "cannot read system load average"
    );
    ensure!(
        load.is_finite() && load >= 0.0,
        "invalid system load average"
    );
    Ok(load)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn bounded(text: &str, maximum: usize) -> String {
    let mut end = text.len().min(maximum);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

extern "C" fn shutdown_signal(signal: libc::c_int) {
    STOP_SIGNAL.store(signal, Ordering::SeqCst);
}

struct SignalGuard {
    int: libc::sigaction,
    term: libc::sigaction,
}

impl SignalGuard {
    fn install() -> Result<Self> {
        ensure!(
            SERVICE_ACTIVE
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok(),
            "only one service may run in this process"
        );
        STOP_SIGNAL.store(0, Ordering::SeqCst);
        let result = (|| {
            // Zeroed sigaction is initialized fully before use; sigemptyset sets its mask.
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = shutdown_signal as *const () as usize;
            action.sa_flags = libc::SA_RESTART;
            ensure!(
                unsafe { libc::sigemptyset(&mut action.sa_mask) } == 0,
                "sigemptyset failed"
            );
            let mut old_int = std::mem::MaybeUninit::<libc::sigaction>::uninit();
            if unsafe { libc::sigaction(libc::SIGINT, &action, old_int.as_mut_ptr()) } != 0 {
                return Err(io::Error::last_os_error()).context("install SIGINT handler");
            }
            let old_int = unsafe { old_int.assume_init() };
            let mut old_term = std::mem::MaybeUninit::<libc::sigaction>::uninit();
            if unsafe { libc::sigaction(libc::SIGTERM, &action, old_term.as_mut_ptr()) } != 0 {
                let error = io::Error::last_os_error();
                unsafe {
                    libc::sigaction(libc::SIGINT, &old_int, std::ptr::null_mut());
                }
                return Err(error).context("install SIGTERM handler");
            }
            Ok(Self {
                int: old_int,
                term: unsafe { old_term.assume_init() },
            })
        })();
        if result.is_err() {
            SERVICE_ACTIVE.store(false, Ordering::SeqCst);
        }
        result
    }
}

impl Drop for SignalGuard {
    fn drop(&mut self) {
        // Handler storage is static, including during restoration and an in-flight handler.
        unsafe {
            libc::sigaction(libc::SIGINT, &self.int, std::ptr::null_mut());
            libc::sigaction(libc::SIGTERM, &self.term, std::ptr::null_mut());
        }
        SERVICE_ACTIVE.store(false, Ordering::SeqCst);
    }
}

fn validate_state_path(path: &Path) -> Result<()> {
    ensure!(
        path.is_absolute() && path.file_name().is_some(),
        "state directory must be an absolute non-root path"
    );
    ensure!(
        !path.components().any(|c| matches!(c, Component::ParentDir)),
        "state directory must not contain '..'"
    );
    Ok(())
}

struct StateDir {
    directory: File,
}

impl StateDir {
    fn open(path: &Path, create: bool) -> Result<Self> {
        validate_state_path(path)?;
        let names: Vec<_> = path
            .components()
            .filter_map(|c| match c {
                Component::Normal(name) => Some(name),
                _ => None,
            })
            .collect();
        let mut directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open("/")?;
        for (index, name) in names.iter().enumerate() {
            let name = CString::new(name.as_bytes())?;
            let last = index + 1 == names.len();
            let mut created = false;
            if last && create {
                if unsafe { libc::mkdirat(directory.as_raw_fd(), name.as_ptr(), 0o700) } == 0 {
                    created = true;
                } else {
                    let error = io::Error::last_os_error();
                    if error.raw_os_error() != Some(libc::EEXIST) {
                        return Err(error).context("create private state directory");
                    }
                }
            }
            let fd = unsafe {
                libc::openat(
                    directory.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error()).context("open state path without symlinks");
            }
            let next = unsafe { File::from_raw_fd(fd) };
            if created {
                next.sync_all()?;
                directory.sync_all()?;
            }
            directory = next;
        }
        let metadata = directory.metadata()?;
        ensure!(
            metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o7777 == 0o700,
            "state directory must be owned by effective user and mode 0700"
        );
        Ok(Self { directory })
    }

    fn file(&self, name: &str, create: bool, exclusive: bool) -> Result<Option<File>> {
        ensure!(
            !name.is_empty() && !name.contains('/'),
            "invalid state filename"
        );
        let name = CString::new(name)?;
        let flags = libc::O_RDWR
            | libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | if create { libc::O_CREAT } else { 0 }
            | if exclusive { libc::O_EXCL } else { 0 };
        let fd = unsafe { libc::openat(self.directory.as_raw_fd(), name.as_ptr(), flags, 0o600) };
        if fd < 0 {
            let error = io::Error::last_os_error();
            if !create && error.kind() == io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(error).context("open private state file without symlinks");
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o7777 == 0o600
                && metadata.nlink() == 1,
            "state files must be owned private regular files with one link"
        );
        Ok(Some(file))
    }

    fn read<T: DeserializeOwned>(&self, name: &str, maximum: u64) -> Result<Option<T>> {
        let Some(file) = self.file(name, false, false)? else {
            return Ok(None);
        };
        ensure!(
            file.metadata()?.len() <= maximum,
            "state file exceeds size limit"
        );
        let mut contents = Vec::new();
        file.take(maximum + 1).read_to_end(&mut contents)?;
        ensure!(
            contents.len() as u64 <= maximum,
            "state file exceeds size limit"
        );
        Ok(Some(
            serde_json::from_slice(&contents).with_context(|| format!("decode {name}"))?,
        ))
    }

    fn checkpoint(&self) -> Result<Option<Checkpoint>> {
        let checkpoint: Option<Checkpoint> = self.read(CHECKPOINT, MAX_CHECKPOINT)?;
        if let Some(checkpoint) = &checkpoint {
            checkpoint.validate()?;
        }
        Ok(checkpoint)
    }

    fn lock(&self, name: &str) -> Result<File> {
        let file = self.file(name, true, false)?.context("missing lock file")?;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error()).context("state lock is busy");
        }
        self.directory.sync_all()?;
        Ok(file)
    }

    fn service_active(&self) -> Result<bool> {
        let Some(file) = self.file("service.lock", false, false)? else {
            return Ok(false);
        };
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(false); // Drop releases this probe lock.
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
            Ok(true)
        } else {
            Err(error).context("probe service lock")
        }
    }

    fn unlink(&self, name: &str) -> Result<()> {
        let name = CString::new(name)?;
        if unsafe { libc::unlinkat(self.directory.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error()).context("remove temporary state file");
        }
        Ok(())
    }

    fn replace<T: Serialize>(&self, name: &str, value: &T, maximum: u64) -> Result<()> {
        // Fixed temporary names bound residue to one file per writer. Writers must
        // hold the service lock (checkpoint) or control lock (control requests).
        let temporary = format!(".{name}.tmp");
        self.file(name, false, false)?;
        if self.file(&temporary, false, false)?.is_some() {
            self.unlink(&temporary)?;
        }
        let mut file = self
            .file(&temporary, true, true)?
            .context("missing temporary file")?;
        let result = (|| {
            let mut writer = LimitedWriter {
                file: &mut file,
                remaining: maximum,
            };
            serde_json::to_writer(&mut writer, value)?;
            writer.write_all(b"\n")?;
            file.sync_all()?;
            let old = CString::new(temporary.as_str())?;
            let new = CString::new(name)?;
            if unsafe {
                libc::renameat(
                    self.directory.as_raw_fd(),
                    old.as_ptr(),
                    self.directory.as_raw_fd(),
                    new.as_ptr(),
                )
            } != 0
            {
                return Err(io::Error::last_os_error()).context("atomic state replacement");
            }
            self.directory.sync_all().context("fsync state directory")
        })();
        if result.is_err() {
            // rename may have succeeded before fsync failed; never roll it back.
            if self.file(&temporary, false, false).ok().flatten().is_some() {
                let _ = self.unlink(&temporary);
            }
        }
        result
    }
}

struct LimitedWriter<'a> {
    file: &'a mut File,
    remaining: u64,
}
impl Write for LimitedWriter<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.len() as u64 > self.remaining {
            return Err(io::Error::other(
                "checkpoint exceeds size limit; use a narrower scan root",
            ));
        }
        let written = self.file.write(buffer)?;
        self.remaining -= written as u64;
        Ok(written)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::{PermissionsExt, symlink},
        sync::{Arc, Mutex, atomic::AtomicUsize},
    };

    // Signal dispositions are process-global; service-running tests serialize.
    static RUN_TEST: Mutex<()> = Mutex::new(());

    fn fixture() -> Result<(tempfile::TempDir, ServiceConfig)> {
        let temporary = tempfile::tempdir()?;
        let root = temporary.path().join("root");
        std::fs::create_dir(&root)?;
        let scan = ScanOptions::new(root);
        let mut config = ServiceConfig::new(scan, temporary.path().join("state"));
        config.enabled = true;
        config.batch_interval = Duration::ZERO;
        config.pass_interval = Duration::ZERO;
        Ok((temporary, config))
    }

    fn plan(scan: ScanOptions, complete: bool) -> Plan {
        Plan {
            version: 1,
            root: scan.root.clone(),
            block_size: scan.block_size,
            files_examined: 2,
            entries_examined: 3,
            bytes_hashed: 4096,
            complete,
            stop_reason: if complete { "complete" } else { "byte_budget" }.into(),
            next_after: if complete {
                None
            } else {
                Some(scan.root.join("first"))
            },
            warnings: vec![],
            candidates: vec![],
            index: vec![],
            resume_file: None,
            resume_offset: 0,
            resume_identity: None,
            extent_state: None,
            persistent_index_entries: 0,
        }
    }

    fn initialized(config: &mut ServiceConfig) -> Result<(StateDir, Checkpoint)> {
        let identity = config.validate()?;
        let state = StateDir::open(&config.state_dir, true)?;
        let mut checkpoint = Checkpoint::new(config, identity);
        checkpoint.save(&state)?;
        Ok((state, checkpoint))
    }

    #[test]
    fn durable_roundtrip_and_bounded_atomic_replace() -> Result<()> {
        let (_temporary, mut config) = fixture()?;
        let (state, mut checkpoint) = initialized(&mut config)?;
        checkpoint.pending = Some(plan(config.scan.clone(), false));
        checkpoint.save(&state)?;
        let restored = state.checkpoint()?.unwrap();
        assert!(restored.status.pending_plan);
        assert_eq!(
            restored.pending.unwrap().next_after,
            Some(config.scan.root.join("first"))
        );
        let original = std::fs::read(config.state_dir.join(CHECKPOINT))?;
        assert!(state.replace(CHECKPOINT, &"too long", 3).is_err());
        assert_eq!(std::fs::read(config.state_dir.join(CHECKPOINT))?, original);
        assert!(!config.state_dir.join(format!(".{CHECKPOINT}.tmp")).exists());
        assert_eq!(std::fs::metadata(&config.state_dir)?.mode() & 0o777, 0o700);
        assert_eq!(
            std::fs::metadata(config.state_dir.join(CHECKPOINT))?.mode() & 0o777,
            0o600
        );
        Ok(())
    }

    #[test]
    fn state_paths_links_and_permissions_are_rejected() -> Result<()> {
        let (temporary, mut config) = fixture()?;
        config.state_dir = config.scan.root.join("state");
        assert!(config.validate().is_err());
        config.state_dir = temporary.path().join("root/../state");
        assert!(config.validate().is_err());
        let actual = temporary.path().join("actual");
        std::fs::create_dir(&actual)?;
        std::fs::set_permissions(&actual, std::fs::Permissions::from_mode(0o700))?;
        symlink(&actual, temporary.path().join("link"))?;
        assert!(StateDir::open(&temporary.path().join("link"), false).is_err());
        assert!(StateDir::open(&temporary.path().join("link/child"), true).is_err());
        let state = StateDir::open(&actual, false)?;
        let outside = temporary.path().join("outside");
        std::fs::write(&outside, b"untouched")?;
        for name in [CHECKPOINT, "service.lock", CONTROL, ".control.json.tmp"] {
            symlink(&outside, actual.join(name))?;
            assert!(state.file(name, true, false).is_err());
            std::fs::remove_file(actual.join(name))?;
        }
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o600))?;
        std::fs::hard_link(&outside, actual.join(CONTROL))?;
        assert!(state.read::<Value>(CONTROL, MAX_CONTROL).is_err());
        assert_eq!(std::fs::read(&outside)?, b"untouched");
        std::fs::set_permissions(&actual, std::fs::Permissions::from_mode(0o755))?;
        assert!(StateDir::open(&actual, false).is_err());
        Ok(())
    }

    #[test]
    fn exclusive_state_lock() -> Result<()> {
        let (_temporary, mut config) = fixture()?;
        let (state, _) = initialized(&mut config)?;
        let owner = state.lock("service.lock")?;
        let other = StateDir::open(&config.state_dir, false)?;
        assert!(other.lock("service.lock").is_err());
        assert!(other.service_active()?);
        drop(owner);
        assert!(!other.service_active()?);
        assert!(other.lock("service.lock").is_ok());
        Ok(())
    }

    #[test]
    fn controls_are_ordered_durable_and_acknowledged() -> Result<()> {
        let _serial = RUN_TEST.lock().unwrap();
        let (_temporary, mut config) = fixture()?;
        let (state, mut checkpoint) = initialized(&mut config)?;
        // No signal-handler installation is needed; avoid dependence on global signals.
        let pause = request_control(&config.state_dir, Control::Pause)?;
        assert!(request_control(&config.state_dir, Control::Stop).is_err());
        observe(&state, &mut checkpoint)?;
        assert!(checkpoint.status.paused);
        assert_eq!(
            checkpoint.status.acknowledged_control.as_ref().unwrap(),
            &pause
        );
        let resume = request_control(&config.state_dir, Control::Resume)?;
        observe(&state, &mut checkpoint)?;
        assert!(!checkpoint.status.paused);
        assert!(resume.id > pause.id);
        let stop = request_control(&config.state_dir, Control::Stop)?;
        observe(&state, &mut checkpoint)?;
        assert!(checkpoint.status.stop_requested);
        assert_eq!(
            state
                .checkpoint()?
                .unwrap()
                .status
                .acknowledged_control
                .unwrap(),
            stop
        );
        Ok(())
    }

    #[test]
    fn finite_scan_only_and_pass_limits() -> Result<()> {
        let _serial = RUN_TEST.lock().unwrap();
        let (_temporary, mut config) = fixture()?;
        config.max_batches = None;
        config.max_passes = Some(2);
        let calls = AtomicUsize::new(0);
        let result = run_with(
            config.clone(),
            |scan, previous| {
                assert!(previous.is_none()); // Complete passes restart with a fresh index.
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(plan(scan, true))
            },
            |_| panic!("scan-only must not apply"),
        )?;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(result.session.passes_completed, 2);
        assert_eq!(result.stop_reason.as_deref(), Some("max_passes"));
        assert!(!status(&config.state_dir)?.active);
        Ok(())
    }

    #[test]
    fn pending_replays_before_scan_and_failure_never_advances_cursor() -> Result<()> {
        let _serial = RUN_TEST.lock().unwrap();
        let (_temporary, mut config) = fixture()?;
        config.auto_apply = true;
        let (state, mut checkpoint) = initialized(&mut config)?;
        let mut cursor = plan(config.scan.clone(), false);
        cursor.next_after = Some(config.scan.root.join("old"));
        checkpoint.cursor = Some(cursor);
        checkpoint.pending = Some(plan(config.scan.clone(), false));
        checkpoint
            .status
            .totals
            .scanned(checkpoint.pending.as_ref().unwrap());
        checkpoint.save(&state)?;
        let path = config.state_dir.clone();
        let result = run_with(
            config.clone(),
            |_, _| panic!("must replay pending first"),
            |_| {
                let disk = StateDir::open(&path, false)?.checkpoint()?.unwrap();
                assert!(disk.pending.is_some());
                assert_eq!(
                    disk.cursor.unwrap().next_after,
                    Some(config.scan.root.join("old"))
                );
                Ok(serde_json::json!({"errors": 1, "bytes_deduped": 4096}))
            },
        )?;
        assert_eq!(result.phase, Phase::Failed);
        assert!(result.pending_plan);
        assert_eq!(result.session.batches_completed, 0);
        assert_eq!(result.totals.apply_errors, 1);
        assert_eq!(
            state.checkpoint()?.unwrap().cursor.unwrap().next_after,
            Some(config.scan.root.join("old"))
        );
        let result = run_with(
            config,
            |_, _| panic!("failure must be sticky"),
            |_| panic!("must not retry known failure"),
        )?;
        assert_eq!(result.phase, Phase::Failed);
        Ok(())
    }

    #[test]
    fn successful_replay_and_invocation_batch_limit() -> Result<()> {
        let _serial = RUN_TEST.lock().unwrap();
        let (_temporary, mut config) = fixture()?;
        config.auto_apply = true;
        let (state, mut checkpoint) = initialized(&mut config)?;
        checkpoint.pending = Some(plan(config.scan.clone(), true));
        checkpoint.save(&state)?;
        let result = run_with(
            config,
            |_, _| panic!("pending consumes the batch limit"),
            |_| Ok(serde_json::json!({"errors": 0, "bytes_deduped": 4096})),
        )?;
        assert_eq!(result.session.batches_completed, 1);
        assert_eq!(result.session.bytes_deduped, 4096);
        let disk = state.checkpoint()?.unwrap();
        assert!(disk.pending.is_none());
        assert!(disk.cursor.unwrap().complete);
        Ok(())
    }

    #[test]
    fn stop_during_batch_completes_apply_and_acknowledges() -> Result<()> {
        let _serial = RUN_TEST.lock().unwrap();
        let (_temporary, mut config) = fixture()?;
        config.auto_apply = true;
        config.max_batches = Some(10);
        let path = config.state_dir.clone();
        let applied = AtomicBool::new(false);
        let result = run_with(
            config,
            |scan, _| {
                request_control(&path, Control::Stop)?;
                Ok(plan(scan, false))
            },
            |_| {
                applied.store(true, Ordering::SeqCst);
                Ok(serde_json::json!({"errors": 0, "bytes_deduped": 0}))
            },
        )?;
        assert!(applied.load(Ordering::SeqCst));
        assert_eq!(result.session.batches_completed, 1);
        assert_eq!(result.stop_reason.as_deref(), Some("control_stop"));
        assert_eq!(result.acknowledged_control.unwrap().command, Control::Stop);
        Ok(())
    }

    #[test]
    fn long_wait_can_pause_resume_and_stop() -> Result<()> {
        let _serial = RUN_TEST.lock().unwrap();
        let (_temporary, mut config) = fixture()?;
        config.max_batches = Some(10);
        config.batch_interval = Duration::from_secs(3600);
        let path = config.state_dir.clone();
        let scanned = Arc::new(AtomicUsize::new(0));
        let worker_scanned = scanned.clone();
        let worker = thread::spawn(move || {
            run_with(
                config,
                |scan, _| {
                    worker_scanned.fetch_add(1, Ordering::SeqCst);
                    Ok(plan(scan, false))
                },
                |_| panic!("scan only"),
            )
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        while status(&path).is_err() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        }
        for command in [Control::Pause, Control::Resume, Control::Stop] {
            let request = request_control(&path, command)?;
            loop {
                let current = status(&path)?;
                if current
                    .acknowledged_control
                    .as_ref()
                    .is_some_and(|r| r.id == request.id)
                {
                    if command == Control::Pause {
                        assert!(current.paused);
                    }
                    if command == Control::Resume {
                        assert!(!current.paused);
                    }
                    break;
                }
                assert!(Instant::now() < deadline);
                thread::sleep(Duration::from_millis(10));
            }
        }
        let result = worker.join().unwrap()?;
        assert_eq!(result.phase, Phase::Stopped);
        assert!(scanned.load(Ordering::SeqCst) <= 1);
        Ok(())
    }

    #[test]
    fn explicit_authorization_and_checkpoint_binding() -> Result<()> {
        let _serial = RUN_TEST.lock().unwrap();
        let (_temporary, mut config) = fixture()?;
        config.enabled = false;
        assert!(config.validate().is_err());
        config.enabled = true;
        config.max_batches = None;
        assert!(config.validate().is_err());
        config.allow_continuous = true;
        assert!(config.validate().is_ok());
        config.max_batches = Some(1);
        let (_state, _checkpoint) = initialized(&mut config)?;
        config.auto_apply = true;
        assert!(
            run_with(
                config.clone(),
                |_, _| panic!("configuration mismatch"),
                |_| panic!("unauthorized apply")
            )
            .is_err()
        );
        config.auto_apply = false;
        config.scan.max_files += 1;
        assert!(
            run_with(
                config,
                |_, _| panic!("configuration mismatch"),
                |_| panic!("unauthorized apply")
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn top_level_apply_error_retains_durable_pending_and_cursor() -> Result<()> {
        let _serial = RUN_TEST.lock().unwrap();
        let (_temporary, mut config) = fixture()?;
        config.auto_apply = true;
        let path = config.state_dir.clone();
        let result = run_with(
            config,
            |scan, _| Ok(plan(scan, false)),
            |_| {
                assert!(saved_plan(&path)?.is_some());
                Err(anyhow::anyhow!("simulated apply failure"))
            },
        )?;
        assert_eq!(result.phase, Phase::Failed);
        assert!(result.pending_plan);
        assert_eq!(result.session.batches_completed, 0);
        let checkpoint = StateDir::open(&path, false)?.checkpoint()?.unwrap();
        assert!(checkpoint.cursor.is_none());
        assert!(checkpoint.pending.is_some());
        assert_eq!(
            checkpoint.status.last_error.as_deref(),
            Some("simulated apply failure")
        );
        Ok(())
    }

    #[test]
    fn refresh_failure_preserves_pending_cursor_counters_and_stop_ack() -> Result<()> {
        let _serial = RUN_TEST.lock().unwrap();
        let (_temporary, mut config) = fixture()?;
        config.auto_apply = true;
        let (state, mut checkpoint) = initialized(&mut config)?;
        let mut cursor = plan(config.scan.clone(), false);
        cursor.next_after = Some(config.scan.root.join("old"));
        checkpoint.cursor = Some(cursor);
        checkpoint.save(&state)?;
        let path = config.state_dir.clone();
        let result = run_with_refresh(
            config.clone(),
            |scan, _| Ok(plan(scan, false)),
            |_| Ok(serde_json::json!({"errors": 0, "bytes_deduped": 4096})),
            |pending| {
                pending.next_after = Some(pending.root.join("partially-refreshed"));
                request_control(&path, Control::Stop)?;
                Err(anyhow::anyhow!("refresh unavailable"))
            },
        )?;
        assert_eq!(result.phase, Phase::Failed);
        assert!(result.stop_requested);
        assert_eq!(result.acknowledged_control.unwrap().command, Control::Stop);
        assert_eq!(
            result.stop_reason.as_deref(),
            Some("post_apply_refresh_failed")
        );
        assert_eq!(result.session.batches_completed, 0);
        assert_eq!(result.session.passes_completed, 0);
        assert_eq!(result.session.bytes_deduped, 4096);
        assert_eq!(result.totals.bytes_deduped, 4096);
        assert_eq!(result.session.apply_errors, 1);
        let summary = result.last_batch.unwrap();
        assert_eq!(summary.bytes_deduped, 4096);
        assert_eq!(summary.apply_errors, 1);
        let disk = state.checkpoint()?.unwrap();
        assert_eq!(
            disk.pending.unwrap().next_after,
            Some(config.scan.root.join("first"))
        );
        assert_eq!(
            disk.cursor.unwrap().next_after,
            Some(config.scan.root.join("old"))
        );
        assert!(!status(&path)?.active);
        let restarted = run_with(
            config,
            |_, _| panic!("known failure must remain sticky after stop"),
            |_| panic!("known failure must not replay automatically"),
        )?;
        assert_eq!(restarted.phase, Phase::Failed);
        assert!(restarted.pending_plan);
        assert_eq!(restarted.totals.bytes_deduped, 4096);
        assert_eq!(restarted.totals.apply_errors, 1);
        Ok(())
    }

    #[test]
    fn differs_report_retains_pending_and_acknowledges_stop() -> Result<()> {
        let _serial = RUN_TEST.lock().unwrap();
        let (_temporary, mut config) = fixture()?;
        config.auto_apply = true;
        let path = config.state_dir.clone();
        let result = run_with_refresh(
            config,
            |scan, _| Ok(plan(scan, true)),
            |_| {
                request_control(&path, Control::Stop)?;
                Ok(serde_json::json!({
                    "errors": 0,
                    "bytes_deduped": 4096,
                    "results": [{"status": "same"}, {"status": "differs"}]
                }))
            },
            |_| panic!("failed apply must not refresh discovery state"),
        )?;
        assert_eq!(result.phase, Phase::Failed);
        assert!(result.pending_plan && result.stop_requested);
        assert_eq!(result.session.batches_completed, 0);
        assert_eq!(result.session.bytes_deduped, 4096);
        assert_eq!(result.session.apply_errors, 1);
        assert_eq!(result.acknowledged_control.unwrap().command, Control::Stop);
        let disk = StateDir::open(&path, false)?.checkpoint()?.unwrap();
        assert!(disk.pending.is_some());
        assert!(disk.cursor.is_none());
        Ok(())
    }

    #[test]
    fn signal_during_failed_batch_is_recorded_and_restored() -> Result<()> {
        let _serial = RUN_TEST.lock().unwrap();
        let (_temporary, config) = fixture()?;
        let path = config.state_dir.clone();
        let result = run_with(
            config,
            |_, _| {
                assert_eq!(unsafe { libc::raise(libc::SIGINT) }, 0);
                Err(anyhow::anyhow!("scan interrupted by failure"))
            },
            |_| panic!("scan failed"),
        )?;
        assert_eq!(result.phase, Phase::Failed);
        assert!(result.stop_requested);
        assert_eq!(result.stop_reason.as_deref(), Some("scan_failed"));
        assert_eq!(result.session.batches_completed, 0);
        assert!(!SERVICE_ACTIVE.load(Ordering::SeqCst));
        assert!(status(&path)?.stop_requested);
        STOP_SIGNAL.store(0, Ordering::SeqCst);
        Ok(())
    }

    #[test]
    fn successful_refresh_is_committed_before_next_batch() -> Result<()> {
        let _serial = RUN_TEST.lock().unwrap();
        let (_temporary, mut config) = fixture()?;
        config.auto_apply = true;
        config.max_batches = Some(2);
        let path = config.state_dir.clone();
        let mut calls = 0;
        let result = run_with_refresh(
            config,
            |scan, previous| {
                calls += 1;
                if calls == 2 {
                    assert_eq!(previous.unwrap().resume_offset, 4096);
                    let disk = StateDir::open(&path, false)?.checkpoint()?.unwrap();
                    assert!(disk.pending.is_none());
                    assert_eq!(disk.cursor.unwrap().resume_offset, 4096);
                }
                Ok(plan(scan, false))
            },
            |_| Ok(serde_json::json!({"errors": 0, "bytes_deduped": 4096})),
            |pending| {
                pending.resume_offset = 4096;
                Ok(())
            },
        )?;
        assert_eq!(result.session.batches_completed, 2);
        assert_eq!(result.session.bytes_deduped, 8192);
        assert!(!result.pending_plan);
        Ok(())
    }

    #[test]
    fn throughput_wait_is_interruptible() -> Result<()> {
        let _serial = RUN_TEST.lock().unwrap();
        let (_temporary, mut config) = fixture()?;
        config.max_batches = Some(10);
        config.bytes_per_second = Some(1);
        let path = config.state_dir.clone();
        let worker = thread::spawn(move || {
            run_with(
                config,
                |scan, _| Ok(plan(scan, false)),
                |_| panic!("scan only"),
            )
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if status(&path).is_ok_and(|s| s.wait_reason.as_deref() == Some("throughput")) {
                break;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        }
        let started = Instant::now();
        request_control(&path, Control::Stop)?;
        let result = worker.join().unwrap()?;
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(result.session.batches_completed, 1);
        assert_eq!(result.stop_reason.as_deref(), Some("control_stop"));
        Ok(())
    }

    #[test]
    fn stale_status_reports_interruption_and_scan_error_is_terminal() -> Result<()> {
        let _serial = RUN_TEST.lock().unwrap();
        let (_temporary, mut config) = fixture()?;
        let (_state, _checkpoint) = initialized(&mut config)?;
        assert_eq!(status(&config.state_dir)?.phase, Phase::Interrupted);
        let path = config.state_dir.clone();
        let result = run_with(
            config,
            |_, _| Err(anyhow::anyhow!("scan unavailable")),
            |_| panic!("scan failed"),
        )?;
        assert_eq!(result.phase, Phase::Failed);
        assert!(!result.pending_plan);
        assert_eq!(result.session.batches_completed, 0);
        assert_eq!(status(&path)?.phase, Phase::Failed);
        Ok(())
    }

    #[test]
    fn signal_guard_is_exclusive_restores_and_finishes_batch() -> Result<()> {
        let _serial = RUN_TEST.lock().unwrap();
        let (_temporary, mut config) = fixture()?;
        config.max_batches = Some(10);
        let mut before = std::mem::MaybeUninit::<libc::sigaction>::uninit();
        assert_eq!(
            unsafe { libc::sigaction(libc::SIGTERM, std::ptr::null(), before.as_mut_ptr()) },
            0
        );
        let before = unsafe { before.assume_init() };
        let result = run_with(
            config,
            |scan, _| {
                assert!(SignalGuard::install().is_err());
                assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
                Ok(plan(scan, true))
            },
            |_| panic!("scan only"),
        )?;
        assert_eq!(result.stop_reason.as_deref(), Some("sigterm"));
        assert_eq!(result.session.batches_completed, 1);
        let mut after = std::mem::MaybeUninit::<libc::sigaction>::uninit();
        assert_eq!(
            unsafe { libc::sigaction(libc::SIGTERM, std::ptr::null(), after.as_mut_ptr()) },
            0
        );
        let after = unsafe { after.assume_init() };
        assert_eq!(before.sa_sigaction, after.sa_sigaction);
        assert!(!SERVICE_ACTIVE.load(Ordering::SeqCst));
        STOP_SIGNAL.store(0, Ordering::SeqCst);
        Ok(())
    }
}
