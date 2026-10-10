//! `s3` backup TARGET: the generic backup store writes into a local stage dir,
//! and the stage is reconciled over rclone with an S3-compatible bucket behind
//! a client-side `crypt` layer. Any provider works: endpoint, region and
//! addressing are configuration.
//!
//! A target instance `<name>` is configured by the `backup`/`target:s3:<name>`
//! config row:
//!
//! ```json
//! {"endpoint":"https://s3.example.com","region":"auto","bucket":"backups",
//!  "prefix":"immich","addressing":"path","accessKeyId":"AKIA...",
//!  "keepLast":10,"requireVersioning":true}
//! ```
//!
//! ## Keys and integrity
//!
//! The secret access key and the crypt password and salt come only from the
//! secrets seam (`s3.<name>.secret_key`, `s3.<name>.crypt_password`,
//! `s3.<name>.crypt_salt` unless overridden); a target without crypt keys is
//! refused, so nothing is ever uploaded in the clear. Losing the crypt keys
//! loses every backup, so `s3.backup_target.init_keys` creates them once
//! through the seam and never overwrites.
//!
//! Each pushed slot gets a SHA-256 sidecar (`.orca-sums/<slot>/sums.json`,
//! encrypted like everything else) written before its manifest. Every pull
//! verifies each payload file against it and refuses the slot on any mismatch
//! or missing sidecar; `s3.backup.verify` does the same into a scratch dir as
//! the periodic restore check.
//!
//! ## Retention and history
//!
//! Remote deletions mirror the stage's prunes but never take a group (the
//! slot's parent path) below `keepLast` (default 10); a slot that would is kept
//! and reported. With `requireVersioning`, `open` refuses a bucket without
//! versioning, so deletes leave prior versions recoverable under the bucket's
//! own lifecycle rules. This is not S3 Object Lock: retention locks are set on
//! the bucket by its owner, and the plugin neither sets nor checks them.
//!
//! ## Slots without a sidecar
//!
//! A remote slot with no checksum sidecar (written before sidecars existed, or
//! by another tool) is refused on pull and reported, never silently trusted. To
//! bring one in, restore it from a host that still holds it locally: that
//! host's next sync verifies the remote copy against its stage and writes the
//! sidecar.
//!
//! ## Reconcile, and why `sync` is safe on its own
//!
//! Several hosts may share one remote, and the host
//! calls `refresh` only before list/restore — a `backup.run` goes open → write
//! → prune → `sync` with no refresh. A blind `rclone sync stage -> remote` from
//! a stale stage would delete every slot another host added since. So both
//! `sync` and `refresh` run the same slot-level three-way [`reconcile`]: the
//! stage keeps a baseline of the slots last confirmed on BOTH sides (bound to
//! this target's backing key and name), and
//! * a slot in the baseline but gone from the stage was pruned here → remove it
//!   remotely;
//! * a slot in the baseline but gone from the remote was pruned elsewhere →
//!   drop it from the stage;
//! * a stage slot not in the baseline is new here → push it; one whose path
//!   already exists remotely is adopted only if its manifest (bar `path` and
//!   `system`) and every payload size match, else reported as a conflict. A
//!   PULLED local manifest missing only keys this build does not know (an
//!   earlier pull stripped them) takes them from the remote copy; a slot
//!   written here never takes keys from the remote;
//! * a remote slot absent here is pulled. Payloads already held locally are
//!   never re-copied, so a tampered remote cannot rewrite a local backup.
//!
//! Nothing outside the baseline is ever deleted, deletions per pass are capped,
//! and nested slots, invalid manifests and same-id conflicts are left untouched
//! and reported. Every pulled manifest is validated and its `path` rewritten to
//! this host's payload copy before it becomes visible; every other field,
//! including ones this build does not know (e.g. `writer`), is kept as written.
//!
//! `writer` is advisory: anyone holding the bucket credentials and crypt keys can write a
//! manifest claiming any writer. The trust boundary is those credentials; the
//! plugin only checks that `writer` is well-formed.
//!
//! `bisync` was not used: it reconciles files, not slots, so
//! it would push a half-written slot, cannot tell a same-id collision from an
//! update, and needs a `--resync` bootstrap plus its own lock/state recovery.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use plugin_toolkit::abi::{BackendDef, DbOp, DbRow, DbValue};
use plugin_toolkit::backend_def::backup_target_backend_def;
use plugin_toolkit::backup::{dispatch_target_op, BackupTargetPlugin};
use plugin_toolkit::contract::backup::BackupRecord;
use plugin_toolkit::path::expand_tilde;
use plugin_toolkit::prelude::*;
use plugin_toolkit::serde;
use plugin_toolkit::serde_json::{self, Value};

use crate::rclone::{self, Rclone, S3Conn, CRYPT_ROOT, MAX_MANIFEST_BYTES};
use crate::Addressing;

/// The backup target kind this plugin contributes.
pub const TARGET_KIND: &str = "s3";
/// Bridge invoke-prefix for the `s3` backup TARGET.
const INVOKE_PREFIX: &str = "s3.__backup_target";

/// Stage lock file. Protocol: open `<stage>/.orca-stage.lock` (create if
/// absent, never delete it) and hold an exclusive advisory `flock(2)` lock on
/// it (`std::fs::File::lock`) for the whole of any stage mutation: a reconcile
/// here, a slot write or prune in core. Closing the file releases it.
pub const STAGE_LOCK: &str = ".orca-stage.lock";
/// Written into a stage on creation; a non-empty dir without it is refused so a
/// misconfigured `stage` can never adopt (and later prune) unrelated files.
pub const STAGE_MARKER: &str = ".orca-s3-stage";
/// Slots last confirmed on both sides. Lives in the stage itself so a wiped
/// stage also forgets it and starts fresh.
const BASELINE: &str = ".orca-s3-baseline.json";
/// Remote dir holding each slot's SHA-256 sidecar.
const SUMS_DIR: &str = ".orca-sums";
pub const DEFAULT_KEEP_LAST: usize = 10;
const INCOMING: &str = ".orca-incoming";
const TRASH: &str = ".orca-trash";
const MANIFEST: &str = "manifest.json";
const PAYLOAD: &str = "payload";

const LOCK_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const RECONCILE_TIMEOUT: Duration = Duration::from_secs(2 * 60 * 60);

/// The `backup`/`target:s3:<name>` config row shape.
#[orca_struct]
#[orca(rename_all = "camelCase")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3TargetConfig {
    /// `http://` or `https://` URL, no credentials.
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    /// Key prefix within the bucket. Empty = the bucket root.
    #[orca(default)]
    pub prefix: String,
    #[orca(default)]
    pub addressing: Addressing,
    #[orca(default)]
    pub storage_class: Option<String>,
    pub access_key_id: String,
    /// Secret names within the plugin's own `s3.` namespace. Default
    /// `s3.<name>.secret_key`, `.crypt_password`, `.crypt_salt`.
    #[orca(default)]
    pub secret_key_secret: Option<String>,
    #[orca(default)]
    pub crypt_password_secret: Option<String>,
    #[orca(default)]
    pub crypt_salt_secret: Option<String>,
    /// Remote slots per group never deleted below this count. Default 10.
    #[orca(default)]
    pub keep_last: Option<usize>,
    /// Refuse a bucket without versioning, so deleted slots stay recoverable.
    #[orca(default)]
    pub require_versioning: bool,
    /// Absolute local stage dir. Defaults to
    /// `<orca state dir>/backup-stage/s3-<name>`.
    #[orca(default)]
    pub stage: Option<String>,
}

impl S3TargetConfig {
    pub fn parse(json: &str) -> Result<Self, String> {
        let mut cfg: Self =
            serde_json::from_str(json).map_err(|e| format!("invalid s3 target config: {e}"))?;
        cfg.endpoint = cfg.endpoint.trim().trim_end_matches('/').to_string();
        cfg.region = cfg.region.trim().to_string();
        cfg.bucket = cfg.bucket.trim().to_string();
        cfg.prefix = cfg.prefix.trim().trim_matches('/').to_string();
        cfg.access_key_id = cfg.access_key_id.trim().to_string();
        crate::validate_endpoint(&cfg.endpoint).map_err(|e| e.to_string())?;
        crate::validate_bucket_name(&cfg.bucket).map_err(|e| e.to_string())?;
        if cfg.region.is_empty() {
            return Err("s3 target config: `region` is required".into());
        }
        if cfg.access_key_id.is_empty() {
            return Err("s3 target config: `accessKeyId` is required".into());
        }
        if !cfg.prefix.is_empty() && !rclone::is_safe_slot(&cfg.prefix) {
            return Err(format!("s3 target config: bad `prefix` {:?}", cfg.prefix));
        }
        if cfg.keep_last == Some(0) {
            return Err("s3 target config: `keepLast` must be at least 1".into());
        }
        for (field, v) in [
            ("secretKeySecret", &cfg.secret_key_secret),
            ("cryptPasswordSecret", &cfg.crypt_password_secret),
            ("cryptSaltSecret", &cfg.crypt_salt_secret),
        ] {
            if let Some(s) = v.as_deref().map(str::trim) {
                if !s.is_empty() && !s.starts_with("s3.") {
                    return Err(format!(
                        "s3 target config: `{field}` must be an `s3.` secret"
                    ));
                }
            }
        }
        Ok(cfg)
    }

    fn secret_ref(v: &Option<String>, name: &str, field: &str) -> String {
        v.clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| plugin_toolkit::secrets::scoped_name(TARGET_KIND, name, field))
    }

    pub fn secret_key_ref(&self, name: &str) -> String {
        Self::secret_ref(&self.secret_key_secret, name, "secret_key")
    }

    pub fn crypt_password_ref(&self, name: &str) -> String {
        Self::secret_ref(&self.crypt_password_secret, name, "crypt_password")
    }

    pub fn crypt_salt_ref(&self, name: &str) -> String {
        Self::secret_ref(&self.crypt_salt_secret, name, "crypt_salt")
    }

    pub fn keep_last(&self) -> usize {
        self.keep_last.unwrap_or(DEFAULT_KEEP_LAST)
    }

    /// `s3://<endpoint host>/<bucket>[/<prefix>]`, identical on every host
    /// pointing at the same place.
    pub fn backing_key(&self) -> String {
        let host = self
            .endpoint
            .split_once("://")
            .map_or(self.endpoint.as_str(), |(_, r)| r)
            .split('/')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if self.prefix.is_empty() {
            format!("s3://{host}/{}", self.bucket)
        } else {
            format!("s3://{host}/{}/{}", self.bucket, self.prefix)
        }
    }

    pub fn remote_root(&self) -> String {
        CRYPT_ROOT.to_string()
    }

    pub fn conn(&self, secret_access_key: String) -> S3Conn {
        S3Conn {
            endpoint: self.endpoint.clone(),
            region: self.region.clone(),
            path_style: self.addressing == Addressing::Path,
            storage_class: self.storage_class.clone(),
            access_key_id: self.access_key_id.clone(),
            secret_access_key,
            bucket: self.bucket.clone(),
            prefix: self.prefix.clone(),
        }
    }

    pub fn stage_dir(&self, name: &str, state_dir: &Path) -> Result<PathBuf, String> {
        let dir = match self
            .stage
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(s) => PathBuf::from(expand_tilde(s)),
            None => state_dir
                .join("backup-stage")
                .join(format!("s3-{}", name.replace(['/', '\\'], "_"))),
        };
        if !dir.is_absolute() || dir.components().any(|c| c == Component::ParentDir) {
            return Err(format!(
                "s3 target `{name}`: stage {} must be an absolute path without `..`",
                dir.display()
            ));
        }
        Ok(dir)
    }
}

/// The config-row name for an s3 target instance: `target:s3:<name>`.
pub fn row_name(name: &str) -> String {
    format!("target:{TARGET_KIND}:{name}")
}

fn text(row: &DbRow, col: &str) -> String {
    match row.get(col) {
        Some(DbValue::Text(s)) => s.clone(),
        _ => String::new(),
    }
}

/// Anything but an explicit `0`/`false` counts as a replica, so a missing or
/// unexpected value never lets another host's row apply here.
fn is_replica(r: &DbRow) -> bool {
    !matches!(
        r.get("is_replica"),
        Some(DbValue::Int(0)) | Some(DbValue::Bool(false))
    )
}

/// Pick this host's own `backup` row out of every `config_rows` row with this
/// name: newest, then lowest id. Replicas are another host's settings (stage
/// path, password secret) and never apply here, even when no owned row exists.
pub fn pick_config_json(rows: &[DbRow]) -> Option<String> {
    rows.iter()
        .filter(|r| text(r, "noun") == "backup" && !is_replica(r))
        .min_by(|a, b| {
            text(b, "updated_at")
                .cmp(&text(a, "updated_at"))
                .then_with(|| text(a, "id").cmp(&text(b, "id")))
        })
        .map(|r| text(r, "json"))
}

fn config_rows(op: DbOp) -> Result<Vec<DbRow>, String> {
    plugin_toolkit::runtime::db_op(&op)
        .map(|r| r.rows)
        .map_err(|e| format!("read backup config: {e:#}"))
}

/// `name`'s config row on this host.
pub fn load_target_config(name: &str) -> Result<S3TargetConfig, String> {
    load_config(name)
}

fn load_config(name: &str) -> Result<S3TargetConfig, String> {
    let row = row_name(name);
    let rows = config_rows(DbOp::Get {
        namespace: String::new(),
        table: "config_rows".into(),
        key_col: "name".into(),
        key: row.clone(),
    })?;
    let json = pick_config_json(&rows)
        .ok_or_else(|| format!("no s3 target `{name}` configured on this host (backup/{row})"))?;
    S3TargetConfig::parse(&json)
}

/// Stage dirs of this host's other s3 targets, for the overlap check.
fn other_stages(name: &str, state_dir: &Path) -> Result<Vec<PathBuf>, String> {
    let rows = config_rows(DbOp::List {
        namespace: String::new(),
        table: "config_rows".into(),
    })?;
    Ok(other_stage_dirs(&rows, name, state_dir))
}

/// Stage dirs of the owned s3 target rows other than `name`.
pub(crate) fn other_stage_dirs(rows: &[DbRow], name: &str, state_dir: &Path) -> Vec<PathBuf> {
    let prefix = row_name("");
    rows.iter()
        .filter(|r| text(r, "noun") == "backup" && !is_replica(r))
        .filter_map(|r| {
            let other = text(r, "name").strip_prefix(&prefix)?.to_string();
            (other != name).then_some(())?;
            S3TargetConfig::parse(&text(r, "json"))
                .ok()?
                .stage_dir(&other, state_dir)
                .ok()
        })
        .collect()
}

fn state_dir() -> Result<PathBuf, String> {
    plugin_toolkit::contract::config::state_dir().map_err(|e| format!("{e:#}"))
}

fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

/// Check `stage` is safe to own, then create it (with its marker) if needed.
pub(crate) fn prepare_stage(
    stage: &Path,
    state_dir: &Path,
    others: &[PathBuf],
) -> Result<(), String> {
    let local_store = state_dir.join("backups");
    if overlaps(stage, &local_store) {
        return Err(format!(
            "stage {} overlaps the local target's store {}, which would list and prune its slots",
            stage.display(),
            local_store.display()
        ));
    }
    if let Some(o) = others.iter().find(|o| overlaps(stage, o)) {
        return Err(format!(
            "stage {} overlaps another s3 target's stage {}",
            stage.display(),
            o.display()
        ));
    }
    let marker = stage.join(STAGE_MARKER);
    if marker.is_file() {
        return Ok(());
    }
    match fs::read_dir(stage) {
        Ok(mut rd) => {
            if rd.next().is_some() {
                return Err(format!(
                    "stage {} is a non-empty directory not created by orca (no {STAGE_MARKER})",
                    stage.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(stage).map_err(|e| format!("create {}: {e}", stage.display()))?
        }
        Err(e) => return Err(format!("read {}: {e}", stage.display())),
    }
    write_atomic(&marker, b"")
}

/// The exclusive stage lock (see [`STAGE_LOCK`]).
pub(crate) struct StageLock(fs::File);

impl StageLock {
    pub(crate) fn acquire(stage: &Path, timeout: Duration) -> Result<Self, String> {
        let path = stage.join(STAGE_LOCK);
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| format!("open {}: {e}", path.display()))?;
        let deadline = Instant::now() + timeout;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self(file)),
                Err(fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(50))
                }
                Err(fs::TryLockError::WouldBlock) => {
                    return Err(format!(
                        "stage {} is locked by another writer",
                        stage.display()
                    ))
                }
                Err(fs::TryLockError::Error(e)) => {
                    return Err(format!("lock {}: {e}", path.display()))
                }
            }
        }
    }
}

impl Drop for StageLock {
    fn drop(&mut self) {
        drop(self.0.unlock());
    }
}

// ── Stage files ───────────────────────────────────────────────────────────

fn fsync_dir(dir: &Path) {
    if let Ok(d) = fs::File::open(dir) {
        drop(d.sync_all());
    }
}

fn unique() -> String {
    format!("{}.{}", std::process::id(), plugin_toolkit::id::new())
}

/// Write via a same-dir temp file, fsync, rename, then fsync the dir.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let tmp = dir.join(format!(".orca-tmp.{}", unique()));
    let written = fs::File::create(&tmp)
        .and_then(|mut f| {
            f.write_all(bytes)?;
            f.sync_all()
        })
        .and_then(|()| fs::rename(&tmp, path));
    if let Err(e) = written {
        drop(fs::remove_file(&tmp));
        return Err(format!("write {}: {e}", path.display()));
    }
    fsync_dir(dir);
    Ok(())
}

/// What the stage holds: complete slots, and slots still being written.
#[derive(Debug, Default)]
pub(crate) struct LocalSlots {
    pub committed: BTreeSet<String>,
    pub in_progress: BTreeSet<String>,
}

/// Walk the stage like the generic store does: a dir with `manifest.json` is a
/// committed slot, one with only `payload/` is in progress, no walk enters a
/// payload, and the plugin's own `.orca-*` dirs are skipped.
pub(crate) fn local_slots(stage: &Path) -> Result<LocalSlots, String> {
    let mut out = LocalSlots::default();
    let mut stack = vec![stage.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("read {}: {e}", dir.display())),
        };
        let (mut manifest, mut payload) = (false, false);
        for entry in rd {
            let entry = entry.map_err(|e| format!("read {}: {e}", dir.display()))?;
            let ft = entry
                .file_type()
                .map_err(|e| format!("stat {}: {e}", entry.path().display()))?;
            let name = entry.file_name();
            if ft.is_dir() {
                if name == PAYLOAD {
                    payload = true;
                } else if !name.to_string_lossy().starts_with(".orca-") {
                    stack.push(entry.path());
                }
            } else if name == MANIFEST {
                manifest = true;
            }
        }
        let Some(rel) = rel_slot(stage, &dir) else {
            continue;
        };
        if manifest {
            out.committed.insert(rel);
        } else if payload {
            out.in_progress.insert(rel);
        }
    }
    Ok(out)
}

fn rel_slot(stage: &Path, dir: &Path) -> Option<String> {
    let rel = dir.strip_prefix(stage).ok()?;
    let parts: Option<Vec<&str>> = rel.components().map(|c| c.as_os_str().to_str()).collect();
    let slot = parts?.join("/");
    rclone::is_safe_slot(&slot).then_some(slot)
}

/// The baseline is only meaningful for the remote it was taken against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Binding {
    pub backing_key: String,
    pub target: String,
    /// Remote slots per group never deleted below this count.
    pub keep_last: usize,
}

#[orca_struct]
#[orca(rename_all = "camelCase")]
struct BaselineFile {
    backing_key: String,
    target: String,
    slots: BTreeSet<String>,
}

/// The baseline for `binding`. Missing, unparsable or bound to another remote
/// reads as empty, which never deletes anything.
fn read_baseline(stage: &Path, binding: &Binding) -> BTreeSet<String> {
    fs::read_to_string(stage.join(BASELINE))
        .ok()
        .and_then(|s| serde_json::from_str::<BaselineFile>(&s).ok())
        .filter(|b| b.backing_key == binding.backing_key && b.target == binding.target)
        .map(|b| b.slots)
        .unwrap_or_default()
}

fn write_baseline(stage: &Path, binding: &Binding, slots: &BTreeSet<String>) -> Result<(), String> {
    let file = BaselineFile {
        backing_key: binding.backing_key.clone(),
        target: binding.target.clone(),
        slots: slots.clone(),
    };
    let json = serde_json::to_vec(&file).map_err(|e| e.to_string())?;
    write_atomic(&stage.join(BASELINE), &json)
}

/// Slots whose remote copy was verified: checked against the stage after a
/// push or adoption, or against the checksum sidecar on pull. Pruning needs
/// every surviving slot of a group in here.
const VERIFIED: &str = ".orca-s3-verified.json";

/// Bound to the remote like the baseline: verification against one remote
/// says nothing about another, so a mismatch reads as empty.
fn read_verified(stage: &Path, binding: &Binding) -> BTreeSet<String> {
    fs::read_to_string(stage.join(VERIFIED))
        .ok()
        .and_then(|s| serde_json::from_str::<BaselineFile>(&s).ok())
        .filter(|b| b.backing_key == binding.backing_key && b.target == binding.target)
        .map(|b| b.slots)
        .unwrap_or_default()
}

fn write_verified(stage: &Path, binding: &Binding, slots: &BTreeSet<String>) -> Result<(), String> {
    let file = BaselineFile {
        backing_key: binding.backing_key.clone(),
        target: binding.target.clone(),
        slots: slots.clone(),
    };
    let json = serde_json::to_vec(&file).map_err(|e| e.to_string())?;
    write_atomic(&stage.join(VERIFIED), &json)
}

/// Local drops (slots pruned on the remote by another host) that may proceed:
/// never one of a group's newest `keep_last` local slots, and only when every
/// slot the group still has on the remote is verified, so the data the drop
/// relies on is known good. Returns `(ok, kept, reasons)`.
pub(crate) fn safe_local_deletions(
    local: &BTreeSet<String>,
    remote: &BTreeSet<String>,
    deletes: &BTreeSet<String>,
    keep_last: usize,
    verified: &BTreeSet<String>,
) -> (BTreeSet<String>, BTreeSet<String>, Vec<String>) {
    let parent = |s: &str| {
        s.rsplit_once('/')
            .map_or(String::new(), |(p, _)| p.to_string())
    };
    let newest = retention_protected(local, deletes, keep_last);
    let mut ok = BTreeSet::new();
    let mut kept = newest.clone();
    let mut reasons = Vec::new();
    if !newest.is_empty() {
        reasons.push(format!(
            "kept locally as the newest {keep_last} of their group: {}",
            newest.iter().cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    let groups: BTreeSet<String> = deletes.difference(&newest).map(|s| parent(s)).collect();
    for g in groups {
        let unverified: Vec<&String> = remote
            .iter()
            .filter(|s| parent(s) == g && !verified.contains(*s))
            .collect();
        let drops = deletes
            .iter()
            .filter(|s| parent(s) == g && !newest.contains(*s))
            .cloned();
        if unverified.is_empty() {
            ok.extend(drops);
        } else {
            kept.extend(drops);
            reasons.push(format!(
                "not dropping local slots of group `{g}`: remote slot(s) not verified: {}",
                unverified
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    (ok, kept, reasons)
}

/// Deletions that may proceed: in each group, only when every slot left
/// behind (the newest `keep_last` remote slots) is verified. The rest come
/// back as `(held, reason)`.
pub(crate) fn safe_deletions(
    remote: &BTreeSet<String>,
    deletes: &BTreeSet<String>,
    keep_last: usize,
    verified: &BTreeSet<String>,
) -> (BTreeSet<String>, BTreeSet<String>, Vec<String>) {
    let parent = |s: &str| {
        s.rsplit_once('/')
            .map_or(String::new(), |(p, _)| p.to_string())
    };
    let protected = retention_protected(remote, deletes, keep_last);
    let mut ok = BTreeSet::new();
    let mut held = BTreeSet::new();
    let mut reasons = Vec::new();
    let groups: BTreeSet<String> = deletes.difference(&protected).map(|s| parent(s)).collect();
    for g in groups {
        let survivors: Vec<&String> = remote
            .iter()
            .filter(|s| parent(s) == g && (!deletes.contains(*s) || protected.contains(*s)))
            .collect();
        let unverified: Vec<&&String> = survivors
            .iter()
            .filter(|s| !verified.contains(**s))
            .collect();
        let group_deletes = deletes
            .iter()
            .filter(|s| parent(s) == g && !protected.contains(*s))
            .cloned();
        if unverified.is_empty() {
            ok.extend(group_deletes);
        } else {
            held.extend(group_deletes);
            reasons.push(format!(
                "not pruning group `{g}`: surviving slot(s) not verified: {}",
                unverified
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    held.extend(protected);
    (ok, held, reasons)
}

// ── Manifests ─────────────────────────────────────────────────────────────

fn is_valid_id(id: &str) -> bool {
    !id.is_empty()
        && !matches!(id, "." | "..")
        && !id.starts_with(".orca-")
        && !id.contains(['/', '\\', '\0'])
}

/// The camelCase keys this build's `BackupRecord` reads. Any other key is kept
/// on pull but never interpreted. `writer` is checked on its own (see
/// [`validate_manifest`]) and stays out of this list, so a remote manifest
/// that adds it still backfills a local one that lacks it.
const KNOWN_FIELDS: &[&str] = &[
    "id",
    "kind",
    "instance",
    "createdMs",
    "path",
    "sizeBytes",
    "fileCount",
    "checksum",
    "note",
    "system",
];

/// A JSON object that rejects a repeated key, which `Value` would silently
/// collapse to its last occurrence.
struct UniqueObject(serde_json::Map<String, Value>);

impl<'de> serde::Deserialize<'de> for UniqueObject {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = UniqueObject;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<UniqueObject, A::Error> {
                let mut out = serde_json::Map::new();
                while let Some((k, v)) = map.next_entry::<String, Value>()? {
                    if out.contains_key(&k) {
                        return Err(serde::de::Error::custom(format!("duplicate key {k:?}")));
                    }
                    out.insert(k, v);
                }
                Ok(UniqueObject(out))
            }
        }
        d.deserialize_map(Visitor)
    }
}

/// The `writer` shape newer cores parse; a manifest they cannot parse vanishes
/// from their listings, so it is refused here first.
#[orca_struct]
#[orca(rename_all = "camelCase")]
#[allow(dead_code)]
struct WriterShape {
    host: String,
    #[orca(default)]
    machine_id: String,
}

#[orca_struct]
#[allow(dead_code)]
struct WriterProbe {
    #[orca(default)]
    writer: Option<WriterShape>,
}

fn manifest_object(json: &str) -> Result<serde_json::Map<String, Value>, String> {
    serde_json::from_str::<UniqueObject>(json)
        .map(|o| o.0)
        .map_err(|e| format!("unparsable manifest: {e}"))
}

/// Parse a slot manifest and check its id names the slot dir it sits in.
pub(crate) fn validate_manifest(json: &str, slot: &str) -> Result<BackupRecord, String> {
    // Parsed three ways: the typed parses check field types (and reject repeated
    // known or `writer` keys); the object parse rejects any other repeated key.
    let rec: BackupRecord =
        serde_json::from_str(json).map_err(|e| format!("unparsable manifest: {e}"))?;
    let obj = manifest_object(json)?;
    if obj.get("writer").is_some_and(Value::is_null) {
        return Err("manifest `writer` must be an object".into());
    }
    serde_json::from_str::<WriterProbe>(json)
        .map_err(|e| format!("malformed manifest `writer`: {e}"))?;
    if !is_valid_id(&rec.id) {
        return Err(format!("manifest id {:?} is not a valid slot id", rec.id));
    }
    let leaf = slot.rsplit('/').next().unwrap_or(slot);
    if rec.id != leaf {
        return Err(format!(
            "manifest id {:?} does not match its slot dir {leaf:?}",
            rec.id
        ));
    }
    Ok(rec)
}

/// A manifest as a JSON object without the fields that describe where a copy
/// sits (`path`, `system`) rather than what the backup is. Kept as a `Value` so
/// fields this build's `BackupRecord` lacks are neither dropped nor ignored.
fn manifest_identity(json: &str) -> Result<serde_json::Map<String, Value>, String> {
    let mut obj = manifest_object(json)?;
    obj.remove("path");
    obj.remove("system");
    Ok(obj)
}

/// A pulled manifest, validated, with `path` pointing at this host's payload
/// copy and `system` dropped; every other field is kept as written. Cores that
/// prune and restore by `path` must never see a foreign or crafted value;
/// newer cores ignore it and use where the manifest sits.
pub(crate) fn rewrite_manifest(json: &str, slot: &str, payload: &Path) -> Result<String, String> {
    validate_manifest(json, slot)?;
    let mut obj = manifest_identity(json)?;
    obj.insert(
        "path".into(),
        Value::String(payload.to_string_lossy().into_owned()),
    );
    serde_json::to_string_pretty(&obj).map_err(|e| e.to_string())
}

fn read_local_manifest(stage: &Path, slot: &str) -> Result<String, String> {
    let path = stage.join(slot).join(MANIFEST);
    let len = fs::metadata(&path)
        .map_err(|e| format!("stat {}: {e}", path.display()))?
        .len();
    if len > MAX_MANIFEST_BYTES as u64 {
        return Err(format!(
            "{} is larger than {MAX_MANIFEST_BYTES} bytes",
            path.display()
        ));
    }
    fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))
}

/// `payload/<rel> -> size` for a local slot.
fn local_payload_sizes(slot_dir: &Path) -> Result<BTreeMap<String, u64>, String> {
    let mut out = BTreeMap::new();
    let mut stack = vec![slot_dir.join(PAYLOAD)];
    while let Some(dir) = stack.pop() {
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("read {}: {e}", dir.display())),
        };
        for entry in rd {
            let entry = entry.map_err(|e| e.to_string())?;
            let meta = entry.metadata().map_err(|e| e.to_string())?;
            if meta.is_dir() {
                stack.push(entry.path());
            } else if let Ok(rel) = entry.path().strip_prefix(slot_dir) {
                let parts: Vec<String> = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect();
                out.insert(parts.join("/"), meta.len());
            }
        }
    }
    Ok(out)
}

/// How a remote slot compares with the local slot at the same path.
#[derive(Debug, PartialEq, Eq)]
enum SlotMatch {
    Different,
    Same,
    /// The same backup, but the pulled local manifest lacks keys unknown to
    /// this build that the remote has: an earlier pull stripped them. Carries
    /// the remote manifest rewritten for this host.
    Backfill(String),
}

/// Whether a remote slot is the very backup this stage holds under the same
/// path. The crypt layer exposes no hashes, so this compares every manifest field but
/// `path` and `system` (unknown ones such as `writer` included) and every
/// payload file's size. Any doubt reads as "different".
fn same_slot(stage: &Path, slot: &str, remote: &dyn SlotRemote) -> SlotMatch {
    let Ok(theirs_json) = remote.manifest(slot) else {
        return SlotMatch::Different;
    };
    let identity = |m: &str| Ok((validate_manifest(m, slot)?.path, manifest_identity(m)?));
    let local = read_local_manifest(stage, slot).and_then(|m| identity(&m));
    let (Ok((local_path, local)), Ok((_, theirs))) = (local, identity(&theirs_json)) else {
        return SlotMatch::Different;
    };
    let payload = stage.join(slot).join(PAYLOAD);
    // A slot written here records its own payload path; a pulled one records
    // the relative `payload` or another stage's path.
    let pulled = local_path == PAYLOAD || Path::new(&local_path) != payload;
    let backfill = local != theirs;
    if backfill
        && !(pulled
            && local.iter().all(|(k, v)| theirs.get(k) == Some(v))
            && theirs
                .keys()
                .all(|k| local.contains_key(k) || !KNOWN_FIELDS.contains(&k.as_str())))
    {
        return SlotMatch::Different;
    }
    let (Ok(ours), Ok(remote_sizes)) = (local_payload_sizes(&stage.join(slot)), remote.sizes(slot))
    else {
        return SlotMatch::Different;
    };
    let remote_payload: BTreeMap<String, u64> = remote_sizes
        .into_iter()
        .filter(|(k, _)| k.starts_with("payload/"))
        .collect();
    if ours != remote_payload {
        return SlotMatch::Different;
    }
    if !backfill {
        return SlotMatch::Same;
    }
    match rewrite_manifest(&theirs_json, slot, &payload) {
        Ok(json) => SlotMatch::Backfill(json),
        Err(_) => SlotMatch::Different,
    }
}

// ── Reconcile ─────────────────────────────────────────────────────────────

/// The slot-level decisions for one reconcile.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Plan {
    /// Pruned here since the last reconcile.
    pub remote_delete: BTreeSet<String>,
    /// Pruned by another host since the last reconcile.
    pub local_delete: BTreeSet<String>,
    /// New here and absent remotely.
    pub push: BTreeSet<String>,
    /// New here but the same path already exists remotely.
    pub check: BTreeSet<String>,
}

pub(crate) fn plan(
    local: &BTreeSet<String>,
    baseline: &BTreeSet<String>,
    remote: &BTreeSet<String>,
) -> Result<Plan, String> {
    // A side that held synced slots and now lists none is far likelier to be a
    // misconfigured path or a wiped disk than a prune of everything; mirroring
    // it would erase the surviving copy.
    if !baseline.is_empty() && remote.is_empty() {
        return Err(format!(
            "remote lists no backups but {} were synced before; refusing to mirror an empty remote",
            baseline.len()
        ));
    }
    if !baseline.is_empty() && local.is_empty() {
        return Err(format!(
            "stage lists no backups but {} were synced before; refusing to purge the remote",
            baseline.len()
        ));
    }
    let new_here: BTreeSet<String> = local.difference(baseline).cloned().collect();
    let p = Plan {
        remote_delete: baseline
            .difference(local)
            .filter(|s| remote.contains(*s))
            .cloned()
            .collect(),
        local_delete: baseline
            .intersection(local)
            .filter(|s| !remote.contains(*s))
            .cloned()
            .collect(),
        push: new_here.difference(remote).cloned().collect(),
        check: new_here.intersection(remote).cloned().collect(),
    };
    let deletes = p.remote_delete.len() + p.local_delete.len();
    let cap = 3.max(baseline.len() / 4);
    if deletes > cap {
        return Err(format!(
            "would delete {deletes} of {} synced slots in one pass (cap {cap}); refusing — \
             if a retention change caused this, raise it gradually",
            baseline.len()
        ));
    }
    Ok(p)
}

/// Slots that are an ancestor or descendant of another slot. Acting on either
/// would delete or overwrite the other, so both are left alone.
pub(crate) fn nested_slots(slots: &BTreeSet<String>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for s in slots {
        let prefix = format!("{s}/");
        for d in slots.range(prefix.clone()..) {
            if !d.starts_with(&prefix) {
                break;
            }
            out.insert(s.clone());
            out.insert(d.clone());
        }
    }
    out
}

/// The remote operations a reconcile needs, so the safety logic is testable
/// without a bucket.
pub(crate) trait SlotRemote {
    fn list(&self) -> Result<BTreeSet<String>, String>;
    /// Payloads first, manifests last.
    fn push(&self, stage: &Path, slots: &BTreeSet<String>) -> Result<(), String>;
    /// Payloads only, into `dest/<slot>/payload`, never overwriting.
    fn pull_payloads(&self, dest: &Path, slots: &BTreeSet<String>) -> Result<(), String>;
    fn manifest(&self, slot: &str) -> Result<String, String>;
    /// `relative path -> size` for every file under the slot.
    fn sizes(&self, slot: &str) -> Result<BTreeMap<String, u64>, String>;
    /// Manifest first, then the rest.
    fn remove(&self, slot: &str) -> Result<(), String>;
    /// The remote copy of `slot` matches the stage's payload byte for byte.
    fn verify(&self, stage: &Path, slot: &str) -> Result<(), String>;
}

struct RcloneRemote {
    rclone: Rclone,
    root: String,
}

impl RcloneRemote {
    fn at(&self, slot: &str) -> String {
        format!("{}/{slot}", self.root)
    }

    fn sums_path(&self, slot: &str) -> String {
        format!("{}/{SUMS_DIR}/{slot}/sums.json", self.root)
    }

    fn remote_sums(&self, slot: &str) -> Result<BTreeMap<String, String>, String> {
        let json = self
            .rclone
            .cat(&self.sums_path(slot), MAX_MANIFEST_BYTES)
            .map_err(|e| format!("{slot}: no checksum sidecar ({e})"))?;
        serde_json::from_str(&json).map_err(|e| format!("{slot}: bad checksum sidecar: {e}"))
    }
}

impl SlotRemote for RcloneRemote {
    fn list(&self) -> Result<BTreeSet<String>, String> {
        self.rclone.list_slots(&self.root)
    }
    /// Each slot's sidecar goes up before its manifest commits the slot. An
    /// existing sidecar may be another host's and is left alone; verification
    /// rewrites it once the slot is proven to be this stage's copy.
    fn push(&self, stage: &Path, slots: &BTreeSet<String>) -> Result<(), String> {
        for slot in slots {
            if self.remote_sums(slot).is_ok() {
                continue;
            }
            let sums = payload_sums(&stage.join(slot).join(PAYLOAD))?;
            let json = serde_json::to_string(&sums).map_err(|e| e.to_string())?;
            self.rclone.rcat(&self.sums_path(slot), &json)?;
        }
        self.rclone
            .push_slots(&stage.to_string_lossy(), &self.root, slots)
    }
    /// A slot whose payload does not match its sidecar fails the whole pull.
    fn pull_payloads(&self, dest: &Path, slots: &BTreeSet<String>) -> Result<(), String> {
        self.rclone
            .pull_payloads(&self.root, &dest.to_string_lossy(), slots)?;
        for slot in slots {
            verify_sums(&dest.join(slot).join(PAYLOAD), &self.remote_sums(slot)?)
                .map_err(|e| format!("{slot}: {e}"))?;
        }
        Ok(())
    }
    fn manifest(&self, slot: &str) -> Result<String, String> {
        self.rclone
            .cat(&format!("{}/{MANIFEST}", self.at(slot)), MAX_MANIFEST_BYTES)
    }
    fn sizes(&self, slot: &str) -> Result<BTreeMap<String, u64>, String> {
        self.rclone.sizes(&self.at(slot))
    }
    fn remove(&self, slot: &str) -> Result<(), String> {
        self.rclone.remove_slot(&self.at(slot))?;
        self.rclone.delete_file(&self.sums_path(slot))
    }
    fn verify(&self, stage: &Path, slot: &str) -> Result<(), String> {
        let local = stage.join(slot).join(PAYLOAD);
        self.rclone.check_payload(
            &local.to_string_lossy(),
            &format!("{}/{PAYLOAD}", self.at(slot)),
        )
    }
}

/// `relative path -> sha256 hex` for every file under `payload`.
pub(crate) fn payload_sums(payload: &Path) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    let mut stack = vec![payload.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && dir == payload => return Ok(out),
            Err(e) => return Err(format!("read {}: {e}", dir.display())),
        };
        for entry in rd {
            let entry = entry.map_err(|e| format!("read {}: {e}", dir.display()))?;
            let ty = entry
                .file_type()
                .map_err(|e| format!("stat {}: {e}", entry.path().display()))?;
            let path = entry.path();
            if ty.is_dir() {
                stack.push(path);
            } else if ty.is_file() {
                let rel = path
                    .strip_prefix(payload)
                    .map_err(|e| e.to_string())?
                    .to_string_lossy()
                    .replace('\\', "/");
                let digest = plugin_toolkit::hash::sha256_file(&path)
                    .map_err(|e| format!("hash {}: {e:#}", path.display()))?;
                out.insert(rel, digest);
            } else {
                return Err(format!("{} is not a regular file", path.display()));
            }
        }
    }
    Ok(out)
}

/// The payload holds exactly the sidecar's files, each with its digest.
pub(crate) fn verify_sums(
    payload: &Path,
    expected: &BTreeMap<String, String>,
) -> Result<(), String> {
    let actual = payload_sums(payload)?;
    for (rel, want) in expected {
        match actual.get(rel) {
            None => return Err(format!("missing {rel}")),
            Some(got) if got != want => {
                return Err(format!("checksum mismatch on {rel}: {got} != {want}"))
            }
            Some(_) => {}
        }
    }
    if let Some(extra) = actual.keys().find(|k| !expected.contains_key(*k)) {
        return Err(format!("unexpected file {extra}"));
    }
    Ok(())
}

/// Remote deletions that would leave a group (the slot's parent path) with
/// fewer than `keep_last` slots. Slot ids sort chronologically, so the newest
/// `keep_last` of each group are the protected ones.
pub(crate) fn retention_protected(
    remote: &BTreeSet<String>,
    deletes: &BTreeSet<String>,
    keep_last: usize,
) -> BTreeSet<String> {
    let mut groups: BTreeMap<&str, Vec<&String>> = BTreeMap::new();
    for slot in remote {
        let parent = slot.rsplit_once('/').map_or("", |(p, _)| p);
        groups.entry(parent).or_default().push(slot);
    }
    groups
        .values()
        .flat_map(|slots| slots.iter().rev().take(keep_last))
        .filter(|s| deletes.contains(**s))
        .map(|s| (*s).clone())
        .collect()
}

/// Drop one local slot: the manifest is renamed away first (the slot stops
/// being committed atomically), then its payload. Nothing else in the slot dir
/// is touched; the dir itself goes only if that leaves it empty.
fn delete_local_slot(stage: &Path, slot: &str) -> Result<(), String> {
    let dir = stage.join(slot);
    let trash = stage.join(TRASH);
    fs::create_dir_all(&trash).map_err(|e| format!("create {}: {e}", trash.display()))?;
    let tag = unique();
    let manifest = trash.join(format!("{tag}.{MANIFEST}"));
    fs::rename(dir.join(MANIFEST), &manifest)
        .map_err(|e| format!("uncommit {}: {e}", dir.display()))?;
    let payload = trash.join(format!("{tag}.{PAYLOAD}"));
    if dir.join(PAYLOAD).is_dir() {
        fs::rename(dir.join(PAYLOAD), &payload)
            .map_err(|e| format!("remove {}: {e}", dir.join(PAYLOAD).display()))?;
        fs::remove_dir_all(&payload).map_err(|e| format!("remove {}: {e}", payload.display()))?;
    }
    fs::remove_file(&manifest).map_err(|e| format!("remove {}: {e}", manifest.display()))?;
    drop(fs::remove_dir(&dir));
    Ok(())
}

/// Pull `slots` into the stage. Each manifest is fetched and validated before
/// any payload moves; payloads land in a private incoming dir, and a slot
/// appears in the stage only once its payload is in place and its rewritten
/// manifest is written last. Returns the slots rejected for bad manifests.
fn pull_into(
    stage: &Path,
    remote: &dyn SlotRemote,
    slots: &BTreeSet<String>,
) -> Result<Vec<String>, String> {
    let mut rejected = Vec::new();
    let mut valid = BTreeMap::new();
    for slot in slots {
        let payload = stage.join(slot).join(PAYLOAD);
        match remote
            .manifest(slot)
            .and_then(|m| rewrite_manifest(&m, slot, &payload))
        {
            Ok(json) => {
                valid.insert(slot.clone(), json);
            }
            Err(e) => rejected.push(format!("{slot}: {e}")),
        }
    }
    if valid.is_empty() {
        return Ok(rejected);
    }
    let incoming = stage.join(INCOMING);
    drop(fs::remove_dir_all(&incoming));
    fs::create_dir_all(&incoming).map_err(|e| format!("create {}: {e}", incoming.display()))?;
    let keys: BTreeSet<String> = valid.keys().cloned().collect();
    let result = remote.pull_payloads(&incoming, &keys).and_then(|()| {
        for (slot, json) in &valid {
            install_pulled(stage, &incoming, slot, json)?;
        }
        Ok(())
    });
    drop(fs::remove_dir_all(&incoming));
    result.map(|()| rejected)
}

fn install_pulled(stage: &Path, incoming: &Path, slot: &str, json: &str) -> Result<(), String> {
    let dst = stage.join(slot);
    if dst.exists() {
        // Became a local slot (e.g. a write in progress) since listing.
        return Ok(());
    }
    fs::create_dir_all(&dst).map_err(|e| format!("create {}: {e}", dst.display()))?;
    let src = incoming.join(slot).join(PAYLOAD);
    if src.is_dir() {
        fs::rename(&src, dst.join(PAYLOAD))
    } else {
        fs::create_dir(dst.join(PAYLOAD))
    }
    .map_err(|e| format!("place {}: {e}", dst.display()))?;
    write_atomic(&dst.join(MANIFEST), json.as_bytes())
}

fn minus(a: &BTreeSet<String>, b: &BTreeSet<String>) -> BTreeSet<String> {
    a.difference(b).cloned().collect()
}

/// What one reconcile did.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Outcome {
    pub pushed: usize,
    pub purged: usize,
    pub dropped: usize,
    pub pulled: usize,
}

/// Three-way, slot-level reconcile of `stage` with `remote` (see module docs).
/// Everything safe is done even when some slots are refused; the refusals come
/// back as the error.
/// The remote manifest of `slot` is byte-identical to the stage's, so the
/// remote copy is the one this pass pushed and not another host's.
fn ours_on_remote(stage: &Path, slot: &str, remote: &dyn SlotRemote) -> bool {
    match (
        fs::read_to_string(stage.join(slot).join(MANIFEST)),
        remote.manifest(slot),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

pub(crate) fn reconcile(
    stage: &Path,
    binding: &Binding,
    remote: &dyn SlotRemote,
) -> Result<Outcome, String> {
    let _lock = StageLock::acquire(stage, LOCK_TIMEOUT)?;
    let mut problems = Vec::new();

    let local = local_slots(stage)?;
    let baseline = read_baseline(stage, binding);
    let remote_all = remote.list()?;

    let everything: BTreeSet<String> = local
        .committed
        .iter()
        .chain(&local.in_progress)
        .chain(&remote_all)
        .cloned()
        .collect();
    let mut excluded = nested_slots(&everything);
    if !excluded.is_empty() {
        problems.push(format!(
            "nested slots left untouched: {}",
            excluded.iter().cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    let candidates: Vec<String> = local.committed.difference(&excluded).cloned().collect();
    for slot in &candidates {
        if let Err(e) = read_local_manifest(stage, slot).and_then(|m| validate_manifest(&m, slot)) {
            problems.push(format!("local slot {slot} not synced: {e}"));
            excluded.insert(slot.clone());
        }
    }
    let p = plan(
        &minus(&local.committed, &excluded),
        &minus(&baseline, &excluded),
        &minus(&remote_all, &excluded),
    )?;

    let mut verified: BTreeSet<String> = read_verified(stage, binding)
        .intersection(&remote_all)
        .cloned()
        .collect();
    let (deletable, held, reasons) =
        safe_deletions(&remote_all, &p.remote_delete, binding.keep_last, &verified);
    problems.extend(reasons);
    let protected = retention_protected(&remote_all, &p.remote_delete, binding.keep_last);
    if !protected.is_empty() {
        problems.push(format!(
            "kept on the remote to hold {} slot(s) per group: {}",
            binding.keep_last,
            protected.iter().cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    // Re-list right before removing: a slot written since the first listing
    // changes which ones survive.
    let mut purged = 0;
    if !deletable.is_empty() {
        let fresh = remote.list()?;
        let still: BTreeSet<String> = deletable.intersection(&fresh).cloned().collect();
        let (ok, _, _) = safe_deletions(&fresh, &still, binding.keep_last, &verified);
        for slot in &ok {
            remote.remove(slot)?;
            verified.remove(slot);
            purged += 1;
        }
    }
    let mut conflicts = BTreeSet::new();
    let mut to_verify: BTreeSet<String> = BTreeSet::new();
    for slot in &p.check {
        match same_slot(stage, slot, remote) {
            SlotMatch::Same => {
                to_verify.insert(slot.clone());
            }
            SlotMatch::Backfill(json) => {
                write_atomic(&stage.join(slot).join(MANIFEST), json.as_bytes())?;
                to_verify.insert(slot.clone());
            }
            SlotMatch::Different => {
                conflicts.insert(slot.clone());
            }
        }
    }
    if !conflicts.is_empty() {
        problems.push(format!(
            "slot(s) already exist on the remote with different contents (same backup id \
             written by another host); kept local copies, not overwritten: {}",
            conflicts.iter().cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    excluded.extend(conflicts);
    if !p.push.is_empty() {
        remote.push(stage, &p.push)?;
        to_verify.extend(p.push.iter().cloned());
    }
    // Synced slots never verified (e.g. from before verification existed).
    to_verify.extend(
        minus(&local.committed, &excluded)
            .intersection(&minus(&remote_all, &deletable))
            .filter(|s| !held.contains(*s))
            .cloned(),
    );
    // A slot pushed this pass that fails verification is taken back off the
    // remote so the next pass pushes it again. An adopted slot (same path
    // already remote) is another host's copy: a mismatch is a conflict and the
    // remote is left alone.
    let mut failed = BTreeSet::new();
    for slot in to_verify.difference(&verified).cloned().collect::<Vec<_>>() {
        match remote.verify(stage, &slot) {
            Ok(()) => {
                verified.insert(slot);
            }
            Err(e) if p.push.contains(&slot) && ours_on_remote(stage, &slot, remote) => {
                problems.push(format!("uploaded slot {slot} failed verification: {e}"));
                remote.remove(&slot)?;
                failed.insert(slot);
            }
            Err(e) => {
                problems.push(format!(
                    "slot {slot} already exists on the remote with different contents ({e}); \
                     kept local copy, not overwritten"
                ));
                failed.insert(slot);
            }
        }
    }
    excluded.extend(failed);

    let remote_now = minus(&remote.list()?, &excluded);
    let (drops, kept_local, reasons) = safe_local_deletions(
        &minus(&local.committed, &excluded),
        &remote_now,
        &p.local_delete,
        binding.keep_last,
        &verified,
    );
    problems.extend(reasons);
    for slot in &drops {
        delete_local_slot(stage, slot)?;
    }
    let here = local_slots(stage)?;
    // Held slots were pruned here and stay remote only for retention; pulling
    // them back would undo the prune every pass.
    let pull: BTreeSet<String> = remote_now
        .iter()
        .filter(|s| !here.committed.contains(*s) && !here.in_progress.contains(*s))
        .filter(|s| !held.contains(*s))
        .cloned()
        .collect();
    match pull_into(stage, remote, &pull) {
        Ok(rejected) => problems.extend(
            rejected
                .into_iter()
                .map(|r| format!("remote slot not pulled: {r}")),
        ),
        Err(e) => problems.push(e),
    }
    let now_local = local_slots(stage)?.committed;
    // Pulled slots were verified against their sidecar on the way in.
    verified.extend(pull.intersection(&now_local).cloned());
    verified.retain(|s| remote_now.contains(s) || held.contains(s));
    write_verified(stage, binding, &verified)?;
    // Only slots present on both sides enter the baseline: one listed remotely
    // but not (yet) pulled must never later read as "pruned here". Held slots
    // stay in it so they are re-evaluated for deletion, not pulled back.
    let mut synced: BTreeSet<String> = minus(&now_local, &excluded)
        .intersection(&remote_now)
        .cloned()
        .collect();
    synced.extend(held.intersection(&remote_now).cloned());
    // Kept local drops stay in the baseline, so they are retried as drops
    // instead of read as new local slots and pushed back.
    synced.extend(kept_local.intersection(&now_local).cloned());
    write_baseline(stage, binding, &synced)?;

    if !problems.is_empty() {
        return Err(problems.join("; "));
    }
    Ok(Outcome {
        pushed: p.push.len(),
        purged,
        dropped: drops.len(),
        pulled: pull.intersection(&now_local).count(),
    })
}

// ── Target ────────────────────────────────────────────────────────────────

/// The `s3` backup target.
#[derive(Debug, Default)]
pub struct S3BackupTarget;

/// Load `name`'s config and make sure its stage is safe and present.
fn open_stage(name: &str) -> Result<(S3TargetConfig, PathBuf), String> {
    let cfg = load_config(name)?;
    let state = state_dir()?;
    let stage = cfg.stage_dir(name, &state)?;
    prepare_stage(&stage, &state, &other_stages(name, &state)?)?;
    Ok((cfg, stage))
}

/// Run `f` holding target `name`'s stage lock, which every sync of that
/// target on this host also takes.
pub fn with_stage_lock<T>(name: &str, f: impl FnOnce() -> T) -> Result<T, String> {
    let (_, stage) = open_stage(name)?;
    let _lock = StageLock::acquire(&stage, LOCK_TIMEOUT)?;
    Ok(f())
}

/// Whether the target's bucket prefix holds anything, read without crypt keys.
pub fn remote_is_empty(name: &str, cfg: &S3TargetConfig) -> Result<bool, String> {
    let key = secret(name, &cfg.secret_key_ref(name), "secret access key")?;
    Rclone::connect_plain(rclone::resolve()?, &cfg.conn(key))
        .is_empty(&rclone::s3_root(&cfg.bucket, &cfg.prefix))
}

fn secret(name: &str, reference: &str, what: &str) -> Result<String, String> {
    plugin_toolkit::secrets::get_required(reference)
        .map_err(|e| format!("s3 target `{name}`: {what} ({reference}): {e:#}"))
}

/// An rclone bound to `name`'s bucket behind its crypt layer. Without crypt
/// keys this fails, so nothing is ever written unencrypted.
pub(crate) fn connect(name: &str, cfg: &S3TargetConfig) -> Result<Rclone, String> {
    let key = secret(name, &cfg.secret_key_ref(name), "secret access key")?;
    let pw = secret(name, &cfg.crypt_password_ref(name), "crypt password")?;
    let salt = secret(name, &cfg.crypt_salt_ref(name), "crypt salt")?;
    Rclone::connect(rclone::resolve()?, &cfg.conn(key), &pw, &salt)
}

impl S3BackupTarget {
    fn reconcile_named(&self, name: &str) -> Result<(), String> {
        let (cfg, stage) = open_stage(name)?;
        let deadline = Instant::now() + RECONCILE_TIMEOUT;
        let remote = RcloneRemote {
            rclone: connect(name, &cfg)?.with_deadline(deadline),
            root: cfg.remote_root(),
        };
        let binding = Binding {
            backing_key: cfg.backing_key(),
            target: name.to_string(),
            keep_last: cfg.keep_last(),
        };
        let out =
            reconcile(&stage, &binding, &remote).map_err(|e| format!("s3 target `{name}`: {e}"))?;
        tracing::info!(
            "[backup:s3] {name}: pushed {}, purged {}, dropped {}, pulled {}",
            out.pushed,
            out.purged,
            out.dropped,
            out.pulled
        );
        Ok(())
    }
}

impl BackupTargetPlugin for S3BackupTarget {
    fn kind(&self) -> &str {
        TARGET_KIND
    }

    fn title(&self) -> String {
        "S3-compatible bucket (encrypted)".to_string()
    }

    fn open(&self, name: &str) -> Result<String, String> {
        let (cfg, stage) = open_stage(name)?;
        let rc = connect(name, &cfg)?;
        if cfg.require_versioning && !rc.versioning_enabled(&rclone::s3_root(&cfg.bucket, ""))? {
            return Err(format!(
                "s3 target `{name}`: requireVersioning is set but bucket {} has no versioning enabled",
                cfg.bucket
            ));
        }
        Ok(stage.to_string_lossy().into_owned())
    }

    fn sync(&self, name: &str) -> Result<(), String> {
        self.reconcile_named(name)
    }

    fn refresh(&self, name: &str) -> Result<(), String> {
        self.reconcile_named(name)
    }

    fn backing_key(&self, name: &str) -> Result<String, String> {
        Ok(load_config(name)?.backing_key())
    }
}

/// Backend descriptor for the `s3` backup TARGET. Registered on the `Plugin`
/// builder via `.backend(backend_def(), Box::new(dispatcher))`.
pub fn backend_def() -> BackendDef {
    backup_target_backend_def(TARGET_KIND, INVOKE_PREFIX)
}

/// Escape-hatch dispatcher for the `s3.__backup_target.*` bridge calls;
/// `None` for anything else so the builder falls through.
pub fn dispatcher(tool: &str, args: Value) -> Option<Result<Value, Value>> {
    let op = tool
        .strip_prefix(INVOKE_PREFIX)
        .and_then(|s| s.strip_prefix('.'))?;
    Some(dispatch_target_op(&S3BackupTarget, op, args))
}

// ── restore check ─────────────────────────────────────────────────────────

/// One restore check: a slot pulled into scratch and verified.
#[orca_struct]
#[orca(rename_all = "camelCase")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreCheck {
    pub slot: String,
    pub files: usize,
    pub bytes: u64,
    pub ok: bool,
    pub problems: Vec<String>,
}

/// Compare a restored payload with its sidecar and manifest counts.
pub(crate) fn check_restored(
    slot: &str,
    payload: &Path,
    sums: &BTreeMap<String, String>,
    manifest: &str,
) -> RestoreCheck {
    let mut problems = Vec::new();
    if let Err(e) = verify_sums(payload, sums) {
        problems.push(e);
    }
    let (mut files, mut bytes) = (0usize, 0u64);
    if let Ok(sizes) = local_payload_sizes(payload.parent().unwrap_or(payload)) {
        files = sizes.len();
        bytes = sizes.values().sum();
    }
    let m: Value = serde_json::from_str(manifest).unwrap_or(Value::Null);
    if let Some(want) = m.get("fileCount").and_then(Value::as_u64) {
        if want != files as u64 {
            problems.push(format!("manifest fileCount {want}, restored {files}"));
        }
    }
    if let Some(want) = m.get("sizeBytes").and_then(Value::as_u64) {
        if want != bytes {
            problems.push(format!("manifest sizeBytes {want}, restored {bytes}"));
        }
    }
    RestoreCheck {
        slot: slot.to_string(),
        files,
        bytes,
        ok: problems.is_empty(),
        problems,
    }
}

/// A fresh 0700 dir under the plugin's state dir: restored data is backup
/// content and must not land in a shared temp dir.
pub(crate) fn restore_scratch(state_dir: &Path) -> Result<PathBuf, String> {
    use std::os::unix::fs::DirBuilderExt;
    let parent = state_dir.join("backup-stage").join(".s3-restore-check");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&parent)
        .map_err(|e| format!("create {}: {e}", parent.display()))?;
    let dir = parent.join(unique());
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| format!("create {}: {e}", dir.display()))?;
    Ok(dir)
}

/// Pull `slot` (default: the newest) of target `name` into a scratch dir that
/// is removed afterwards, then verify it. Never touches the stage.
pub fn restore_check(name: &str, slot: Option<&str>) -> Result<RestoreCheck, String> {
    let cfg = load_config(name)?;
    let remote = RcloneRemote {
        rclone: connect(name, &cfg)?,
        root: cfg.remote_root(),
    };
    let slot = match slot {
        Some(s) if rclone::is_safe_slot(s) => s.to_string(),
        Some(s) => return Err(format!("bad slot {s:?}")),
        None => remote
            .list()?
            .into_iter()
            .max_by(|a, b| {
                a.rsplit('/')
                    .next()
                    .cmp(&b.rsplit('/').next())
                    .then(a.cmp(b))
            })
            .ok_or_else(|| format!("s3 target `{name}` holds no slots"))?,
    };
    let manifest = remote.manifest(&slot)?;
    let sums = remote.remote_sums(&slot)?;
    let scratch = restore_scratch(&state_dir()?)?;
    let payload = scratch.join(PAYLOAD);
    let result = remote
        .rclone
        .copy_payload(&remote.at(&slot), &payload.to_string_lossy())
        .map(|()| check_restored(&slot, &payload, &sums, &manifest));
    drop(fs::remove_dir_all(&scratch));
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    // ── config ──

    const MIN: &str = r#"{"endpoint":"https://s3.example.com","region":"auto","bucket":"backups","accessKeyId":"AKIA"}"#;

    #[test]
    fn config_parses_full_and_defaults() {
        let cfg = S3TargetConfig::parse(
            r#"{"endpoint":"https://S3.Example.com/","region":"auto","bucket":"backups",
                "prefix":"/immich/","addressing":"virtual-host","storageClass":"STANDARD_IA",
                "accessKeyId":"AKIA","secretKeySecret":"s3.x.key","keepLast":5,
                "requireVersioning":true,"stage":"/var/stage"}"#,
        )
        .unwrap();
        assert_eq!(cfg.prefix, "immich");
        assert_eq!(cfg.addressing, Addressing::VirtualHost);
        assert_eq!(cfg.secret_key_ref("n"), "s3.x.key");
        assert_eq!(cfg.keep_last(), 5);
        assert!(cfg.require_versioning);
        assert_eq!(cfg.backing_key(), "s3://s3.example.com/backups/immich");
        assert_eq!(
            cfg.stage_dir("x", Path::new("/s")).unwrap(),
            PathBuf::from("/var/stage")
        );

        let min = S3TargetConfig::parse(MIN).unwrap();
        assert_eq!(min.addressing, Addressing::Path);
        assert_eq!(min.keep_last(), DEFAULT_KEEP_LAST);
        assert_eq!(min.crypt_password_ref("saves"), "s3.saves.crypt_password");
        assert_eq!(min.crypt_salt_ref("saves"), "s3.saves.crypt_salt");
        assert_eq!(min.secret_key_ref("saves"), "s3.saves.secret_key");
        assert_eq!(min.backing_key(), "s3://s3.example.com/backups");
        assert_eq!(min.remote_root(), CRYPT_ROOT);
        assert_eq!(
            min.stage_dir("saves", Path::new("/home/u/.orca")).unwrap(),
            PathBuf::from("/home/u/.orca/backup-stage/s3-saves")
        );
        let conn = min.conn("k".into());
        assert!(conn.path_style);
        assert_eq!(conn.secret_access_key, "k");
    }

    #[test]
    fn config_rejects_missing_or_unsafe_fields() {
        let with = |k: &str, v: &str| {
            let mut m: Value = serde_json::from_str(MIN).unwrap();
            m[k] = serde_json::from_str(v).unwrap();
            m.to_string()
        };
        for bad in [
            with("endpoint", r#""s3.example.com""#),
            with("endpoint", r#""https://u:p@s3.example.com""#),
            with("bucket", r#""Bad_Bucket""#),
            with("region", r#""  ""#),
            with("accessKeyId", r#""""#),
            with("prefix", r#""a/../b""#),
            with("keepLast", "0"),
            with("cryptPasswordSecret", r#""other.secret""#),
            with("addressing", r#""dns""#),
        ] {
            assert!(S3TargetConfig::parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn stage_must_be_absolute_without_parent_segments() {
        let cfg = |stage: &str| {
            let mut m: Value = serde_json::from_str(MIN).unwrap();
            m["stage"] = stage.into();
            S3TargetConfig::parse(&m.to_string()).unwrap()
        };
        assert!(cfg("relative").stage_dir("x", Path::new("/s")).is_err());
        assert!(cfg("/a/../b").stage_dir("x", Path::new("/s")).is_err());
        assert!(cfg("/a/b").stage_dir("x", Path::new("/s")).is_ok());
    }

    #[test]
    fn prepare_stage_marks_new_dirs_and_refuses_foreign_ones() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let fresh = tmp.path().join("fresh");
        prepare_stage(&fresh, &state, &[]).unwrap();
        assert!(fresh.join(STAGE_MARKER).is_file());
        let foreign = tmp.path().join("foreign");
        fs::create_dir_all(&foreign).unwrap();
        fs::write(foreign.join("x"), "y").unwrap();
        assert!(prepare_stage(&foreign, &state, &[]).is_err());
    }

    #[test]
    fn prepare_stage_rejects_overlap_with_local_store_and_other_stages() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        assert!(prepare_stage(&state.join("backups/x"), &state, &[]).is_err());
        let other = tmp.path().join("other");
        assert!(prepare_stage(&other.join("sub"), &state, std::slice::from_ref(&other)).is_err());
    }

    #[test]
    fn row_name_is_namespaced_by_kind() {
        assert_eq!(row_name("saves"), "target:s3:saves");
    }

    // ── integrity + retention ──

    #[test]
    fn sums_cover_every_file_and_catch_any_change() {
        let tmp = tempfile::tempdir().unwrap();
        let payload = tmp.path().join("payload");
        fs::create_dir_all(payload.join("d")).unwrap();
        fs::write(payload.join("a"), "one").unwrap();
        fs::write(payload.join("d/b"), "two").unwrap();
        let sums = payload_sums(&payload).unwrap();
        assert_eq!(sums.keys().cloned().collect::<Vec<_>>(), vec!["a", "d/b"]);
        verify_sums(&payload, &sums).unwrap();
        fs::write(payload.join("a"), "ONE").unwrap();
        assert!(verify_sums(&payload, &sums)
            .unwrap_err()
            .contains("mismatch"));
        fs::write(payload.join("a"), "one").unwrap();
        fs::write(payload.join("extra"), "x").unwrap();
        assert!(verify_sums(&payload, &sums)
            .unwrap_err()
            .contains("unexpected"));
        fs::remove_file(payload.join("extra")).unwrap();
        fs::remove_file(payload.join("d/b")).unwrap();
        assert!(verify_sums(&payload, &sums)
            .unwrap_err()
            .contains("missing"));
        assert!(payload_sums(&tmp.path().join("absent")).unwrap().is_empty());
    }

    #[test]
    fn retention_protects_the_newest_slots_per_group() {
        let remote = set(&["g/1", "g/2", "g/3", "h/1"]);
        let deletes = set(&["g/1", "g/2", "g/3", "h/1"]);
        assert_eq!(
            retention_protected(&remote, &deletes, 2),
            set(&["g/2", "g/3", "h/1"])
        );
        assert_eq!(retention_protected(&remote, &set(&["g/1"]), 2), set(&[]));
    }

    #[test]
    fn restore_check_verifies_sums_and_manifest_counts() {
        let tmp = tempfile::tempdir().unwrap();
        let payload = tmp.path().join("payload");
        fs::create_dir_all(&payload).unwrap();
        fs::write(payload.join("a"), "12345").unwrap();
        let sums = payload_sums(&payload).unwrap();
        let ok = check_restored("g/1", &payload, &sums, r#"{"fileCount":1,"sizeBytes":5}"#);
        assert!(ok.ok, "{:?}", ok.problems);
        let bad = check_restored("g/1", &payload, &sums, r#"{"fileCount":2,"sizeBytes":5}"#);
        assert!(!bad.ok);
        fs::write(payload.join("a"), "xxxxx").unwrap();
        assert!(!check_restored("g/1", &payload, &sums, "{}").ok);
    }

    fn row(id: &str, noun: &str, replica: i64, updated: &str, json: &str) -> DbRow {
        [
            ("id", DbValue::Text(id.into())),
            ("noun", DbValue::Text(noun.into())),
            ("is_replica", DbValue::Int(replica)),
            ("updated_at", DbValue::Text(updated.into())),
            ("json", DbValue::Text(json.into())),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect()
    }

    #[test]
    fn pick_config_takes_the_newest_owned_backup_row() {
        let rows = vec![
            row("1", "backup", 1, "2026-10-04T00:00:00Z", "replica-newer"),
            row("2", "backup", 0, "2026-10-01T00:00:00Z", "owned-older"),
            row("3", "backup", 0, "2026-10-02T00:00:00Z", "owned-newer"),
            row("4", "other", 0, "2026-10-09T00:00:00Z", "wrong-noun"),
        ];
        assert_eq!(pick_config_json(&rows).as_deref(), Some("owned-newer"));
        assert_eq!(pick_config_json(&rows[3..]), None);
    }

    #[test]
    fn pick_config_never_falls_back_to_a_replica() {
        let rows = vec![
            row("1", "backup", 1, "2026-10-04T00:00:00Z", "bragi-stage"),
            row("2", "other", 0, "2026-10-04T00:00:00Z", "wrong-noun"),
        ];
        assert_eq!(pick_config_json(&rows), None);

        let mut unknown = row("3", "backup", 0, "2026-10-04T00:00:00Z", "unknown");
        unknown.insert("is_replica".into(), DbValue::Text("0".into()));
        let mut missing = row("4", "backup", 0, "2026-10-04T00:00:00Z", "missing");
        missing.remove("is_replica");
        assert_eq!(pick_config_json(&[unknown, missing]), None);
    }

    #[test]
    fn other_stage_dirs_lists_only_owned_s3_targets_but_self() {
        let cfg = |stage: &str| {
            format!(
                r#"{{"endpoint":"https://e.x","region":"r","bucket":"bkt","accessKeyId":"A","stage":"{stage}"}}"#
            )
        };
        let named = |name: &str, replica: i64, stage: &str| {
            let mut r = row(name, "backup", replica, "t", &cfg(stage));
            r.insert("name".into(), DbValue::Text(row_name(name)));
            r
        };
        let mut local = named("ignored", 0, "/x/local");
        local.insert("name".into(), DbValue::Text("target:local:x".into()));
        let rows = vec![
            named("self", 0, "/x/self"),
            named("mine", 0, "/x/mine"),
            named("theirs", 1, "/x/theirs"),
            local,
        ];
        assert_eq!(
            other_stage_dirs(&rows, "self", Path::new("/s")),
            vec![PathBuf::from("/x/mine")]
        );
    }

    // ── dispatch ──

    #[test]
    fn backend_def_and_dispatcher_route_only_their_prefix() {
        let def = backend_def();
        assert_eq!(def.domain, "backup_target");
        assert_eq!(def.name, TARGET_KIND);
        assert_eq!(def.invoke_prefix, INVOKE_PREFIX);
        assert!(dispatcher("storage.__backend.s3.mount", Value::Null).is_none());
        let title = dispatcher("s3.__backup_target.title", Value::Null).unwrap();
        assert_eq!(
            title.unwrap(),
            Value::String("S3-compatible bucket (encrypted)".into())
        );
        let fits = dispatcher(
            "s3.__backup_target.fits",
            serde_json::json!({"placement":{"labels":[]}}),
        )
        .unwrap();
        assert_eq!(fits.unwrap(), Value::Bool(true));
    }

    // ── plan ──

    #[test]
    fn plan_classifies_each_slot_by_where_it_moved() {
        let baseline = set(&["kept", "pruned-here", "pruned-there", "gone-both"]);
        let local = set(&["kept", "pruned-there", "new", "collide"]);
        let remote = set(&["kept", "pruned-here", "theirs", "collide"]);
        let p = plan(&local, &baseline, &remote).unwrap();
        assert_eq!(p.remote_delete, set(&["pruned-here"]));
        assert_eq!(p.local_delete, set(&["pruned-there"]));
        assert_eq!(p.push, set(&["new"]));
        assert_eq!(p.check, set(&["collide"]));
    }

    #[test]
    fn plan_never_deletes_outside_the_baseline() {
        let p = plan(&set(&["a"]), &set(&[]), &set(&["b"])).unwrap();
        assert!(p.remote_delete.is_empty() && p.local_delete.is_empty());
        assert_eq!(p.push, set(&["a"]));
    }

    #[test]
    fn plan_refuses_to_mirror_an_emptied_side() {
        assert!(plan(&set(&["a"]), &set(&["a"]), &set(&[])).is_err());
        assert!(plan(&set(&[]), &set(&["a"]), &set(&["a"])).is_err());
        assert!(plan(&set(&[]), &set(&[]), &set(&[])).is_ok());
    }

    #[test]
    fn plan_caps_deletions_per_pass() {
        let all: Vec<String> = (0..16).map(|i| format!("s{i:02}")).collect();
        let baseline: BTreeSet<String> = all.iter().cloned().collect();
        let keep = |n: usize| -> BTreeSet<String> { all[n..].iter().cloned().collect() };
        // Cap is max(3, 16/4) = 4.
        assert!(plan(&baseline, &baseline, &keep(4)).is_ok());
        assert!(plan(&baseline, &baseline, &keep(5)).is_err());
        assert!(plan(&keep(5), &baseline, &baseline).is_err());
        // Small baselines still allow up to 3.
        let small = set(&["a", "b", "c", "d"]);
        assert!(plan(&small, &small, &set(&["d"])).is_ok());
    }

    #[test]
    fn nested_slots_flags_both_ancestor_and_descendant() {
        let s = set(&["g/1", "g/1/x", "g/10", "g/2", "h/1/a/b", "h/1"]);
        assert_eq!(nested_slots(&s), set(&["g/1", "g/1/x", "h/1", "h/1/a/b"]));
    }

    // ── manifests ──

    fn manifest(slot: &str, created_ms: i64, body: &str, path: &str) -> String {
        let rec = BackupRecord {
            id: slot.rsplit('/').next().unwrap().to_string(),
            kind: "game-saves".into(),
            instance: "x".into(),
            created_ms,
            path: path.into(),
            size_bytes: body.len() as u64,
            file_count: 1,
            checksum: None,
            note: None,
            system: String::new(),
            writer: None,
        };
        serde_json::to_string_pretty(&rec).unwrap()
    }

    #[test]
    fn rewrite_manifest_pins_path_to_this_hosts_copy() {
        let m = manifest("g/1", 1, "x", "/etc");
        let out = rewrite_manifest(&m, "g/1", Path::new("/stage/g/1/payload")).unwrap();
        let rec: BackupRecord = serde_json::from_str(&out).unwrap();
        assert_eq!(rec.path, "/stage/g/1/payload");
    }

    fn set_field(json: &str, key: &str, value: Value) -> String {
        let mut v: Value = serde_json::from_str(json).unwrap();
        v.as_object_mut().unwrap().insert(key.into(), value);
        serde_json::to_string_pretty(&v).unwrap()
    }

    /// A manifest from a newer core: `writer`, an unknown future field, and a
    /// foreign `system`.
    fn foreign_manifest(slot: &str, writer: &str, system: &str) -> String {
        let mut v: Value = serde_json::from_str(&manifest(slot, 1, "x", "/etc")).unwrap();
        let obj = v.as_object_mut().unwrap();
        obj.insert(
            "writer".into(),
            serde_json::json!({"host": writer, "machineId": format!("{writer}-id")}),
        );
        obj.insert("futureField".into(), serde_json::json!({"nested": [1, 2]}));
        obj.insert("system".into(), Value::String(system.into()));
        serde_json::to_string_pretty(&v).unwrap()
    }

    #[test]
    fn rewrite_manifest_keeps_fields_it_does_not_know() {
        let m = foreign_manifest("g/1", "bragi", "bragi");
        let payload = Path::new("/stage/g/1/payload");
        let out: Value =
            serde_json::from_str(&rewrite_manifest(&m, "g/1", payload).unwrap()).unwrap();
        let mut want: Value = serde_json::from_str(&m).unwrap();
        let obj = want.as_object_mut().unwrap();
        obj.insert("path".into(), Value::String("/stage/g/1/payload".into()));
        obj.remove("system");
        assert_eq!(out, want);
    }

    #[test]
    fn validate_manifest_rejects_malformed_shapes_and_keeps_unknown_keys_inert() {
        let base = manifest("g/1", 1, "x", "/etc");
        // Splices a raw `"key": value` member in after the opening brace.
        let with_raw = |member: &str| base.replacen('{', &format!("{{{member},"), 1);
        let writer = |w: Value| set_field(&base, "writer", w);
        let cases: Vec<(&str, String, bool)> = vec![
            ("array", "[]".into(), false),
            ("duplicate id", with_raw(r#""id":"1""#), false),
            ("duplicate path", with_raw(r#""path":"/x""#), false),
            (
                "duplicate system",
                with_raw(r#""system":"a","system":"b""#),
                false,
            ),
            ("duplicate unknown", with_raw(r#""zz":1,"zz":2"#), false),
            (
                "duplicate writer",
                with_raw(r#""writer":{"host":"a"},"writer":{"host":"b"}"#),
                false,
            ),
            ("Path key", with_raw(r#""Path":"/etc""#), true),
            (
                "writer host only",
                writer(serde_json::json!({"host": "a"})),
                true,
            ),
            (
                "writer full",
                writer(serde_json::json!({"host": "a", "machineId": "m"})),
                true,
            ),
            ("writer null", writer(Value::Null), false),
            ("writer string", writer(serde_json::json!("a")), false),
            (
                "writer no host",
                writer(serde_json::json!({"machineId": "m"})),
                false,
            ),
            (
                "writer host number",
                writer(serde_json::json!({"host": 1})),
                false,
            ),
            (
                "writer duplicate host",
                with_raw(r#""writer":{"host":"a","host":"b"}"#),
                false,
            ),
            (
                "writer extra key",
                writer(serde_json::json!({"host": "a", "x": 1})),
                true,
            ),
            (
                "nested duplicate in unknown key",
                with_raw(r#""zz":{"a":1,"a":2}"#),
                true,
            ),
            (
                "writer machineId null",
                writer(serde_json::json!({"host": "a", "machineId": null})),
                false,
            ),
        ];
        for (name, json, ok) in cases {
            assert_eq!(
                validate_manifest(&json, "g/1").is_ok(),
                ok,
                "{name}: {json}"
            );
        }

        // Duplicates are only checked at the top level and inside `writer`; a
        // repeated key nested in an unknown field collapses to its last value.
        let nested = with_raw(r#""zz":{"a":1,"a":2}"#);
        let out: Value = serde_json::from_str(
            &rewrite_manifest(&nested, "g/1", Path::new("/stage/g/1/payload")).unwrap(),
        )
        .unwrap();
        assert_eq!(out["zz"], serde_json::json!({"a": 2}));

        let pathy = with_raw(r#""Path":"/etc""#);
        let out: Value = serde_json::from_str(
            &rewrite_manifest(&pathy, "g/1", Path::new("/stage/g/1/payload")).unwrap(),
        )
        .unwrap();
        assert_eq!(out["path"], "/stage/g/1/payload");
        assert_eq!(out["Path"], "/etc");
    }

    #[test]
    fn known_fields_match_this_builds_backup_record() {
        let rec = BackupRecord {
            id: "1".into(),
            kind: "k".into(),
            instance: "i".into(),
            created_ms: 1,
            path: "p".into(),
            size_bytes: 1,
            file_count: 1,
            checksum: Some("c".into()),
            note: Some("n".into()),
            system: "s".into(),
            writer: None,
        };
        let Value::Object(obj) = serde_json::to_value(&rec).unwrap() else {
            panic!("not an object");
        };
        let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
        assert_eq!(keys, KNOWN_FIELDS.iter().copied().collect());
    }

    #[test]
    fn validate_manifest_rejects_bad_or_mismatched_ids() {
        let with_id = |id: &str| manifest("g/1", 1, "x", "/p").replace("\"1\"", &format!("{id:?}"));
        assert!(validate_manifest(&with_id("1"), "g/1").is_ok());
        assert!(validate_manifest(&with_id("2"), "g/1").is_err());
        assert!(validate_manifest(&with_id("../1"), "g/1").is_err());
        assert!(validate_manifest(&with_id("a/1"), "g/1").is_err());
        assert!(validate_manifest(&with_id(".."), "g/..").is_err());
        assert!(validate_manifest("{not json", "g/1").is_err());
    }

    // ── reconcile against a directory standing in for the share ──

    /// Mimics what rclone does against SMB: no hashes (only sizes), pulls never
    /// overwrite an existing file, manifests go last on push and first on
    /// removal.
    struct DirRemote {
        root: PathBuf,
        fail_pull: Cell<bool>,
        fail_push: Cell<bool>,
        fail_verify: Cell<bool>,
    }

    impl DirRemote {
        fn new(root: &Path) -> Self {
            Self {
                root: root.to_path_buf(),
                fail_pull: Cell::new(false),
                fail_push: Cell::new(false),
                fail_verify: Cell::new(false),
            }
        }
    }

    fn copy_tree(src: &Path, dst: &Path, overwrite: bool) {
        fs::create_dir_all(dst).unwrap();
        for e in fs::read_dir(src).unwrap() {
            let e = e.unwrap();
            let to = dst.join(e.file_name());
            if e.file_type().unwrap().is_dir() {
                copy_tree(&e.path(), &to, overwrite);
            } else if overwrite || !to.exists() {
                fs::copy(e.path(), to).unwrap();
            }
        }
    }

    fn walk_sizes(root: &Path) -> BTreeMap<String, u64> {
        let mut out = BTreeMap::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(d) = stack.pop() {
            let Ok(rd) = fs::read_dir(&d) else { continue };
            for e in rd {
                let e = e.unwrap();
                if e.file_type().unwrap().is_dir() {
                    stack.push(e.path());
                } else {
                    let rel = e
                        .path()
                        .strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned();
                    out.insert(rel, e.metadata().unwrap().len());
                }
            }
        }
        out
    }

    impl SlotRemote for DirRemote {
        fn list(&self) -> Result<BTreeSet<String>, String> {
            Ok(local_slots(&self.root)?.committed)
        }
        fn push(&self, stage: &Path, slots: &BTreeSet<String>) -> Result<(), String> {
            if self.fail_push.get() {
                return Err("push failed".into());
            }
            for s in slots {
                copy_tree(
                    &stage.join(s).join(PAYLOAD),
                    &self.root.join(s).join(PAYLOAD),
                    true,
                );
            }
            for s in slots {
                fs::copy(
                    stage.join(s).join(MANIFEST),
                    self.root.join(s).join(MANIFEST),
                )
                .unwrap();
            }
            Ok(())
        }
        fn pull_payloads(&self, dest: &Path, slots: &BTreeSet<String>) -> Result<(), String> {
            if self.fail_pull.get() {
                return Err("pull failed".into());
            }
            for s in slots {
                let src = self.root.join(s).join(PAYLOAD);
                if src.is_dir() {
                    copy_tree(&src, &dest.join(s).join(PAYLOAD), false);
                }
            }
            Ok(())
        }
        fn manifest(&self, slot: &str) -> Result<String, String> {
            fs::read_to_string(self.root.join(slot).join(MANIFEST)).map_err(|e| e.to_string())
        }
        fn sizes(&self, slot: &str) -> Result<BTreeMap<String, u64>, String> {
            Ok(walk_sizes(&self.root.join(slot)))
        }
        fn remove(&self, slot: &str) -> Result<(), String> {
            fs::remove_file(self.root.join(slot).join(MANIFEST)).map_err(|e| e.to_string())?;
            fs::remove_dir_all(self.root.join(slot)).map_err(|e| e.to_string())
        }
        fn verify(&self, stage: &Path, slot: &str) -> Result<(), String> {
            if self.fail_verify.get() {
                return Err("checksum mismatch".into());
            }
            let want = payload_sums(&stage.join(slot).join(PAYLOAD))?;
            verify_sums(&self.root.join(slot).join(PAYLOAD), &want)
        }
    }

    fn write_slot_at(root: &Path, slot: &str, body: &str, created_ms: i64) {
        let dir = root.join(slot);
        fs::create_dir_all(dir.join(PAYLOAD)).unwrap();
        fs::write(dir.join(PAYLOAD).join("save.dat"), body).unwrap();
        fs::write(
            dir.join(MANIFEST),
            manifest(slot, created_ms, body, &dir.join(PAYLOAD).to_string_lossy()),
        )
        .unwrap();
    }

    fn write_slot(root: &Path, slot: &str, body: &str) {
        write_slot_at(root, slot, body, 1)
    }

    fn committed(stage: &Path) -> BTreeSet<String> {
        local_slots(stage).unwrap().committed
    }

    fn body(root: &Path, slot: &str) -> String {
        fs::read_to_string(root.join(slot).join("payload/save.dat")).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            backing_key: "s3://h/b/p".into(),
            target: "saves".into(),
            keep_last: 0,
        }
    }

    struct Fleet {
        _tmp: tempfile::TempDir,
        remote: DirRemote,
        a: PathBuf,
        b: PathBuf,
    }

    fn fleet() -> Fleet {
        let tmp = tempfile::tempdir().unwrap();
        let (r, a, b) = (
            tmp.path().join("remote"),
            tmp.path().join("a"),
            tmp.path().join("b"),
        );
        for d in [&r, &a, &b] {
            fs::create_dir_all(d).unwrap();
        }
        Fleet {
            remote: DirRemote::new(&r),
            _tmp: tmp,
            a,
            b,
        }
    }

    impl Fleet {
        fn sync(&self, stage: &Path) -> Result<Outcome, String> {
            reconcile(stage, &binding(), &self.remote)
        }
    }

    #[test]
    fn local_slots_splits_committed_from_in_progress_and_skips_own_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        write_slot(tmp.path(), "g/x/1", "a");
        fs::create_dir_all(tmp.path().join("g/x/2").join(PAYLOAD)).unwrap();
        fs::write(tmp.path().join("g/x/1/payload/manifest.json"), "{}").unwrap();
        write_slot(&tmp.path().join(INCOMING), "g/x/3", "a");
        write_slot(&tmp.path().join(".orca-anything"), "g/x/4", "a");
        fs::write(tmp.path().join(BASELINE), "[]").unwrap();
        let s = local_slots(tmp.path()).unwrap();
        assert_eq!(s.committed, set(&["g/x/1"]));
        assert_eq!(s.in_progress, set(&["g/x/2"]));
    }

    #[test]
    fn stale_stage_sync_never_deletes_another_hosts_new_slot() {
        let f = fleet();
        write_slot(&f.a, "g/a/1", "a1");
        f.sync(&f.a).unwrap();
        f.sync(&f.b).unwrap();
        assert_eq!(committed(&f.b), set(&["g/a/1"]));

        // A adds a slot B has not seen; B then backs up from its stale stage
        // and syncs without any refresh first (the backup.run path).
        write_slot(&f.a, "g/a/2", "a2");
        f.sync(&f.a).unwrap();
        write_slot(&f.b, "g/b/1", "b1");
        f.sync(&f.b).unwrap();

        assert_eq!(committed(&f.remote.root), set(&["g/a/1", "g/a/2", "g/b/1"]));
        assert_eq!(committed(&f.b), set(&["g/a/1", "g/a/2", "g/b/1"]));
    }

    #[test]
    fn prunes_propagate_both_ways() {
        let f = fleet();
        for s in ["g/1", "g/2", "g/3"] {
            write_slot(&f.a, s, s);
        }
        f.sync(&f.a).unwrap();
        f.sync(&f.b).unwrap();

        fs::remove_dir_all(f.b.join("g/1")).unwrap();
        f.sync(&f.b).unwrap();
        assert_eq!(committed(&f.remote.root), set(&["g/2", "g/3"]));

        f.sync(&f.a).unwrap();
        assert_eq!(committed(&f.a), set(&["g/2", "g/3"]));
    }

    #[test]
    fn failed_push_keeps_the_slot_and_retries() {
        let f = fleet();
        write_slot(&f.a, "g/1", "1");
        f.remote.fail_push.set(true);
        assert!(f.sync(&f.a).is_err());
        assert_eq!(committed(&f.a), set(&["g/1"]));
        f.remote.fail_push.set(false);
        f.sync(&f.a).unwrap();
        assert_eq!(committed(&f.remote.root), set(&["g/1"]));
    }

    #[test]
    fn failed_pull_never_turns_unpulled_slots_into_remote_deletes() {
        let f = fleet();
        write_slot(&f.a, "g/a/1", "a1");
        f.sync(&f.a).unwrap();

        write_slot(&f.b, "g/b/1", "b1");
        f.remote.fail_pull.set(true);
        assert!(f.sync(&f.b).is_err());
        assert!(!read_baseline(&f.b, &binding()).contains("g/a/1"));
        assert!(
            !f.b.join("g/a/1").exists(),
            "nothing half-pulled is visible"
        );

        f.remote.fail_pull.set(false);
        f.sync(&f.b).unwrap();
        assert_eq!(committed(&f.remote.root), set(&["g/a/1", "g/b/1"]));
        assert_eq!(committed(&f.b), set(&["g/a/1", "g/b/1"]));
    }

    #[test]
    fn pulled_manifest_path_is_rewritten_to_the_local_payload() {
        let f = fleet();
        write_slot(&f.remote.root, "g/1", "x");
        let m = f.remote.root.join("g/1").join(MANIFEST);
        fs::write(&m, manifest("g/1", 1, "x", "/etc")).unwrap();
        f.sync(&f.b).unwrap();
        let rec: BackupRecord =
            serde_json::from_str(&fs::read_to_string(f.b.join("g/1").join(MANIFEST)).unwrap())
                .unwrap();
        assert_eq!(rec.path, f.b.join("g/1/payload").to_string_lossy());
    }

    #[test]
    fn pulled_manifest_keeps_writer_and_unknown_fields() {
        let f = fleet();
        write_slot(&f.remote.root, "g/1", "x");
        let m = foreign_manifest("g/1", "bragi", "bragi");
        fs::write(f.remote.root.join("g/1").join(MANIFEST), &m).unwrap();
        f.sync(&f.b).unwrap();
        let got: Value =
            serde_json::from_str(&fs::read_to_string(f.b.join("g/1").join(MANIFEST)).unwrap())
                .unwrap();
        let sent: Value = serde_json::from_str(&m).unwrap();
        assert_eq!(got["writer"], sent["writer"]);
        assert_eq!(got["futureField"], sent["futureField"]);
        assert_eq!(
            got["path"],
            f.b.join("g/1/payload").to_string_lossy().as_ref()
        );
        assert!(got.get("system").is_none());
    }

    #[test]
    fn same_id_from_another_writer_is_a_conflict_even_when_otherwise_identical() {
        let f = fleet();
        write_slot(&f.a, "g/1", "x");
        fs::write(
            f.a.join("g/1").join(MANIFEST),
            foreign_manifest("g/1", "bragi", "bragi"),
        )
        .unwrap();
        f.sync(&f.a).unwrap();
        write_slot(&f.b, "g/1", "x");
        fs::write(
            f.b.join("g/1").join(MANIFEST),
            foreign_manifest("g/1", "hemlock", "bragi"),
        )
        .unwrap();
        let err = f.sync(&f.b).unwrap_err();
        assert!(
            err.contains("already exist on the remote with different contents")
                && err.ends_with("not overwritten: g/1"),
            "{err}"
        );

        // The same writer with a different `system`/`path` is the same backup.
        let c = f.b.with_file_name("c");
        write_slot(&c, "g/1", "x");
        let same = set_field(
            &foreign_manifest("g/1", "bragi", "willow"),
            "path",
            Value::String("/elsewhere".into()),
        );
        fs::write(c.join("g/1").join(MANIFEST), same).unwrap();
        f.sync(&c).unwrap();
    }

    #[test]
    fn manifest_stripped_by_an_earlier_pull_is_backfilled_from_the_remote() {
        let f = fleet();
        write_slot(&f.a, "g/1", "x");
        let full = foreign_manifest("g/1", "bragi", "bragi");
        fs::write(f.a.join("g/1").join(MANIFEST), &full).unwrap();
        f.sync(&f.a).unwrap();

        // B holds the copy an earlier pull left: `writer` and unknown keys gone,
        // `path` relative.
        write_slot(&f.b, "g/1", "x");
        let stripped = manifest("g/1", 1, "x", PAYLOAD);
        fs::write(f.b.join("g/1").join(MANIFEST), stripped).unwrap();
        f.sync(&f.b).unwrap();
        let got: Value =
            serde_json::from_str(&fs::read_to_string(f.b.join("g/1").join(MANIFEST)).unwrap())
                .unwrap();
        let sent: Value = serde_json::from_str(&full).unwrap();
        assert_eq!(got["writer"], sent["writer"]);
        assert_eq!(got["futureField"], sent["futureField"]);
        assert_eq!(
            got["path"],
            f.b.join("g/1/payload").to_string_lossy().as_ref()
        );
        assert_eq!(read_baseline(&f.b, &binding()), set(&["g/1"]));

        // A missing KNOWN key is a real difference, not a backfill.
        write_slot(&f.remote.root, "g/2", "y");
        let with_note = set_field(
            &manifest("g/2", 1, "y", "/etc"),
            "note",
            Value::String("n".into()),
        );
        fs::write(f.remote.root.join("g/2").join(MANIFEST), with_note).unwrap();
        write_slot(&f.b, "g/2", "y");
        fs::write(
            f.b.join("g/2").join(MANIFEST),
            manifest("g/2", 1, "y", PAYLOAD),
        )
        .unwrap();
        assert!(f.sync(&f.b).unwrap_err().ends_with("not overwritten: g/2"));
    }

    /// The remote `g/1` carries `writer` and an unknown key over a plain local
    /// manifest whose `path` is `local_path`.
    fn superset_case(
        local_path: impl Fn(&Path) -> String,
        remote_body: &str,
    ) -> (Fleet, Result<Outcome, String>) {
        let f = fleet();
        write_slot(&f.remote.root, "g/1", remote_body);
        fs::write(
            f.remote.root.join("g/1").join(MANIFEST),
            foreign_manifest("g/1", "bragi", "bragi"),
        )
        .unwrap();
        write_slot(&f.b, "g/1", "x");
        let path = local_path(&f.b);
        fs::write(
            f.b.join("g/1").join(MANIFEST),
            manifest("g/1", 1, "x", &path),
        )
        .unwrap();
        let out = f.sync(&f.b);
        (f, out)
    }

    fn local_manifest(stage: &Path, slot: &str) -> Value {
        serde_json::from_str(&fs::read_to_string(stage.join(slot).join(MANIFEST)).unwrap()).unwrap()
    }

    #[test]
    fn a_slot_pulled_from_another_stage_is_backfilled() {
        let (f, out) = superset_case(|_| "/other/stage/g/1/payload".into(), "x");
        out.unwrap();
        assert_eq!(local_manifest(&f.b, "g/1")["writer"]["host"], "bragi");
    }

    #[test]
    fn a_slot_written_here_never_takes_keys_from_the_remote() {
        let (f, out) = superset_case(|b| b.join("g/1/payload").to_string_lossy().into(), "x");
        assert!(out.unwrap_err().ends_with("not overwritten: g/1"));
        assert!(local_manifest(&f.b, "g/1").get("writer").is_none());
    }

    #[test]
    fn backfill_with_different_payload_sizes_is_a_conflict() {
        let (f, out) = superset_case(|_| PAYLOAD.into(), "xx");
        assert!(out.unwrap_err().ends_with("not overwritten: g/1"));
        assert!(local_manifest(&f.b, "g/1").get("writer").is_none());
        assert_eq!(body(&f.b, "g/1"), "x");
    }

    #[test]
    fn backfill_never_touches_local_payload_bytes() {
        // Same sizes, different bytes: verification turns it into a conflict.
        let (f, out) = superset_case(|_| PAYLOAD.into(), "y");
        assert!(out.unwrap_err().contains("different contents"));
        assert_eq!(body(&f.b, "g/1"), "x");
        assert_eq!(body(&f.remote.root, "g/1"), "y");
        assert!(!read_verified(&f.b, &binding()).contains("g/1"));
    }

    #[test]
    fn a_pushed_slot_that_fails_verification_is_removed_and_retried() {
        let f = fleet();
        write_slot(&f.a, "g/1", "one");
        f.remote.fail_verify.set(true);
        assert!(f.sync(&f.a).unwrap_err().contains("failed verification"));
        assert!(!f.remote.root.join("g/1").exists());
        assert!(!read_baseline(&f.a, &binding()).contains("g/1"));
        f.remote.fail_verify.set(false);
        f.sync(&f.a).unwrap();
        assert!(read_verified(&f.a, &binding()).contains("g/1"));
        assert!(read_baseline(&f.a, &binding()).contains("g/1"));
    }

    fn keep_binding(keep_last: usize) -> Binding {
        Binding {
            keep_last,
            ..binding()
        }
    }

    #[test]
    fn retention_keeps_slots_without_churn_and_counts_real_purges() {
        let f = fleet();
        for s in ["g/1", "g/2", "g/3"] {
            write_slot(&f.a, s, s);
        }
        reconcile(&f.a, &keep_binding(2), &f.remote).unwrap();
        for s in ["g/1", "g/2"] {
            fs::remove_dir_all(f.a.join(s)).unwrap();
        }
        // g/1 may go (g/2 and g/3 survive, both verified); g/2 is protected.
        let err = reconcile(&f.a, &keep_binding(2), &f.remote).unwrap_err();
        assert!(err.contains("kept on the remote"), "{err}");
        assert_eq!(committed(&f.remote.root), set(&["g/2", "g/3"]));
        // The protected slot is not pulled back, and stays held next pass.
        assert_eq!(committed(&f.a), set(&["g/3"]));
        let again = reconcile(&f.a, &keep_binding(2), &f.remote).unwrap_err();
        assert!(again.contains("kept on the remote"));
        assert_eq!(committed(&f.a), set(&["g/3"]));
        assert_eq!(committed(&f.remote.root), set(&["g/2", "g/3"]));
    }

    #[test]
    fn pruning_waits_for_unverified_survivors() {
        let remote = set(&["g/1", "g/2", "g/3"]);
        let (ok, held, why) = safe_deletions(&remote, &set(&["g/1"]), 2, &set(&["g/2"]));
        assert!(ok.is_empty());
        assert_eq!(held, set(&["g/1"]));
        assert!(why[0].contains("g/3"));
        let (ok, _, _) = safe_deletions(&remote, &set(&["g/1"]), 2, &set(&["g/2", "g/3"]));
        assert_eq!(ok, set(&["g/1"]));
    }

    #[test]
    fn remote_slot_with_a_bad_manifest_is_not_pulled() {
        let f = fleet();
        write_slot(&f.remote.root, "g/1", "x");
        let m = f.remote.root.join("g/1").join(MANIFEST);
        fs::write(
            &m,
            manifest("g/1", 1, "x", "/p").replace("\"1\"", "\"../../x\""),
        )
        .unwrap();
        write_slot(&f.remote.root, "g/2", "y");
        let err = f.sync(&f.b).unwrap_err();
        assert!(err.contains("g/1"), "{err}");
        assert!(!f.b.join("g/1").exists());
        assert_eq!(committed(&f.b), set(&["g/2"]));
        assert!(!read_baseline(&f.b, &binding()).contains("g/1"));
    }

    #[test]
    fn remote_tampering_never_rewrites_a_local_backup() {
        let f = fleet();
        write_slot(&f.a, "g/1", "original");
        f.sync(&f.a).unwrap();
        f.sync(&f.b).unwrap();
        fs::write(f.remote.root.join("g/1/payload/save.dat"), "tampered").unwrap();
        fs::write(f.remote.root.join("g/1/payload/extra"), "planted").unwrap();
        f.sync(&f.a).unwrap();
        f.sync(&f.b).unwrap();
        for host in [&f.a, &f.b] {
            assert_eq!(body(host, "g/1"), "original");
            assert!(!host.join("g/1/payload/extra").exists());
        }
    }

    #[test]
    fn same_id_from_two_hosts_is_a_conflict_whatever_the_sizes() {
        for (a_body, b_body) in [("from-a", "from-bbbb"), ("from-a", "from-b")] {
            let f = fleet();
            write_slot_at(&f.a, "g/1", a_body, 100);
            f.sync(&f.a).unwrap();
            write_slot_at(&f.b, "g/1", b_body, 200);
            let err = f.sync(&f.b).unwrap_err();
            assert!(err.contains("g/1"), "{err}");
            assert_eq!(body(&f.remote.root, "g/1"), a_body);
            assert_eq!(body(&f.b, "g/1"), b_body);
            // Still flagged on the next pass rather than silently adopted.
            assert!(f.sync(&f.b).is_err());
            assert_eq!(body(&f.b, "g/1"), b_body);
        }
    }

    #[test]
    fn identical_slot_is_adopted_when_the_baseline_was_lost() {
        let f = fleet();
        write_slot(&f.a, "g/1", "1");
        f.sync(&f.a).unwrap();
        f.sync(&f.b).unwrap();
        for host in [&f.a, &f.b] {
            fs::remove_file(host.join(BASELINE)).unwrap();
            f.sync(host).unwrap();
            assert_eq!(read_baseline(host, &binding()), set(&["g/1"]));
        }
    }

    #[test]
    fn nested_slots_are_never_acted_on() {
        let f = fleet();
        write_slot(&f.a, "g/1", "outer");
        write_slot(&f.remote.root, "g/1/inner", "inner");
        let err = f.sync(&f.a).unwrap_err();
        assert!(err.contains("nested"), "{err}");
        assert!(!f.remote.root.join("g/1").join(MANIFEST).exists());
        assert!(!f.a.join("g/1/inner").exists());
        assert_eq!(body(&f.a, "g/1"), "outer");
    }

    #[test]
    fn local_delete_removes_only_the_slots_manifest_and_payload() {
        let f = fleet();
        for s in ["g/1", "g/2", "g/3"] {
            write_slot(&f.a, s, s);
        }
        f.sync(&f.a).unwrap();
        fs::write(f.a.join("g/1/notes.txt"), "keep").unwrap();
        f.remote.remove("g/1").unwrap();
        f.sync(&f.a).unwrap();
        assert!(!f.a.join("g/1").join(MANIFEST).exists());
        assert!(!f.a.join("g/1").join(PAYLOAD).exists());
        assert_eq!(
            fs::read_to_string(f.a.join("g/1/notes.txt")).unwrap(),
            "keep"
        );
        assert!(!f.a.join(TRASH).read_dir().unwrap().any(|_| true));
    }

    #[test]
    fn mass_remote_deletion_is_refused_and_the_stage_survives() {
        let f = fleet();
        let slots: Vec<String> = (0..8).map(|i| format!("g/{i}")).collect();
        for s in &slots {
            write_slot(&f.a, s, s);
        }
        f.sync(&f.a).unwrap();
        for s in &slots[..4] {
            f.remote.remove(s).unwrap();
        }
        let err = f.sync(&f.a).unwrap_err();
        assert!(err.contains("cap"), "{err}");
        assert_eq!(committed(&f.a).len(), 8);
    }

    #[test]
    fn an_emptied_remote_is_refused_and_the_stage_survives() {
        let f = fleet();
        write_slot(&f.a, "g/1", "1");
        f.sync(&f.a).unwrap();
        fs::remove_dir_all(f.remote.root.join("g")).unwrap();
        assert!(f.sync(&f.a).is_err());
        assert_eq!(committed(&f.a), set(&["g/1"]));
    }

    #[test]
    fn a_baseline_for_another_remote_is_ignored() {
        let f = fleet();
        for s in ["g/1", "g/2"] {
            write_slot(&f.a, s, s);
        }
        f.sync(&f.a).unwrap();
        fs::remove_dir_all(f.a.join("g/1")).unwrap();
        let moved = Binding {
            keep_last: 0,
            backing_key: "s3://other/bucket".into(),
            target: "saves".into(),
        };
        reconcile(&f.a, &moved, &f.remote).unwrap();
        // Treated as first contact: nothing purged, the slot comes back.
        assert_eq!(committed(&f.remote.root), set(&["g/1", "g/2"]));
        assert_eq!(committed(&f.a), set(&["g/1", "g/2"]));
    }

    #[test]
    fn an_unparsable_baseline_reads_as_empty() {
        let f = fleet();
        for s in ["g/1", "g/2"] {
            write_slot(&f.a, s, s);
        }
        f.sync(&f.a).unwrap();
        fs::remove_dir_all(f.a.join("g/1")).unwrap();
        fs::write(f.a.join(BASELINE), "{garbage").unwrap();
        f.sync(&f.a).unwrap();
        assert_eq!(committed(&f.remote.root), set(&["g/1", "g/2"]));
    }

    #[test]
    fn invalid_local_manifest_is_reported_and_never_pushed() {
        let f = fleet();
        write_slot(&f.a, "g/1", "bad");
        fs::write(f.a.join("g/1").join(MANIFEST), "{}").unwrap();
        write_slot(&f.a, "g/2", "good");
        let err = f.sync(&f.a).unwrap_err();
        assert!(err.contains("g/1"), "{err}");
        assert_eq!(committed(&f.remote.root), set(&["g/2"]));
    }

    #[test]
    fn the_stage_lock_is_exclusive() {
        let tmp = tempfile::tempdir().unwrap();
        let held = StageLock::acquire(tmp.path(), Duration::from_secs(1)).unwrap();
        assert!(StageLock::acquire(tmp.path(), Duration::from_millis(100)).is_err());
        drop(held);
        assert!(StageLock::acquire(tmp.path(), Duration::from_millis(100)).is_ok());
    }

    #[test]
    fn in_progress_slot_is_never_pulled_into() {
        let f = fleet();
        write_slot(&f.a, "g/1", "theirs");
        f.sync(&f.a).unwrap();
        fs::create_dir_all(f.b.join("g/1").join(PAYLOAD)).unwrap();
        fs::write(f.b.join("g/1/payload/mine.dat"), "mine").unwrap();
        f.sync(&f.b).unwrap();
        assert!(!f.b.join("g/1/payload/save.dat").exists());
        assert!(!f.b.join("g/1").join(MANIFEST).exists());
    }

    /// The real rclone command lines (filters over stdin, two-pass push,
    /// ignore-existing pull, lsf listing, cat, removal) against a plain
    /// directory standing in for the bucket, without the crypt layer. Needs `rclone` on PATH or
    /// `ORCA_RCLONE_BIN`.
    #[test]
    #[ignore = "needs an rclone binary"]
    fn rclone_reconcile_against_a_local_dir() {
        let bin = std::env::var("ORCA_RCLONE_BIN")
            .ok()
            .or_else(|| plugin_toolkit::path::which("rclone"))
            .expect("rclone on PATH or ORCA_RCLONE_BIN");
        let f = fleet();
        let r = RcloneRemote {
            rclone: Rclone::bare(PathBuf::from(&bin)),
            root: f.remote.root.to_string_lossy().into_owned(),
        };
        let sync = |stage: &Path| reconcile(stage, &binding(), &r);
        for s in ["g/[EU] a/1", "g/[EU] a/2", "g/[EU] a/3"] {
            write_slot(&f.a, s, s);
        }
        sync(&f.a).unwrap();
        sync(&f.b).unwrap();
        assert_eq!(
            committed(&f.b),
            set(&["g/[EU] a/1", "g/[EU] a/2", "g/[EU] a/3"])
        );
        let rec: BackupRecord = serde_json::from_str(
            &fs::read_to_string(f.b.join("g/[EU] a/1").join(MANIFEST)).unwrap(),
        )
        .unwrap();
        assert_eq!(rec.path, f.b.join("g/[EU] a/1/payload").to_string_lossy());

        fs::remove_dir_all(f.b.join("g/[EU] a/1")).unwrap();
        write_slot(&f.b, "g/b/1", "b1");
        sync(&f.b).unwrap();
        sync(&f.a).unwrap();
        let want = set(&["g/[EU] a/2", "g/[EU] a/3", "g/b/1"]);
        assert_eq!(committed(&f.remote.root), want);
        assert_eq!(committed(&f.a), want);

        fs::write(f.remote.root.join("g/b/1/payload/save.dat"), "XX").unwrap();
        sync(&f.a).unwrap();
        assert_eq!(body(&f.a, "g/b/1"), "b1");

        write_slot_at(&f.a, "g/c/1", "from-a", 1);
        write_slot_at(&f.b, "g/c/1", "from-b", 2);
        sync(&f.a).unwrap();
        assert!(sync(&f.b).is_err());
        fs::remove_file(f.b.join(BASELINE)).unwrap();
        assert!(sync(&f.b).unwrap_err().contains("g/c/1"));
        assert!(r.remove("g/missing").is_ok());
    }

    /// End-to-end against a real bucket, encrypted. Run with:
    /// `ORCA_S3_LIVE_ENDPOINT=… ORCA_S3_LIVE_REGION=… ORCA_S3_LIVE_BUCKET=… \
    ///  ORCA_S3_LIVE_PREFIX=… ORCA_S3_LIVE_KEY_ID=… ORCA_S3_LIVE_SECRET=… \
    ///  cargo test -- --ignored live_`
    #[test]
    #[ignore = "needs rclone and a writable S3-compatible bucket"]
    fn live_reconcile_round_trips_through_a_real_bucket() {
        let var = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("set {k}"));
        let bin = PathBuf::from(plugin_toolkit::path::which("rclone").expect("rclone on PATH"));
        let conn = S3Conn {
            endpoint: var("ORCA_S3_LIVE_ENDPOINT"),
            region: var("ORCA_S3_LIVE_REGION"),
            path_style: true,
            storage_class: None,
            access_key_id: var("ORCA_S3_LIVE_KEY_ID"),
            secret_access_key: var("ORCA_S3_LIVE_SECRET"),
            bucket: var("ORCA_S3_LIVE_BUCKET"),
            prefix: var("ORCA_S3_LIVE_PREFIX"),
        };
        let remote = RcloneRemote {
            rclone: Rclone::connect(bin, &conn, "live-test-password", "live-test-salt").unwrap(),
            root: CRYPT_ROOT.to_string(),
        };
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        write_slot(a.path(), "live/1", "one");
        reconcile(a.path(), &binding(), &remote).unwrap();
        reconcile(b.path(), &binding(), &remote).unwrap();
        assert!(committed(b.path()).contains("live/1"));
        write_slot(a.path(), "live/2", "two");
        fs::remove_dir_all(a.path().join("live/1")).unwrap();
        reconcile(a.path(), &binding(), &remote).unwrap();
        assert!(!remote.list().unwrap().contains("live/1"));
        remote.remove("live/2").unwrap();
    }

    #[test]
    fn synced_slots_from_before_verification_get_verified() {
        let f = fleet();
        write_slot(&f.a, "g/1", "one");
        f.sync(&f.a).unwrap();
        write_verified(
            &f.a,
            &Binding {
                target: "elsewhere".into(),
                ..binding()
            },
            &BTreeSet::from(["g/1".to_string()]),
        )
        .unwrap();
        assert!(read_verified(&f.a, &binding()).is_empty());
        f.sync(&f.a).unwrap();
        assert!(read_verified(&f.a, &binding()).contains("g/1"));
    }

    #[test]
    fn restore_scratch_is_private_and_under_state() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let d = restore_scratch(tmp.path()).unwrap();
        assert!(d.starts_with(tmp.path()));
        assert_eq!(
            fs::metadata(&d).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(d.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    #[test]
    fn local_drops_keep_the_newest_and_wait_for_verified_remote() {
        let local = set(&["g/1", "g/2", "g/3"]);
        let remote = set(&["g/4"]);
        let (ok, kept, why) =
            safe_local_deletions(&local, &remote, &set(&["g/1", "g/3"]), 1, &set(&[]));
        assert!(ok.is_empty());
        assert_eq!(kept, set(&["g/1", "g/3"]));
        assert!(why.iter().any(|w| w.contains("g/4")), "{why:?}");
        let (ok, kept, _) =
            safe_local_deletions(&local, &remote, &set(&["g/1", "g/3"]), 1, &set(&["g/4"]));
        assert_eq!(ok, set(&["g/1"]));
        assert_eq!(kept, set(&["g/3"]));
    }

    #[test]
    fn a_failed_verify_never_removes_another_hosts_slot() {
        let f = fleet();
        write_slot(&f.a, "g/1", "one");
        f.remote.fail_verify.set(true);
        // Another host's manifest is already at the path when we verify.
        let other = f.remote.root.join("g/1");
        fs::create_dir_all(other.join(PAYLOAD)).unwrap();
        fs::write(
            other.join(MANIFEST),
            foreign_manifest("g/1", "bragi", "bragi"),
        )
        .unwrap();
        let err = f.sync(&f.a).unwrap_err();
        assert!(!err.contains("failed verification"), "{err}");
        assert!(other.join(MANIFEST).exists());
    }
}
