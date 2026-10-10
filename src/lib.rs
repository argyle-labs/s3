//! S3-compatible object-store integration. A *thin* domain adapter: it owns only
//! what is S3-specific — the bucket/endpoint/region/credentials config grammar,
//! selecting and launching a userspace FUSE mount tool (`mountpoint-s3`,
//! `rclone mount`, `goofys`), and tearing that mount down — and reaches
//! everything generic (the `storage` domain model, the serve loop, process
//! spawning) through the shared `plugin_toolkit` surface.
//!
//! ## How s3 diverges from nfs/smb
//!
//! nfs and smb are **kernel mounts** realized through core's autofs applier
//! ([`MountStyle::KernelMount`]). s3 is a [`MountStyle::UserspaceProcess`]: the
//! bucket is exposed by a long-lived userspace FUSE daemon that this backend
//! launches and supervises, *not* a kernel mount table entry. There is no
//! autofs, no source failover, and no stale-NFS-handle recovery
//! (`RecoverStale`) — an object store has none of those semantics. `usage` is an
//! S3 API call rather than `statvfs`, and [`StorageKind`] is [`StorageKind::Object`].
//!
//! ## The `mount()` entry point
//!
//! Per the locked Phase 1 decision, the trait's `mount(id, target)` method — a
//! vestigial no-op for kernel-mount backends (autofs owns their mechanics) — is
//! the home for a [`MountStyle::UserspaceProcess`] backend's helper-process path.
//! s3 implements it: it launches the configured FUSE tool at `target`.
//!
//! ## Credential safety
//!
//! S3 access-key / secret-key material arrives as a [`SecretRef`] the secrets
//! domain resolves; the resolved secret is passed to the FUSE tool through its
//! environment / credentials file, never rendered into the world-readable option
//! string or logged. `validate_spec` rejects a spec that declares inline secret
//! material in the option string.

pub mod backup_target;
pub mod rclone;
pub mod tools;

use std::path::Path;
use std::sync::Arc;

use plugin_toolkit::orca_async;
use plugin_toolkit::path::which;
use plugin_toolkit::prelude::*;
use plugin_toolkit::process::Command;
use plugin_toolkit::storage::{
    Capability, MountOutcome, MountSpec, MountStyle, NormalizedSpec, OptionSet, SecretRef, Share,
    StorageBackend, StorageError, StorageKind,
};

/// S3 tool / transport errors. Expressed through the orca-native
/// `#[orca_error]` abstraction — the plugin names no error crate; the macro
/// emits `Display` + `std::error::Error` (with the `Io` source chain) + the
/// `From<std::io::Error>` conversion.
#[orca_error]
pub enum S3Error {
    #[orca(display = "required FUSE mount tool not found on PATH: {0}")]
    MissingTool(String),
    #[orca(display = "s3 mount tool failed: {tool} (exit {code:?}): {stderr}")]
    ToolFailed {
        tool: String,
        code: Option<i32>,
        stderr: String,
    },
    #[orca(display = "io: {0}", from)]
    Io(std::io::Error),
    #[orca(display = "unsupported on this platform")]
    Unsupported,
}

/// The userspace FUSE mount tool that realizes the object mount. Each maps a
/// bucket onto a local mountpoint as a long-lived process; the backend picks one
/// per the declared `tool=` option (defaulting to [`MountTool::MountpointS3`]).
#[orca_struct]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[orca(rename_all = "kebab-case")]
pub enum MountTool {
    /// AWS's `mountpoint-s3` (binary: `mount-s3`).
    MountpointS3,
    /// `rclone mount` against an S3 remote.
    Rclone,
    /// `goofys`.
    Goofys,
}

impl MountTool {
    /// Parse the declared `tool=` option value. Unknown values are rejected at
    /// declare time so a typo surfaces before a mount is ever attempted.
    fn parse(s: &str) -> Result<Self, StorageError> {
        match s {
            "mountpoint-s3" | "mount-s3" => Ok(MountTool::MountpointS3),
            "rclone" => Ok(MountTool::Rclone),
            "goofys" => Ok(MountTool::Goofys),
            other => Err(StorageError::Other(format!(
                "s3: unsupported mount tool `{other}` (accepted: mountpoint-s3, rclone, goofys)"
            ))),
        }
    }

    /// The executable this tool invokes, checked against `PATH` before a mount.
    fn binary(self) -> &'static str {
        match self {
            MountTool::MountpointS3 => "mount-s3",
            MountTool::Rclone => "rclone",
            MountTool::Goofys => "goofys",
        }
    }

    fn as_option_value(self) -> &'static str {
        match self {
            MountTool::MountpointS3 => "mountpoint-s3",
            MountTool::Rclone => "rclone",
            MountTool::Goofys => "goofys",
        }
    }
}

/// How bucket requests are addressed. Every S3-compatible service accepts one or
/// both; which is configuration, never inferred from the endpoint.
#[orca_struct]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[orca(rename_all = "kebab-case")]
pub enum Addressing {
    /// `https://endpoint/bucket/key`.
    #[default]
    Path,
    /// `https://bucket.endpoint/key`.
    VirtualHost,
}

impl Addressing {
    fn parse(s: &str) -> Result<Self, StorageError> {
        match s {
            "path" => Ok(Addressing::Path),
            "virtual-host" => Ok(Addressing::VirtualHost),
            other => Err(StorageError::Other(format!(
                "s3: unsupported addressing `{other}` (accepted: path, virtual-host)"
            ))),
        }
    }

    fn as_option_value(self) -> &'static str {
        match self {
            Addressing::Path => "path",
            Addressing::VirtualHost => "virtual-host",
        }
    }
}

/// The validated S3 mount configuration parsed out of a [`MountSpec`]. The
/// `storage` contract has no typed `OptionSet::S3` variant, so the backend owns
/// this grammar itself and normalizes the raw option string into it; the
/// normalized spec carries the options back through as [`OptionSet::Raw`] (the
/// canonicalized string) so the wire contract is unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3Config {
    /// The bucket (S3 `source`, e.g. `s3://my-bucket/prefix` or `my-bucket`).
    pub bucket: String,
    /// Key prefix inside the bucket, without leading/trailing `/`; empty for the root.
    pub prefix: String,
    /// S3-compatible endpoint URL (`http://` or `https://`).
    pub endpoint: String,
    /// Region (`us-east-1`, `auto`, …).
    pub region: String,
    pub addressing: Addressing,
    /// Storage class for written objects; the provider default when unset.
    pub storage_class: Option<String>,
    /// Userspace FUSE tool that realizes the mount.
    pub tool: MountTool,
    /// Access-key id (non-secret half of the credential pair).
    pub access_key_id: String,
    /// Secret access key, resolved by the secrets domain from a [`SecretRef`].
    /// Never rendered into the option string or logged.
    pub secret_access_key: SecretRef,
    /// Extra tool-specific options, preserved verbatim and order-stable.
    pub extra: Vec<String>,
}

/// Normalize a bucket source into a bare bucket name, accepting either the bare
/// name or the `s3://bucket` URL form. Rejects an empty bucket.
fn normalize_bucket(source: &str) -> Result<(String, String), StorageError> {
    let s = source.trim();
    let s = s.strip_prefix("s3://").unwrap_or(s);
    let (bucket, prefix) = s.split_once('/').unwrap_or((s, ""));
    let bucket = bucket.trim();
    if bucket.is_empty() {
        return Err(StorageError::Other("s3 bucket is empty".into()));
    }
    validate_bucket_name(bucket)?;
    let prefix: Vec<&str> = prefix.split('/').filter(|c| !c.is_empty()).collect();
    if prefix.iter().any(|c| *c == "." || *c == "..") {
        return Err(StorageError::Other(
            "s3 prefix must not contain . or ..".into(),
        ));
    }
    Ok((bucket.to_string(), prefix.join("/")))
}

/// Option keys that carry secret material, which must arrive as a `SecretRef`.
fn is_secret_option(key: &str) -> bool {
    let k = key
        .trim_start_matches('-')
        .to_ascii_lowercase()
        .replace('-', "_");
    k.contains("secret")
        || k.contains("session_token")
        || k.contains("password")
        || k.contains("passwd")
        || k == "key"
        || k == "token"
        || (k.ends_with("_key") && k != "access_key")
}

/// An `http(s)://host[...]` URL with no embedded credentials.
pub(crate) fn validate_endpoint(endpoint: &str) -> Result<(), StorageError> {
    let Some(rest) = endpoint
        .strip_prefix("https://")
        .or_else(|| endpoint.strip_prefix("http://"))
    else {
        // The value is not echoed: a malformed one may carry credentials.
        return Err(StorageError::Other(
            "s3: `endpoint=` must be an http:// or https:// URL".into(),
        ));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return Err(StorageError::Other(
            "s3: the endpoint must not embed credentials (user@host); use access_key and the credential SecretRef"
                .into(),
        ));
    }
    if authority.is_empty() {
        return Err(StorageError::Other("s3: `endpoint=` has no host".into()));
    }
    Ok(())
}

/// S3 bucket naming rules: 3-63 characters of lowercase letters, digits, `.`
/// and `-`; alphanumeric at both ends; no `..`; not shaped like an IPv4 address.
pub(crate) fn validate_bucket_name(b: &str) -> Result<(), StorageError> {
    let bad = |why: &str| {
        Err(StorageError::Other(format!(
            "s3: invalid bucket name `{b}`: {why}"
        )))
    };
    if !(3..=63).contains(&b.len()) {
        return bad("must be 3-63 characters");
    }
    if !b
        .bytes()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-')
    {
        return bad("only lowercase letters, digits, `.` and `-` are allowed");
    }
    let alnum = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    if !alnum(b.as_bytes()[0]) || !alnum(b.as_bytes()[b.len() - 1]) {
        return bad("must start and end with a letter or digit");
    }
    if b.contains("..") {
        return bad("must not contain `..`");
    }
    if b.split('.').count() == 4 && b.split('.').all(|p| p.parse::<u8>().is_ok()) {
        return bad("must not be formatted as an IP address");
    }
    Ok(())
}

/// Parse + validate an S3 mount spec into a typed [`S3Config`], enforcing the
/// backend's grammar: bucket (from `source`), and `endpoint=` / `region=` /
/// `access_key=` from the option string are all required; the secret access key
/// arrives as the spec's `credential` [`SecretRef`]. A `tool=` selects the FUSE
/// helper (default `mountpoint-s3`). Inline secret material in the option string
/// is rejected — the secret is a `SecretRef`, never a plaintext option.
pub fn validate_s3_config(spec: &MountSpec) -> Result<S3Config, StorageError> {
    let (bucket, prefix) = normalize_bucket(&spec.source)?;

    let mut endpoint: Option<String> = None;
    let mut region: Option<String> = None;
    let mut addressing = Addressing::default();
    let mut storage_class: Option<String> = None;
    let mut access_key_id: Option<String> = None;
    let mut tool = MountTool::MountpointS3;
    let mut extra: Vec<String> = Vec::new();

    let raw = spec.options.as_deref().unwrap_or("");
    for opt in raw.split(',').map(str::trim).filter(|o| !o.is_empty()) {
        let (key, value) = match opt.split_once('=') {
            Some((k, v)) => (k.trim(), Some(v.trim().to_string())),
            None => (opt, None),
        };
        match (key, value) {
            ("endpoint", Some(v)) => endpoint = Some(v),
            ("region", Some(v)) => region = Some(v),
            ("addressing", Some(v)) => addressing = Addressing::parse(&v)?,
            ("storage_class", Some(v)) if !v.is_empty() => storage_class = Some(v),
            ("access_key" | "access_key_id", Some(v)) => access_key_id = Some(v),
            ("tool", Some(v)) => tool = MountTool::parse(&v)?,
            // The secret key must never be declared inline in the store — it is a
            // secrets-domain `SecretRef` carried in the spec's `credential`.
            (k, _) if is_secret_option(k) => {
                return Err(StorageError::Other(
                    "s3: the secret access key must be supplied as a credential SecretRef, \
                     never as an inline option"
                        .to_string(),
                ));
            }
            // Unknown-but-legal tool option: preserve verbatim, order-stable.
            _ => extra.push(opt.to_string()),
        }
    }

    let endpoint = endpoint.ok_or_else(|| {
        StorageError::Other("s3: `endpoint=` is required in the mount options".into())
    })?;
    validate_endpoint(&endpoint)?;
    let region = region.filter(|r| !r.is_empty()).ok_or_else(|| {
        StorageError::Other("s3: `region=` is required in the mount options".into())
    })?;
    let access_key_id = access_key_id.ok_or_else(|| {
        StorageError::Other("s3: `access_key=` is required in the mount options".into())
    })?;
    let secret_access_key = spec.credential.clone().ok_or_else(|| {
        StorageError::Other("s3: a credential SecretRef (the secret access key) is required".into())
    })?;

    Ok(S3Config {
        bucket,
        prefix,
        endpoint,
        region,
        addressing,
        storage_class,
        tool,
        access_key_id,
        secret_access_key,
        extra,
    })
}

/// Render a validated [`S3Config`] back into the canonical, comma-joined option
/// string. CREDENTIAL SAFETY: the secret access key ([`SecretRef`]) is NEVER
/// rendered — only the non-secret `endpoint` / `region` / `access_key` / `tool`
/// and passthrough `extra` appear. The access-key *id* is non-secret (it is not
/// a credential on its own) and is safe to render.
pub fn render_s3_options(cfg: &S3Config) -> String {
    let mut parts = vec![
        format!("endpoint={}", cfg.endpoint),
        format!("region={}", cfg.region),
        format!("addressing={}", cfg.addressing.as_option_value()),
        format!("access_key={}", cfg.access_key_id),
        format!("tool={}", cfg.tool.as_option_value()),
    ];
    if let Some(sc) = &cfg.storage_class {
        parts.push(format!("storage_class={sc}"));
    }
    parts.extend(cfg.extra.iter().cloned());
    parts.join(",")
}

/// rclone's `s3` backend configured entirely from env, so no rclone config file
/// is read or written. `provider=Other` keeps rclone generic: endpoint, region and
/// addressing come only from `cfg`. `secret` is the resolved secret access key.
pub fn rclone_env(cfg: &S3Config, secret: &str) -> Vec<(String, String)> {
    let mut env = vec![
        ("RCLONE_CONFIG".to_string(), "/dev/null".to_string()),
        ("RCLONE_S3_PROVIDER".to_string(), "Other".to_string()),
        ("RCLONE_S3_ENV_AUTH".to_string(), "false".to_string()),
        ("RCLONE_S3_ENDPOINT".to_string(), cfg.endpoint.clone()),
        ("RCLONE_S3_REGION".to_string(), cfg.region.clone()),
        (
            "RCLONE_S3_FORCE_PATH_STYLE".to_string(),
            (cfg.addressing == Addressing::Path).to_string(),
        ),
        (
            "RCLONE_S3_ACCESS_KEY_ID".to_string(),
            cfg.access_key_id.clone(),
        ),
        (
            "RCLONE_S3_SECRET_ACCESS_KEY".to_string(),
            secret.to_string(),
        ),
    ];
    if let Some(sc) = &cfg.storage_class {
        env.push(("RCLONE_S3_STORAGE_CLASS".to_string(), sc.clone()));
    }
    env
}

/// `:s3:bucket[/prefix]`, the on-the-fly remote `rclone_env` configures.
pub fn rclone_remote(cfg: &S3Config) -> String {
    if cfg.prefix.is_empty() {
        format!(":s3:{}", cfg.bucket)
    } else {
        format!(":s3:{}/{}", cfg.bucket, cfg.prefix)
    }
}

// ── storage domain backend ──────────────────────────────────────────────────

/// S3-compatible object-store backend for the `storage` domain.
///
/// [`StorageKind::Object`], [`MountStyle::UserspaceProcess`]. Capabilities:
/// [`Capability::List`], [`Capability::Usage`], [`Capability::Mount`],
/// [`Capability::Unmount`]. It does NOT advertise `RecoverStale` (no stale-handle
/// semantics) and carries no source failover.
pub struct S3Backend {
    name: String,
}

impl S3Backend {
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into() }
    }
}

impl Default for S3Backend {
    fn default() -> Self {
        Self::new("s3")
    }
}

/// The program, argv and environment that mount `cfg` at `target`. Pure, so
/// each tool's invocation is testable. Secrets ride the environment only.
#[derive(Clone, PartialEq, Eq)]
pub struct MountInvocation {
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
}

/// Environment values are credentials (secret key, crypt and session material),
/// so Debug prints only their names.
impl std::fmt::Debug for MountInvocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let env: Vec<String> = self
            .env
            .iter()
            .map(|(k, _)| format!("{k}=<redacted>"))
            .collect();
        f.debug_struct("MountInvocation")
            .field("program", &self.program)
            .field("args", &self.args)
            .field("env", &env)
            .finish()
    }
}

pub fn mount_invocation(cfg: &S3Config, target: &str, secret: &str) -> MountInvocation {
    let mut args: Vec<String> = Vec::new();
    let mut env: Vec<(String, String)> = Vec::new();
    match cfg.tool {
        MountTool::MountpointS3 => {
            args.extend([
                cfg.bucket.clone(),
                target.to_string(),
                "--endpoint-url".into(),
                cfg.endpoint.clone(),
                "--region".into(),
                cfg.region.clone(),
            ]);
            if cfg.addressing == Addressing::Path {
                args.push("--force-path-style".into());
            }
            if !cfg.prefix.is_empty() {
                args.extend(["--prefix".into(), format!("{}/", cfg.prefix)]);
            }
            if let Some(sc) = &cfg.storage_class {
                args.extend(["--storage-class".into(), sc.clone()]);
            }
            args.extend(cfg.extra.iter().cloned());
        }
        MountTool::Rclone => {
            // Endpoint, region, addressing, storage class and credentials ride `rclone_env`.
            args.extend(["mount".into(), rclone_remote(cfg), target.to_string()]);
            args.extend(cfg.extra.iter().cloned());
            env = rclone_env(cfg, secret);
        }
        MountTool::Goofys => {
            args.extend([
                "--endpoint".into(),
                cfg.endpoint.clone(),
                "--region".into(),
                cfg.region.clone(),
            ]);
            if cfg.addressing == Addressing::VirtualHost {
                args.push("--subdomain".into());
            }
            if let Some(sc) = &cfg.storage_class {
                args.extend(["--storage-class".into(), sc.clone()]);
            }
            args.extend(cfg.extra.iter().cloned());
            let bucket = if cfg.prefix.is_empty() {
                cfg.bucket.clone()
            } else {
                format!("{}:{}", cfg.bucket, cfg.prefix)
            };
            args.extend([bucket, target.to_string()]);
        }
    }
    if cfg.tool != MountTool::Rclone {
        // The AWS SDK convention both mountpoint-s3 and goofys read.
        env = vec![
            ("AWS_ACCESS_KEY_ID".into(), cfg.access_key_id.clone()),
            ("AWS_SECRET_ACCESS_KEY".into(), secret.to_string()),
        ];
    }
    MountInvocation {
        program: cfg.tool.binary().to_string(),
        args,
        env,
    }
}

/// Launch the configured FUSE tool. Returns once spawned; supervision of the
/// long-lived process is orca core's UserspaceProcess applier.
///
/// `secret` is the resolved secret access key; until core resolves the
/// `SecretRef` before calling the backend, callers pass its inner string.
async fn spawn_mount(cfg: &S3Config, target: &str, secret: &str) -> Result<(), S3Error> {
    let inv = mount_invocation(cfg, target, secret);
    which(&inv.program).ok_or_else(|| S3Error::MissingTool(inv.program.clone()))?;
    let mut cmd = Command::new(&inv.program);
    for a in &inv.args {
        cmd = cmd.arg(a);
    }
    for (k, v) in &inv.env {
        cmd = cmd.env(k, v);
    }
    cmd.spawn()?;
    Ok(())
}

/// Tear down a userspace FUSE mount at `target` via `fusermount -u` (Linux) or
/// `umount` (macOS / fallback). Unmounting the FUSE filesystem signals the
/// supervising daemon to exit.
async fn teardown_mount(target: &str) -> Result<(), S3Error> {
    #[cfg(target_os = "linux")]
    let (tool, args): (&str, Vec<&str>) = ("fusermount", vec!["-u", target]);
    #[cfg(not(target_os = "linux"))]
    let (tool, args): (&str, Vec<&str>) = ("umount", vec![target]);

    which(tool).ok_or_else(|| S3Error::MissingTool(tool.to_string()))?;
    let out = Command::new(tool).args(&args).output().await?;
    if out.status.success {
        Ok(())
    } else {
        Err(S3Error::ToolFailed {
            tool: tool.to_string(),
            code: out.status.code,
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

#[orca_async]
impl StorageBackend for S3Backend {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> StorageKind {
        StorageKind::Object
    }

    fn capabilities(&self) -> Vec<Capability> {
        vec![
            Capability::List,
            Capability::Usage,
            Capability::Mount,
            Capability::Unmount,
        ]
    }

    fn endpoint(&self) -> String {
        "s3://local".to_string()
    }

    /// s3 is realized by a supervised userspace FUSE process, not a kernel mount.
    fn mount_style(&self) -> MountStyle {
        MountStyle::UserspaceProcess
    }

    /// Parse + validate the S3 mount spec (bucket, endpoint, region, access key,
    /// credential SecretRef, tool selection), rejecting a spec that is missing a
    /// required field or that declares inline secret material. The normalized
    /// spec carries the canonicalized option string back through as
    /// [`OptionSet::Raw`] (the contract has no typed S3 option variant).
    async fn validate_spec(&self, spec: &MountSpec) -> Result<NormalizedSpec, StorageError> {
        let cfg = validate_s3_config(spec)?;
        Ok(NormalizedSpec {
            backend: spec.backend.clone(),
            target: spec.target.clone(),
            fstype: "fuse.s3".to_string(),
            source: cfg.bucket.clone(),
            failover_sources: Vec::new(), // object stores have no source failover
            options: OptionSet::Raw {
                options: Some(render_s3_options(&cfg)),
            },
            credential: spec.credential.clone(),
            secret_file: None, // s3 auth rides the credential SecretRef; no on-disk secret file
            remount_policy: spec.remount_policy.clone(),
            enabled: spec.enabled,
        })
    }

    /// Bring the object mount up at `target` by launching the configured FUSE
    /// tool. `id` is the declarative option string (the same grammar
    /// `validate_spec` accepts) so this method is self-contained until core's
    /// UserspaceProcess applier passes a normalized spec through.
    ///
    /// NOTE: the resolved secret is taken from the parsed [`SecretRef`]'s inner
    /// string. Once orca core resolves the SecretRef through the secrets domain
    /// before invoking the backend, that resolved value flows in here unchanged.
    async fn mount(&self, id: &str, target: &str) -> Result<MountOutcome, StorageError> {
        // `id` carries the declarative spec: bucket in `source` position is not
        // available here, so callers pass the option string; the backend still
        // needs a bucket. We accept `id` as `"<bucket>;<options>"` — bucket, then
        // a `;`, then the option string — so `mount` is drivable standalone.
        let (bucket, options) = match id.split_once(';') {
            Some((b, o)) => (b.to_string(), o.to_string()),
            None => (id.to_string(), String::new()),
        };
        let spec = MountSpec {
            backend: self.name.clone(),
            target: target.to_string(),
            fstype: "fuse.s3".to_string(),
            source: bucket,
            failover_sources: Vec::new(),
            options: Some(options),
            credential: None,
            remount_policy: None,
            enabled: true,
        };
        let cfg = validate_s3_config(&spec)?;
        let secret = cfg.secret_access_key.0.clone();
        spawn_mount(&cfg, target, &secret)
            .await
            .map_err(|e| StorageError::Transport(e.to_string()))?;
        Ok(MountOutcome {
            target: target.to_string(),
            mounted: true,
            recovered: false,
            detail: Some(format!(
                "launched {} FUSE mount",
                cfg.tool.as_option_value()
            )),
        })
    }

    async fn unmount(&self, target: &str) -> Result<MountOutcome, StorageError> {
        teardown_mount(target)
            .await
            .map_err(|e| StorageError::Other(format!("unmount {target}: {e}")))?;
        Ok(MountOutcome {
            target: target.to_string(),
            mounted: false,
            recovered: false,
            detail: None,
        })
    }

    /// Report the object mount(s) this backend manages. It reads the live kernel
    /// mount table filtered to FUSE-S3 filesystem types via the shared storage
    /// primitive, so a mount launched by this backend shows up as a share.
    async fn list_shares(&self) -> Result<Vec<Share>, StorageError> {
        // FUSE-S3 mounts appear in the mount table with a `fuse.*` fstype
        // (`fuse.mount-s3`, `fuse.rclone`, `fuse.goofys`). Enumerate them.
        const S3_FUSE_FSTYPES: &[&str] = &[
            "fuse.mount-s3",
            "fuse.rclone",
            "fuse.goofys",
            "fuse.s3",
            "fuse",
        ];
        let mounts = plugin_toolkit::storage::mount_table_of(S3_FUSE_FSTYPES)
            .map_err(|e| StorageError::Transport(e.to_string()))?;
        Ok(mounts
            .into_iter()
            .map(|m| Share {
                id: m.mountpoint.clone(),
                source: m.source,
                target: Some(m.mountpoint),
                fstype: m.fstype,
                mounted: true,
            })
            .collect())
    }

    /// Capacity/usage for an object mount. Object stores expose usage through the
    /// S3 API (e.g. summing object sizes / bucket metrics), NOT `statvfs` against
    /// the FUSE mount — a FUSE-S3 filesystem reports a synthetic, meaningless
    /// `statvfs`. A real S3 API client is out of scope for this phase; wiring one
    /// is the documented follow-up. Until then this is a fail-closed stub.
    async fn usage(&self, id: &str) -> Result<plugin_toolkit::storage::Usage, StorageError> {
        let _ = Path::new(id);
        Err(StorageError::Other(format!(
            "s3 usage for `{id}` requires an S3 API client (list-objects / bucket metrics); \
             not implemented in this phase — see README"
        )))
    }
}

/// Register the s3 storage backend with the process-global `storage` registry.
/// Retained for the `rlib` shape (in-process embedding / tests); the subprocess
/// plugin path contributes the backend via the serve loop's `backends()` seam
/// instead.
pub fn bootstrap() {
    plugin_toolkit::storage::register_backend(Arc::new(S3Backend::default()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugin_toolkit::serde_json;

    /// Build an S3 `MountSpec` for the grammar tests. `options` is the raw
    /// declared option string; `credential` is the secret-access-key `SecretRef`.
    fn s3_spec(source: &str, options: Option<&str>, credential: Option<&str>) -> MountSpec {
        MountSpec {
            backend: "s3".into(),
            target: "/mnt/objects".into(),
            fstype: "fuse.s3".into(),
            source: source.into(),
            failover_sources: vec![],
            options: options.map(str::to_string),
            credential: credential.map(|s| SecretRef(s.to_string())),
            remount_policy: None,
            enabled: true,
        }
    }

    const HAPPY_OPTS: &str = "endpoint=https://s3.example.com,region=us-east-1,access_key=AKIA";

    #[test]
    fn mount_style_is_userspace_process() {
        assert_eq!(
            S3Backend::default().mount_style(),
            MountStyle::UserspaceProcess
        );
    }

    #[test]
    fn kind_is_object() {
        assert_eq!(S3Backend::default().kind(), StorageKind::Object);
    }

    #[test]
    fn capabilities_are_object_semantics_no_recover_stale() {
        let caps = S3Backend::default().capabilities();
        assert!(caps.contains(&Capability::List));
        assert!(caps.contains(&Capability::Usage));
        assert!(caps.contains(&Capability::Mount));
        assert!(caps.contains(&Capability::Unmount));
        // Object stores have no stale-handle recovery and no create/remove here.
        assert!(!caps.contains(&Capability::RecoverStale));
        assert!(!caps.contains(&Capability::Create));
        assert!(!caps.contains(&Capability::Remove));
    }

    #[test]
    fn validate_happy_path_parses_all_fields() {
        let spec = s3_spec(
            "s3://my-bucket",
            Some(HAPPY_OPTS),
            Some("op://vault/s3-secret"),
        );
        let cfg = validate_s3_config(&spec).expect("happy path validates");
        assert_eq!(cfg.bucket, "my-bucket");
        assert_eq!(cfg.endpoint, "https://s3.example.com");
        assert_eq!(cfg.region, "us-east-1");
        assert_eq!(cfg.access_key_id, "AKIA");
        assert_eq!(cfg.tool, MountTool::MountpointS3); // default
        assert_eq!(
            cfg.secret_access_key,
            SecretRef("op://vault/s3-secret".into())
        );
    }

    #[test]
    fn validate_accepts_bare_bucket_name() {
        let spec = s3_spec("my-bucket", Some(HAPPY_OPTS), Some("op://x"));
        let cfg = validate_s3_config(&spec).expect("bare bucket accepted");
        assert_eq!(cfg.bucket, "my-bucket");
    }

    #[test]
    fn validate_rejects_missing_bucket() {
        let spec = s3_spec("s3://", Some(HAPPY_OPTS), Some("op://x"));
        let err = validate_s3_config(&spec).expect_err("empty bucket rejected");
        assert!(err.to_string().contains("bucket is empty"), "got: {err}");
    }

    #[test]
    fn validate_rejects_missing_endpoint() {
        let spec = s3_spec(
            "bkt",
            Some("region=us-east-1,access_key=AKIA"),
            Some("op://x"),
        );
        let err = validate_s3_config(&spec).expect_err("missing endpoint rejected");
        assert!(err.to_string().contains("endpoint"), "got: {err}");
    }

    #[test]
    fn validate_rejects_missing_region() {
        let spec = s3_spec(
            "bkt",
            Some("endpoint=https://s3.example.com,access_key=AKIA"),
            Some("op://x"),
        );
        let err = validate_s3_config(&spec).expect_err("missing region rejected");
        assert!(err.to_string().contains("region"), "got: {err}");
    }

    #[test]
    fn validate_rejects_missing_access_key() {
        let spec = s3_spec(
            "bkt",
            Some("endpoint=https://s3.example.com,region=us-east-1"),
            Some("op://x"),
        );
        let err = validate_s3_config(&spec).expect_err("missing access key rejected");
        assert!(err.to_string().contains("access_key"), "got: {err}");
    }

    #[test]
    fn validate_rejects_missing_credential_secretref() {
        // Everything present except the secret-access-key SecretRef.
        let spec = s3_spec("bkt", Some(HAPPY_OPTS), None);
        let err = validate_s3_config(&spec).expect_err("missing credential rejected");
        assert!(err.to_string().contains("SecretRef"), "got: {err}");
    }

    #[test]
    fn validate_rejects_inline_secret_material() {
        let spec = s3_spec(
            "bkt",
            Some("endpoint=https://s3.example.com,region=us-east-1,access_key=AKIA,secret_key=hunter2"),
            Some("op://x"),
        );
        let err = validate_s3_config(&spec).expect_err("inline secret rejected");
        assert!(err.to_string().contains("SecretRef"), "got: {err}");
    }

    #[test]
    fn validate_selects_and_rejects_tools() {
        for (name, expect) in [
            ("mountpoint-s3", MountTool::MountpointS3),
            ("rclone", MountTool::Rclone),
            ("goofys", MountTool::Goofys),
        ] {
            let spec = s3_spec(
                "bkt",
                Some(&format!("{HAPPY_OPTS},tool={name}")),
                Some("op://x"),
            );
            assert_eq!(validate_s3_config(&spec).unwrap().tool, expect);
        }
        let spec = s3_spec(
            "bkt",
            Some(&format!("{HAPPY_OPTS},tool=nope")),
            Some("op://x"),
        );
        assert!(validate_s3_config(&spec).is_err(), "unknown tool rejected");
    }

    #[test]
    fn validate_preserves_unknown_options_in_extra() {
        let spec = s3_spec(
            "bkt",
            Some(&format!("{HAPPY_OPTS},allow-other,uid=1000")),
            Some("op://x"),
        );
        let cfg = validate_s3_config(&spec).unwrap();
        assert!(cfg.extra.contains(&"allow-other".to_string()));
        assert!(cfg.extra.contains(&"uid=1000".to_string()));
    }

    #[test]
    fn render_never_emits_the_secret() {
        let secret = "op://vault/s3-secret";
        let spec = s3_spec("my-bucket", Some(HAPPY_OPTS), Some(secret));
        let cfg = validate_s3_config(&spec).unwrap();
        let rendered = render_s3_options(&cfg);
        assert!(!rendered.contains(secret), "secret ref must not render");
        assert!(!rendered.contains("op://"), "no secret scheme leak");
        assert!(!rendered.contains("secret"), "no secret_key rendered");
        // Non-secret fields still render.
        assert!(rendered.contains("endpoint=https://s3.example.com"));
        assert!(rendered.contains("region=us-east-1"));
        assert!(rendered.contains("access_key=AKIA"));
        assert!(rendered.contains("tool=mountpoint-s3"));
    }

    #[tokio::test]
    async fn validate_spec_normalizes_to_object_mount_no_failover() {
        let backend = S3Backend::default();
        let spec = s3_spec("s3://my-bucket", Some(HAPPY_OPTS), Some("op://x"));
        let normalized = backend.validate_spec(&spec).await.expect("validate");
        assert_eq!(normalized.source, "my-bucket");
        assert_eq!(normalized.fstype, "fuse.s3");
        assert!(
            normalized.failover_sources.is_empty(),
            "object stores carry no failover"
        );
        // The secret never rides in the normalized option string. `OptionSet`
        // has a single `Raw` variant, so this destructure is irrefutable.
        let OptionSet::Raw { options } = &normalized.options;
        let opts = options.as_deref().unwrap_or("");
        assert!(!opts.contains("op://"), "secret must not be in options");
    }

    #[tokio::test]
    async fn validate_spec_backend_method_rejects_missing_creds() {
        let backend = S3Backend::default();
        let spec = s3_spec("bkt", Some(HAPPY_OPTS), None);
        assert!(backend.validate_spec(&spec).await.is_err());
    }

    #[tokio::test]
    async fn usage_is_documented_stub() {
        // Usage requires an S3 API client (out of scope this phase); it must
        // fail closed with a clear message rather than fake a statvfs number.
        let backend = S3Backend::default();
        let err = backend.usage("/mnt/objects").await.expect_err("stubbed");
        assert!(err.to_string().contains("S3 API client"), "got: {err}");
    }

    #[test]
    fn mount_tool_round_trips_through_serde() {
        for t in [
            MountTool::MountpointS3,
            MountTool::Rclone,
            MountTool::Goofys,
        ] {
            let j = serde_json::to_string(&t).unwrap();
            let back: MountTool = serde_json::from_str(&j).unwrap();
            assert_eq!(back, t);
        }
    }

    #[test]
    fn s3_error_display_covers_each_variant() {
        let e = S3Error::MissingTool("mount-s3".into());
        assert!(e.to_string().contains("mount-s3"));
        let e = S3Error::ToolFailed {
            tool: "rclone".into(),
            code: Some(1),
            stderr: "boom".into(),
        };
        assert!(e.to_string().contains("boom"));
        let e = S3Error::Unsupported;
        assert!(e.to_string().contains("unsupported"));
        let io: S3Error = std::io::Error::other("x").into();
        assert!(io.to_string().starts_with("io:"));
    }

    fn cfg(opts: &str) -> S3Config {
        validate_s3_config(&s3_spec(
            "s3://bkt/backups/immich/",
            Some(opts),
            Some("op://x"),
        ))
        .unwrap()
    }

    #[test]
    fn source_prefix_is_kept_and_normalized() {
        let c = cfg(HAPPY_OPTS);
        assert_eq!(
            (c.bucket.as_str(), c.prefix.as_str()),
            ("bkt", "backups/immich")
        );
        assert_eq!(rclone_remote(&c), ":s3:bkt/backups/immich");
        let spec = s3_spec("s3://bkt/../x", Some(HAPPY_OPTS), Some("op://x"));
        assert!(validate_s3_config(&spec).is_err());
    }

    #[test]
    fn addressing_defaults_to_path_and_is_configurable() {
        assert_eq!(cfg(HAPPY_OPTS).addressing, Addressing::Path);
        let vh = cfg(&format!("{HAPPY_OPTS},addressing=virtual-host"));
        assert_eq!(vh.addressing, Addressing::VirtualHost);
        assert!(render_s3_options(&vh).contains("addressing=virtual-host"));
        let spec = s3_spec(
            "bkt",
            Some(&format!("{HAPPY_OPTS},addressing=dns")),
            Some("op://x"),
        );
        assert!(validate_s3_config(&spec).is_err());
    }

    #[test]
    fn endpoint_must_be_a_url_and_region_non_empty() {
        for opts in [
            "endpoint=s3.example.com,region=r,access_key=A",
            "endpoint=https://s3.example.com,region=,access_key=A",
        ] {
            assert!(
                validate_s3_config(&s3_spec("bkt", Some(opts), Some("op://x"))).is_err(),
                "{opts}"
            );
        }
    }

    #[test]
    fn rclone_env_is_provider_neutral_and_config_driven() {
        let c = cfg(&format!(
            "{HAPPY_OPTS},addressing=virtual-host,storage_class=GLACIER_IR"
        ));
        let env: std::collections::HashMap<_, _> = rclone_env(&c, "s3cr3t").into_iter().collect();
        assert_eq!(env["RCLONE_CONFIG"], "/dev/null");
        assert_eq!(env["RCLONE_S3_PROVIDER"], "Other");
        assert_eq!(env["RCLONE_S3_ENV_AUTH"], "false");
        assert_eq!(env["RCLONE_S3_ENDPOINT"], "https://s3.example.com");
        assert_eq!(env["RCLONE_S3_REGION"], "us-east-1");
        assert_eq!(env["RCLONE_S3_FORCE_PATH_STYLE"], "false");
        assert_eq!(env["RCLONE_S3_STORAGE_CLASS"], "GLACIER_IR");
        assert_eq!(env["RCLONE_S3_SECRET_ACCESS_KEY"], "s3cr3t");
        assert_eq!(
            rclone_env(&cfg(HAPPY_OPTS), "k")
                .into_iter()
                .find(|(k, _)| k == "RCLONE_S3_FORCE_PATH_STYLE")
                .unwrap()
                .1,
            "true"
        );
    }

    #[test]
    fn secret_stays_out_of_the_remote_and_options() {
        let c = cfg(HAPPY_OPTS);
        assert!(!rclone_remote(&c).contains("op://"));
        assert!(!render_s3_options(&c).contains("op://"));
    }

    fn tool_cfg(tool: &str, extra: &str) -> S3Config {
        cfg(&format!(
            "{HAPPY_OPTS},tool={tool},storage_class=STANDARD_IA{extra}"
        ))
    }

    #[test]
    fn mountpoint_s3_argv() {
        let inv = mount_invocation(&tool_cfg("mountpoint-s3", ""), "/mnt/o", "s3cr3t");
        assert_eq!(inv.program, "mount-s3");
        assert_eq!(
            inv.args,
            [
                "bkt",
                "/mnt/o",
                "--endpoint-url",
                "https://s3.example.com",
                "--region",
                "us-east-1",
                "--force-path-style",
                "--prefix",
                "backups/immich/",
                "--storage-class",
                "STANDARD_IA"
            ]
        );
        assert!(inv
            .env
            .contains(&("AWS_SECRET_ACCESS_KEY".into(), "s3cr3t".into())));
        assert!(!inv.args.iter().any(|a| a.contains("s3cr3t")));
    }

    #[test]
    fn goofys_argv() {
        let inv = mount_invocation(
            &tool_cfg("goofys", ",addressing=virtual-host"),
            "/mnt/o",
            "s3cr3t",
        );
        assert_eq!(inv.program, "goofys");
        assert_eq!(
            inv.args,
            [
                "--endpoint",
                "https://s3.example.com",
                "--region",
                "us-east-1",
                "--subdomain",
                "--storage-class",
                "STANDARD_IA",
                "bkt:backups/immich",
                "/mnt/o"
            ]
        );
        assert!(!inv.args.iter().any(|a| a.contains("s3cr3t")));
    }

    #[test]
    fn rclone_argv_and_env() {
        let inv = mount_invocation(&tool_cfg("rclone", ""), "/mnt/o", "s3cr3t");
        assert_eq!(inv.program, "rclone");
        assert_eq!(inv.args, ["mount", ":s3:bkt/backups/immich", "/mnt/o"]);
        assert!(inv
            .env
            .contains(&("RCLONE_S3_STORAGE_CLASS".into(), "STANDARD_IA".into())));
        assert!(inv
            .env
            .contains(&("RCLONE_S3_SECRET_ACCESS_KEY".into(), "s3cr3t".into())));
        assert!(!inv.env.iter().any(|(k, _)| k.starts_with("AWS_")));
    }

    #[test]
    fn endpoint_userinfo_is_rejected() {
        for ep in [
            "https://user:pw@s3.example.com",
            "https://AKIA@s3.example.com/x",
            "https://",
        ] {
            let spec = s3_spec(
                "bucket",
                Some(&format!("endpoint={ep},region=r,access_key=A")),
                Some("op://x"),
            );
            assert!(validate_s3_config(&spec).is_err(), "{ep}");
        }
        for ep in [
            "user:hunter2@s3.example.com",
            "https://user:hunter2@s3.example.com",
        ] {
            let spec = s3_spec(
                "bucket",
                Some(&format!("endpoint={ep},region=r,access_key=A")),
                Some("op://x"),
            );
            let err = validate_s3_config(&spec).unwrap_err().to_string();
            assert!(!err.contains("hunter2"), "{err}");
        }
        let spec = s3_spec(
            "bucket",
            Some("endpoint=https://s3.example.com/p?x=a@b,region=r,access_key=A"),
            Some("op://x"),
        );
        assert!(validate_s3_config(&spec).is_ok());
    }

    #[test]
    fn bucket_names_follow_s3_rules() {
        for ok in ["abc", "my-bucket.v2", "a1b"] {
            assert!(validate_bucket_name(ok).is_ok(), "{ok}");
        }
        for bad in [
            "ab",
            "My-Bucket",
            "-abc",
            "abc-",
            "a..b",
            "192.168.1.1",
            "under_score",
            &"a".repeat(64),
        ] {
            assert!(validate_bucket_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn secret_shaped_extra_options_are_rejected() {
        for opt in [
            "aws_secret=x",
            "session_token=x",
            "aws-session-token=x",
            "--sse-customer-key=x",
            "sse_kms_key=x",
            "key=x",
            "token=x",
            "db_password=x",
            "passwd=x",
        ] {
            let spec = s3_spec(
                "bucket",
                Some(&format!("{HAPPY_OPTS},{opt}")),
                Some("op://x"),
            );
            assert!(validate_s3_config(&spec).is_err(), "{opt}");
        }
        let spec = s3_spec(
            "bucket",
            Some(&format!("{HAPPY_OPTS},allow-other,uid=1000")),
            Some("op://x"),
        );
        assert!(validate_s3_config(&spec).is_ok());
    }

    #[test]
    fn mount_invocation_debug_redacts_env_values() {
        let inv = mount_invocation(&tool_cfg("rclone", ""), "/mnt/o", "s3cr3t");
        let dbg = format!("{inv:?}");
        assert!(!dbg.contains("s3cr3t"), "{dbg}");
        assert!(dbg.contains("RCLONE_S3_SECRET_ACCESS_KEY=<redacted>"));
        let inv = mount_invocation(&tool_cfg("goofys", ""), "/mnt/o", "s3cr3t");
        assert!(!format!("{inv:?}").contains("s3cr3t"));
    }
}
