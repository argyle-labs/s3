//! s3 tool surface.
//!
//!   - `s3.backup.verify`            restore check: pull a slot to scratch and verify it
//!   - `s3.backup_target.init_keys`  create a target's crypt keys once (dry run by default)

use plugin_toolkit::prelude::*;

use crate::backup_target::{self, RestoreCheck};

/// Mutating tools own their `execute` flag (`execute_gated = false`), which
/// skips orca's central role check, so this replaces it.
fn require_admin(tool: &str, ctx: &ToolCtx) -> Result<()> {
    match ctx.caller() {
        Some(c) if c.role == "admin" => Ok(()),
        Some(c) => bail!(
            "{tool} requires role 'admin'; caller '{}' has '{}'",
            c.username,
            c.role
        ),
        None => bail!(
            "{tool} refused: the call carries no caller identity, so admin cannot be verified"
        ),
    }
}

#[orca_struct(args)]
pub struct BackupVerifyArgs {
    /// s3 backup target name.
    #[arg(long)]
    pub name: String,
    /// Slot path to check. Default: the newest.
    #[arg(long)]
    #[serde(default)]
    pub slot: Option<String>,
}

/// Restore check: pull a slot into a private scratch dir under the plugin's
/// state dir (never the stage), verify every file against its SHA-256 sidecar
/// and the manifest's file count and size, then delete the scratch copy.
/// Read-only on the bucket; admin-only because it decrypts backup content.
#[orca_tool(domain = "s3", verb = "backup.verify", role = "admin")]
async fn s3_backup_verify(args: BackupVerifyArgs, ctx: &ToolCtx) -> Result<RestoreCheck> {
    require_admin("s3.backup.verify", ctx)?;
    backup_target::restore_check(&args.name, args.slot.as_deref()).map_err(|e| anyhow!(e))
}

#[orca_struct(args)]
pub struct InitKeysArgs {
    /// s3 backup target name.
    #[arg(long)]
    pub name: String,
    /// Create the missing keys. Omitted, reports which would be created.
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
}

#[orca_struct]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitKeys {
    /// Secret names already present; never overwritten.
    pub present: Vec<String>,
    /// Secret names created (or to create, on a dry run).
    pub created: Vec<String>,
    pub dry_run: bool,
}

fn random_hex(bytes: usize) -> Result<String> {
    use std::io::Read;
    let mut buf = vec![0u8; bytes];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .context("read /dev/urandom")?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

/// Which of `refs` to create, given which exist.
pub(crate) fn plan_keys(
    refs: &[String],
    exists: impl Fn(&str) -> Result<bool>,
) -> Result<(Vec<String>, Vec<String>)> {
    let (mut present, mut missing) = (Vec::new(), Vec::new());
    for r in refs {
        if exists(r)? {
            present.push(r.clone());
        } else {
            missing.push(r.clone());
        }
    }
    Ok((present, missing))
}

/// Create the target's crypt password and salt through the secrets seam if
/// absent. Existing keys are never replaced: losing them loses every backup
/// made with them. Escrow follows the secrets backend (e.g. 1Password).
/// Refused when the bucket prefix already holds data: new keys could not read
/// it, which means the old keys are missing, not that new ones are needed.
#[orca_tool(
    domain = "s3",
    verb = "backup_target.init_keys",
    role = "admin",
    execute_gated = false
)]
async fn s3_backup_target_init_keys(args: InitKeysArgs, ctx: &ToolCtx) -> Result<InitKeys> {
    require_admin("s3.backup_target.init_keys", ctx)?;
    let cfg = backup_target::load_target_config(&args.name).map_err(|e| anyhow!(e))?;
    if !args.execute {
        return init_keys(&args, &cfg);
    }
    backup_target::with_stage_lock(&args.name, || init_keys(&args, &cfg)).map_err(|e| anyhow!(e))?
}

/// The empty check, the writes and the read-back run under the caller's stage
/// lock, so no sync on this host can push data between them. Another host is
/// not covered: two hosts initialising the same prefix at once can both see it
/// empty; the secrets read-back then keeps whichever key landed, and the other
/// host must not push until it re-reads that key.
fn init_keys(args: &InitKeysArgs, cfg: &backup_target::S3TargetConfig) -> Result<InitKeys> {
    let refs = vec![
        cfg.crypt_password_ref(&args.name),
        cfg.crypt_salt_ref(&args.name),
    ];
    let (present, missing) = plan_keys(&refs, plugin_toolkit::secrets::exists)?;
    if !missing.is_empty()
        && !backup_target::remote_is_empty(&args.name, cfg).map_err(|e| anyhow!(e))?
    {
        bail!(
            "s3 target `{}`: the bucket prefix already holds data but crypt key(s) {} are missing; \
             restore them from escrow instead of creating new ones",
            args.name,
            missing.join(", ")
        );
    }
    if args.execute {
        let desc = format!(
            "s3 backup target `{}` crypt key; losing it loses the backups",
            args.name
        );
        for r in &missing {
            set_once(
                r,
                &random_hex(32)?,
                &desc,
                plugin_toolkit::secrets::exists,
                |n, v, d| plugin_toolkit::secrets::set(n, v, Some(d)).map(|_| ()),
                plugin_toolkit::secrets::get,
            )?;
        }
    }
    Ok(InitKeys {
        present,
        created: missing,
        dry_run: !args.execute,
    })
}

/// Set `name` only if absent, then read it back. The secrets seam has no
/// compare-and-set, so a concurrent writer is caught by the re-check before
/// and the read-back after; either way the existing key is what stays.
pub(crate) fn set_once(
    name: &str,
    value: &str,
    desc: &str,
    exists: impl Fn(&str) -> Result<bool>,
    set: impl Fn(&str, &str, &str) -> Result<()>,
    get: impl Fn(&str) -> Result<Option<String>>,
) -> Result<()> {
    if exists(name)? {
        bail!("{name} appeared while init_keys ran; left as is");
    }
    set(name, value, desc)?;
    if get(name)?.as_deref() != Some(value) {
        bail!("{name} changed under init_keys; another writer set it, so that key stands");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_hex_is_fresh_and_sized() {
        let (a, b) = (random_hex(32).unwrap(), random_hex(32).unwrap());
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
    }

    #[test]
    fn plan_keys_never_selects_an_existing_key() {
        let refs = vec![
            "s3.n.crypt_password".to_string(),
            "s3.n.crypt_salt".to_string(),
        ];
        let (present, missing) = plan_keys(&refs, |r| Ok(r.ends_with("password"))).unwrap();
        assert_eq!(present, vec!["s3.n.crypt_password"]);
        assert_eq!(missing, vec!["s3.n.crypt_salt"]);
    }

    #[test]
    fn set_once_refuses_an_existing_key_and_detects_a_racing_writer() {
        use std::cell::RefCell;
        let store: RefCell<Option<String>> = RefCell::new(None);
        let ok = set_once(
            "k",
            "v1",
            "d",
            |_| Ok(store.borrow().is_some()),
            |_, v, _| {
                *store.borrow_mut() = Some(v.to_string());
                Ok(())
            },
            |_| Ok(store.borrow().clone()),
        );
        assert!(ok.is_ok());
        let again = set_once(
            "k",
            "v2",
            "d",
            |_| Ok(store.borrow().is_some()),
            |_, _, _| Ok(()),
            |_| Ok(None),
        );
        assert!(again.unwrap_err().to_string().contains("appeared"));
        let raced = set_once(
            "k",
            "v3",
            "d",
            |_| Ok(false),
            |_, _, _| Ok(()),
            |_| Ok(Some("other".into())),
        );
        assert!(raced.unwrap_err().to_string().contains("another writer"));
    }

    #[tokio::test]
    async fn admin_tools_refuse_non_admin_dry_runs() {
        let ctx = minimal_ctx();
        let err = s3_backup_verify(
            BackupVerifyArgs {
                name: "t".into(),
                slot: None,
            },
            &ctx,
        )
        .await
        .err()
        .unwrap();
        assert!(err.to_string().contains("s3.backup.verify"), "{err}");
        let err = s3_backup_target_init_keys(
            InitKeysArgs {
                name: "t".into(),
                execute: false,
            },
            &ctx,
        )
        .await
        .err()
        .unwrap();
        assert!(
            err.to_string().contains("s3.backup_target.init_keys"),
            "{err}"
        );
    }

    fn minimal_ctx() -> ToolCtx {
        use plugin_toolkit::contract::config::{Config, Model, Ports};
        ToolCtx::new(std::sync::Arc::new(Config {
            anthropic_api_key: None,
            lmstudio_url: String::new(),
            ollama_url: String::new(),
            default_model: Model::LMStudio {
                id: String::new(),
                url: String::new(),
            },
            app_dir: std::env::temp_dir(),
            memory_root: std::env::temp_dir(),
            db_path: std::env::temp_dir().join("orca-s3-test.db"),
            ports: Ports::default(),
        }))
    }
}
