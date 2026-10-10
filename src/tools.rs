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

/// Restore check: pull a slot into a scratch dir (never the stage), verify
/// every file against its SHA-256 sidecar and the manifest's file count and
/// size, then delete the scratch copy. Read-only on the bucket.
#[orca_tool(domain = "s3", verb = "backup.verify", role = "read")]
async fn s3_backup_verify(args: BackupVerifyArgs, _ctx: &ToolCtx) -> Result<RestoreCheck> {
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
#[orca_tool(
    domain = "s3",
    verb = "backup_target.init_keys",
    role = "admin",
    execute_gated = false
)]
async fn s3_backup_target_init_keys(args: InitKeysArgs, ctx: &ToolCtx) -> Result<InitKeys> {
    require_admin("s3.backup_target.init_keys", ctx)?;
    let cfg = backup_target::load_target_config(&args.name).map_err(|e| anyhow!(e))?;
    let refs = vec![
        cfg.crypt_password_ref(&args.name),
        cfg.crypt_salt_ref(&args.name),
    ];
    let (present, missing) = plan_keys(&refs, plugin_toolkit::secrets::exists)?;
    if args.execute {
        for r in &missing {
            let desc = format!(
                "s3 backup target `{}` crypt key; losing it loses the backups",
                args.name
            );
            plugin_toolkit::secrets::set(r, &random_hex(32)?, Some(&desc))?;
        }
    }
    Ok(InitKeys {
        present,
        created: missing,
        dry_run: !args.execute,
    })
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
}
