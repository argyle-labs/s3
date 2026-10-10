//! Dynamic (subprocess) entrypoint for the s3 plugin.
//!
//! Serves the s3 storage backend, the encrypted s3 backup target and the
//! `s3.` tools over the orca socket via the typed `Plugin` builder. The plugin is a
//! `[[bin]]`, owns no runtime, and reaches orca only through the socket.
plugin_toolkit::instrument::bootstrap!();
use plugin_toolkit::plugin::Plugin;

#[allow(unused_imports)]
use s3::tools as _;

fn main() -> plugin_toolkit::anyhow::Result<()> {
    Plugin::named("s3")
        .version(env!("CARGO_PKG_VERSION"))
        .storage(s3::S3Backend::new("s3"))
        .backend(
            s3::backup_target::backend_def(),
            Box::new(s3::backup_target::dispatcher),
        )
        .tools(["s3."])
        .serve()
}
