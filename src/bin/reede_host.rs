//! `reede-host`: sandbox agent for one gVisor host. Configuration is environment-only; see
//! `reede::host::settings_from_env`.

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive(tracing::Level::INFO.into()),
        )
        .init();
    let result = match reede::host::settings_from_env() {
        Ok(s) => reede::host::serve(s).await,
        Err(e) => Err(e),
    };
    if let Err(e) = result {
        eprintln!("reede-host: {e}");
        std::process::exit(1);
    }
}
