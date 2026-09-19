use tracing::info;

pub async fn wait_for_shutdown() -> anyhow::Result<()> {
    tokio::signal::ctrl_c().await?;
    info!("Received shutdown signal. Stopping fwbull daemon.");
    Ok(())
}
