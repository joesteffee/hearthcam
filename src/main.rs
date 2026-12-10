//! hearthcam binary: load config, open the DB, spawn the per-stream pipeline
//! (recorder + tap), the retention governor, and the optional restream /
//! HomeKit / web servers; shut everything down on SIGINT/SIGTERM.

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;

#[derive(Parser)]
#[command(
    name = "hearthcam",
    version,
    about = "Rust NVR + HomeKit camera server"
)]
struct Cli {
    /// Path to hearthcam.yaml
    #[arg(long, default_value = "/etc/hearthcam/hearthcam.yaml")]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "hearthcam=info,tower_http=warn".into()),
        )
        .init();

    let cli = Cli::parse();
    let cfg = hearthcam::load_config(&cli.config).context("loading config")?;

    std::fs::create_dir_all(&cfg.data_dir).context("creating data_dir")?;
    std::fs::create_dir_all(&cfg.recordings.root).context("creating recordings root")?;

    let db = hearthcam::db::Db::open(&cfg.data_dir.join("hearthcam.db"))?;
    let hub = hearthcam::tap::TapHub::new(1024);

    let (shutdown_tx, shutdown_rx) = hearthcam::shutdown_channel();
    {
        let tx = shutdown_tx.clone();
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("ctrl-c received, shutting down");
            let _ = tx.send(());
        });
    }

    let mut tasks = Vec::new();
    for cam in &cfg.cameras {
        for stream in &cam.streams {
            tracing::info!(camera = %cam.name, tier = %stream.tier, "starting recorder + tap");
            tasks.push(tokio::spawn(hearthcam::recorder::run_recorder(
                cam.clone(),
                stream.clone(),
                db.clone(),
                cfg.recordings.root.clone(),
                cfg.ffmpeg_bin.clone(),
                cfg.recordings.segment_secs,
                shutdown_rx.resubscribe(),
            )));
            tasks.push(tokio::spawn(hearthcam::tap::run_tap(
                cam.name.clone(),
                stream.tier.clone(),
                stream.url.clone(),
                cfg.ffmpeg_bin.clone(),
                hub.clone(),
                shutdown_rx.resubscribe(),
            )));
        }
    }

    tasks.push(tokio::spawn(hearthcam::retention::run_retention(
        db.clone(),
        cfg.recordings.clone(),
        cfg.cameras.clone(),
        cfg.recordings.root.clone(),
        shutdown_rx.resubscribe(),
    )));

    if cfg.restream.enabled {
        tracing::info!(port = cfg.restream.port, "RTSP restream enabled");
        tasks.push(tokio::spawn(hearthcam::restream::run_restream(
            hub.clone(),
            cfg.restream.clone(),
            cfg.cameras.clone(),
            shutdown_rx.resubscribe(),
        )));
    }

    if cfg.homekit.enabled {
        tracing::info!(mode = %cfg.homekit.mode, port = cfg.homekit.port, "HomeKit enabled");
        tasks.push(tokio::spawn(hearthcam::homekit::run_homekit(
            cfg.homekit.clone(),
            hub.clone(),
            cfg.cameras.clone(),
            hearthcam::homekit::MediaEnv {
                ffmpeg_bin: cfg.ffmpeg_bin.clone(),
                data_dir: cfg.data_dir.clone(),
                restream: cfg.restream.clone(),
                recordings_root: cfg.recordings.root.clone(),
                transcode: cfg.transcode.clone(),
            },
            shutdown_rx.resubscribe(),
        )));
    }

    let app = hearthcam::web::router(db, cfg.clone());
    let listener = tokio::net::TcpListener::bind(&cfg.listen).await?;
    tracing::info!(listen = %cfg.listen, "web UI listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let mut rx = shutdown_rx;
            let _ = rx.recv().await;
        })
        .await?;

    for t in tasks {
        t.abort();
    }
    Ok(())
}
