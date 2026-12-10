//! hearthcam configuration (`hearthcam.yaml`).
//!
//! The real config contains camera credentials and lives on the NAS at
//! `/etc/hearthcam/hearthcam.yaml` with mode 600 — never commit it.
//! `hearthcam.example.yaml` in the repo root carries placeholders only.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Web UI listen address (host:port).
    pub listen: String,
    /// ffmpeg binary (path or name on PATH).
    pub ffmpeg_bin: String,
    /// State directory: SQLite DB, HomeKit pairing store, admin user file,
    /// session secret. Created if missing.
    pub data_dir: PathBuf,
    pub recordings: RecordingsConfig,
    pub homekit: HomekitConfig,
    pub restream: RestreamConfig,
    pub transcode: TranscodeConfig,
    pub cameras: Vec<CameraConfig>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:3000".into(),
            ffmpeg_bin: "ffmpeg".into(),
            data_dir: "/data".into(),
            recordings: RecordingsConfig::default(),
            homekit: HomekitConfig::default(),
            restream: RestreamConfig::default(),
            transcode: TranscodeConfig::default(),
            cameras: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct RecordingsConfig {
    /// Recording root. Layout: `<root>/<camera>/<tier>/YYYY/MM/DD/<file>.mp4`.
    pub root: PathBuf,
    /// Global disk-usage fraction that triggers oldest-first deletion.
    pub high_watermark: f64,
    /// Fraction to delete back down to once triggered.
    pub low_watermark: f64,
    /// Retention governor tick interval, seconds.
    pub tick_secs: u64,
    /// ffmpeg segment length, seconds.
    pub segment_secs: u64,
}

impl Default for RecordingsConfig {
    fn default() -> Self {
        Self {
            root: "/recordings".into(),
            high_watermark: 0.92,
            low_watermark: 0.85,
            tick_secs: 60,
            segment_secs: 10,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct HomekitConfig {
    pub enabled: bool,
    /// `"single"` = one accessory hosting every camera service (preferred,
    /// spike-gated by iPhone pairing test); `"per-camera"` = one accessory
    /// per camera (fallback; each gets its own identifier + setup code).
    pub mode: String,
    /// TCP port for the HAP control connection.
    pub port: u16,
    /// Advertise over mDNS (_hap._tcp). Disable for headless spike testing.
    pub advertise: bool,
    /// Restrict HomeKit exposure to a single camera name (spike mode).
    pub only: Option<String>,
}

impl Default for HomekitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: "single".into(),
            port: 51830,
            advertise: true,
            only: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct RestreamConfig {
    pub enabled: bool,
    /// RTSP server port.
    pub port: u16,
    /// Optional shared token; when set, clients must present it
    /// (query param `?token=` or `Authorization: Basic`). Default off (LAN).
    pub token: Option<String>,
}

impl Default for RestreamConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            port: 8554,
            token: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct TranscodeConfig {
    /// `"auto"` = NVENC when available, else CPU libx264; `"nvenc"` forces
    /// NVENC; `"cpu"` forces libx264. GPU is never a hard dependency.
    pub engine: String,
}

impl Default for TranscodeConfig {
    fn default() -> Self {
        Self {
            engine: "auto".into(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct CameraConfig {
    /// Filesystem- and URL-safe name: `[A-Za-z0-9_-]`, not `.`/`..`.
    pub name: String,
    pub streams: Vec<StreamConfig>,
}

impl CameraConfig {
    pub fn stream(&self, tier: &str) -> Option<&StreamConfig> {
        self.streams.iter().find(|s| s.tier == tier)
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct StreamConfig {
    /// Tier name, e.g. `"main"` / `"sub"`. Filesystem- and URL-safe.
    pub tier: String,
    /// Full RTSP URL including credentials, e.g.
    /// `rtsp://admin:PASS@10.2.0.3/h264Preview_01_main`.
    pub url: String,
    /// True when this stream's video is H.265/HEVC. Drives HomeKit/web
    /// transcode decisions and the web player's codec warning.
    pub h265: bool,
    pub retention: RetentionConfig,
}

impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            tier: "main".into(),
            url: String::new(),
            h265: false,
            retention: RetentionConfig::default(),
        }
    }
}

impl StreamConfig {
    /// Per-stream retention age parsed from `retention.max_age`.
    pub fn retention_age(&self) -> Result<Duration> {
        parse_age(&self.retention.max_age)
            .with_context(|| format!("camera {} tier {} max_age", self.tier, self.tier))
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct RetentionConfig {
    /// Retention age as `<n><unit>` with unit `s`/`m`/`h`/`d`, e.g. `"7d"`,
    /// `"30d"`, `"3600s"`.
    pub max_age: String,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            max_age: "7d".into(),
        }
    }
}

/// Parse `"7d"` / `"12h"` / `"45m"` / `"3600s"` into a [`Duration`].
pub fn parse_age(s: &str) -> Result<Duration> {
    let s = s.trim();
    let digits_end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    anyhow::ensure!(
        digits_end > 0 && digits_end < s.len(),
        "bad duration {s:?} (want e.g. 7d)"
    );
    let n: u64 = s[..digits_end].parse().context("bad duration number")?;
    let secs = match &s[digits_end..] {
        "s" => n,
        "m" => n.saturating_mul(60),
        "h" => n.saturating_mul(3600),
        "d" => n.saturating_mul(86400),
        other => bail!("bad duration unit {other:?} in {s:?}"),
    };
    Ok(Duration::from_secs(secs))
}

/// Load + validate config from a YAML file.
pub fn load(path: &Path) -> Result<Config> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading config {}", path.display()))?;
    let cfg: Config = serde_yml::from_str(&text).context("parsing config YAML")?;
    cfg.validate()?;
    Ok(cfg)
}

fn safe_name(s: &str, what: &str) -> Result<()> {
    anyhow::ensure!(
        !s.is_empty()
            && s != "."
            && s != ".."
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
        "{what} {s:?} must match [A-Za-z0-9_-]+ (used in filesystem paths and URLs)"
    );
    Ok(())
}

impl Config {
    /// Structural validation; called by [`load`].
    pub fn validate(&self) -> Result<()> {
        anyhow::ensure!(!self.cameras.is_empty(), "config has no cameras");
        let mut names = HashSet::new();
        for cam in &self.cameras {
            safe_name(&cam.name, "camera name")?;
            anyhow::ensure!(
                names.insert(cam.name.clone()),
                "duplicate camera name {}",
                cam.name
            );
            anyhow::ensure!(
                !cam.streams.is_empty(),
                "camera {} has no streams",
                cam.name
            );
            let mut tiers = HashSet::new();
            for st in &cam.streams {
                safe_name(&st.tier, "tier")?;
                anyhow::ensure!(
                    tiers.insert(st.tier.clone()),
                    "duplicate tier {} on camera {}",
                    st.tier,
                    cam.name
                );
                anyhow::ensure!(
                    st.url.starts_with("rtsp://"),
                    "camera {} tier {}: url must start with rtsp://",
                    cam.name,
                    st.tier
                );
                st.retention_age()?;
            }
        }
        anyhow::ensure!(
            matches!(self.homekit.mode.as_str(), "single" | "bridge" | "per-camera"),
            "homekit.mode must be \"single\", \"bridge\" or \"per-camera\", got {:?}",
            self.homekit.mode
        );
        anyhow::ensure!(
            matches!(self.transcode.engine.as_str(), "auto" | "nvenc" | "cpu"),
            "transcode.engine must be auto|nvenc|cpu, got {:?}",
            self.transcode.engine
        );
        anyhow::ensure!(
            self.recordings.low_watermark > 0.0
                && self.recordings.low_watermark < self.recordings.high_watermark
                && self.recordings.high_watermark <= 1.0,
            "recordings watermarks must satisfy 0 < low < high <= 1"
        );
        anyhow::ensure!(
            self.recordings.segment_secs >= 1,
            "recordings.segment_secs must be >= 1"
        );
        anyhow::ensure!(
            self.recordings.tick_secs >= 1,
            "recordings.tick_secs must be >= 1"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_age_units() {
        assert_eq!(parse_age("7d").unwrap(), Duration::from_secs(7 * 86400));
        assert_eq!(parse_age("12h").unwrap(), Duration::from_secs(12 * 3600));
        assert_eq!(parse_age("45m").unwrap(), Duration::from_secs(45 * 60));
        assert_eq!(parse_age("3600s").unwrap(), Duration::from_secs(3600));
        assert!(parse_age("7x").is_err());
        assert!(parse_age("d").is_err());
        assert!(parse_age("").is_err());
    }

    #[test]
    fn defaults_load_and_validate() {
        let yaml = "cameras:\n  - name: front\n    streams:\n      - tier: main\n        url: rtsp://u:p@10.0.0.2/s\n";
        let cfg: Config = serde_yml::from_str(yaml).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.listen, "0.0.0.0:3000");
        assert_eq!(cfg.recordings.high_watermark, 0.92);
        assert_eq!(cfg.homekit.port, 51830);
        assert_eq!(cfg.restream.port, 8554);
    }

    #[test]
    fn rejects_bad_names_tiers_dups() {
        let yaml = "cameras:\n  - name: ../evil\n    streams:\n      - tier: main\n        url: rtsp://x/y\n";
        let cfg: Config = serde_yml::from_str(yaml).unwrap();
        assert!(cfg.validate().is_err());
        let yaml =
            "cameras:\n  - name: a\n    streams:\n      - tier: main\n        url: http://x\n";
        let cfg: Config = serde_yml::from_str(yaml).unwrap();
        assert!(cfg.validate().is_err());
        let yaml = "cameras:\n  - name: a\n    streams:\n      - tier: main\n        url: rtsp://x\n      - tier: main\n        url: rtsp://y\n";
        let cfg: Config = serde_yml::from_str(yaml).unwrap();
        assert!(cfg.validate().is_err());
    }
}
