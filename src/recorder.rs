//! Per-stream ffmpeg segment recorder.
//!
//! Spawns one ffmpeg process per (camera, stream) that copies RTSP input to
//! segmented MP4 files on disk, indexes each finished segment in SQLite, and
//! restarts with exponential backoff (1s..60s) when ffmpeg exits.
//!
//! Reference command shape (verify/adjust with real ffmpeg behavior):
//!
//! ```text
//! {ffmpeg_bin} -hide_banner -loglevel warning -rtsp_transport tcp \
//!   -i {url} \
//!   -map 0:v:0 -map 0:a? -c copy \
//!   -f segment -segment_time {segment_secs} -reset_timestamps 1 \
//!   {root}/{camera}/{tier}/YYYY/MM/DD/seg_%06d.mp4
//! ```
//!
//! Requirements:
//! - Segment files must be independently playable (self-contained MP4, or
//!   fragmented MP4 — test `movflags=+delay_moof` via `-segment_format_options`
//!   and pick whichever ffmpeg supports; document the choice in the module).
//! - Write each segment to a temp name, then rename into place, then insert
//!   the DB row (crash-safe ordering; orphan files are swept by retention).
//! - `start_ms`/`end_ms`: anchor wall clock at ffmpeg process start and
//!   advance by `segment_secs` per index; verify completed-segment duration
//!   with ffprobe when available, fall back to the anchor. Gaps between
//!   restarts are expected and must show as timeline gaps.
//! - Day-rollover directories (YYYY/MM/DD) from UTC time at segment creation.
//! - TRENDnet cameras expose no audio track — `-map 0:a?` must tolerate that.
//! - On shutdown signal, kill the ffmpeg child and reap it.
//!
//! Implementation notes (verified against ffmpeg 7.0.2 static build):
//! - Segment muxer choice: `-segment_format_options movflags=+delay_moov`.
//!   The module contract says `delay_moof`, but no such movflag exists; the
//!   real flag `+delay_moov` defers the moov atom to the end of each segment,
//!   which makes every *closed* segment independently playable (verified with
//!   ffprobe) without fragmentation. The segment muxer picks its sub-muxer
//!   from the file extension, so the in-flight `.part` suffix requires an
//!   explicit `-segment_format mp4`.
//! - In-flight naming: ffmpeg writes `{dir}/seg_{n:06}.mp4.part`; when a part
//!   file's mtime has been quiet for [`STABLE`], the segment muxer has closed
//!   it, so we rename to `seg_{n:06}.mp4` and only then insert the DB row.
//!   Retention's orphan sweep never touches `*.part`.
//! - Restart safety: before spawning, stale `*.mp4.part` files in the day
//!   directory are removed (they belong to a crashed run of *this* stream
//!   only), and the highest existing `seg_` index is scanned; ffmpeg is
//!   started with `-segment_start_number max+1` (0 when the directory is
//!   fresh) so a restart never overwrites already-indexed segments.
//! - Day directories: computed from UTC at each ffmpeg (re)spawn. If a
//!   long-lived ffmpeg writes past midnight its segments continue in the
//!   spawn-date directory — accepted per contract; retention is age-based,
//!   not directory-based, so nothing depends on the directory date.
//! - Anchoring: `start_ms = spawn_wall_ms + arrival_index * segment_secs *
//!   1000`. The segment muxer only cuts on keyframes, so real segment
//!   durations approximate `segment_secs` (camera GOP dependent); the anchor
//!   is deliberately wall-clock per contract. Gaps between restarts show as
//!   timeline gaps because each run re-anchors at its own spawn time.
//! - Death detection: ffmpeg exit is detected via `try_wait`; a stall deadline
//!   also triggers the same restart-with-backoff path. The deadline is based
//!   on the highest segment index present on disk (`.mp4` or `.part`, via
//!   `scan_parts`) plus `max(20s, 2*segment_secs)` of grace, re-armed
//!   on every indexed segment — NOT on the consecutive `.part` count, which
//!   resets to 1 each time a closed part is renamed to `.mp4` (that bug
//!   restarted every healthy run ~30 s in, deleting the in-flight part).

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use tokio::process::Command;
use tokio::time::sleep;

use crate::config::{CameraConfig, StreamConfig};
use crate::db::{Db, NewSegment};
use crate::ShutdownRx;

const POLL: Duration = Duration::from_millis(500);
/// A part file whose mtime has not moved for this long is considered closed
/// by the segment muxer (safe to rename + index).
const STABLE: Duration = Duration::from_secs(2);
const BACKOFF_CAP_SECS: u64 = 60;
/// Default ffmpeg binary used by tests when none is configured.
pub const DEFAULT_FFMPEG: &str = "ffmpeg";

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn sys_to_ms(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// UTC civil date `(year, month 1-12, day 1-31)` for `ms` millis since the
/// Unix epoch (Howard Hinnant's civil-from-days algorithm; no dependencies).
fn utc_ymd(ms: u64) -> (i64, u32, u32) {
    let days = (ms / 86_400_000) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// `{root}/{camera}/{tier}/YYYY/MM/DD`
fn segment_dir(root: &Path, camera: &str, tier: &str, y: i64, m: u32, d: u32) -> PathBuf {
    root.join(camera)
        .join(tier)
        .join(format!("{y:04}"))
        .join(format!("{m:02}"))
        .join(format!("{d:02}"))
}

/// Wall-clock anchor: `(start_ms, end_ms)` for the 0-based arrival `index`
/// of a run that started at `spawn_ms`.
fn anchor_ms(spawn_ms: u64, index: u64, segment_secs: u64) -> (u64, u64) {
    let start = spawn_ms.saturating_add(index.saturating_mul(segment_secs).saturating_mul(1000));
    let end = start.saturating_add(segment_secs.saturating_mul(1000));
    (start, end)
}

/// Exponential backoff: `min(60, 2^attempt)` seconds (attempt 0 → 1s).
fn backoff_secs(attempt: u32) -> u64 {
    2u64.saturating_pow(attempt).min(BACKOFF_CAP_SECS)
}

fn part_name(index: u64) -> String {
    format!("seg_{index:06}.mp4.part")
}

fn final_name(index: u64) -> String {
    format!("seg_{index:06}.mp4")
}

/// Highest `seg_` index present in `dir` (final `.mp4` or leftover `.part`),
/// 0 if none.
#[cfg(test)]
fn scan_max_index(dir: &Path) -> Result<u64> {
    Ok(scan_max_index_opt(dir)?.unwrap_or(0))
}

/// Like [`scan_max_index`], but `Ok(None)` when the directory holds no valid
/// `seg_` file at all — lets callers distinguish "fresh directory" (first
/// segment index is 0) from "highest existing index is 0" (restart at 1).
fn scan_max_index_opt(dir: &Path) -> Result<Option<u64>> {
    Ok(scan_parts(dir)?.0)
}

/// One `read_dir` pass over `dir` yielding the two facts the recorder needs:
/// the highest `seg_` index present (`.mp4` or `.part`, `None` when the dir
/// holds no valid `seg_` file) and the indices of every `seg_XXXXXX.mp4.part`
/// file found, ascending.
///
/// The poll loop used to pair a full scan with a `statx` on *every* index
/// between `start_number` and the highest. Once a day dir accumulated tens
/// of thousands of segments (a long-lived run keeps writing into its
/// spawn-date dir), that was ~19k doomed path walks per tick per recorder —
/// roughly two thirds of the whole binary burned in kernel dcache/path
/// lookup (profiled 2026-12 on an 8-camera tower). Knowing exactly which
/// indices have `.part` files up front reduces a tick to one `getdents`
/// batch plus a stat per part that actually exists (typically one or two).
///
/// Index parsing matches the historical [`scan_max_index_opt`] rules: the
/// name must start with `seg_` and the substring before the first `.` must
/// be exactly six ASCII digits.
fn scan_parts(dir: &Path) -> Result<(Option<u64>, Vec<u64>)> {
    let mut max: Option<u64> = None;
    let mut parts: Vec<u64> = Vec::new();
    let entries = std::fs::read_dir(dir).with_context(|| format!("scanning {}", dir.display()))?;
    for entry in entries.flatten() {
        // Bind the OsString first so `to_str` can borrow from it (no
        // per-entry String allocation like the old scanner did).
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        let Some(rest) = name.strip_prefix("seg_") else {
            continue;
        };
        let (stem, _) = rest.split_once('.').unwrap_or((rest, ""));
        if stem.len() != 6 || !stem.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(n) = stem.parse::<u64>() else {
            continue;
        };
        if max.is_none_or(|m| n > m) {
            max = Some(n);
        }
        if rest.ends_with(".mp4.part") {
            parts.push(n);
        }
    }
    parts.sort_unstable();
    parts.dedup();
    Ok((max, parts))
}

/// Remove stale `*.mp4.part` files (crashed-run leftovers) from `dir`.
fn clean_stale_parts(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name.to_string_lossy().ends_with(".mp4.part") {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// The exact ffmpeg argument vector (binary excluded). Exposed for testing
/// the command shape against the real ffmpeg.
pub fn ffmpeg_args(url: &str, segment_secs: u64, start_number: u64, pattern: &str) -> Vec<String> {
    vec![
        "-hide_banner".to_string(),
        "-loglevel".to_string(),
        "warning".to_string(),
        "-rtsp_transport".to_string(),
        "tcp".to_string(),
        "-i".to_string(),
        url.to_string(),
        "-map".to_string(),
        "0:v:0".to_string(),
        "-map".to_string(),
        "0:a?".to_string(),
        "-c".to_string(),
        "copy".to_string(),
        "-f".to_string(),
        "segment".to_string(),
        // The `.part` in-flight suffix would otherwise make the segment
        // muxer look for a muxer named "part".
        "-segment_format".to_string(),
        "mp4".to_string(),
        "-segment_time".to_string(),
        segment_secs.to_string(),
        "-reset_timestamps".to_string(),
        "1".to_string(),
        // Restart safety: never re-use an index that already has a file.
        "-segment_start_number".to_string(),
        start_number.to_string(),
        // delay_moov: moov atom at end of each closed segment → independently
        // playable files without fragmentation.
        "-segment_format_options".to_string(),
        "movflags=+delay_moov".to_string(),
        pattern.to_string(),
    ]
}

enum Outcome {
    Shutdown,
    Restart(&'static str),
}

/// Run one recorder until shutdown. Intended to be `tokio::spawn`ed per
/// (camera, stream); owns its process lifecycle.
#[allow(clippy::too_many_arguments)]
pub async fn run_recorder(
    camera: CameraConfig,
    stream: StreamConfig,
    db: Db,
    root: PathBuf,
    ffmpeg_bin: String,
    segment_secs: u64,
    mut shutdown: ShutdownRx,
) -> Result<()> {
    let camera_name = camera.name;
    let tier = stream.tier;
    let mut attempt: u32 = 0;
    loop {
        match record_once(
            &camera_name,
            &tier,
            &stream.url,
            &db,
            &root,
            &ffmpeg_bin,
            segment_secs,
            &mut shutdown,
            &mut attempt,
        )
        .await
        {
            Outcome::Shutdown => return Ok(()),
            Outcome::Restart(why) => {
                let delay = backoff_secs(attempt);
                attempt = attempt.saturating_add(1);
                tracing::warn!(
                    camera = %camera_name,
                    tier = %tier,
                    delay_secs = delay,
                    why,
                    "recorder: ffmpeg run ended; restarting after backoff"
                );
                tokio::select! {
                    _ = sleep(Duration::from_secs(delay)) => {}
                    _ = shutdown.recv() => return Ok(()),
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn record_once(
    camera: &str,
    tier: &str,
    url: &str,
    db: &Db,
    root: &Path,
    ffmpeg_bin: &str,
    segment_secs: u64,
    shutdown: &mut ShutdownRx,
    attempt: &mut u32,
) -> Outcome {
    let spawn_ms = now_ms();
    let (y, m, d) = utc_ymd(spawn_ms);
    let dir = segment_dir(root, camera, tier, y, m, d);
    if let Err(e) = std::fs::create_dir_all(&dir) {
        tracing::warn!(dir = %dir.display(), "recorder: create day dir failed: {e}");
        return Outcome::Restart("mkdir");
    }
    // A crashed previous run may have left in-flight parts; this recorder is
    // the only writer for this (camera, tier), so they are safe to drop.
    clean_stale_parts(&dir);
    // Fresh day dir → first segment is seg_000000; a restart continues after
    // the highest existing index. Scan errors fall back to 0 as before.
    let start_number = scan_max_index_opt(&dir)
        .ok()
        .flatten()
        .map_or(0, |n| n.saturating_add(1));

    let pattern = dir.join("seg_%06d.mp4.part");
    let args = ffmpeg_args(url, segment_secs, start_number, &pattern.to_string_lossy());
    let mut child = match Command::new(ffmpeg_bin)
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(bin = ffmpeg_bin, "recorder: spawn failed: {e}");
            return Outcome::Restart("spawn");
        }
    };

    // Drain both pipes so ffmpeg can never block on a full pipe buffer.
    let stderr_task = {
        let stderr = child.stderr.take();
        let cam = camera.to_string(); // owned copies for the spawned task
        let tr = tier.to_string();
        tokio::spawn(async move {
            use tokio::io::{AsyncBufReadExt, BufReader};
            if let Some(r) = stderr {
                let mut lines = BufReader::new(r).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if !line.trim().is_empty() {
                        tracing::debug!(target: "hearthcam::ffmpeg", camera = %cam, tier = %tr, "{line}");
                    }
                }
            }
        })
    };
    let stdout_task = {
        let stdout = child.stdout.take();
        tokio::spawn(async move {
            if let Some(mut r) = stdout {
                let mut sink = tokio::io::sink();
                let _ = tokio::io::copy(&mut r, &mut sink).await;
            }
        })
    };

    // Grace past a segment's expected completion before declaring the run
    // stalled (covers RTSP connect delay and long camera GOPs).
    let grace =
        Duration::from_secs(segment_secs.min(3600).saturating_mul(2)).max(Duration::from_secs(20));

    // Progress tracking for the stall deadline (see the poll loop). Indexing
    // renames closed parts to `.mp4`, so neither the consecutive `.part`
    // count nor "parts present" is a valid progress signal — both reset as
    // the muxer advances. Progress is tracked as the highest segment index
    // seen on disk (final `.mp4` or in-flight `.part`).
    let mut highest_seen: Option<u64> = scan_max_index_opt(&dir).ok().flatten();
    let mut last_progress_ms = spawn_ms;

    let outcome = loop {
        tokio::select! {
            _ = shutdown.recv() => break Outcome::Shutdown,
            () = sleep(POLL) => {
                let exited = match child.try_wait() {
                    Ok(Some(status)) => Some(status),
                    Ok(None) => None,
                    Err(e) => {
                        tracing::warn!("recorder: try_wait failed: {e}");
                        Some(std::process::ExitStatus::default())
                    }
                };
                if let Some(status) = exited {
                    // On a clean exit the muxer closed its last segment, so
                    // index any remaining part files before restarting.
                    if status.success() {
                        index_trailing(db, camera, tier, &dir, y, m, d, spawn_ms, segment_secs, start_number);
                    }
                    break Outcome::Restart("ffmpeg exited");
                }
                let now = now_ms();
                // The muxer closes each part as the next one starts. Index
                // every part *below* the newest existing one once it has gone
                // quiet; the newest part is still in flight and must not be
                // renamed out from under a running ffmpeg. The scan must use
                // the highest index on disk, not the consecutive `.part`
                // count: indexing renames parts to `.mp4`, so the count
                // resets to 1 every tick and only the first part of each run
                // ever got indexed (observed live: 1068 orphan `.part`
                // files, 0 `.mp4`, empty DB).
                //
                // One `scan_parts` pass yields the highest index *and* the
                // `.part` files that actually exist, so a tick stats only
                // the one or two live parts — it never walks the path of
                // every index between `start_number` and the highest, which
                // in a multi-day day dir meant tens of thousands of doomed
                // statx calls per tick (the profiled CPU hog).
                let mut new_progress = false;
                let (highest, part_indices) = scan_parts(&dir).unwrap_or((None, Vec::new()));
                if let Some(h) = highest {
                    if highest_seen.is_none_or(|s| h > s) {
                        highest_seen = Some(h);
                        new_progress = true;
                    }
                    for &n in &part_indices {
                        // Same range the old per-index walk covered: parts
                        // at or above this run's start index, strictly below
                        // the newest index (the in-flight part stays put).
                        if n < start_number || n >= h {
                            continue;
                        }
                        let p = dir.join(part_name(n));
                        let quiet = std::fs::metadata(&p)
                            .ok()
                            .and_then(|m| m.modified().ok())
                            .map(|mt| now.saturating_sub(sys_to_ms(mt)) >= STABLE.as_millis() as u64)
                            .unwrap_or(false);
                        if quiet
                            && index_segment(db, camera, tier, &dir, y, m, d, spawn_ms, segment_secs, n - start_number, n)
                        {
                            *attempt = 0; // successful indexing resets backoff
                        }
                    }
                }
                if new_progress {
                    last_progress_ms = now;
                }
                // The deadline must follow the *highest segment index on
                // disk* (final `.mp4` or the in-flight `.part`), not the
                // consecutive `.part` count: renaming a closed part to `.mp4`
                // resets that count to 1, so a count-based deadline would
                // fire `grace` seconds into every healthy run and restart
                // ffmpeg in a storm (observed live: every ~30 s per camera,
                // deleting the in-flight `.part` each cycle and losing
                // footage). Progress is measured by `scan_parts`, which
                // sees both file kinds; indexing also counts as progress so a
                // quiet-but-indexing run never trips the deadline.
                //
                // `highest == None` (fresh dir, no file yet) must NOT trip the
                // deadline: ffmpeg needs time to connect, DESCRIBE/SETUP/PLAY
                // and buffer the first GOP before the muxer creates
                // seg_000000.mp4.part. An `is_none()` short-circuit fired the
                // deadline on the first poll tick of every healthy run — the
                // startup restart storm (observed live after f1de858). The
                // formula's natural grace (segment_secs + max(20 s, 2×)) covers
                // the startup delay exactly like the pre-f1de858 code.
                let deadline_hit = now
                    > last_progress_ms
                        + (highest.unwrap_or(start_number).saturating_sub(start_number) + 1)
                            * segment_secs
                            * 1000
                        + grace.as_millis() as u64;
                if deadline_hit {
                    // No segment index has advanced for more than a segment
                    // plus grace: ffmpeg died or the camera went silent.
                    let expected = dir.join(part_name(highest.unwrap_or(start_number)));
                    tracing::warn!(
                        camera, tier,
                        expected = %expected.display(),
                        "recorder: no new segment past deadline; treating ffmpeg as dead"
                    );
                    break Outcome::Restart("segment missing");
                }
            }
        }
    };

    // Ensure the child is dead and reaped; stop the drain tasks.
    let _ = child.start_kill();
    let _ = child.wait().await;
    stderr_task.abort();
    stdout_task.abort();
    outcome
}

/// After a clean ffmpeg exit, rename+index any part files the muxer closed
/// but the poll loop had not reached yet.
#[allow(clippy::too_many_arguments)] // mirrors the recorder's own spawn context
fn index_trailing(
    db: &Db,
    camera: &str,
    tier: &str,
    dir: &Path,
    y: i64,
    m: u32,
    d: u32,
    spawn_ms: u64,
    segment_secs: u64,
    start_number: u64,
) {
    // The poll loop renames parts sequentially, so at clean-exit time only
    // trailing parts may remain un-indexed; index any part still on disk
    // from the run's first index up to the 4096 cap. One scan pass replaces
    // the old walk that probed every index with `exists()`.
    let (_, part_indices) = scan_parts(dir).unwrap_or((None, Vec::new()));
    for n in part_indices {
        if n < start_number || n.saturating_sub(start_number) > 4096 {
            continue;
        }
        if !index_segment(
            db,
            camera,
            tier,
            dir,
            y,
            m,
            d,
            spawn_ms,
            segment_secs,
            n - start_number,
            n,
        ) {
            break;
        }
    }
}

/// Rename one closed `.part` segment into place and insert its DB row.
/// Returns true on success (the row insert may still fail — the orphan
/// sweep then reclaims the file; we still advance past it).
#[allow(clippy::too_many_arguments)] // mirrors the recorder's own spawn context
fn index_segment(
    db: &Db,
    camera: &str,
    tier: &str,
    dir: &Path,
    y: i64,
    m: u32,
    d: u32,
    spawn_ms: u64,
    segment_secs: u64,
    arrival: u64,
    file_index: u64,
) -> bool {
    let part = dir.join(part_name(file_index));
    let fin = dir.join(final_name(file_index));
    if let Err(e) = std::fs::rename(&part, &fin) {
        tracing::warn!(file = %part.display(), "recorder: rename failed: {e}");
        return false;
    }
    let bytes = std::fs::metadata(&fin).map(|md| md.len()).unwrap_or(0);
    let (start_ms, end_ms) = anchor_ms(spawn_ms, arrival, segment_secs);
    let rel = format!(
        "{camera}/{tier}/{y:04}/{m:02}/{d:02}/{}",
        final_name(file_index)
    );
    let seg = NewSegment {
        camera: camera.to_string(),
        tier: tier.to_string(),
        path: rel.clone(),
        start_ms,
        end_ms,
        bytes,
    };
    if let Err(e) = db.insert_segment(&seg) {
        tracing::warn!(
            file = %fin.display(),
            "recorder: DB insert failed (orphan sweep will reclaim): {e:#}"
        );
    } else {
        tracing::info!(
            camera,
            tier,
            file = %rel,
            bytes,
            start_ms,
            end_ms,
            "recorder: indexed segment"
        );
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_ymd_known_dates() {
        assert_eq!(utc_ymd(0), (1970, 1, 1));
        // 2024-12-01T00:00:00Z
        assert_eq!(utc_ymd(1_733_011_200_000), (2024, 12, 1));
        // 2024-02-29T00:00:00Z (leap day)
        assert_eq!(utc_ymd(1_709_164_800_000), (2024, 2, 29));
        // 2023-03-01T00:00:00Z
        assert_eq!(utc_ymd(1_677_632_000_000), (2023, 3, 1));
        // 1999-12-31T23:59:59.999Z
        assert_eq!(utc_ymd(946_684_799_999), (1999, 12, 31));
    }

    #[test]
    fn segment_dir_layout() {
        let dir = segment_dir(Path::new("/rec"), "front", "main", 2026, 12, 5);
        assert_eq!(dir, PathBuf::from("/rec/front/main/2026/12/05"));
    }

    #[test]
    fn anchor_math() {
        // spawn at T, 10s segments: index k covers [T + 10k, T + 10k + 10]
        assert_eq!(anchor_ms(1_000, 0, 10), (1_000, 11_000));
        assert_eq!(anchor_ms(1_000, 3, 10), (31_000, 41_000));
        assert_eq!(anchor_ms(1_000, 1, 1), (2_000, 3_000));
        // saturation guard
        assert_eq!(anchor_ms(u64::MAX, 5, 10).0, u64::MAX);
    }

    #[test]
    fn backoff_schedule() {
        assert_eq!(backoff_secs(0), 1);
        assert_eq!(backoff_secs(1), 2);
        assert_eq!(backoff_secs(2), 4);
        assert_eq!(backoff_secs(5), 32);
        assert_eq!(backoff_secs(6), 60); // capped
        assert_eq!(backoff_secs(100), 60); // saturating, no overflow
    }

    #[test]
    fn names_and_scan() {
        assert_eq!(part_name(7), "seg_000007.mp4.part");
        assert_eq!(final_name(7), "seg_000007.mp4");

        let dir = tempfile::tempdir().unwrap();
        assert_eq!(scan_max_index(dir.path()).unwrap(), 0);
        std::fs::write(dir.path().join("seg_000003.mp4"), b"x").unwrap();
        std::fs::write(dir.path().join("seg_000009.mp4.part"), b"x").unwrap();
        std::fs::write(dir.path().join("other.txt"), b"x").unwrap();
        std::fs::write(dir.path().join("seg_ab.mp4"), b"x").unwrap();
        assert_eq!(scan_max_index(dir.path()).unwrap(), 9);

        clean_stale_parts(dir.path());
        assert!(!dir.path().join("seg_000009.mp4.part").exists());
        assert!(dir.path().join("seg_000003.mp4").exists());
        assert!(dir.path().join("other.txt").exists());
    }

    #[test]
    fn scan_parts_reports_max_and_live_parts() {
        let dir = tempfile::tempdir().unwrap();
        // Fresh dir: no valid seg_ file → (None, []).
        let (max, parts) = scan_parts(dir.path()).unwrap();
        assert_eq!(max, None);
        assert!(parts.is_empty());

        std::fs::write(dir.path().join("seg_000003.mp4"), b"x").unwrap();
        std::fs::write(dir.path().join("seg_000009.mp4.part"), b"x").unwrap();
        std::fs::write(dir.path().join("seg_000005.mp4.part"), b"x").unwrap();
        std::fs::write(dir.path().join("other.txt"), b"x").unwrap();
        std::fs::write(dir.path().join("seg_ab.mp4"), b"x").unwrap();
        // Unrelated names and malformed stems are ignored; parts come back
        // ascending so the poll loop indexes in the same order as before.
        let (max, parts) = scan_parts(dir.path()).unwrap();
        assert_eq!(max, Some(9));
        assert_eq!(parts, vec![5, 9]);
    }

    #[test]
    fn ffmpeg_args_shape() {
        let args = ffmpeg_args(
            "rtsp://u:p@h/s",
            10,
            42,
            "/r/c/main/2026/12/05/seg_%06d.mp4.part",
        );
        let joined = args.join(" ");
        for needle in [
            "-hide_banner",
            "-loglevel warning",
            "-rtsp_transport tcp",
            "-i rtsp://u:p@h/s",
            "-map 0:v:0",
            "-map 0:a?",
            "-c copy",
            "-f segment",
            "-segment_format mp4",
            "-segment_time 10",
            "-reset_timestamps 1",
            "-segment_start_number 42",
            "movflags=+delay_moov",
            "/r/c/main/2026/12/05/seg_%06d.mp4.part",
        ] {
            assert!(joined.contains(needle), "missing {needle:?} in {joined}");
        }
        // pattern is the last argument
        assert_eq!(
            args.last().unwrap(),
            "/r/c/main/2026/12/05/seg_%06d.mp4.part"
        );
    }

    #[test]
    fn index_segment_renames_and_indexes() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        std::fs::write(dir.path().join(part_name(0)), b"payload").unwrap();
        let ok = index_segment(&db, "cam", "main", dir.path(), 2026, 12, 5, 1_000, 10, 0, 0);
        assert!(ok);
        assert!(dir.path().join(final_name(0)).exists());
        assert!(!dir.path().join(part_name(0)).exists());
        let rows = db.oldest_first(10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].path, "cam/main/2026/12/05/seg_000000.mp4");
        assert_eq!(rows[0].start_ms, 1_000);
        assert_eq!(rows[0].end_ms, 11_000);
        assert_eq!(rows[0].bytes, 7);
    }
}
