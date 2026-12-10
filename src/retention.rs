//! Tiered, capacity-based retention governor.
//!
//! Every `recordings.tick_secs`:
//! 1. **Expiry**: delete segments whose `end_ms < now - max_age` for their
//!    (camera, tier), per `StreamConfig.retention.max_age`.
//! 2. **Watermark**: `volume_usage(root)` via `statvfs`; if
//!    `used/total > high_watermark`, delete globally oldest-first (db
//!    `oldest_first`) until usage `<= low_watermark`. Hard floor: above 99%
//!    usage, ignore per-tier `max_age` and delete oldest-first regardless.
//! 3. **Orphan sweep**: delete `.mp4` files under `root` older than 1h that
//!    are not referenced by the DB (and not currently being written — use a
//!    temp-name convention like `*.part` for in-flight writes).
//!
//! Deletion order: remove files first, then DB rows in one transaction; the
//! orphan sweep repairs the reverse crash case. Log every deletion batch.
//!
//! Implementation notes:
//! - `plan_deletions` is deliberately pure (no filesystem, no DB) and its
//!   signature carries no segment sizes, so "delete until usage <= low"
//!   cannot be evaluated exactly there; the planner returns the *order* to
//!   delete in (expired first, then everything oldest-first when over the
//!   high watermark) and `run_retention` enforces the low-watermark drain
//!   target against live `statvfs` readings between batches. Above the hard
//!   floor (0.99) everything is returned oldest-first and `max_age` is
//!   ignored. `low` is unused by the pure function for the same reason.
//! - A segment whose (camera, tier) has no entry in the max-age map never
//!   expires (the caller always builds the map from the full camera list,
//!   with a fallback for unparsable `max_age`).
//! - The orphan sweep deletes by walking the directory tree iteratively;
//!   only `*.mp4` extensions are considered, so in-flight `*.mp4.part`
//!   files are never touched.

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use anyhow::{Context, Result};

use crate::config::{CameraConfig, RecordingsConfig};
use crate::db::Db;
use crate::ShutdownRx;

/// Usage fraction above which per-tier `max_age` is ignored entirely.
pub const HARD_FLOOR: f64 = 0.99;
/// Orphan `.mp4` files must be older than this to be swept.
pub const ORPHAN_AGE_MS: u64 = 3_600_000;
/// Segments unlinked + DB-deleted per transaction.
pub const BATCH: i64 = 256;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn sys_to_ms(t: std::time::SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// statvfs (minimal POSIX binding; no extra crates)
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Default)]
struct StatVfs {
    f_bsize: u64,
    f_frsize: u64,
    f_blocks: u64,
    f_bfree: u64,
    f_bavail: u64,
    f_files: u64,
    f_ffree: u64,
    f_favail: u64,
    f_fsid: u64,
    f_flag: u64,
    f_namemax: u64,
    // struct __fsid_t __f_fsid is 2 x c_int on glibc; pad conservatively.
    __f_spare: [i32; 6],
}

extern "C" {
    fn statvfs(path: *const std::os::raw::c_char, buf: *mut StatVfs) -> std::os::raw::c_int;
}

/// `(used_bytes, total_bytes)` of the filesystem holding `root`.
pub fn volume_usage(root: &Path) -> Result<(u64, u64)> {
    let cpath =
        CString::new(root.as_os_str().as_bytes()).context("root path contains a NUL byte")?;
    let mut buf: StatVfs = StatVfs::default();
    // SAFETY: cpath points to a valid NUL-terminated C string; buf points to
    // a valid StatVfs the callee may fill.
    let rc = unsafe { statvfs(cpath.as_ptr(), &mut buf) };
    if rc != 0 {
        anyhow::bail!(
            "statvfs({}) failed: {}",
            root.display(),
            std::io::Error::last_os_error()
        );
    }
    let frsize = if buf.f_frsize > 0 {
        buf.f_frsize
    } else {
        buf.f_bsize
    };
    let total = buf.f_blocks.saturating_mul(frsize);
    let used = buf
        .f_blocks
        .saturating_sub(buf.f_bfree)
        .saturating_mul(frsize);
    Ok((used, total))
}

// ---------------------------------------------------------------------------
// Deletion planning (pure)
// ---------------------------------------------------------------------------

/// Pure deletion-planning logic (unit-testable without a filesystem):
/// given indexed segments, now, per-(camera,tier) max ages, and usage
/// fraction, return the segment ids to delete. Keep the exact semantics
/// described in the module docs (expiry → watermark → hard floor).
pub fn plan_deletions(
    segments: &[(i64, String, String, u64)], // (id, camera, tier, end_ms)
    max_age_ms: &std::collections::HashMap<(String, String), u64>,
    now_ms: u64,
    usage_frac: f64,
    high: f64,
    low: f64,
    hard_floor: f64,
) -> Vec<i64> {
    let _ = low; // drain target is enforced by the caller against live usage

    // Oldest-first ordering over the whole library.
    let mut by_age: Vec<&(i64, String, String, u64)> = segments.iter().collect();
    by_age.sort_by_key(|s| (s.3, s.0));

    // Hard floor: ignore max_age, delete everything oldest-first.
    if usage_frac > hard_floor {
        return by_age.iter().map(|s| s.0).collect();
    }

    // Expiry set.
    let expired: Vec<i64> = by_age
        .iter()
        .filter(|s| {
            let key = (s.1.clone(), s.2.clone());
            match max_age_ms.get(&key) {
                Some(age) => now_ms.saturating_sub(*age) > s.3,
                None => false,
            }
        })
        .map(|s| s.0)
        .collect();

    // Watermark: above the high watermark, plan every segment oldest-first
    // (expired ones are included exactly once); the caller rechecks live
    // usage between batches and stops once usage <= low.
    if usage_frac > high {
        let expired_set: HashSet<i64> = expired.iter().copied().collect();
        let mut ids = expired;
        ids.extend(
            by_age
                .iter()
                .map(|s| s.0)
                .filter(|id| !expired_set.contains(id)),
        );
        return ids; // expired first, then everything oldest-first
    }

    expired
}

// ---------------------------------------------------------------------------
// Governor
// ---------------------------------------------------------------------------

/// Run the retention governor until shutdown. `tokio::spawn` once.
pub async fn run_retention(
    db: Db,
    record: RecordingsConfig,
    cameras: Vec<CameraConfig>,
    root: PathBuf,
    mut shutdown: ShutdownRx,
) -> Result<()> {
    let tick = std::time::Duration::from_secs(record.tick_secs.max(1));
    let mut interval = tokio::time::interval(tick);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Build the per-(camera,tier) max-age map from the full camera list.
    let fallback = std::time::Duration::from_secs(7 * 24 * 3600);
    let max_ages: HashMap<(String, String), u64> = cameras
        .iter()
        .flat_map(|cam| {
            cam.streams.iter().map(move |st| {
                let age = st.retention_age().unwrap_or_else(|e| {
                    tracing::warn!(camera = %cam.name, tier = %st.tier, "retention: bad max_age ({e}); using 7d fallback");
                    fallback
                });
                ((cam.name.clone(), st.tier.clone()), age.as_millis() as u64)
            })
        })
        .collect();

    loop {
        tokio::select! {
            _ = shutdown.recv() => return Ok(()),
            _ = interval.tick() => {
                if let Err(e) = run_pass(&db, &root, record.high_watermark, record.low_watermark, &max_ages).await {
                    tracing::warn!("retention: pass failed: {e:#}");
                }
            }
        }
    }
}

async fn run_pass(
    db: &Db,
    root: &Path,
    high: f64,
    low: f64,
    max_ages: &HashMap<(String, String), u64>,
) -> Result<()> {
    let now = now_ms();
    let rows = db.oldest_first(usize::MAX)?;
    let segments: Vec<(i64, String, String, u64)> = rows
        .iter()
        .map(|r| (r.id, r.camera.clone(), r.tier.clone(), r.end_ms))
        .collect();

    let (usage_frac, hard) = match volume_usage(root) {
        Ok((used, total)) if total > 0 => (
            used as f64 / total as f64,
            used as f64 / total as f64 > HARD_FLOOR,
        ),
        Ok(_) => (0.0, false),
        Err(e) => {
            tracing::warn!("retention: statvfs failed: {e}; skipping watermark pass this tick");
            (0.0, false)
        }
    };

    let ids = plan_deletions(&segments, max_ages, now, usage_frac, high, low, HARD_FLOOR);
    if ids.is_empty() {
        tracing::debug!(usage_frac, orphans = 0, "retention: nothing to delete");
        return sweep_orphans(db, root).await;
    }

    let by_id: HashMap<i64, &crate::db::SegmentRow> = rows.iter().map(|r| (r.id, r)).collect();
    let mut deleted: i64 = 0;
    let mut freed: u64 = 0;
    let mut missing: i64 = 0;
    for chunk in ids.chunks(BATCH as usize) {
        // Files first, then DB rows in one transaction per chunk.
        let mut chunk_ids = Vec::with_capacity(chunk.len());
        for &id in chunk {
            if let Some(row) = by_id.get(&id) {
                let abs = root.join(&row.path);
                match std::fs::remove_file(&abs) {
                    Ok(()) => {
                        freed += row.bytes;
                        chunk_ids.push(id);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        missing += 1;
                        chunk_ids.push(id); // row is stale; drop it too
                    }
                    Err(e) => {
                        tracing::warn!(file = %abs.display(), "retention: unlink failed: {e}");
                    }
                }
            }
        }
        if !chunk_ids.is_empty() {
            db.delete_segments(&chunk_ids)?;
            deleted += chunk_ids.len() as i64;
            tracing::info!(
                deleted = chunk_ids.len(),
                freed_bytes = freed,
                usage_frac,
                "retention: deletion batch committed"
            );
        }
        // Watermark drain: stop as soon as live usage is back under the low
        // watermark (the hard-floor case plans everything, so no early stop).
        if !hard {
            let (used, total) = volume_usage(root)?;
            if total > 0 && (used as f64) / (total as f64) <= low {
                break;
            }
        }
    }
    if deleted > 0 || missing > 0 {
        tracing::info!(
            deleted,
            missing,
            freed_bytes = freed,
            "retention: pass done"
        );
    }
    sweep_orphans(db, root).await
}

/// Delete `.mp4` files under `root` older than [`ORPHAN_AGE_MS`] that no DB
/// row references. Never touches `*.part` (in-flight) files.
async fn sweep_orphans(db: &Db, root: &Path) -> Result<()> {
    let known: HashSet<String> = db
        .oldest_first(usize::MAX)?
        .into_iter()
        .map(|r| r.path)
        .collect();
    let now = now_ms();
    let mut removed = 0u64;
    let mut freed = 0u64;

    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!(dir = %dir.display(), "retention: orphan sweep readdir failed: {e}");
                continue;
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.is_dir() {
                stack.push(path);
                continue;
            }
            // Only .mp4 finals; *.part and anything else are off-limits.
            if path.extension().and_then(|e| e.to_str()) != Some("mp4") {
                continue;
            }
            let age_ok = meta
                .modified()
                .map(|mt| now.saturating_sub(sys_to_ms(mt)) > ORPHAN_AGE_MS)
                .unwrap_or(false);
            if !age_ok {
                continue;
            }
            if let Some(rel) = rel_key(root, &path) {
                if known.contains(&rel) {
                    continue;
                }
                match std::fs::remove_file(&path) {
                    Ok(()) => {
                        removed += 1;
                        freed += meta.len();
                        tracing::info!(file = %path.display(), "retention: removed orphan file");
                    }
                    Err(e) => {
                        tracing::warn!(file = %path.display(), "retention: orphan unlink failed: {e}")
                    }
                }
            }
        }
    }
    if removed > 0 {
        tracing::info!(removed, freed_bytes = freed, "retention: orphan sweep done");
    }
    Ok(())
}

/// Path of `path` relative to `root`, as DB keys store it (`/`-separated).
fn rel_key(root: &Path, path: &Path) -> Option<String> {
    let rest = path.strip_prefix(root).ok()?;
    Some(
        rest.components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seg(id: i64, cam: &str, tier: &str, end_ms: u64) -> (i64, String, String, u64) {
        (id, cam.to_string(), tier.to_string(), end_ms)
    }

    fn ages(pairs: &[(&str, &str, u64)]) -> HashMap<(String, String), u64> {
        pairs
            .iter()
            .map(|(c, t, a)| ((c.to_string(), t.to_string()), *a))
            .collect()
    }

    const NOW: u64 = 1_000_000_000_000;

    #[test]
    fn hard_floor_ignores_max_age() {
        let segs = vec![
            seg(1, "cam", "main", NOW - 10),
            seg(2, "cam", "main", NOW - 5),
        ];
        let m = ages(&[]);
        // Below hard floor: nothing expired, no watermark → no-op.
        assert!(plan_deletions(&segs, &m, NOW, 0.5, 0.92, 0.85, 0.99).is_empty());
        // Above hard floor: everything, oldest-first, regardless of max_age.
        assert_eq!(
            plan_deletions(&segs, &m, NOW, 0.995, 0.92, 0.85, 0.99),
            vec![1, 2]
        );
    }

    #[test]
    fn no_op_below_high() {
        let segs = vec![seg(1, "cam", "main", NOW - 100_000)];
        let m = ages(&[("cam", "main", 1000)]); // segment is way past max_age
                                                // usage below high → but expiry still applies... use a fresh segment:
        let fresh = vec![seg(1, "cam", "main", NOW - 1)];
        assert!(plan_deletions(&fresh, &m, NOW, 0.5, 0.92, 0.85, 0.99).is_empty());
        // Expired segment still expires below high watermark.
        assert_eq!(
            plan_deletions(&segs, &m, NOW, 0.5, 0.92, 0.85, 0.99),
            vec![1]
        );
    }

    #[test]
    fn expiry_only() {
        let segs = vec![
            seg(1, "cam", "main", NOW - 5000),  // expired (age 1000)
            seg(2, "cam", "main", NOW - 500),   // fresh
            seg(3, "other", "sub", NOW - 9000), // no max_age entry → never expires
        ];
        let m = ages(&[("cam", "main", 1000)]);
        assert_eq!(
            plan_deletions(&segs, &m, NOW, 0.5, 0.92, 0.85, 0.99),
            vec![1]
        );
    }

    #[test]
    fn watermark_trigger_deletes_all_oldest_first() {
        let segs = vec![
            seg(5, "cam", "main", NOW - 50),
            seg(3, "cam", "main", NOW - 100), // oldest
            seg(4, "cam", "main", NOW - 10),
        ];
        let m = ages(&[]);
        let ids = plan_deletions(&segs, &m, NOW, 0.95, 0.92, 0.85, 0.99);
        // Above high: everything planned, oldest-first (3 is oldest).
        assert_eq!(ids, vec![3, 5, 4]);
    }

    #[test]
    fn watermark_with_expiry_puts_expired_first() {
        let segs = vec![
            seg(1, "cam", "main", NOW - 9000), // expired, newest
            seg(2, "cam", "main", NOW - 500),
        ];
        let m = ages(&[("cam", "main", 1000)]);
        let ids = plan_deletions(&segs, &m, NOW, 0.95, 0.92, 0.85, 0.99);
        // Expired (1) first, then the remaining oldest-first.
        assert_eq!(ids, vec![1, 2]);
    }

    #[test]
    fn boundaries() {
        // Fresh segment (end_ms == now) so expiry can never mask the bounds.
        let segs = vec![seg(1, "cam", "main", NOW)];
        let m = ages(&[("cam", "main", 10)]);
        // usage exactly == high → NOT above → no watermark deletion.
        assert_eq!(
            plan_deletions(&segs, &m, NOW, 0.92, 0.92, 0.85, 0.99).len(),
            0
        );
        // usage exactly == hard floor → not above → no hard-floor deletion
        // (high = 1.0 so the watermark branch cannot mask this bound either).
        assert_eq!(
            plan_deletions(&segs, &m, NOW, 0.99, 1.0, 0.85, 0.99).len(),
            0
        );
        // end_ms exactly == cutoff (now - age) is NOT expired (strict <).
        let cut = vec![seg(7, "cam", "main", NOW - 10)];
        assert!(plan_deletions(&cut, &m, NOW, 0.5, 0.92, 0.85, 0.99).is_empty());
        let over = vec![seg(7, "cam", "main", NOW - 11)];
        assert_eq!(
            plan_deletions(&over, &m, NOW, 0.5, 0.92, 0.85, 0.99),
            vec![7]
        );
    }

    #[test]
    fn empty_inputs() {
        assert!(plan_deletions(&[], &ages(&[]), NOW, 1.0, 0.92, 0.85, 0.99).is_empty());
        assert!(plan_deletions(&[], &ages(&[]), NOW, 0.0, 0.92, 0.85, 0.99).is_empty());
    }

    #[test]
    fn statvfs_reports_real_filesystem() {
        let dir = tempfile::tempdir().unwrap();
        let (used, total) = volume_usage(dir.path()).unwrap();
        assert!(total > 0);
        assert!(used <= total);
    }
}
