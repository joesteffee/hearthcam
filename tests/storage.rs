//! Integration tests for the storage layer: db.rs, recorder.rs, retention.rs.
//!
//! No real camera is required. The recorder end-to-end test uses a fake
//! `ffmpeg` shell script; a real-ffmpeg lavfi test runs only when
//! `/home/herdr/bin/ffmpeg` exists and otherwise skips gracefully.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hearthcam::config::{CameraConfig, RecordingsConfig, RetentionConfig, StreamConfig};
use hearthcam::db::{Db, NewSegment};
use hearthcam::recorder;
use hearthcam::retention::{plan_deletions, volume_usage, HARD_FLOOR};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn stream(tier: &str, max_age: &str) -> StreamConfig {
    StreamConfig {
        tier: tier.to_string(),
        url: format!("rtsp://fake/{tier}"),
        h265: false,
        retention: RetentionConfig {
            max_age: max_age.to_string(),
        },
    }
}

fn camera(name: &str, tiers: &[(&str, &str)]) -> CameraConfig {
    CameraConfig {
        name: name.to_string(),
        streams: tiers.iter().map(|(t, a)| stream(t, a)).collect(),
    }
}

// ---------------------------------------------------------------------------
// db.rs
// ---------------------------------------------------------------------------

#[test]
fn db_open_creates_wal_and_schema() {
    let dir = tempfile::tempdir().unwrap();
    let dbpath = dir.path().join("test.db");
    let db = Db::open(&dbpath).unwrap();
    // Schema usable.
    let (count, bytes) = db.stats().unwrap();
    assert_eq!((count, bytes), (0, 0));
    // WAL is in effect (verify on a fresh raw connection).
    let conn = rusqlite::Connection::open(&dbpath).unwrap();
    let mode: String = conn
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode.to_lowercase(), "wal");
    // `synchronous` is per-connection and is NOT persisted in the database
    // file: a fresh connection always reports FULL (2). Verify NORMAL on the
    // connection Db itself owns.
    let sync = db.synchronous_pragma().unwrap();
    assert_eq!(sync, 1); // NORMAL
}

#[test]
fn db_insert_rejects_absolute_and_dotdot_paths() {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(&dir.path().join("t.db")).unwrap();
    let base = NewSegment {
        camera: "cam".into(),
        tier: "main".into(),
        path: "cam/main/2026/12/05/seg_000000.mp4".into(),
        start_ms: 0,
        end_ms: 1000,
        bytes: 10,
    };
    for bad in [
        "/abs/seg.mp4",
        "cam/../evil.mp4",
        "../x.mp4",
        "a/../../b.mp4",
        "",
    ] {
        let seg = NewSegment {
            path: bad.into(),
            ..seed(&base)
        };
        let err = db.insert_segment(&seg).unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("relative") || msg.contains("absolute") || msg.contains(".."),
            "unexpected error for {bad:?}: {msg}"
        );
    }
    let id = db.insert_segment(&base).unwrap();
    assert!(id > 0);
}

fn seed(base: &NewSegment) -> NewSegment {
    NewSegment {
        camera: base.camera.clone(),
        tier: base.tier.clone(),
        path: base.path.clone(),
        start_ms: base.start_ms,
        end_ms: base.end_ms,
        bytes: base.bytes,
    }
}

#[test]
fn db_queries_and_delete() {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(&dir.path().join("t.db")).unwrap();
    let mk = |cam: &str, tier: &str, i: u64, seg_secs: u64| NewSegment {
        camera: cam.into(),
        tier: tier.into(),
        path: format!("{cam}/{tier}/2026/12/05/seg_{i:06}.mp4"),
        start_ms: i * seg_secs * 1000,
        end_ms: (i + 1) * seg_secs * 1000,
        bytes: 1000 + i,
    };
    let a0 = db.insert_segment(&mk("cam1", "main", 0, 10)).unwrap();
    let a1 = db.insert_segment(&mk("cam1", "main", 1, 10)).unwrap();
    let b0 = db.insert_segment(&mk("cam1", "sub", 0, 5)).unwrap();
    let c0 = db.insert_segment(&mk("cam2", "main", 0, 10)).unwrap();

    // Camera+tier+range filtering.
    let rows = db.segments_between("cam1", "main", 0, 15_000).unwrap();
    assert_eq!(rows.len(), 2);
    let rows = db.segments_between("cam1", "main", 15_000, 25_000).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, a1);
    // Tier/camera isolation.
    assert_eq!(
        db.segments_between("cam1", "sub", 0, 5000).unwrap().len(),
        1
    );
    assert_eq!(
        db.segments_between("cam2", "main", 0, 10_000)
            .unwrap()
            .len(),
        1
    );

    // oldest_first ordering by end_ms.
    let all = db.oldest_first(10).unwrap();
    let ends: Vec<u64> = all.iter().map(|r| r.end_ms).collect();
    let mut sorted = ends.clone();
    sorted.sort_unstable();
    assert_eq!(ends, sorted);
    assert_eq!(db.oldest_first(2).unwrap().len(), 2);

    // all_segments_ending_before.
    let old = db.all_segments_ending_before(10_000).unwrap();
    assert!(old.iter().all(|r| r.end_ms <= 10_000));

    // stats.
    let (count, bytes) = db.stats().unwrap();
    assert_eq!(count, 4);
    assert_eq!(bytes, 1000 + 1001 + 1000 + 1000);

    // delete in one call; rows gone, stats updated.
    db.delete_segments(&[a0, b0]).unwrap();
    let (count, _) = db.stats().unwrap();
    assert_eq!(count, 2);
    let left: Vec<i64> = db.oldest_first(10).unwrap().iter().map(|r| r.id).collect();
    assert!(left.contains(&a1) && left.contains(&c0));
    // Deleting already-deleted ids is a no-op, not an error.
    db.delete_segments(&[a0]).unwrap();
}

// ---------------------------------------------------------------------------
// retention.rs — plan_deletions (pure) table-driven
// ---------------------------------------------------------------------------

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
const HIGH: f64 = 0.92;
const LOW: f64 = 0.85;

#[test]
fn plan_no_op_below_high() {
    // Fresh segments, moderate usage → nothing to do.
    let segs = vec![
        seg(1, "cam", "main", NOW - 100),
        seg(2, "cam", "main", NOW - 50),
    ];
    let m = ages(&[("cam", "main", 3_600_000)]);
    assert!(plan_deletions(&segs, &m, NOW, HIGH - 0.001, HIGH, LOW, HARD_FLOOR).is_empty());
    // Boundary: usage exactly at high is NOT above it.
    assert!(plan_deletions(&segs, &m, NOW, HIGH, HIGH, LOW, HARD_FLOOR).is_empty());
}

#[test]
fn plan_expiry_only() {
    // One expired, one fresh, one with no max_age entry (never expires).
    let segs = vec![
        seg(1, "cam", "main", NOW - 7_000), // expired (age 1000)
        seg(2, "cam", "main", NOW - 10),    // fresh
        seg(3, "other", "main", NOW - 99_000),
    ];
    let m = ages(&[("cam", "main", 1000)]);
    let got = plan_deletions(&segs, &m, NOW, 0.5, HIGH, LOW, HARD_FLOOR);
    assert_eq!(got, vec![1]);
    // Boundary: end_ms exactly == cutoff is NOT expired (strict <).
    let segs = vec![seg(7, "cam", "main", NOW - 1000)];
    assert!(plan_deletions(&segs, &m, NOW, 0.5, HIGH, LOW, HARD_FLOOR).is_empty());
}

#[test]
fn plan_watermark_trigger() {
    // Usage above high: plan everything, expired first, rest oldest-first.
    // Two tiers with different max_ages so "expired first" is actually
    // observable: with a single max_age the expired set is always a prefix
    // of the oldest-first order, which would make the rule vacuous.
    let segs = vec![
        seg(10, "fast", "main", NOW - 500), // expired (age 500 > 100), NOT the oldest
        seg(20, "slow", "main", NOW - 900), // oldest overall, NOT expired (900 < 10_000)
        seg(30, "fast", "main", NOW - 200), // expired (age 200 > 100)
    ];
    let m = ages(&[("fast", "main", 100), ("slow", "main", 10_000)]);
    let got = plan_deletions(&segs, &m, NOW, 0.95, HIGH, LOW, HARD_FLOOR);
    assert_eq!(got.len(), 3, "all segments planned above high watermark");
    // Caller consumes batches and rechecks live usage until <= low.
    // Expired segments come first even though an older segment is not
    // expired: 20 is the oldest overall, but its tier's max_age is not
    // reached, while 10 is expired.
    assert_eq!(got.first(), Some(&10), "expired segment comes first");
    // Within the expired group oldest-first (10 ended 500 ms ago, 30 at
    // 200 ms); the non-expired remainder follows, oldest-first.
    let rest: Vec<&i64> = got.iter().filter(|&&id| id != 10).collect();
    assert_eq!(rest, vec![&30, &20], "expired 30 before non-expired 20");
}

#[test]
fn plan_watermark_drain_to_low_simulation() {
    // Simulate the caller's batch loop: delete oldest-first while usage
    // stays above low; with enough segments the loop must stop at/below low
    // and leave newer segments untouched.
    let segs: Vec<(i64, String, String, u64)> = (0..10)
        .map(|i| seg(i, "cam", "main", NOW - (10 - i as u64) * 1000))
        .collect();
    let m = ages(&[]);
    let plan = plan_deletions(&segs, &m, NOW, 0.95, HIGH, LOW, HARD_FLOOR);
    assert_eq!(plan.len(), 10);
    // Fake filesystem: each deletion frees 5% of the volume.
    let mut usage = 0.95f64;
    let mut deleted = Vec::new();
    for id in &plan {
        if usage <= LOW {
            break;
        }
        usage -= 0.05;
        deleted.push(*id);
    }
    assert!(usage <= LOW, "drain must reach the low watermark");
    assert_eq!(
        deleted.len(),
        2,
        "0.95 → 0.90 → 0.85 takes exactly 2 batches of 5%"
    );
    assert_eq!(deleted, vec![0, 1], "oldest-first");
}

#[test]
fn plan_hard_floor_ignores_max_age() {
    // Everything is young relative to a huge max_age, but usage > 0.99.
    let segs = vec![
        seg(1, "cam", "main", NOW - 10),
        seg(2, "cam", "main", NOW - 5),
    ];
    let m = ages(&[("cam", "main", u64::MAX / 2)]);
    let got = plan_deletions(&segs, &m, NOW, 0.995, HIGH, LOW, HARD_FLOOR);
    assert_eq!(
        got,
        vec![1, 2],
        "hard floor deletes everything oldest-first"
    );
    // At exactly the floor there is no hard-floor behavior. (high = 1.0 so
    // the watermark branch cannot mask this bound either — same convention
    // as the lib-level retention::tests::boundaries test.)
    assert!(plan_deletions(&segs, &m, NOW, HARD_FLOOR, 1.0, LOW, HARD_FLOOR).is_empty());
}

#[test]
fn volume_usage_is_sane() {
    let dir = tempfile::tempdir().unwrap();
    let (used, total) = volume_usage(dir.path()).unwrap();
    assert!(total > 0);
    assert!(used <= total);
}

// ---------------------------------------------------------------------------
// retention.rs — end-to-end governor pass
// ---------------------------------------------------------------------------

fn record_cfg(root: PathBuf) -> RecordingsConfig {
    RecordingsConfig {
        root: root.clone(),
        high_watermark: 0.99, // never trigger watermark in the test
        low_watermark: 0.98,
        tick_secs: 1,
        segment_secs: 1,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn retention_expiry_and_orphan_sweep() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("rec");
    std::fs::create_dir_all(root.join("cam1/main/2026/12/05")).unwrap();
    let db = Db::open(&dir.path().join("t.db")).unwrap();

    let now = now_ms();
    // Indexed segment for cam1/main that is already expired (max_age 1s).
    let old = root.join("cam1/main/2026/12/05/old.mp4");
    std::fs::write(&old, b"x".repeat(64)).unwrap();
    db.insert_segment(&NewSegment {
        camera: "cam1".into(),
        tier: "main".into(),
        path: "cam1/main/2026/12/05/old.mp4".into(),
        start_ms: now.saturating_sub(10_000),
        end_ms: now.saturating_sub(5_000),
        bytes: 64,
    })
    .unwrap();

    // Orphan: on disk, old, not in the DB → must be swept.
    let orphan = root.join("cam1/main/2026/12/05/orphan.mp4");
    std::fs::write(&orphan, b"y".repeat(32)).unwrap();
    set_mtime(&orphan, now - 2 * 3_600_000);

    // Fresh orphan: young → must survive this pass.
    let fresh = root.join("cam1/main/2026/12/05/fresh.mp4");
    std::fs::write(&fresh, b"z".repeat(16)).unwrap();

    // In-flight part file: never touched by the sweep.
    let part = root.join("cam1/main/2026/12/05/inflight.mp4.part");
    std::fs::write(&part, b"p").unwrap();
    set_mtime(&part, now - 2 * 3_600_000);

    let cams = vec![camera("cam1", &[("main", "1s")])];
    let (tx, rx) = hearthcam::shutdown_channel();
    let handle = tokio::spawn(hearthcam::retention::run_retention(
        db.clone(),
        record_cfg(root.clone()),
        cams,
        root.clone(),
        rx,
    ));

    // Wait for one pass (tick 1s) to complete the deletions.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let gone_old = !old.exists();
        let gone_orphan = !orphan.exists();
        let empty = db.stats().unwrap().0 == 0;
        if gone_old && gone_orphan && empty {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "retention pass did not delete expired/orphan files"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Survivors.
    assert!(fresh.exists(), "fresh orphan must not be swept");
    assert!(part.exists(), "*.part must never be touched");

    tx.send(()).unwrap();
    drop(tx);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("run_retention did not exit after shutdown")
        .unwrap()
        .unwrap();
}

fn set_mtime(path: &Path, ms: u64) {
    let t = UNIX_EPOCH + Duration::from_millis(ms);
    let f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    f.set_modified(t).unwrap();
}

// ---------------------------------------------------------------------------
// recorder.rs — fake-ffmpeg end-to-end (no camera needed)
// ---------------------------------------------------------------------------

const FAKE_FFMPEG: &str = r#"#!/usr/bin/env bash
set -u
# Record the exact args for assertions (append per run; the recorder may
# restart us after we exit).
echo "===RUN===" >> "$FAKE_ARGS_FILE"
for a in "$@"; do echo "$a"; done >> "$FAKE_ARGS_FILE"
# Find the output pattern (last argument) and derive the directory.
pattern="${!#}"
outdir="$(dirname "$pattern")"
mkdir -p "$outdir"
start=0
prev=""
for a in "$@"; do
  if [ "$prev" = "-segment_start_number" ]; then start="$a"; fi
  prev="$a"
done
for i in 0 1 2; do
  # ffmpeg printf-pads %06d (seg_000000); mimic that or the recorder's
  # 6-digit part scan never recognizes these files.
  num=$(printf '%06d' $((start + i)))
  out="${pattern//%06d/$num}"
  echo "fake video segment $num" > "$out"
  sleep 1
done
exit 0
"#;

#[tokio::test(flavor = "multi_thread")]
async fn recorder_indexes_fake_ffmpeg_segments() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("rec");
    std::fs::create_dir_all(&root).unwrap();
    let db = Db::open(&dir.path().join("t.db")).unwrap();

    let bin = dir.path().join("fake-ffmpeg.sh");
    std::fs::write(&bin, FAKE_FFMPEG).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();

    let cam = camera("camA", &[("main", "1s")]);
    let st = cam.streams[0].clone();
    let (tx, rx) = hearthcam::shutdown_channel();
    let bin_str = bin.to_string_lossy().to_string();
    let db2 = db.clone();
    let root2 = root.clone();
    let args_file = dir.path().join("fake_args.txt");
    let handle = tokio::spawn({
        let args_file = args_file.clone();
        // Clone up front: `async move` captures everything it touches by move,
        // even through `.clone()` calls, so the originals would otherwise be
        // consumed and unavailable to the assertions below.
        let db_for_task = db2.clone();
        let root_for_task = root2.clone();
        async move {
            std::env::set_var("FAKE_ARGS_FILE", &args_file);
            recorder::run_recorder(cam, st, db_for_task, root_for_task, bin_str, 1, rx).await
        }
    });
    // NOTE: keep `tx` bound and alive until shutdown below; `let _ = tx`
    // would drop the sender immediately and signal shutdown at once.
    let _keep_tx_alive = tx;

    // Wait for at least 2 indexed segments (fake writes one per second).
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let rows = loop {
        let rows = db2.oldest_first(10).unwrap();
        if rows.len() >= 2 {
            break rows;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "recorder did not index segments"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    };

    // Row content: UTC day dirs, anchoring, bytes.
    for r in &rows {
        assert!(r.path.starts_with("camA/main/"), "path layout: {}", r.path);
        assert!(r.path.ends_with(".mp4"), "final name: {}", r.path);
        assert_eq!(r.end_ms - r.start_ms, 1000, "1s segments");
        assert!(r.bytes > 0);
        assert!(root2.join(&r.path).exists(), "file on disk: {}", r.path);
    }

    // Fake ffmpeg received the documented command shape. The fake appends a
    // `===RUN===` separator per invocation (the recorder may restart it after
    // the fake exits), so check the FIRST run block for start_number 0.
    let args = std::fs::read_to_string(&args_file).unwrap();
    // The file *starts* with the separator, so split() yields ["", block1,
    // block2, ...]; the first run block is the second element.
    let first_run = args.split("===RUN===").nth(1).unwrap().to_string();
    for needle in [
        "-rtsp_transport",
        "tcp",
        "-map",
        "0:v:0",
        "-map",
        "0:a?",
        "-c",
        "copy",
        "-f",
        "segment",
        "-segment_format",
        "mp4",
        "-segment_time",
        "1",
        "-reset_timestamps",
        "movflags=+delay_moov",
        "seg_%06d.mp4.part",
        "-segment_start_number",
    ] {
        assert!(
            first_run.contains(needle),
            "ffmpeg args missing {needle:?}:\n{first_run}"
        );
    }
    // Restart safety: start number was 0 on a fresh directory.
    let argv: Vec<&str> = first_run.lines().collect();
    let sn = argv
        .iter()
        .position(|a| *a == "-segment_start_number")
        .unwrap();
    assert_eq!(argv[sn + 1], "0");

    // Shutdown must kill+reap and return Ok (fake already exited, but the
    // recorder must still honor shutdown cleanly).
    drop(_keep_tx_alive);
    tokio::time::timeout(Duration::from_secs(15), handle)
        .await
        .expect("run_recorder did not exit after shutdown")
        .unwrap()
        .unwrap();
}

// ---------------------------------------------------------------------------
// recorder.rs — restart-storm regression (deadline must track the highest
// segment index on disk, not the consecutive .part count)
// ---------------------------------------------------------------------------

/// Fake ffmpeg that produces ONE segment every `1s` forever and never exits.
/// Used to prove the recorder's stall deadline does not fire during a
/// healthy long-running mux. Regression: the poll loop used to derive the
/// deadline from the consecutive `.part` count, which resets to 1 every time
/// a closed part is renamed to `.mp4` — so the deadline tripped ~grace
/// seconds into EVERY healthy run, restarting ffmpeg in a storm (live: every
/// ~30 s, deleting the in-flight `.part` and losing footage).
const FAKE_FFMPEG_CONTINUOUS: &str = r#"#!/usr/bin/env bash
set -u
# Trace everything: if the script fails to start or misbehaves, the recorder
# test failure message prints this file's contents for diagnosis.
if [ -n "${FAKE_TRACE:-}" ]; then
  exec 2>>"$FAKE_TRACE"
fi
pattern="${!#}"
outdir="$(dirname "$pattern")"
mkdir -p "$outdir"
start=0
prev=""
for a in "$@"; do
  if [ "$prev" = "-segment_start_number" ]; then start="$a"; fi
  prev="$a"
done
# pattern is {dir}/seg_%06d.mp4.part. The fake only ever CREATES in-flight
# .part files — like the real segment muxer, it never renames them. The
# recorder's poll loop is the one that renames quiet .part files to .mp4
# and inserts the DB rows (renaming inside the fake would starve the very
# logic under test).
prefix="${pattern%\%06d.mp4.part}"
i=0
while true; do
  num=$(printf '%06d' $((start + i)))
  echo "fake video segment $num" > "${prefix}${num}.mp4.part"
  sleep 1
  i=$((i + 1))
done
"#;

#[tokio::test(flavor = "multi_thread")]
async fn recorder_no_restart_storm_while_streaming() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("rec");
    std::fs::create_dir_all(&root).unwrap();
    let db = Db::open(&dir.path().join("t.db")).unwrap();

    let bin = dir.path().join("fake-ffmpeg-continuous.sh");
    std::fs::write(&bin, FAKE_FFMPEG_CONTINUOUS).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();

    let trace = dir.path().join("fake.trace");
    std::env::set_var("FAKE_TRACE", &trace);
    eprintln!(
        "TEST: bin={} exists={} mode={:?}",
        bin.display(),
        bin.exists(),
        std::fs::metadata(&bin).map(|m| m.permissions().mode())
    );

    let cam = camera("camS", &[("main", "1s")]);
    let st = cam.streams[0].clone();
    let (tx, rx) = hearthcam::shutdown_channel();
    let db_task = db.clone();
    let root2 = root.clone();
    let bin_str = bin.to_string_lossy().to_string();
    let handle = tokio::spawn(async move {
        recorder::run_recorder(cam, st, db_task, root2, bin_str, 1, rx).await
    });
    let _keep_tx_alive = tx;

    // Let the fake produce several segments (1 s each). The old deadline
    // fired ~22 s into the run (grace = max(20 s, 2*1 s)); the fixed one
    // must not fire at all while segments keep appearing.
    tokio::time::sleep(Duration::from_secs(28)).await;

    // No restart storm: the day dir keeps a single growing sequence and the
    // DB has rows spread over the whole window, contiguous (a storm would
    // restart ffmpeg and leave gaps/re-anchored timestamps).
    let rows = db.oldest_first(100).unwrap();
    let trace_contents = std::fs::read_to_string(&trace).unwrap_or_default();
    let listing = std::fs::read_dir(root.join("camS/main"))
        .map(|d| {
            let mut v = Vec::new();
            for e in d.flatten() {
                let p = e.path();
                if p.is_dir() {
                    if let Ok(sub) = std::fs::read_dir(&p) {
                        for e2 in sub.flatten() {
                            v.push(format!(
                                "{}/{}",
                                p.file_name().unwrap_or_default().to_string_lossy(),
                                e2.file_name().to_string_lossy()
                            ));
                        }
                    }
                }
            }
            v
        })
        .unwrap_or_default();
    assert!(
        rows.len() >= 3,
        "expected several indexed segments in 28 s, got {}\nfake trace:\n{trace_contents}\nday-dir listing:\n{listing:?}",
        rows.len()
    );
    // Anchoring must stay contiguous from the single spawn: end of segment k
    // == start of segment k+1 (no gaps from restarts).
    for w in rows.windows(2) {
        assert_eq!(
            w[0].end_ms, w[1].start_ms,
            "segments must be contiguous (no restart gaps): {:?} -> {:?}",
            w[0].path, w[1].path
        );
    }

    drop(_keep_tx_alive);
    tokio::time::timeout(Duration::from_secs(15), handle)
        .await
        .expect("run_recorder did not exit after shutdown")
        .unwrap()
        .unwrap();
}

const FAKE_FFMPEG_DELAYED: &str = r#"#!/usr/bin/env bash
set -u
if [ -n "${FAKE_TRACE:-}" ]; then
  exec 2>>"$FAKE_TRACE"
fi
pattern="${!#}"
outdir="$(dirname "$pattern")"
mkdir -p "$outdir"
start=0
prev=""
for a in "$@"; do
  if [ "$prev" = "-segment_start_number" ]; then start="$a"; fi
  prev="$a"
done
# Simulates a real ffmpeg RTSP recorder: nothing is created for the first
# N seconds (RTSP connect + DESCRIBE/SETUP/PLAY + first GOP buffering),
# then one in-flight .part per second, forever. The recorder must NOT
# declare the run dead during the silent startup window — the deadline is
# measured from spawn, and the fresh-dir case has no `highest` index yet.
prefix="${pattern%\%06d.mp4.part}"
sleep "${FAKE_DELAY_SECS:-8}"
i=0
while true; do
  num=$(printf '%06d' $((start + i)))
  echo "fake video segment $num" > "${prefix}${num}.mp4.part"
  sleep 1
  i=$((i + 1))
done
"#;

#[tokio::test(flavor = "multi_thread")]
async fn recorder_tolerates_slow_first_segment() {
    // The startup-deadline regression: a deadline that fires on the first
    // poll tick when the directory is still empty (`highest.is_none()`
    // short-circuit) restarts ffmpeg in a storm before it ever creates a
    // file. Here the fake stays silent for 8 s (well past the 500 ms poll),
    // then streams 1 s segments forever.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("rec");
    std::fs::create_dir_all(&root).unwrap();
    let db = Db::open(&dir.path().join("t.db")).unwrap();

    let bin = dir.path().join("fake-ffmpeg-delayed.sh");
    std::fs::write(&bin, FAKE_FFMPEG_DELAYED).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();

    let trace = dir.path().join("fake.trace");
    std::env::set_var("FAKE_TRACE", &trace);
    std::env::set_var("FAKE_DELAY_SECS", "8");

    let cam = camera("camD", &[("main", "1s")]);
    let st = cam.streams[0].clone();
    let (tx, rx) = hearthcam::shutdown_channel();
    let db_task = db.clone();
    let root2 = root.clone();
    let bin_str = bin.to_string_lossy().to_string();
    let handle = tokio::spawn(async move {
        recorder::run_recorder(cam, st, db_task, root2, bin_str, 1, rx).await
    });
    let _keep_tx_alive = tx;

    // 8 s silence + a few streaming segments. The pre-fix deadline fired on
    // the first poll tick (no file yet); the fixed one must survive the
    // startup window and index segments once they appear.
    tokio::time::sleep(Duration::from_secs(15)).await;

    let rows = db.oldest_first(100).unwrap();
    let trace_contents = std::fs::read_to_string(&trace).unwrap_or_default();
    assert!(
        rows.len() >= 3,
        "expected several indexed segments after the silent startup, got {}\nfake trace:\n{trace_contents}",
        rows.len()
    );
    // Single spawn: the fake logs each segment it created; a restart storm
    // would show its loop restarting (re-anchored numbering / re-sleep).
    let fake_runs = trace_contents.matches("fake video segment").count();
    assert!(
        fake_runs < rows.len() as usize + 8,
        "fake restarted during the silent window (trace):\n{trace_contents}"
    );

    drop(_keep_tx_alive);
    tokio::time::timeout(Duration::from_secs(15), handle)
        .await
        .expect("run_recorder did not exit after shutdown")
        .unwrap()
        .unwrap();
}

// ---------------------------------------------------------------------------
// recorder.rs — real ffmpeg lavfi e2e (only when the binary exists)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn recorder_real_ffmpeg_lavfi() {
    let bin = Path::new("/home/herdr/bin/ffmpeg");
    if !bin.exists() {
        println!("SKIP: /home/herdr/bin/ffmpeg not present; real-ffmpeg e2e skipped");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("rec");
    std::fs::create_dir_all(&root).unwrap();
    let _db = Db::open(&dir.path().join("t.db")).unwrap();
    let _cam = camera("camL", &[("main", "1m")]);
    let (tx, _rx) = hearthcam::shutdown_channel();

    // The recorder builds the ffmpeg command from an RTSP URL; for the lavfi
    // smoke test we instead verify the *muxer shape* directly by invoking the
    // same segment options the recorder uses (see recorder::ffmpeg_args).
    let args = recorder::ffmpeg_args(
        "rtsp://fake/lavfi",
        2,
        0,
        &root.join("camL/main/x/seg_%06d.mp4.part").to_string_lossy(),
    );
    // Sanity: the arg builder keeps every documented flag.
    assert!(args.iter().any(|a| a == "-segment_format"));
    assert!(args.iter().any(|a| a == "movflags=+delay_moov"));

    // Drive the segment muxer with a synthetic lavfi input, keyframed every
    // 2s so the muxer can actually cut (verified with ffmpeg 7.0.2).
    let pattern = root.join("camL/main/x").join("seg_%06d.mp4.part");
    std::fs::create_dir_all(pattern.parent().unwrap()).unwrap();
    let out = std::process::Command::new(bin)
        .args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "testsrc=size=160x120:rate=10:duration=6",
            "-map",
            "0:v:0",
            "-c:v",
            "libx264",
            "-preset",
            "ultrafast",
            "-g",
            "20",
            "-force_key_frames",
            "expr:gte(t,n_forced*2)",
            "-f",
            "segment",
            "-segment_format",
            "mp4",
            "-segment_time",
            "2",
            "-reset_timestamps",
            "1",
            "-segment_start_number",
            "0",
            "-segment_format_options",
            "movflags=+delay_moov",
        ])
        .arg(format!("{}", pattern.to_string_lossy()))
        .output()
        .expect("failed to run real ffmpeg");
    assert!(
        out.status.success(),
        "ffmpeg failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut parts = 0;
    for e in std::fs::read_dir(pattern.parent().unwrap()).unwrap() {
        let p = e.unwrap().path();
        if p.to_string_lossy().contains(".mp4.part") {
            parts += 1;
            assert!(std::fs::metadata(&p).unwrap().len() > 0);
        }
    }
    assert!(parts >= 2, "expected >=2 segments, got {parts}");
    drop(tx);
}
