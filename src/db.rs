//! SQLite segment index (WAL).
//!
//! Schema (storage child owns implementation — keep these names/columns; the
//! web module queries through this API only):
//!
//! ```sql
//! CREATE TABLE IF NOT EXISTS segments (
//!   id INTEGER PRIMARY KEY AUTOINCREMENT,
//!   camera TEXT NOT NULL,
//!   tier TEXT NOT NULL,
//!   path TEXT NOT NULL,        -- path relative to recordings.root
//!   start_ms INTEGER NOT NULL, -- unix epoch millis, segment start
//!   end_ms INTEGER NOT NULL,   -- unix epoch millis, segment end
//!   bytes INTEGER NOT NULL,
//!   created_ms INTEGER NOT NULL
//! );
//! CREATE INDEX IF NOT EXISTS idx_segments_cam_tier ON segments(camera, tier, start_ms);
//! CREATE INDEX IF NOT EXISTS idx_segments_end ON segments(end_ms);
//! ```
//!
//! Open with `journal_mode=WAL`, `synchronous=NORMAL`, `busy_timeout=5000`.
//!
//! Implementation notes:
//! - All statements are parameterized; `path` values are validated on insert
//!   to be relative (no leading `/`, no `..` component) because they are
//!   joined onto `recordings.root` by the retention governor and the web UI.
//! - One connection behind a `Mutex`; WAL + `busy_timeout=5000` makes
//!   concurrent readers/writers across tasks safe.

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::Serialize;

const SCHEMA: &str = "\
CREATE TABLE IF NOT EXISTS segments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  camera TEXT NOT NULL,
  tier TEXT NOT NULL,
  path TEXT NOT NULL,
  start_ms INTEGER NOT NULL,
  end_ms INTEGER NOT NULL,
  bytes INTEGER NOT NULL,
  created_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_segments_cam_tier ON segments(camera, tier, start_ms);
CREATE INDEX IF NOT EXISTS idx_segments_end ON segments(end_ms);
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA busy_timeout=5000;
";

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Validate that `p` is safe to store: non-empty, relative to the
/// recordings root, and free of `..` components.
fn validate_relative_path(p: &str) -> Result<()> {
    anyhow::ensure!(
        !p.is_empty(),
        "segment path must be relative to recordings.root (empty path)"
    );
    anyhow::ensure!(
        !p.starts_with('/') && !p.starts_with('\\'),
        "segment path must be relative to recordings.root, got {p:?}"
    );
    for comp in p.split(['/', '\\']) {
        anyhow::ensure!(comp != "..", "segment path must not contain '..': {p:?}");
    }
    Ok(())
}

/// One indexed segment row.
#[derive(Clone, Debug, Serialize)]
pub struct SegmentRow {
    pub id: i64,
    pub camera: String,
    pub tier: String,
    /// Path relative to `recordings.root` (never absolute, never `..`).
    pub path: String,
    pub start_ms: u64,
    pub end_ms: u64,
    pub bytes: u64,
    pub created_ms: u64,
}

/// A segment to insert (id assigned by the DB).
#[derive(Clone, Debug)]
pub struct NewSegment {
    pub camera: String,
    pub tier: String,
    pub path: String,
    pub start_ms: u64,
    pub end_ms: u64,
    pub bytes: u64,
}

/// Cloneable handle around one SQLite connection (Mutex-wrapped; the
/// recorder writes a row every ~10s per stream, so contention is negligible).
#[derive(Clone)]
pub struct Db {
    _conn: Arc<Mutex<rusqlite::Connection>>,
}

fn map_row(row: &rusqlite::Row) -> rusqlite::Result<SegmentRow> {
    // rusqlite has no FromSql for u64; SQLite stores them as i64.
    let u64col = |name: &str| row.get::<_, i64>(name).map(|v| v as u64);
    Ok(SegmentRow {
        id: row.get("id")?,
        camera: row.get("camera")?,
        tier: row.get("tier")?,
        path: row.get("path")?,
        start_ms: u64col("start_ms")?,
        end_ms: u64col("end_ms")?,
        bytes: u64col("bytes")?,
        created_ms: u64col("created_ms")?,
    })
}

const SELECT_COLS: &str =
    "SELECT id, camera, tier, path, start_ms, end_ms, bytes, created_ms FROM segments";

impl Db {
    /// Open (creating if needed) the DB at `path`; applies schema + pragmas.
    pub fn open(path: &Path) -> Result<Self> {
        let conn = rusqlite::Connection::open(path)
            .with_context(|| format!("opening sqlite db {}", path.display()))?;
        conn.execute_batch(SCHEMA)
            .context("applying schema/pragmas")?;
        Self::migrate_unique_segment_path(&conn)?;
        Ok(Self {
            _conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// A segment file is exactly one row.
    ///
    /// `index_trailing` re-walks the directory on every start and derives the
    /// row's timestamps from file arrival order, so a restart re-indexes the
    /// same paths and the library lists each clip N times (observed: 12 rows
    /// per path after 12 restarts). The unique index makes `insert_segment`
    /// idempotent; older databases must be deduplicated first or creating the
    /// index fails.
    fn migrate_unique_segment_path(conn: &rusqlite::Connection) -> Result<()> {
        let present: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'idx_segments_path')",
            [],
            |row| row.get(0),
        )?;
        if present {
            return Ok(());
        }
        let removed = conn.execute(
            "DELETE FROM segments WHERE id NOT IN (SELECT MIN(id) FROM segments GROUP BY path)",
            [],
        )?;
        if removed > 0 {
            tracing::warn!(
                removed,
                "db: removed duplicate segment rows before adding the unique path index"
            );
        }
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_segments_path ON segments(path)",
            [],
        )?;
        Ok(())
    }

    fn conn(&self) -> Result<MutexGuard<'_, rusqlite::Connection>> {
        self._conn
            .lock()
            .map_err(|e| anyhow::anyhow!("db mutex poisoned: {e}"))
    }

    /// Insert a segment row; returns the row id.
    ///
    /// Idempotent on `path`: a restart re-walks the directory and would
    /// otherwise index every existing segment again. `ON CONFLICT DO NOTHING`
    /// with the unique `idx_segments_path` makes the second attempt a no-op and
    /// the returned id refers to the existing row.
    pub fn insert_segment(&self, seg: &NewSegment) -> Result<i64> {
        validate_relative_path(&seg.path)?;
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO segments (camera, tier, path, start_ms, end_ms, bytes, created_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(path) DO NOTHING",
            rusqlite::params![
                seg.camera,
                seg.tier,
                seg.path,
                seg.start_ms as i64,
                seg.end_ms as i64,
                seg.bytes as i64,
                now_ms() as i64
            ],
        )?;
        // `last_insert_rowid()` is meaningless when the row already existed, so
        // look the id up by path. Both branches agree on the same row.
        let id = conn
            .query_row(
                "SELECT id FROM segments WHERE path = ?1",
                rusqlite::params![seg.path],
                |row| row.get::<_, i64>(0),
            )?;
        Ok(id)
    }

    /// Segments of one (camera, tier) overlapping `[from_ms, to_ms]`,
    /// ordered by `start_ms` ascending.
    pub fn segments_between(
        &self,
        camera: &str,
        tier: &str,
        from_ms: u64,
        to_ms: u64,
    ) -> Result<Vec<SegmentRow>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(&format!(
            "{SELECT_COLS} WHERE camera = ?1 AND tier = ?2 AND start_ms <= ?4 AND end_ms >= ?3
             ORDER BY start_ms"
        ))?;
        let rows = stmt
            .query_map(
                rusqlite::params![camera, tier, from_ms as i64, to_ms as i64],
                map_row,
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// All segments with `end_ms <= cutoff_ms` (any camera/tier),
    /// ordered by `end_ms` ascending. Used by expiry retention.
    pub fn all_segments_ending_before(&self, cutoff_ms: u64) -> Result<Vec<SegmentRow>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(&format!(
            "{SELECT_COLS} WHERE end_ms <= ?1 ORDER BY end_ms, id"
        ))?;
        let rows = stmt
            .query_map(rusqlite::params![cutoff_ms as i64], map_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Globally oldest-first segments (by `end_ms`, then `id`) — used by the
    /// watermark governor. `limit` bounds the result.
    pub fn oldest_first(&self, limit: usize) -> Result<Vec<SegmentRow>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(&format!("{SELECT_COLS} ORDER BY end_ms, id LIMIT ?1"))?;
        let rows = stmt
            .query_map(rusqlite::params![limit as i64], map_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Delete rows by id (single transaction).
    pub fn delete_segments(&self, ids: &[i64]) -> Result<()> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare("DELETE FROM segments WHERE id = ?1")?;
            for id in ids {
                stmt.execute(rusqlite::params![id])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// (segment_count, total_bytes) for the status page.
    pub fn stats(&self) -> Result<(u64, u64)> {
        let conn = self.conn()?;
        let (count, bytes): (i64, i64) = conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(bytes), 0) FROM segments",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        Ok((count as u64, bytes as u64))
    }

    /// The effective `PRAGMA synchronous` value of the connection this
    /// `Db` owns (1 = NORMAL, as configured by `Db::open`).
    ///
    /// `synchronous` is per-connection and is NOT persisted in the database
    /// file, so a *fresh* connection to the same path always reports FULL
    /// (2). Tests that verify `Db::open` applied `synchronous=NORMAL` must
    /// ask this connection, not a fresh one.
    pub fn synchronous_pragma(&self) -> Result<i64> {
        let conn = self.conn()?;
        Ok(conn.query_row("PRAGMA synchronous", [], |row| row.get(0))?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_relative_path_rules() {
        assert!(validate_relative_path("cam/main/2026/12/05/seg_000000.mp4").is_ok());
        assert!(validate_relative_path("a/b.mp4").is_ok());
        assert!(validate_relative_path("").is_err());
        assert!(validate_relative_path("/etc/passwd").is_err());
        assert!(validate_relative_path("\\windows\\x").is_err());
        assert!(validate_relative_path("../escape.mp4").is_err());
        assert!(validate_relative_path("cam/../../escape.mp4").is_err());
        assert!(validate_relative_path("cam\\..\\escape.mp4").is_err());
    }

    #[test]
    fn insert_segment_is_idempotent_on_path() {
        // A restart re-walks the directory and re-indexes the same files; that
        // must not duplicate rows (each copy makes the UI list the clip again).
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let seg = NewSegment {
            camera: "cam".into(),
            tier: "main".into(),
            path: "cam/main/2026/12/10/seg_000000.mp4".into(),
            start_ms: 1_000,
            end_ms: 11_000,
            bytes: 42,
        };
        let first = db.insert_segment(&seg).unwrap();
        let second = db.insert_segment(&seg).unwrap();
        assert_eq!(first, second, "same row, not a new one");
        assert_eq!(db.stats().unwrap().0, 1, "still exactly one row");
    }

    #[test]
    fn migrate_dedupes_segment_paths_before_indexing() {
        // An older database (no unique index) can already hold duplicates, and
        // creating the index would fail without the cleanup step.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.db");
        {
            let raw = rusqlite::Connection::open(&path).unwrap();
            raw.execute_batch(SCHEMA).unwrap();
            for _ in 0..3 {
                raw.execute(
                    "INSERT INTO segments (camera, tier, path, start_ms, end_ms, bytes, created_ms)
                     VALUES ('cam', 'main', 'cam/main/x.mp4', 1, 2, 3, 4)",
                    [],
                )
                .unwrap();
            }
        }
        let db = Db::open(&path).unwrap();
        assert_eq!(db.stats().unwrap().0, 1, "duplicates collapsed to one row");
    }

    #[test]
    fn open_applies_pragmas_and_schema() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.db");
        let db = Db::open(&path).unwrap();
        // Re-open the raw file and confirm the pragmas stuck (WAL is
        // persistent per-file; the others are per-connection but were set).
        let raw = rusqlite::Connection::open(&path).unwrap();
        let mode: String = raw
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode.to_lowercase(), "wal");
        let (count, bytes) = db.stats().unwrap();
        assert_eq!((count, bytes), (0, 0));
    }

    #[test]
    fn insert_rejects_bad_paths() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let mk = |p: &str| NewSegment {
            camera: "c".into(),
            tier: "main".into(),
            path: p.into(),
            start_ms: 0,
            end_ms: 1,
            bytes: 2,
        };
        assert!(db.insert_segment(&mk("/abs.mp4")).is_err());
        assert!(db.insert_segment(&mk("../x.mp4")).is_err());
        assert!(db.insert_segment(&mk("a/../../x.mp4")).is_err());
        assert!(db.insert_segment(&mk("c/main/x.mp4")).is_ok());
    }

    #[test]
    fn queries_filter_and_order() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let mk = |camera: &str, tier: &str, start: u64, end: u64, bytes: u64| NewSegment {
            camera: camera.into(),
            tier: tier.into(),
            path: format!("{camera}/{tier}/{start}.mp4"),
            start_ms: start,
            end_ms: end,
            bytes,
        };
        db.insert_segment(&mk("a", "main", 1_000, 2_000, 10))
            .unwrap();
        db.insert_segment(&mk("a", "main", 3_000, 4_000, 20))
            .unwrap();
        db.insert_segment(&mk("a", "sub", 2_000, 5_000, 30))
            .unwrap();
        db.insert_segment(&mk("b", "main", 4_000, 6_000, 40))
            .unwrap();

        // overlap [2000, 4000]: a/main 1000-2000 (touches), 3000-4000; a/sub; not b (4000-6000 touches at 4000 → included)
        let ov = db.segments_between("a", "main", 2_000, 4_000).unwrap();
        assert_eq!(ov.len(), 2);
        assert_eq!(ov[0].start_ms, 1_000);
        assert_eq!(ov[1].start_ms, 3_000);

        let ended = db.all_segments_ending_before(4_000).unwrap();
        assert_eq!(
            ended.iter().map(|r| r.end_ms).collect::<Vec<_>>(),
            vec![2_000, 4_000]
        );

        let oldest = db.oldest_first(3).unwrap();
        assert_eq!(oldest.len(), 3);
        assert_eq!(oldest[0].end_ms, 2_000);
        assert_eq!(oldest[2].end_ms, 5_000);

        let (count, bytes) = db.stats().unwrap();
        assert_eq!((count, bytes), (4, 100));

        let ids: Vec<i64> = oldest.iter().map(|r| r.id).collect();
        db.delete_segments(&ids[..1]).unwrap();
        assert_eq!(db.stats().unwrap().0, 3);
        // deleting an empty slice is a no-op
        db.delete_segments(&[]).unwrap();
    }
}
