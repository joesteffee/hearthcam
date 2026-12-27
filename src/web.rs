//! Web UI + API (axum). Vanilla JS, no frontend build step — serve HTML/CSS/JS
//! embedded via `include_str!` from `web/static/` so the Docker image needs no
//! runtime asset files.
//!
//! Pages: `/login`, `/` (live grid), `/history`, `/status`.
//!
//! Auth (single admin):
//! - Password from env `HEARTHCAM_ADMIN_PASSWORD_HASH` (argon2 PHC string) or
//!   `HEARTHCAM_ADMIN_PASSWORD` (plaintext; hash once at startup and persist
//!   to `<data_dir>/users.toml`, then the env may be dropped).
//! - Session cookie `hearthcam_session`: `expiry_ms.hmac_sha256_hex(secret,
//!   "hearthcam-session|<expiry_ms>")`, HttpOnly, SameSite=Lax, Path=/,
//!   Max-Age 7d. Secret: random 32 bytes persisted to `<data_dir>/session.key`
//!   (mode 600).
//! - Every state-changing (POST) request must carry header `X-Hearthcam: 1`
//!   (CSRF defense on top of SameSite=Lax) → else 403.
//! - `/api/*` unauthenticated → 401 JSON; pages → redirect `/login`.
//!
//! API:
//! - `GET /api/cameras` → `[{name, tiers: [{tier, h265}]}]` (from config).
//! - `GET /api/cameras/{cam}/{tier}/segments?from=&to=` (ms) → JSON
//!   `[{start_ms, end_ms, path, bytes}]` from the DB (timeline + playlists).
//!   Window semantics are half-open `[from, to)`: a segment matches iff
//!   `start_ms < to && end_ms > from`, so segments that merely touch an edge
//!   are excluded (see `overlaps_window`).
//! - `GET /api/cameras/{cam}/{tier}/live/playlist` → most recent ~6 segments
//!   (JSON ring) for MSE live playback, regardless of age: a camera offline
//!   beyond the lookback window still shows its latest available footage.
//! - `GET /segments/{cam}/{tier}/{file}` → segment bytes from
//!   `recordings.root` (join + canonicalize + prefix-check: reject traversal),
//!   `Content-Type: video/mp4`.
//! - `GET /api/cameras/{cam}/{tier}/download?from=&to=` → streaming concat of
//!   matching segments (`Content-Disposition: attachment`); `?remux=1` pipes
//!   through ffmpeg for fast-start MP4. Segment files already removed from
//!   disk (retention) are skipped; if none remain the response is 200 with an
//!   empty body.
//! - `GET /api/status` → DB stats, disk usage vs watermarks, per-camera
//!   last-segment age.
//!
//! Live grid JS: MSE player per tile; muted by default, per-tile mute/unmute
//! (audio lives in the same MP4 segment); H.265 streams show a warning badge
//! (web playback is H.264-only by default policy). History: date picker,
//! segment timeline bars with visible gaps, click-to-scrub playing contiguous
//! segments, playbackRate 1x/2x/4x.
//!
//! # Implementation notes
//!
//! - `router()` reads `HEARTHCAM_ADMIN_PASSWORD{,_HASH}` **at call time** and
//!   persists/loads `<data_dir>/users.toml`, so tests can set the env before
//!   building the app.
//! - `Db` cannot be constructed outside `db.rs`; integration tests get one via
//!   `Db::open` on a tempdir path (the schema is applied there).
//! - Streaming bodies (download, ffmpeg remux) are fed by a tokio mpsc channel
//!   wrapped in a tiny `Stream` impl; `axum::body::Body::from_stream` picks it
//!   up via the futures-core blanket `TryStream` impl for `Result` streams.

use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};

use anyhow::Context as _;
use axum::extract::Request;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{extract::State, middleware, Json, Router};
use bytes::Bytes;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::config::Config;
use crate::db::Db;

// ---------------------------------------------------------------- embedded UI

const INDEX_HTML: &str = include_str!("../web/static/index.html");
const LOGIN_HTML: &str = include_str!("../web/static/login.html");
const HISTORY_HTML: &str = include_str!("../web/static/history.html");
const STATUS_HTML: &str = include_str!("../web/static/status.html");
const APP_JS: &str = include_str!("../web/static/app.js");
const STYLE_CSS: &str = include_str!("../web/static/style.css");
const HISTORY_CORE_JS: &str = include_str!("../web/static/history-core.js");
const HISTORY_JS: &str = include_str!("../web/static/history.js");
const HISTORY_CSS: &str = include_str!("../web/static/history.css");

// ------------------------------------------------------------------- constants

pub const SESSION_COOKIE: &str = "hearthcam_session";
pub const SESSION_MAX_AGE_SECS: u64 = 7 * 24 * 3600;
pub const CSRF_HEADER: &str = "x-hearthcam";
pub const CSRF_VALUE: &str = "1";

const PLAYLIST_MAX: usize = 6;
const PLAYLIST_LOOKBACK_MS: u64 = 7 * 24 * 3600 * 1000;
const CHUNK: usize = 64 * 1024;
const MAX_BODY: usize = 256 * 1024;
/// Largest `to` bound the DB layer can accept: `Db::segments_between` casts
/// `to_ms` to `i64` internally, so `u64::MAX` would wrap to `-1` and match
/// nothing. Real epoch-ms timestamps are many orders of magnitude below it.
const DB_MAX_TO_MS: u64 = i64::MAX as u64;

// ------------------------------------------------------------ pure auth helpers

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// HMAC-SHA256 hex digest of `msg` under `secret`.
pub fn hmac_hex(secret: &[u8], msg: &str) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(msg.as_bytes());
    mac.finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Session cookie value: `expiry_ms.hmac_sha256_hex(secret, "hearthcam-session|<expiry_ms>")`.
pub fn make_session_cookie(secret: &[u8], expiry_ms: u64) -> String {
    format!(
        "{expiry_ms}.{}",
        hmac_hex(secret, &format!("hearthcam-session|{expiry_ms}"))
    )
}

/// Verify a session cookie value; `Some(expiry_ms)` when the signature checks
/// out and the cookie has not expired at `now_ms`. Constant-time comparison.
pub fn verify_session_cookie(secret: &[u8], value: &str, now_ms: u64) -> Option<u64> {
    let (expiry_s, sig) = value.split_once('.')?;
    let expiry_ms: u64 = expiry_s.parse().ok()?;
    let expected = hmac_hex(secret, &format!("hearthcam-session|{expiry_ms}"));
    if !ct_eq(sig.as_bytes(), expected.as_bytes()) {
        return None;
    }
    if expiry_ms <= now_ms {
        return None;
    }
    Some(expiry_ms)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Hash a plaintext admin password into an argon2 PHC string.
pub fn hash_admin_password(password: &str) -> anyhow::Result<String> {
    use argon2::password_hash::{rand_core::OsRng, PasswordHasher, SaltString};
    use argon2::Argon2;
    let salt = SaltString::generate(&mut OsRng);
    Ok(Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("argon2 hash: {e}"))?
        .to_string())
}

/// Verify a plaintext password against a stored argon2 PHC string.
pub fn verify_admin_password(password: &str, phc: &str) -> bool {
    use argon2::password_hash::{PasswordHash, PasswordVerifier};
    use argon2::Argon2;
    match PasswordHash::new(phc) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

/// Minimal `users.toml` reader: finds `password_hash = "..."` (quotes
/// optional, `#` comments ignored). No TOML crate is a dependency, and the
/// file is machine-written with exactly this one key.
pub fn parse_users_toml(text: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            if key.trim() == "password_hash" {
                let value = value.trim().trim_matches('"').trim_matches('\'');
                if !value.is_empty() {
                    return Some(value.to_string());
                }
            }
        }
    }
    None
}

/// Split a DB-style relative segment path into camera, tier and the remaining
/// file components (recordings live at `<root>/<cam>/<tier>/YYYY/MM/DD/seg.mp4`,
/// so the file part may be several components deep). Rejects `..`, empty
/// components, backslashes and percent signs (encoded traversal must never
/// reach the filesystem).
pub fn rel_components(rel: &str) -> Option<(&str, &str, Vec<&str>)> {
    let comps: Vec<&str> = rel.trim_start_matches('/').split('/').collect();
    if comps.len() < 3 {
        return None;
    }
    for c in &comps {
        if c.is_empty() || *c == ".." || c.contains('\\') || c.contains('%') {
            return None;
        }
    }
    Some((comps[0], comps[1], comps[2..].to_vec()))
}

/// The last component must be a media file with an allowed extension.
pub fn is_valid_segment_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".mp4") || lower.ends_with(".m4s")
}

// --------------------------------------------------------------------- state

#[derive(Clone)]
struct AppState {
    db: Db,
    cfg: Config,
    session_secret: [u8; 32],
    /// argon2 PHC string of the admin password; `None` → login always fails.
    password_hash: Option<String>,
}

fn build_state(db: Db, cfg: Config) -> AppState {
    if let Err(e) = std::fs::create_dir_all(&cfg.data_dir) {
        tracing::error!(error = %e, "cannot create data_dir");
    }
    let session_secret = match load_or_create_session_key(&cfg.data_dir) {
        Ok(key) => key,
        Err(e) => {
            tracing::error!(error = %e, "session key unavailable; using ephemeral random key (sessions will not survive restart)");
            random_session_key()
        }
    };
    let password_hash = resolve_admin_password_hash(&cfg.data_dir);
    AppState {
        db,
        cfg,
        session_secret,
        password_hash,
    }
}

fn random_session_key() -> [u8; 32] {
    use rand::RngCore;
    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    key
}

fn load_or_create_session_key(data_dir: &Path) -> anyhow::Result<[u8; 32]> {
    let path = data_dir.join("session.key");
    if path.is_file() {
        let bytes = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        let len = bytes.len();
        let key: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("{} has {} bytes, expected 32", path.display(), len))?;
        return Ok(key);
    }
    let key = random_session_key();
    write_private_file(&path, &key)?;
    Ok(key)
}

fn write_private_file(path: &Path, contents: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    let mut f =
        std::fs::File::create(path).with_context(|| format!("creating {}", path.display()))?;
    f.write_all(contents)?;
    f.flush()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("chmod 600 {}", path.display()))?;
    }
    Ok(())
}

/// Env at call time wins; otherwise a previously persisted `users.toml`;
/// otherwise hash `HEARTHCAM_ADMIN_PASSWORD` and persist it.
fn resolve_admin_password_hash(data_dir: &Path) -> Option<String> {
    if let Ok(h) = std::env::var("HEARTHCAM_ADMIN_PASSWORD_HASH") {
        let h = h.trim().to_string();
        if !h.is_empty() {
            return Some(h);
        }
    }
    let users_path = data_dir.join("users.toml");
    if let Ok(text) = std::fs::read_to_string(&users_path) {
        if let Some(hash) = parse_users_toml(&text) {
            return Some(hash);
        }
    }
    if let Ok(pw) = std::env::var("HEARTHCAM_ADMIN_PASSWORD") {
        if !pw.is_empty() {
            match hash_admin_password(&pw) {
                Ok(hash) => {
                    let doc = format!(
                        "# hearthcam admin credentials — generated at startup from \
                         HEARTHCAM_ADMIN_PASSWORD.\n# The env var may be dropped afterwards; \
                         this file is the source of truth.\npassword_hash = \"{hash}\"\n"
                    );
                    if let Err(e) = write_private_file(&users_path, doc.as_bytes()) {
                        tracing::warn!(error = %e, "could not persist users.toml");
                    }
                    return Some(hash);
                }
                Err(e) => tracing::error!(error = %e, "hashing HEARTHCAM_ADMIN_PASSWORD"),
            }
        }
    }
    None
}

// -------------------------------------------------------------------- router

/// Build the full web app (pages, static assets, API) around the DB + config.
pub fn router(db: Db, cfg: Config) -> Router {
    let state = build_state(db, cfg);

    // Public: login page + submit, logout, static assets.
    let public = Router::new()
        .route("/login", get(login_page).post(login_submit))
        .route("/logout", post(logout))
        .route("/static/app.js", get(js_asset))
        .route("/static/style.css", get(css_asset))
        .route("/static/history-core.js", get(history_core_js_asset))
        .route("/static/history.js", get(history_js_asset))
        .route("/static/history.css", get(history_css_asset))
        .with_state(state.clone());

    // Authenticated pages (redirect to /login when unauthenticated).
    let pages = Router::new()
        .route("/", get(|| async { Html(INDEX_HTML) }))
        .route("/history", get(|| async { Html(HISTORY_HTML) }))
        .route("/status", get(|| async { Html(STATUS_HTML) }))
        .route("/segments/{*rel}", get(segment_file))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_page_auth,
        ))
        .with_state(state.clone());

    // Authenticated JSON API (401 JSON when unauthenticated).
    let api = Router::new()
        .route("/api/cameras", get(api_cameras))
        .route("/api/cameras/{cam}/{tier}/segments", get(api_segments))
        .route(
            "/api/cameras/{cam}/{tier}/live/playlist",
            get(api_live_playlist),
        )
        .route("/api/cameras/{cam}/{tier}/download", get(api_download))
        .route(
            "/api/cameras/{cam}/{tier}/thumb",
            get(api_camera_tier_thumb),
        )
        .route("/api/status", get(api_status))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_api_auth,
        ))
        .with_state(state);

    Router::new()
        .merge(public)
        .merge(pages)
        .merge(api)
        .layer(middleware::from_fn(csrf_guard))
}

// ---------------------------------------------------------------- middleware

fn extract_session_cookie(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    raw.split(';')
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == SESSION_COOKIE)
        .map(|(_, value)| value)
}

fn session_ok(state: &AppState, headers: &HeaderMap) -> bool {
    extract_session_cookie(headers)
        .and_then(|v| verify_session_cookie(&state.session_secret, v, now_ms()))
        .is_some()
}

async fn require_page_auth(
    State(state): State<AppState>,
    req: Request,
    next: middleware::Next,
) -> Response {
    if session_ok(&state, req.headers()) {
        next.run(req).await
    } else {
        Redirect::to("/login").into_response()
    }
}

async fn require_api_auth(
    State(state): State<AppState>,
    req: Request,
    next: middleware::Next,
) -> Response {
    if session_ok(&state, req.headers()) {
        next.run(req).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unauthenticated"})),
        )
            .into_response()
    }
}

/// Every POST must carry `X-Hearthcam: 1` (CSRF defense on top of
/// SameSite=Lax). Non-POST requests pass through untouched.
async fn csrf_guard(req: Request, next: middleware::Next) -> Response {
    if req.method() == axum::http::Method::POST {
        let ok = req.headers().get(CSRF_HEADER).and_then(|v| v.to_str().ok()) == Some(CSRF_VALUE);
        if !ok {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "missing CSRF header X-Hearthcam: 1"})),
            )
                .into_response();
        }
    }
    next.run(req).await
}

// --------------------------------------------------------------------- pages

async fn login_page() -> Html<&'static str> {
    Html(LOGIN_HTML)
}

fn error_response(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({"error": msg}))).into_response()
}

fn set_cookie(res: &mut Response, value: &str, max_age_secs: u64) {
    let cookie =
        format!("{SESSION_COOKIE}={value}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age_secs}");
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        res.headers_mut().insert(header::SET_COOKIE, hv);
    }
}

async fn login_submit(State(state): State<AppState>, body: axum::body::Body) -> Response {
    let bytes = match axum::body::to_bytes(body, MAX_BODY).await {
        Ok(b) => b,
        Err(_) => return error_response(StatusCode::BAD_REQUEST, "could not read request body"),
    };
    let password = extract_password(&bytes);
    match (password, state.password_hash.as_deref()) {
        (Some(pw), Some(phc)) if verify_admin_password(&pw, phc) => {
            let expiry_ms = now_ms() + SESSION_MAX_AGE_SECS * 1000;
            let mut res = Redirect::to("/").into_response();
            set_cookie(
                &mut res,
                &make_session_cookie(&state.session_secret, expiry_ms),
                SESSION_MAX_AGE_SECS,
            );
            res
        }
        (Some(_), Some(_)) => error_response(StatusCode::UNAUTHORIZED, "invalid credentials"),
        (_, None) => error_response(StatusCode::UNAUTHORIZED, "admin password not configured"),
        (None, _) => error_response(StatusCode::UNAUTHORIZED, "missing password"),
    }
}

/// Accepts JSON `{"password": "..."}` or urlencoded `password=...`.
fn extract_password(bytes: &[u8]) -> Option<String> {
    if let Ok(v) = serde_json::from_slice::<Value>(bytes) {
        if let Some(s) = v.get("password").and_then(Value::as_str) {
            return Some(s.to_string());
        }
    }
    let text = std::str::from_utf8(bytes).ok()?;
    for pair in text.split('&') {
        if let Some((key, value)) = pair.split_once('=') {
            if key == "password" {
                return Some(percent_decode(value));
            }
        }
    }
    None
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                match std::str::from_utf8(&bytes[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
                {
                    Some(b) => {
                        out.push(b);
                        i += 3;
                    }
                    None => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn logout() -> Response {
    let mut res = Redirect::to("/login").into_response();
    set_cookie(&mut res, "", 0);
    res
}

async fn js_asset() -> Response {
    (
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        APP_JS,
    )
        .into_response()
}

async fn css_asset() -> Response {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        STYLE_CSS,
    )
        .into_response()
}

async fn history_core_js_asset() -> Response {
    (
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        HISTORY_CORE_JS,
    )
        .into_response()
}

async fn history_js_asset() -> Response {
    (
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        HISTORY_JS,
    )
        .into_response()
}

async fn history_css_asset() -> Response {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        HISTORY_CSS,
    )
        .into_response()
}

// ------------------------------------------------------------------ segments

fn stream_exists(state: &AppState, cam: &str, tier: &str) -> bool {
    state
        .cfg
        .cameras
        .iter()
        .any(|c| c.name == cam && c.streams.iter().any(|s| s.tier == tier))
}

/// `GET /segments/{cam}/{tier}/{file}` — segment bytes from recordings.root.
/// Defense in depth: component validation (`rel_components`), extension
/// allowlist, config membership check, then canonicalize BOTH sides and
/// prefix-check the joined target.
async fn segment_file(
    State(state): State<AppState>,
    axum::extract::Path(rel): axum::extract::Path<String>,
) -> Response {
    let (cam, tier, file_comps) = match rel_components(&rel) {
        Some(c) => c,
        None => return error_response(StatusCode::NOT_FOUND, "not found"),
    };
    let file_name = file_comps[file_comps.len() - 1];
    if !is_valid_segment_file(file_name) || !stream_exists(&state, cam, tier) {
        return error_response(StatusCode::NOT_FOUND, "not found");
    }

    let root = state.cfg.recordings.root.as_path();
    let mut target = root.join(cam).join(tier);
    for c in &file_comps {
        target = target.join(c);
    }
    let (canonical_root, canonical_target) =
        match (std::fs::canonicalize(root), std::fs::canonicalize(&target)) {
            (Ok(r), Ok(t)) => (r, t),
            _ => return error_response(StatusCode::NOT_FOUND, "not found"),
        };
    if !canonical_target.starts_with(&canonical_root) || !canonical_target.is_file() {
        return error_response(StatusCode::NOT_FOUND, "not found");
    }

    match tokio::fs::read(&canonical_target).await {
        Ok(bytes) => (
            [
                (header::CONTENT_TYPE, "video/mp4"),
                (header::ACCEPT_RANGES, "bytes"),
            ],
            axum::body::Body::from(bytes),
        )
            .into_response(),
        Err(e) => {
            tracing::error!(error = %e, path = %canonical_target.display(), "reading segment");
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "could not read segment")
        }
    }
}

// ----------------------------------------------------------------------- api

#[derive(Debug, Deserialize)]
struct RangeQuery {
    from: Option<u64>,
    to: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct ThumbQuery {
    t: u64,
}

#[derive(Debug, Deserialize)]
struct DownloadQuery {
    from: Option<u64>,
    to: Option<u64>,
    remux: Option<String>,
}

fn seg_json(r: &crate::db::SegmentRow) -> Value {
    json!({
        "start_ms": r.start_ms,
        "end_ms": r.end_ms,
        "path": r.path,
        "bytes": r.bytes,
    })
}

async fn api_cameras(State(state): State<AppState>) -> Json<Value> {
    let cams: Vec<Value> = state
        .cfg
        .cameras
        .iter()
        .map(|c| {
            json!({
                "name": c.name,
                "tiers": c.streams.iter().map(|s| json!({
                    "tier": s.tier,
                    "h265": s.h265,
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    Json(Value::Array(cams))
}

/// Web-layer window filter: a segment overlaps the `[from, to]` query window
/// iff it starts before `to` and ends after `from` — half-open window
/// semantics, so segments that merely touch an edge (`end_ms == from` or
/// `start_ms == to`) contribute no frames and are excluded. The DB query
/// `Db::segments_between` is inclusive at both edges by design (pinned by its
/// own unit test in db.rs), so the tightening happens here, not in the DB
/// layer.
fn overlaps_window(r: &crate::db::SegmentRow, from: u64, to: u64) -> bool {
    r.start_ms < to && r.end_ms > from
}

async fn api_segments(
    State(state): State<AppState>,
    axum::extract::Path((cam, tier)): axum::extract::Path<(String, String)>,
    axum::extract::Query(q): axum::extract::Query<RangeQuery>,
) -> Response {
    if !stream_exists(&state, &cam, &tier) {
        return error_response(StatusCode::NOT_FOUND, "unknown camera or tier");
    }
    let from = q.from.unwrap_or(0);
    let to = q.to.unwrap_or(DB_MAX_TO_MS);
    match state.db.segments_between(&cam, &tier, from, to) {
        Ok(rows) => {
            let rows: Vec<_> = rows
                .into_iter()
                .filter(|r| overlaps_window(r, from, to))
                .collect();
            Json(Value::Array(rows.iter().map(seg_json).collect())).into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "segments_between");
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "db error")
        }
    }
}

/// Most recent ≤6 segments (ascending), regardless of age: the live ring must
/// keep showing "latest available" footage even after the camera has been
/// offline for days. Fast path is the bounded lookback window; when it is
/// empty (camera offline beyond the window) fall back to the newest segments
/// overall.
async fn api_live_playlist(
    State(state): State<AppState>,
    axum::extract::Path((cam, tier)): axum::extract::Path<(String, String)>,
) -> Response {
    if !stream_exists(&state, &cam, &tier) {
        return error_response(StatusCode::NOT_FOUND, "unknown camera or tier");
    }
    let now = now_ms();
    let from = now.saturating_sub(PLAYLIST_LOOKBACK_MS);
    let rows = match state.db.segments_between(&cam, &tier, from, now) {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, "playlist segments_between");
            return error_response(StatusCode::INTERNAL_SERVER_ERROR, "db error");
        }
    };
    let rows = if rows.is_empty() {
        match state.db.segments_between(&cam, &tier, 0, DB_MAX_TO_MS) {
            Ok(r) => r,
            Err(e) => {
                tracing::error!(error = %e, "playlist fallback segments_between");
                return error_response(StatusCode::INTERNAL_SERVER_ERROR, "db error");
            }
        }
    } else {
        rows
    };
    let mut recent: Vec<_> = rows.into_iter().rev().take(PLAYLIST_MAX).collect();
    recent.reverse();
    Json(Value::Array(recent.iter().map(seg_json).collect())).into_response()
}

async fn api_download(
    State(state): State<AppState>,
    axum::extract::Path((cam, tier)): axum::extract::Path<(String, String)>,
    axum::extract::Query(q): axum::extract::Query<DownloadQuery>,
) -> Response {
    if !stream_exists(&state, &cam, &tier) {
        return error_response(StatusCode::NOT_FOUND, "unknown camera or tier");
    }
    let from = q.from.unwrap_or(0);
    let to = q.to.unwrap_or(DB_MAX_TO_MS);
    // Same half-open `[from, to)` overlap semantics as the segments endpoint,
    // so a download never concatenates segments that only touch the window
    // edge and contribute no frames.
    let rows = match state.db.segments_between(&cam, &tier, from, to) {
        Ok(r) => r
            .into_iter()
            .filter(|r| overlaps_window(r, from, to))
            .collect::<Vec<_>>(),
        Err(e) => {
            tracing::error!(error = %e, "download segments_between");
            return error_response(StatusCode::INTERNAL_SERVER_ERROR, "db error");
        }
    };
    if rows.is_empty() {
        return error_response(StatusCode::NOT_FOUND, "no segments in range");
    }

    // Skip segments whose files are already gone (retention can remove files
    // between the DB write and this request) instead of aborting the stream.
    let paths: Vec<PathBuf> = rows
        .iter()
        .map(|r| state.cfg.recordings.root.join(&r.path))
        .filter(|p| p.is_file())
        .collect();
    let want_remux = matches!(q.remux.as_deref(), Some("1") | Some("true"));

    let body = if paths.is_empty() {
        // Every matching file is gone: answer 200 with an empty body — the
        // range itself still matches DB rows, and the headers describe the
        // requested window. (Test contract: "empty/aborted body is fine".)
        axum::body::Body::empty()
    } else if want_remux {
        match spawn_remux(&state, &paths).await {
            Some(b) => b,
            None => plain_concat_body(&paths),
        }
    } else {
        plain_concat_body(&paths)
    };

    // cam/tier are config-validated names ([A-Za-z0-9_-]), from/to numeric.
    let filename = format!("{cam}_{tier}_{from}_{to}.mp4");
    (
        [
            (header::CONTENT_TYPE, "video/mp4".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
        ],
        body,
    )
        .into_response()
}

// -------------------------------------------------------------------- thumb

static THUMB_SEM: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();

fn thumb_sem() -> &'static tokio::sync::Semaphore {
    THUMB_SEM.get_or_init(|| tokio::sync::Semaphore::new(4))
}

/// FIFO thumbnail cache: Vec of ((PathBuf, u64), Vec<u8>), max 1500 entries.
static THUMB_CACHE: Mutex<Vec<((PathBuf, u64), Vec<u8>)>> = Mutex::new(Vec::new());
const THUMB_CACHE_MAX: usize = 1500;

fn thumb_cache_get(path: &Path, offset: u64) -> Option<Vec<u8>> {
    THUMB_CACHE
        .lock()
        .ok()?
        .iter()
        .find(|((p, o), _)| p == path && *o == offset)
        .map(|(_, v)| v.clone())
}

fn thumb_cache_put(path: PathBuf, offset: u64, jpeg: Vec<u8>) {
    if let Ok(mut cache) = THUMB_CACHE.lock() {
        cache.retain(|((p, o), _)| !(p == &path && *o == offset));
        cache.push(((path, offset), jpeg));
        if cache.len() > THUMB_CACHE_MAX {
            let excess = cache.len() - THUMB_CACHE_MAX;
            cache.drain(0..excess);
        }
    }
}

/// `GET /api/cameras/{cam}/{tier}/thumb?t=<epoch_ms>` — a single JPEG thumbnail
/// at the requested instant, extracted via ffmpeg. The offset within the
/// segment is rounded down to an even number of seconds (keyframe-aligned in
/// typical recordings). Semaphores limit concurrent ffmpeg spawns; results are
/// cached by (canonical_path, offset).
async fn api_camera_tier_thumb(
    State(state): State<AppState>,
    axum::extract::Path((cam, tier)): axum::extract::Path<(String, String)>,
    axum::extract::Query(q): axum::extract::Query<ThumbQuery>,
) -> Response {
    if !stream_exists(&state, &cam, &tier) {
        return error_response(StatusCode::NOT_FOUND, "unknown camera or tier");
    }

    let rows = match state.db.segments_between(&cam, &tier, q.t, q.t + 1) {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, "thumb segments_between");
            return error_response(StatusCode::INTERNAL_SERVER_ERROR, "db error");
        }
    };

    let seg = rows
        .into_iter()
        .find(|r| r.start_ms <= q.t && q.t < r.end_ms);
    let seg = match seg {
        Some(s) => s,
        None => return error_response(StatusCode::NOT_FOUND, "no segment at timestamp"),
    };

    let root = state.cfg.recordings.root.as_path();
    let target = root.join(&seg.path);
    let (canonical_root, canonical_target) =
        match (std::fs::canonicalize(root), std::fs::canonicalize(&target)) {
            (Ok(r), Ok(t)) => (r, t),
            _ => return error_response(StatusCode::NOT_FOUND, "segment file not found"),
        };
    if !canonical_target.starts_with(&canonical_root) || !canonical_target.is_file() {
        return error_response(StatusCode::NOT_FOUND, "segment file not accessible");
    }

    let offset_secs = ((q.t - seg.start_ms) / 1000) & !1u64; // round down to even

    // Check cache before acquiring the semaphore.
    if let Some(jpeg) = thumb_cache_get(&canonical_target, offset_secs) {
        return thumb_response(jpeg);
    }

    let _permit = match thumb_sem().acquire().await {
        Ok(p) => p,
        Err(_) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, "semaphore closed"),
    };

    let jpeg = match extract_thumbnail(&state, &canonical_target, offset_secs).await {
        Some(j) => j,
        None if offset_secs > 0 => {
            match extract_thumbnail(&state, &canonical_target, 0).await {
                Some(j) => j,
                None => return error_response(StatusCode::NOT_FOUND, "thumbnail extraction failed"),
            }
        }
        None => return error_response(StatusCode::NOT_FOUND, "thumbnail extraction failed"),
    };

    thumb_cache_put(canonical_target, offset_secs, jpeg.clone());
    thumb_response(jpeg)
}

fn thumb_response(jpeg: Vec<u8>) -> Response {
    (
        [
            (header::CONTENT_TYPE, "image/jpeg"),
            (header::CACHE_CONTROL, "private, max-age=86400"),
        ],
        axum::body::Body::from(jpeg),
    )
        .into_response()
}

/// Extract a single JPEG thumbnail at the given offset from a video segment.
async fn extract_thumbnail(state: &AppState, path: &Path, offset_secs: u64) -> Option<Vec<u8>> {
    let mut cmd = tokio::process::Command::new(&state.cfg.ffmpeg_bin);
    cmd.args([
        "-nostdin",
        "-loglevel",
        "error",
        "-ss",
        &offset_secs.to_string(),
        "-i",
    ])
    .arg(path)
    .args([
        "-frames:v",
        "1",
        "-vf",
        "scale=320:-2",
        "-q:v",
        "6",
        "-f",
        "mjpeg",
        "pipe:1",
    ])
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::null())
    .kill_on_drop(true);

    let output = tokio::time::timeout(std::time::Duration::from_secs(10), cmd.output())
        .await
        .ok()?
        .ok()?;

    if !output.status.success() || output.stdout.is_empty() {
        return None;
    }

    Some(output.stdout)
}

/// Pipe the concatenated MP4 segments through ffmpeg into a fast-start MP4.
/// Returns `None` when ffmpeg cannot be spawned (caller falls back to plain
/// concat). The concat list file is removed once ffmpeg exits.
async fn spawn_remux(state: &AppState, paths: &[PathBuf]) -> Option<axum::body::Body> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let list_path = state.cfg.data_dir.join(format!("download-{nanos}.txt"));

    let mut list = String::new();
    for p in paths {
        let abs = p.display().to_string().replace('\'', "'\\''");
        list.push_str(&format!("file '{abs}'\n"));
    }
    if let Err(e) = std::fs::write(&list_path, list.as_bytes()) {
        tracing::warn!(error = %e, "could not write ffmpeg concat list");
        return None;
    }

    let child = tokio::process::Command::new(&state.cfg.ffmpeg_bin)
        .args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "concat",
            "-safe",
            "0",
            "-i",
        ])
        .arg(&list_path)
        .args([
            "-c",
            "copy",
            "-movflags",
            "+faststart",
            "-f",
            "mp4",
            "pipe:1",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn();

    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, bin = %state.cfg.ffmpeg_bin, "ffmpeg remux unavailable; plain concat fallback");
            let _ = std::fs::remove_file(&list_path);
            return None;
        }
    };
    let stdout = child.stdout.take()?;

    // Cleanup task: reap ffmpeg and delete the concat list when it exits.
    let cleanup_path = list_path.clone();
    tokio::spawn(async move {
        let _ = child.wait().await;
        let _ = tokio::fs::remove_file(&cleanup_path).await;
    });

    Some(pipe_to_body(stdout))
}

/// Stream async-read chunks through an mpsc channel into an axum body.
fn pipe_to_body<R>(mut reader: R) -> axum::body::Body
where
    R: tokio::io::AsyncRead + Send + Sync + Unpin + 'static,
{
    let (tx, rx) = tokio::sync::mpsc::channel::<anyhow::Result<Bytes>>(4);
    tokio::spawn(async move {
        let mut buf = vec![0u8; CHUNK];
        loop {
            match tokio::io::AsyncReadExt::read(&mut reader, &mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    let chunk = Bytes::copy_from_slice(&buf[..n]);
                    if tx.send(Ok(chunk)).await.is_err() {
                        break; // client went away
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(anyhow::anyhow!("stream read: {e}"))).await;
                    break;
                }
            }
        }
        // tx dropped here → body stream ends.
    });
    axum::body::Body::from_stream(RecvStream { rx })
}

/// Plain fallback: raw byte concat of the self-contained MP4 segments.
fn plain_concat_body(paths: &[PathBuf]) -> axum::body::Body {
    let (tx, rx) = tokio::sync::mpsc::channel::<anyhow::Result<Bytes>>(4);
    let paths = paths.to_vec();
    tokio::spawn(async move {
        for p in &paths {
            match tokio::fs::read(p).await {
                Ok(bytes) => {
                    if tx.send(Ok(Bytes::from(bytes))).await.is_err() {
                        return;
                    }
                }
                Err(e) => {
                    let _ = tx
                        .send(Err(anyhow::anyhow!("reading {}: {e}", p.display())))
                        .await;
                    return;
                }
            }
        }
    });
    axum::body::Body::from_stream(RecvStream { rx })
}

/// Minimal `Stream` wrapper around a tokio mpsc `Receiver` (tokio itself does
/// not ship `Receiver::into_stream` — that lives in the separate tokio-stream
/// crate, which is not a dependency). The futures-core blanket impl turns any
/// `Stream<Item = Result<..>>` into a `TryStream` for `Body::from_stream`.
struct RecvStream<T> {
    rx: tokio::sync::mpsc::Receiver<T>,
}

impl<T> futures_util::stream::Stream for RecvStream<T> {
    type Item = T;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<T>> {
        self.get_mut().rx.poll_recv(cx)
    }
}

// -------------------------------------------------------------------- status

struct DiskUsage {
    total_bytes: u64,
    used_bytes: u64,
    avail_bytes: u64,
    used_fraction: f64,
}

fn disk_usage(root: &Path) -> Option<DiskUsage> {
    let out = std::process::Command::new("df")
        .arg("-kP")
        .arg(root)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().nth(1)?;
    let mut fields = line.split_whitespace();
    let _filesystem = fields.next()?;
    let total_kb: u64 = fields.next()?.parse().ok()?;
    let used_kb: u64 = fields.next()?.parse().ok()?;
    let avail_kb: u64 = fields.next()?.parse().ok()?;
    let (total, used, avail) = (total_kb * 1024, used_kb * 1024, avail_kb * 1024);
    let denom = used.saturating_add(avail);
    Some(DiskUsage {
        total_bytes: total,
        used_bytes: used,
        avail_bytes: avail,
        used_fraction: if denom == 0 {
            0.0
        } else {
            used as f64 / denom as f64
        },
    })
}

async fn api_status(State(state): State<AppState>) -> Response {
    let now = now_ms();
    let (segments, total_bytes) = match state.db.stats() {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(error = %e, "status db stats");
            return error_response(StatusCode::INTERNAL_SERVER_ERROR, "db error");
        }
    };
    let disk = disk_usage(&state.cfg.recordings.root);

    let mut cameras = Vec::new();
    for cam in &state.cfg.cameras {
        let mut tiers = Vec::new();
        for s in &cam.streams {
            let last = state
                .db
                .segments_between(&cam.name, &s.tier, 0, now.saturating_add(60_000))
                .ok()
                .and_then(|rows| rows.into_iter().next_back());
            tiers.push(json!({
                "tier": s.tier,
                "last_segment_ms": last.as_ref().map(|r| r.end_ms),
                "age_ms": last.as_ref().map(|r| now.saturating_sub(r.end_ms)),
            }));
        }
        cameras.push(json!({"name": cam.name, "tiers": tiers}));
    }

    let generated_at = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Iso8601::DEFAULT)
        .unwrap_or_default();

    Json(json!({
        "now_ms": now,
        "generated_at": generated_at,
        "db": {"segments": segments, "total_bytes": total_bytes},
        "disk": disk.as_ref().map(|d| json!({
            "total_bytes": d.total_bytes,
            "used_bytes": d.used_bytes,
            "avail_bytes": d.avail_bytes,
            "used_fraction": d.used_fraction,
        })),
        "high_watermark": state.cfg.recordings.high_watermark,
        "low_watermark": state.cfg.recordings.low_watermark,
        "cameras": cameras,
    }))
    .into_response()
}

// ---------------------------------------------------------------- unit tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_format_and_round_trip() {
        let secret = [7u8; 32];
        let expiry = 1_900_000_000_000u64;
        let value = make_session_cookie(&secret, expiry);

        // Format: <expiry_ms>.<64 hex chars>
        let (e, sig) = value.split_once('.').expect("dot separator");
        assert_eq!(e, "1900000000000");
        assert_eq!(sig.len(), 64);
        assert!(sig.chars().all(|c| c.is_ascii_hexdigit()));

        // Valid before expiry, rejected at/after expiry.
        assert_eq!(
            verify_session_cookie(&secret, &value, expiry - 1),
            Some(expiry)
        );
        assert_eq!(verify_session_cookie(&secret, &value, expiry), None);
        assert_eq!(verify_session_cookie(&secret, &value, expiry + 1), None);

        // Tampered signature / wrong secret / malformed → None.
        let mut bad = value.clone();
        let last = bad.len() - 1;
        bad.replace_range(
            last..last + 1,
            if bad.as_bytes()[last] == b'a' {
                "b"
            } else {
                "a"
            },
        );
        assert_eq!(verify_session_cookie(&secret, &bad, 0), None);
        assert_eq!(verify_session_cookie(&[8u8; 32], &value, 0), None);
        assert_eq!(verify_session_cookie(&secret, "nodothere", 0), None);
        assert_eq!(verify_session_cookie(&secret, "abc.deadbeef", 0), None);
    }

    #[test]
    fn users_toml_parsing() {
        assert_eq!(
            parse_users_toml("# comment\npassword_hash = \"argon2id$v=19$x\"\n").as_deref(),
            Some("argon2id$v=19$x")
        );
        assert_eq!(
            parse_users_toml("  password_hash='abc'  ").as_deref(),
            Some("abc")
        );
        assert_eq!(parse_users_toml("# nothing\nother = 1\n"), None);
        assert_eq!(parse_users_toml(""), None);
    }

    #[test]
    fn argon2_hash_verify_round_trip() {
        let phc = hash_admin_password("correct horse battery staple").unwrap();
        assert!(phc.starts_with("$argon2"));
        assert!(verify_admin_password("correct horse battery staple", &phc));
        assert!(!verify_admin_password("wrong", &phc));
        assert!(!verify_admin_password("x", "not-a-phc-string"));
    }

    #[test]
    fn segment_path_components_reject_traversal() {
        // Date-dir layout: cam/tier + variable-depth file part.
        assert_eq!(
            rel_components("front/main/2026/12/05/seg_1.mp4"),
            Some(("front", "main", vec!["2026", "12", "05", "seg_1.mp4"]))
        );
        assert_eq!(
            rel_components("front/main/seg.mp4"),
            Some(("front", "main", vec!["seg.mp4"]))
        );
        assert_eq!(
            rel_components("/front/main/seg.mp4"),
            Some(("front", "main", vec!["seg.mp4"]))
        );
        for bad in [
            "../etc/passwd",
            "front/main/../../../etc/passwd",
            "front/main/..",
            "front/main/../seg.mp4",
            "front//seg.mp4",
            "front/main",
            "front",
            "front/main/seg%2emp4",
            "front\\main\\seg.mp4",
            "",
        ] {
            assert_eq!(rel_components(bad), None, "should reject {bad:?}");
        }
    }

    #[test]
    fn segment_file_extension_allowlist() {
        assert!(is_valid_segment_file("seg_000001.mp4"));
        assert!(is_valid_segment_file("SEG.MP4"));
        assert!(is_valid_segment_file("seg.m4s"));
        assert!(!is_valid_segment_file("seg.exe"));
        assert!(!is_valid_segment_file("seg.mp4.exe"));
        assert!(!is_valid_segment_file("seg"));
    }

    #[test]
    fn percent_decode_basics() {
        assert_eq!(percent_decode("a%20b"), "a b");
        assert_eq!(percent_decode("p%3Dass%26x"), "p=ass&x");
        assert_eq!(percent_decode("a+b"), "a b");
        assert_eq!(percent_decode("100%"), "100%"); // dangling % kept literal
    }

    #[test]
    fn hmac_hex_known_shape() {
        // Deterministic + distinct per message; 64 lowercase hex chars.
        let a = hmac_hex(b"key", "msg");
        let b = hmac_hex(b"key", "msg");
        let c = hmac_hex(b"key2", "msg");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 64);
        assert!(a
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }

    #[test]
    fn thumb_cache_fifo_eviction() {
        // Clear cache before test
        {
            let mut cache = THUMB_CACHE.lock().unwrap();
            cache.clear();
        }

        // Fill cache beyond capacity (1500 entries)
        for i in 0..(THUMB_CACHE_MAX + 100) {
            let path = PathBuf::from(format!("/fake/path{}.mp4", i));
            let offset = i as u64;
            let data = vec![i as u8; 10];
            thumb_cache_put(path, offset, data);
        }

        // Cache should not exceed THUMB_CACHE_MAX
        {
            let cache = THUMB_CACHE.lock().unwrap();
            assert_eq!(cache.len(), THUMB_CACHE_MAX);
        }

        // The oldest entries (first 100) should be evicted, so they are not in cache
        for i in 0..100 {
            let path = PathBuf::from(format!("/fake/path{}.mp4", i));
            assert!(thumb_cache_get(&path, i as u64).is_none());
        }

        // The newest entries should still be present
        for i in (100..(THUMB_CACHE_MAX + 100)).step_by(10) {
            let path = PathBuf::from(format!("/fake/path{}.mp4", i));
            assert!(thumb_cache_get(&path, i as u64).is_some());
        }

        // Clean up
        {
            let mut cache = THUMB_CACHE.lock().unwrap();
            cache.clear();
        }
    }
}
