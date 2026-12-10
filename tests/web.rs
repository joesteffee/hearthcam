//! Integration tests for the web UI + API (`hearthcam::web::router`).
//!
//! These exercise the full axum app with oneshot requests: auth gating,
//! login flow, CSRF, session-cookie format/expiry, segment serving with
//! path-traversal rejection, and the JSON API shapes the frontend consumes.
//!
//! `router()` reads `HEARTHCAM_ADMIN_PASSWORD` / `HEARTHCAM_ADMIN_PASSWORD_HASH`
//! **at call time**, so tests build routers under a process-wide mutex and set
//! the env they need, then release it (requests against the built router can
//! run afterwards — the env is only consulted while constructing the app).
//!
//! The DB is a real SQLite file in a tempdir, opened via `Db::open` and seeded
//! with `Db::insert_segment` (documented schema lives in `src/db.rs`).

use std::sync::{Mutex, MutexGuard};

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use hearthcam::config::{CameraConfig, Config, RecordingsConfig, StreamConfig};
use hearthcam::db::{Db, NewSegment};
use hearthcam::web;
use tower::ServiceExt; // oneshot

const TEST_PASSWORD: &str = "test-admin-password";

/// Serializes env-mutating router construction across test threads.
static ENV_LOCK: Mutex<()> = Mutex::new(());

fn env_guard() -> MutexGuard<'static, ()> {
    ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Config rooted in a fresh tempdir: `dir/data` (data_dir) and `dir/rec`
/// (recordings.root), one camera `front` with `main` (H.264) and `sub`
/// (H.265) tiers.
fn test_config(dir: &std::path::Path) -> Config {
    Config {
        data_dir: dir.join("data"),
        recordings: RecordingsConfig {
            root: dir.join("rec"),
            ..Default::default()
        },
        cameras: vec![CameraConfig {
            name: "front".into(),
            streams: vec![
                StreamConfig {
                    tier: "main".into(),
                    url: "rtsp://cam/main".into(),
                    h265: false,
                    ..Default::default()
                },
                StreamConfig {
                    tier: "sub".into(),
                    url: "rtsp://cam/sub".into(),
                    h265: true,
                    ..Default::default()
                },
            ],
        }],
        ..Default::default()
    }
}

/// Build the router under the env lock. `password` sets
/// `HEARTHCAM_ADMIN_PASSWORD`; `None` clears both env vars so the app runs
/// with no admin configured (or only a persisted users.toml, if any).
fn build_router(cfg: &Config, password: Option<&str>) -> axum::Router {
    let _guard = env_guard();
    match password {
        Some(pw) => {
            std::env::set_var("HEARTHCAM_ADMIN_PASSWORD", pw);
            std::env::remove_var("HEARTHCAM_ADMIN_PASSWORD_HASH");
        }
        None => {
            std::env::remove_var("HEARTHCAM_ADMIN_PASSWORD");
            std::env::remove_var("HEARTHCAM_ADMIN_PASSWORD_HASH");
        }
    }
    // Db::open (and web::build_state) do not create parent directories.
    std::fs::create_dir_all(&cfg.data_dir).expect("create data_dir");
    std::fs::create_dir_all(&cfg.recordings.root).expect("create recordings.root");
    let db_path = cfg.data_dir.join("test.db");
    let db = Db::open(&db_path).expect("open db");
    web::router(db, cfg.clone())
}

async fn get(app: &axum::Router, uri: &str, cookie: Option<&str>) -> axum::response::Response {
    let mut builder = Request::builder().method("GET").uri(uri);
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, c);
    }
    app.clone()
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn post(
    app: &axum::Router,
    uri: &str,
    body: Body,
    csrf: bool,
    cookie: Option<&str>,
) -> axum::response::Response {
    let mut builder = Request::builder().method("POST").uri(uri);
    if csrf {
        builder = builder.header("x-hearthcam", "1");
    }
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, c);
    }
    app.clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap()
}

async fn body_bytes(res: axum::response::Response) -> Vec<u8> {
    to_bytes(res.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap()
        .to_vec()
}

/// The `hearthcam_session=<value>` token from a Set-Cookie header.
fn session_cookie_value(res: &axum::response::Response) -> String {
    let raw = res
        .headers()
        .get(header::SET_COOKIE)
        .expect("Set-Cookie header")
        .to_str()
        .unwrap()
        .to_string();
    raw.split(';').next().unwrap().trim().to_string()
}

fn seed_segment(
    db: &Db,
    cam: &str,
    tier: &str,
    path: &str,
    start_ms: u64,
    end_ms: u64,
    bytes: u64,
) {
    db.insert_segment(&NewSegment {
        camera: cam.into(),
        tier: tier.into(),
        path: path.into(),
        start_ms,
        end_ms,
        bytes,
    })
    .expect("insert segment");
}

// ------------------------------------------------------- (e) cookie helpers

#[test]
fn cookie_format_round_trip() {
    let secret = [42u8; 32];
    let expiry = 1_800_000_000_000u64;
    let value = web::make_session_cookie(&secret, expiry);

    // Format: <expiry_ms>.<64 lowercase hex chars>
    let (e, sig) = value.split_once('.').expect("dot");
    assert_eq!(e, "1800000000000");
    assert_eq!(sig.len(), 64);
    assert!(sig
        .chars()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

    // Round-trip before expiry.
    assert_eq!(
        web::verify_session_cookie(&secret, &value, expiry - 1),
        Some(expiry)
    );
    // Rejected at and after expiry.
    assert_eq!(web::verify_session_cookie(&secret, &value, expiry), None);
    assert_eq!(
        web::verify_session_cookie(&secret, &value, expiry + 1),
        None
    );
    // Wrong secret, tampered signature, malformed values.
    assert_eq!(web::verify_session_cookie(&[43u8; 32], &value, 0), None);
    let mut tampered = value.clone();
    let last = tampered.len() - 1;
    tampered.replace_range(
        last..last + 1,
        if tampered.as_bytes()[last] == b'a' {
            "b"
        } else {
            "a"
        },
    );
    assert_eq!(web::verify_session_cookie(&secret, &tampered, 0), None);
    assert_eq!(web::verify_session_cookie(&secret, "no-dot-here", 0), None);
    assert_eq!(
        web::verify_session_cookie(&secret, "notanumber.deadbeef", 0),
        None
    );
}

// ---------------------------------------------------------- (a) auth gating

#[test]
fn unauthenticated_api_returns_401_json() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let app = build_router(&cfg, None);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let res = rt.block_on(get(&app, "/api/cameras", None));
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let body: serde_json::Value = serde_json::from_slice(&rt.block_on(body_bytes(res))).unwrap();
    assert_eq!(body["error"], "unauthenticated");
}

#[test]
fn unauthenticated_pages_redirect_to_login() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let app = build_router(&cfg, None);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for uri in ["/", "/history", "/status"] {
        let res = rt.block_on(get(&app, uri, None));
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{uri} should redirect");
        assert_eq!(
            res.headers()
                .get(header::LOCATION)
                .unwrap()
                .to_str()
                .unwrap(),
            "/login",
            "{uri} should redirect to /login"
        );
    }
}

#[test]
fn login_page_is_served_without_auth() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let app = build_router(&cfg, None);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let res = rt.block_on(get(&app, "/login", None));
    assert_eq!(res.status(), StatusCode::OK);
    let body = rt.block_on(body_bytes(res));
    assert!(String::from_utf8_lossy(&body).contains("password"));
}

// ----------------------------------------------------------- (b) login flow

#[test]
fn login_flow_sets_cookie_and_unlocks_app() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let app = build_router(&cfg, Some(TEST_PASSWORD));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        // Wrong password → 401, no cookie.
        let res = post(
            &app,
            "/login",
            Body::from(r#"{"password":"wrong"}"#),
            true,
            None,
        )
        .await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        assert!(res.headers().get(header::SET_COOKIE).is_none());

        // Correct password → 303 to / with a session cookie.
        let res = post(
            &app,
            "/login",
            Body::from(format!(r#"{{"password":"{TEST_PASSWORD}"}}"#)),
            true,
            None,
        )
        .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert_eq!(res.headers().get(header::LOCATION).unwrap(), "/");
        let set_cookie = res
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(set_cookie.starts_with("hearthcam_session="));
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Lax"));
        assert!(set_cookie.contains("Path=/"));
        assert!(set_cookie.contains("Max-Age=604800"));

        let cookie = session_cookie_value(&res);

        // Cookie now authenticates pages and the API.
        let res = get(&app, "/", Some(&cookie)).await;
        assert_eq!(res.status(), StatusCode::OK);
        let res = get(&app, "/api/cameras", Some(&cookie)).await;
        assert_eq!(res.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(&body_bytes(res).await).unwrap();
        let cams = body.as_array().unwrap();
        assert_eq!(cams.len(), 1);
        assert_eq!(cams[0]["name"], "front");
        let tiers = cams[0]["tiers"].as_array().unwrap();
        assert_eq!(tiers.len(), 2);
        assert_eq!(tiers[0]["tier"], "main");
        assert_eq!(tiers[0]["h265"], false);
        assert_eq!(tiers[1]["tier"], "sub");
        assert_eq!(tiers[1]["h265"], true);

        // users.toml was persisted (mode 600 on unix).
        let users = std::fs::read_to_string(dir.path().join("data").join("users.toml")).unwrap();
        assert!(users.contains("password_hash = "));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join("data").join("users.toml"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // session.key persisted, 32 bytes, mode 600.
        let key_path = dir.path().join("data").join("session.key");
        assert_eq!(std::fs::read(&key_path).unwrap().len(), 32);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key_path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        // Logout clears the cookie and drops access.
        let res = post(&app, "/logout", Body::empty(), true, Some(&cookie)).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert_eq!(res.headers().get(header::LOCATION).unwrap(), "/login");
        assert!(res
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Max-Age=0"));
    });
}

#[test]
fn login_accepts_urlencoded_body() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let app = build_router(&cfg, Some(TEST_PASSWORD));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let res = rt.block_on(post(
        &app,
        "/login",
        Body::from(format!("password={TEST_PASSWORD}")),
        true,
        None,
    ));
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert!(res.headers().get(header::SET_COOKIE).is_some());
}

// -------------------------------------------------------------- (c) CSRF

#[test]
fn post_without_csrf_header_is_403() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let app = build_router(&cfg, Some(TEST_PASSWORD));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let res = rt.block_on(post(&app, "/login", Body::from("{}"), false, None));
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let res = rt.block_on(post(&app, "/logout", Body::empty(), false, None));
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // Wrong value also rejected.
    let res = rt.block_on(async {
        let req = Request::builder()
            .method("POST")
            .uri("/logout")
            .header("x-hearthcam", "0")
            .body(Body::empty())
            .unwrap();
        app.clone().oneshot(req).await.unwrap()
    });
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
}

// ------------------------------------------------------ (d) path traversal

#[test]
fn segment_serving_rejects_traversal_and_serves_valid_files() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let app = build_router(&cfg, Some(TEST_PASSWORD));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        // Log in to get a session cookie.
        let res = post(
            &app,
            "/login",
            Body::from(format!(r#"{{"password":"{TEST_PASSWORD}"}}"#)),
            true,
            None,
        )
        .await;
        let cookie = session_cookie_value(&res);

        // A real segment on disk (recorder layout: <root>/<cam>/<tier>/YYYY/MM/DD/seg.mp4).
        let seg_dir = dir
            .path()
            .join("rec")
            .join("front")
            .join("main")
            .join("2026")
            .join("12")
            .join("05");
        std::fs::create_dir_all(&seg_dir).unwrap();
        std::fs::write(seg_dir.join("seg_000000.mp4"), b"fake-mp4-bytes").unwrap();

        // Valid request → 200 with bytes.
        let res = get(
            &app,
            "/segments/front/main/2026/12/05/seg_000000.mp4",
            Some(&cookie),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers().get(header::CONTENT_TYPE).unwrap(),
            "video/mp4"
        );
        assert_eq!(res.headers().get(header::ACCEPT_RANGES).unwrap(), "bytes");
        assert_eq!(&body_bytes(res).await, b"fake-mp4-bytes");

        // Traversal attempts → 404, nothing leaks.
        for uri in [
            "/segments/front/main/..%2f..%2f..%2f..%2fetc%2fpasswd",
            "/segments/front/main/%2e%2e/%2e%2e/secret.mp4",
            "/segments/front/main/....//....//secret.mp4",
            "/segments/../front/main/seg_000000.mp4",
            // Unknown camera / tier / extension.
            "/segments/nope/main/2026/12/05/seg_000000.mp4",
            "/segments/front/nope/2026/12/05/seg_000000.mp4",
            "/segments/front/main/2026/12/05/seg_000000.exe",
            "/segments/front/main",
            "/segments/front/main/",
        ] {
            let res = get(&app, uri, Some(&cookie)).await;
            assert_eq!(
                res.status(),
                StatusCode::NOT_FOUND,
                "{uri} must be rejected"
            );
        }

        // Traversal without a session is still gated (redirect, not 404).
        let res = get(&app, "/segments/front/main/..%2f..%2fsecret.mp4", None).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
    });
}

// ------------------------------------------------- (f) session expiry

#[test]
fn expired_session_cookie_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let app = build_router(&cfg, Some(TEST_PASSWORD));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let secret: [u8; 32] = std::fs::read(dir.path().join("data").join("session.key"))
        .unwrap()
        .try_into()
        .unwrap();
    let expired = web::make_session_cookie(&secret, 1_000_000_000_000); // long past
    let cookie = format!("hearthcam_session={expired}");

    let res = rt.block_on(get(&app, "/api/cameras", Some(&cookie)));
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let res = rt.block_on(get(&app, "/", Some(&cookie)));
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
}

// ------------------------------------------------------------- API shapes

#[test]
fn segments_playlist_and_status_api_shapes() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let app = build_router(&cfg, Some(TEST_PASSWORD));

    let db = Db::open(&dir.path().join("data").join("test.db")).unwrap();
    // Three segments for front/main, one for front/sub.
    let base = 1_700_000_000_000u64;
    for i in 0..3u64 {
        seed_segment(
            &db,
            "front",
            "main",
            &format!("front/main/2026/12/05/seg_{i:06}.mp4"),
            base + i * 10_000,
            base + i * 10_000 + 10_000,
            1024,
        );
    }
    seed_segment(
        &db,
        "front",
        "sub",
        "front/sub/2026/12/05/seg_000000.mp4",
        base,
        base + 10_000,
        512,
    );
    drop(db);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let res = post(
            &app,
            "/login",
            Body::from(format!(r#"{{"password":"{TEST_PASSWORD}"}}"#)),
            true,
            None,
        )
        .await;
        let cookie = session_cookie_value(&res);

        // Segment list filtered by [from, to].
        let res = get(
            &app,
            &format!(
                "/api/cameras/front/main/segments?from={}&to={}",
                base + 10_000,
                base + 25_000
            ),
            Some(&cookie),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        let rows: serde_json::Value = serde_json::from_slice(&body_bytes(res).await).unwrap();
        let rows = rows.as_array().unwrap();
        assert_eq!(rows.len(), 2, "overlap filter should match 2 of 3 segments");
        assert_eq!(rows[0]["start_ms"], base + 10_000);
        assert_eq!(rows[0]["end_ms"], base + 20_000);
        assert_eq!(rows[0]["path"], "front/main/2026/12/05/seg_000001.mp4");
        assert_eq!(rows[0]["bytes"], 1024);

        // Live playlist: most recent ≤6, ascending.
        let res = get(&app, "/api/cameras/front/main/live/playlist", Some(&cookie)).await;
        assert_eq!(res.status(), StatusCode::OK);
        let playlist: serde_json::Value = serde_json::from_slice(&body_bytes(res).await).unwrap();
        let playlist = playlist.as_array().unwrap();
        assert_eq!(playlist.len(), 3);
        assert_eq!(playlist[0]["start_ms"], base);
        assert_eq!(playlist[2]["start_ms"], base + 20_000);

        // Unknown camera/tier → 404.
        let res = get(&app, "/api/cameras/nope/main/live/playlist", Some(&cookie)).await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND);

        // Status: db stats, disk info, watermarks, per-camera ages.
        let res = get(&app, "/api/status", Some(&cookie)).await;
        assert_eq!(res.status(), StatusCode::OK);
        let status: serde_json::Value = serde_json::from_slice(&body_bytes(res).await).unwrap();
        assert_eq!(status["db"]["segments"], 4);
        assert_eq!(status["db"]["total_bytes"], 1024 * 3 + 512);
        assert!(status["disk"].is_object());
        assert!(status["disk"]["total_bytes"].as_u64().unwrap() > 0);
        let frac = status["disk"]["used_fraction"].as_f64().unwrap();
        assert!((0.0..=1.0).contains(&frac));
        assert_eq!(status["high_watermark"], cfg.recordings.high_watermark);
        assert_eq!(status["low_watermark"], cfg.recordings.low_watermark);
        let cams = status["cameras"].as_array().unwrap();
        assert_eq!(cams.len(), 1);
        assert_eq!(cams[0]["name"], "front");
        let tiers = cams[0]["tiers"].as_array().unwrap();
        assert_eq!(tiers[0]["tier"], "main");
        assert_eq!(tiers[0]["last_segment_ms"], base + 20_000 + 10_000);
        // age_ms is a *duration* (now - last segment end), not a timestamp.
        // The previous assertion `age_ms >= base + 30_000` compared a duration
        // against an epoch-ms value and could only hold after year ~2077 —
        // contradicting the documented contract ("per-camera last-segment
        // age"). Pin the exact semantics instead: the server captures `now`
        // once per response, so age_ms + last_segment_ms == now_ms exactly.
        assert_eq!(
            tiers[0]["age_ms"].as_u64().unwrap() + (base + 30_000),
            status["now_ms"].as_u64().unwrap()
        );
        assert_eq!(tiers[1]["tier"], "sub");
        assert_eq!(tiers[1]["last_segment_ms"], base + 10_000);

        // Download: streaming concat with attachment headers.
        let res = get(
            &app,
            &format!(
                "/api/cameras/front/main/download?from={}&to={}",
                base,
                base + 30_000
            ),
            Some(&cookie),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers().get(header::CONTENT_TYPE).unwrap(),
            "video/mp4"
        );
        let disposition = res
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(disposition.starts_with("attachment; filename=\"front_main_"));
        // No files on disk → concat task errors → empty/aborted body is fine;
        // with real files it would be the raw segment bytes.
        let _ = body_bytes(res).await;

        // Download with no matching segments → 404.
        let res = get(
            &app,
            "/api/cameras/front/main/download?from=1&to=2",
            Some(&cookie),
        )
        .await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    });
}
