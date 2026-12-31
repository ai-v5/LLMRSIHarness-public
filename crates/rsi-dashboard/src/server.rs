use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use rsi_core::RsiError;

use crate::snapshot::DashboardReader;

pub const DEFAULT_DASHBOARD_HTML: &str = include_str!("../assets/index.html");

#[derive(Debug, Clone)]
pub struct DashboardServerConfig {
    pub data_dir: PathBuf,
    pub bind_addr: String,
    pub port: u16,
    pub poll_ms: u64,
    pub ui_override: Option<PathBuf>,
    pub overview_refresh_secs: u64,
}

impl DashboardServerConfig {
    pub fn new(data_dir: impl Into<PathBuf>, port: u16) -> Self {
        Self {
            data_dir: data_dir.into(),
            bind_addr: "127.0.0.1".to_string(),
            port,
            poll_ms: 500,
            ui_override: None,
            overview_refresh_secs: 0,
        }
    }
}

#[derive(Clone)]
struct CachedOverviewEntry {
    cached_at: DateTime<Utc>,
    event_seq: i64,
    version: u64,
    json_bytes: Vec<u8>,
}

struct SharedOverviewCache {
    refresh_secs: AtomicU64,
    force_refresh: AtomicBool,
    version_seq: AtomicU64,
    entry: RwLock<Option<CachedOverviewEntry>>,
}

impl SharedOverviewCache {
    fn new(refresh_secs: u64) -> Arc<Self> {
        Arc::new(Self {
            refresh_secs: AtomicU64::new(refresh_secs),
            force_refresh: AtomicBool::new(refresh_secs > 0),
            version_seq: AtomicU64::new(0),
            entry: RwLock::new(None),
        })
    }

    fn refresh_now(&self, reader: &DashboardReader) -> Result<CachedOverviewEntry, RsiError> {
        let mut ov = reader.fleet_overview()?;
        let secs = self.refresh_secs.load(Ordering::Relaxed);
        ov.cache_refresh_secs = secs;
        let bytes = serde_json::to_vec(&ov)
            .map_err(|e| RsiError::StorageError(format!("serialize cached overview: {e}")))?;
        let ver = self.version_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let ent = CachedOverviewEntry {
            cached_at: ov.generated_at,
            event_seq: ov.event_seq,
            version: ver,
            json_bytes: bytes,
        };
        if let Ok(mut guard) = self.entry.write() {
            *guard = Some(ent.clone());
        }
        Ok(ent)
    }

    fn get_cached(&self) -> Option<CachedOverviewEntry> {
        self.entry.read().ok().and_then(|g| g.clone())
    }
}

pub struct DashboardHandle {
    pub addr: SocketAddr,
    pub shutdown: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl DashboardHandle {
    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.addr);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for DashboardHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn serve_dashboard(cfg: DashboardServerConfig) -> Result<(), RsiError> {
    let listener = TcpListener::bind(format!("{}:{}", cfg.bind_addr, cfg.port)).map_err(|e| {
        RsiError::StorageError(format!(
            "bind dashboard listener on {}:{}: {e}",
            cfg.bind_addr, cfg.port
        ))
    })?;
    let shutdown = Arc::new(AtomicBool::new(false));
    accept_loop(listener, cfg, shutdown);
    Ok(())
}

pub fn spawn_dashboard_for_test(cfg: DashboardServerConfig) -> Result<DashboardHandle, RsiError> {
    let listener = TcpListener::bind(format!("{}:{}", cfg.bind_addr, cfg.port)).map_err(|e| {
        RsiError::StorageError(format!(
            "bind dashboard test listener on {}:{}: {e}",
            cfg.bind_addr, cfg.port
        ))
    })?;
    let addr = listener
        .local_addr()
        .map_err(|e| RsiError::StorageError(format!("dashboard local_addr: {e}")))?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_c = shutdown.clone();
    let join = thread::spawn(move || accept_loop(listener, cfg, shutdown_c));
    Ok(DashboardHandle {
        addr,
        shutdown,
        join: Some(join),
    })
}

fn accept_loop(listener: TcpListener, cfg: DashboardServerConfig, shutdown: Arc<AtomicBool>) {
    let _ = listener.set_nonblocking(true);
    let cache = SharedOverviewCache::new(cfg.overview_refresh_secs);
    if cfg.overview_refresh_secs > 0 {
        let cache_bg = cache.clone();
        let data_dir_bg = cfg.data_dir.clone();
        let sh_bg = shutdown.clone();
        thread::spawn(move || {
            let reader = DashboardReader::new(&data_dir_bg);
            let mut last_refresh = Instant::now() - Duration::from_secs(3600);
            while !sh_bg.load(Ordering::Relaxed) {
                let interval = cache_bg.refresh_secs.load(Ordering::Relaxed).clamp(5, 3600);
                let forced = cache_bg.force_refresh.swap(false, Ordering::Relaxed);
                if forced || last_refresh.elapsed() >= Duration::from_secs(interval) {
                    let _ = cache_bg.refresh_now(&reader);
                    last_refresh = Instant::now();
                }
                thread::sleep(Duration::from_millis(400));
            }
        });
    }
    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                let cfg_c = cfg.clone();
                let sh_c = shutdown.clone();
                let cache_c = cache.clone();
                thread::spawn(move || {
                    handle_connection(stream, cfg_c, cache_c, sh_c);
                });
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(40));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

fn write_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-cache\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn write_json_error(stream: &mut TcpStream, status: &str, message: &str) {
    let payload = serde_json::json!({ "ok": false, "error": message });
    let bytes = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
    let _ = write_response(stream, status, "application/json; charset=utf-8", &bytes);
}

fn parse_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key && !v.is_empty() {
                return Some(percent_decode(v));
            }
        }
    }
    None
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn load_html(cfg: &DashboardServerConfig) -> Result<Vec<u8>, RsiError> {
    if let Some(ref p) = cfg.ui_override {
        let bytes = std::fs::read(p).map_err(|e| {
            RsiError::StorageError(format!("read dashboard ui_override '{}': {e}", p.display()))
        })?;
        return Ok(bytes);
    }
    Ok(DEFAULT_DASHBOARD_HTML.as_bytes().to_vec())
}

fn handle_connection(
    mut stream: TcpStream,
    cfg: DashboardServerConfig,
    cache: Arc<SharedOverviewCache>,
    shutdown: Arc<AtomicBool>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }
    let mut content_len: usize = 0;
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) if line == "\r\n" || line == "\n" => break,
            Ok(_) => {
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse::<usize>().unwrap_or(0).min(16384);
                    }
                }
            }
        }
    }
    let mut body_buf = vec![0u8; content_len];
    if content_len > 0 && reader.read_exact(&mut body_buf).is_err() {
        body_buf.clear();
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("/");
    if method == "OPTIONS" {
        let _ = write_response(
            &mut stream,
            "204 No Content",
            "text/plain; charset=utf-8",
            b"",
        );
        return;
    }
    if method != "GET" && method != "HEAD" && method != "POST" {
        write_json_error(
            &mut stream,
            "405 Method Not Allowed",
            "only GET, HEAD, POST supported",
        );
        return;
    }

    let (path, query) = raw_target.split_once('?').unwrap_or((raw_target, ""));
    let dash_reader = DashboardReader::new(&cfg.data_dir);

    if path == "/api/config/refresh" {
        if method == "POST" {
            let body_secs = serde_json::from_slice::<serde_json::Value>(&body_buf)
                .ok()
                .and_then(|v| v.get("refresh_secs").and_then(|n| n.as_u64()));
            let query_secs = parse_query_param(query, "secs").and_then(|s| s.parse::<u64>().ok());
            let Some(new_secs) = body_secs.or(query_secs) else {
                write_json_error(&mut stream, "400 Bad Request", "missing refresh_secs");
                return;
            };
            let clamped = new_secs.clamp(5, 3600);
            cache.refresh_secs.store(clamped, Ordering::Relaxed);
            cache.force_refresh.store(true, Ordering::Relaxed);
            let _ = cache.refresh_now(&dash_reader);
        }
        let cur = cache.refresh_secs.load(Ordering::Relaxed);
        let cached_at = cache.get_cached().map(|c| c.cached_at);
        let body = serde_json::json!({
            "ok": true,
            "refresh_secs": cur,
            "cached_at": cached_at,
        });
        let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
        let _ = write_response(
            &mut stream,
            "200 OK",
            "application/json; charset=utf-8",
            &bytes,
        );
        return;
    }

    if path == "/api/overview/refresh" && method == "POST" {
        cache.force_refresh.store(true, Ordering::Relaxed);
        match cache.refresh_now(&dash_reader) {
            Ok(ent) => {
                let _ = write_response(
                    &mut stream,
                    "200 OK",
                    "application/json; charset=utf-8",
                    &ent.json_bytes,
                );
            }
            Err(e) => write_json_error(&mut stream, "500 Internal Server Error", &e.to_string()),
        }
        return;
    }

    if method != "GET" && method != "HEAD" {
        write_json_error(&mut stream, "405 Method Not Allowed", "only GET supported");
        return;
    }

    if path == "/" || path.starts_with("/tasks/") {
        match load_html(&cfg) {
            Ok(html) => {
                let _ = write_response(&mut stream, "200 OK", "text/html; charset=utf-8", &html);
            }
            Err(e) => write_json_error(&mut stream, "500 Internal Server Error", &e.to_string()),
        }
        return;
    }

    if path == "/api/health" {
        let seq = dash_reader.latest_event_seq().unwrap_or(0);
        let body = serde_json::json!({
            "ok": true,
            "event_seq": seq,
            "refresh_secs": cache.refresh_secs.load(Ordering::Relaxed),
        });
        let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
        let _ = write_response(
            &mut stream,
            "200 OK",
            "application/json; charset=utf-8",
            &bytes,
        );
        return;
    }

    if path == "/api/overview" {
        if cache.refresh_secs.load(Ordering::Relaxed) > 0 {
            if let Some(ent) = cache.get_cached() {
                let _ = write_response(
                    &mut stream,
                    "200 OK",
                    "application/json; charset=utf-8",
                    &ent.json_bytes,
                );
                return;
            }
            if let Ok(ent) = cache.refresh_now(&dash_reader) {
                let _ = write_response(
                    &mut stream,
                    "200 OK",
                    "application/json; charset=utf-8",
                    &ent.json_bytes,
                );
                return;
            }
        }
        match dash_reader.fleet_overview() {
            Ok(mut ov) => {
                ov.cache_refresh_secs = cache.refresh_secs.load(Ordering::Relaxed);
                match serde_json::to_vec(&ov) {
                    Ok(bytes) => {
                        let _ = write_response(
                            &mut stream,
                            "200 OK",
                            "application/json; charset=utf-8",
                            &bytes,
                        );
                    }
                    Err(e) => {
                        write_json_error(&mut stream, "500 Internal Server Error", &e.to_string())
                    }
                }
            }
            Err(RsiError::NotFound { .. }) => write_json_error(
                &mut stream,
                "503 Service Unavailable",
                "state.db not initialized yet",
            ),
            Err(e) => write_json_error(&mut stream, "500 Internal Server Error", &e.to_string()),
        }
        return;
    }

    if let Some(raw_tid) = path.strip_prefix("/api/tasks/") {
        let tid = percent_decode(raw_tid.trim_end_matches('/'));
        if tid.is_empty() {
            write_json_error(&mut stream, "400 Bad Request", "missing task_id");
            return;
        }
        match dash_reader.task_snapshot(&tid) {
            Ok(snap) => match serde_json::to_vec(&snap) {
                Ok(bytes) => {
                    let _ = write_response(
                        &mut stream,
                        "200 OK",
                        "application/json; charset=utf-8",
                        &bytes,
                    );
                }
                Err(e) => {
                    write_json_error(&mut stream, "500 Internal Server Error", &e.to_string())
                }
            },
            Err(RsiError::NotFound { .. }) => write_json_error(
                &mut stream,
                "404 Not Found",
                &format!("task '{tid}' not found"),
            ),
            Err(e) => write_json_error(&mut stream, "500 Internal Server Error", &e.to_string()),
        }
        return;
    }

    if path == "/api/stream" {
        let task_filter = parse_query_param(query, "task_id");
        stream_sse(
            stream,
            dash_reader,
            cache,
            task_filter,
            cfg.poll_ms,
            shutdown,
        );
        return;
    }

    write_json_error(&mut stream, "404 Not Found", "unknown route");
}

fn serialize_sse_payload(
    reader: &DashboardReader,
    task_filter: Option<&str>,
) -> Result<(i64, String), RsiError> {
    if let Some(tid) = task_filter {
        let snap = reader.task_snapshot(tid)?;
        let seq = snap.event_seq;
        let json = serde_json::to_string(&snap)
            .map_err(|e| RsiError::StorageError(format!("serialize sse task snapshot: {e}")))?;
        Ok((seq, json))
    } else {
        let mut ov = reader.fleet_overview()?;
        ov.cache_refresh_secs = 0;
        let seq = ov.event_seq;
        let json = serde_json::to_string(&ov)
            .map_err(|e| RsiError::StorageError(format!("serialize sse overview: {e}")))?;
        Ok((seq, json))
    }
}

fn stream_sse(
    mut stream: TcpStream,
    reader: DashboardReader,
    cache: Arc<SharedOverviewCache>,
    task_filter: Option<String>,
    poll_ms: u64,
    shutdown: Arc<AtomicBool>,
) {
    let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n";
    if stream.write_all(headers.as_bytes()).is_err() || stream.flush().is_err() {
        return;
    }

    let mut last_seq: i64 = -1;
    let mut last_cache_ver: u64 = 0;
    let mut last_keepalive = Instant::now();
    let step = Duration::from_millis(poll_ms.clamp(100, 5000));

    while !shutdown.load(Ordering::Relaxed) {
        if task_filter.is_none() && cache.refresh_secs.load(Ordering::Relaxed) > 0 {
            if let Some(ent) = cache.get_cached() {
                if ent.version != last_cache_ver {
                    let payload = String::from_utf8_lossy(&ent.json_bytes);
                    let frame = format!(
                        "id: {}\nevent: snapshot\ndata: {payload}\n\n",
                        ent.event_seq
                    );
                    if stream.write_all(frame.as_bytes()).is_err() || stream.flush().is_err() {
                        break;
                    }
                    last_cache_ver = ent.version;
                    last_keepalive = Instant::now();
                } else if last_keepalive.elapsed() >= Duration::from_secs(5) {
                    if stream.write_all(b": keepalive\n\n").is_err() || stream.flush().is_err() {
                        break;
                    }
                    last_keepalive = Instant::now();
                }
            }
            thread::sleep(step);
            continue;
        }

        let cur_seq = reader.latest_event_seq().unwrap_or(-1);
        if cur_seq != last_seq {
            if let Ok((seq, payload)) = serialize_sse_payload(&reader, task_filter.as_deref()) {
                let frame = format!("id: {seq}\nevent: snapshot\ndata: {payload}\n\n");
                if stream.write_all(frame.as_bytes()).is_err() || stream.flush().is_err() {
                    break;
                }
                last_seq = seq;
                last_keepalive = Instant::now();
            }
        } else if last_keepalive.elapsed() >= Duration::from_secs(5) {
            if stream.write_all(b": keepalive\n\n").is_err() || stream.flush().is_err() {
                break;
            }
            last_keepalive = Instant::now();
        }
        thread::sleep(step);
    }
}
