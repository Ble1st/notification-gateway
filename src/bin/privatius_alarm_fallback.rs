//! # privatius-alarm-fallback — inhaltsfreier Alarm-Rückfallkanal per ntfy
//!
//! Rust-Portierung von `sbin/privatius-alarm-fallback` (drop-in: gleiche
//! Config, gleicher Marker, gleiche Zustandsdatei, gleiche Exit-Codes).
//! Ziel: `/usr/local/sbin/privatius-alarm-fallback` (root:root 0755).
//!
//! Ablauf: signal-broker schreibt
//! `/run/privatius-alarm-fallback/marker.json`
//! (`{"v":1,"open":N,"since":<ts>,"ts":<ts>}` — nur Anzahl und Zeitpunkte,
//! kein Text) → `privatius-alarm-fallback.path` (PathChanged) startet die
//! Unit → dieses Programm (DynamicUser, kein Zugriff auf Spool, Broker oder
//! Signal) schickt EINE Meldung per ntfy-kompatiblem HTTP-POST:
//! `Alarm auf <host> — Signal-Zustellung gestört seit HH:MM, N Alarme offen`.
//! Der Alarmtext selbst verlässt den Server auf diesem Weg NIE — er liegt
//! hier gar nicht vor.
//!
//! Grenzen: höchstens eine Meldung je `min_interval_s` (hart ≥ 3600 s,
//! Zustand im StateDirectory), ein Sendeversuch höchstens alle 300 s; Marker
//! nur als reguläre Datei des Eigentümers `sigbroker`, < 1 KiB, nicht älter
//! als 2 h; nur https (http nur mit `allow_http`), keine Zugangsdaten in der
//! URL, keine Weiterleitungen, kein Proxy aus der Umgebung.
//!
//! Config `/etc/privatius/alarm-fallback.json` (root 0600; die Unit reicht
//! sie per LoadCredential als „config“ herein). Token (optional) NICHT in
//! der JSON, sondern als systemd-Credential „alarm-fallback-token“
//! (`Authorization: Bearer …`). Fehlt die Config: Hinweis ins Journal, Exit 0.
//!
//! Aufruf: `privatius-alarm-fallback [--check | --test]`.

use nwg::log::now_f64;
use serde_json::{json, Value};

const VERSION: &str = "1.0.0";
const MIN_INTERVAL: f64 = 3600.0;
const ATTEMPT_INTERVAL: f64 = 300.0;
const MARKER_MAX_AGE: f64 = 7200.0;
const MARKER_MAX_BYTES: usize = 1024;
const PRIORITIES: [&str; 11] = [
    "min", "low", "default", "high", "urgent", "max", "1", "2", "3", "4", "5",
];

fn log(event: &str, kw: &[(&str, Option<Value>)]) {
    let mut rec = json!({"ts": now_f64(), "event": event});
    for (k, v) in kw {
        if let Some(v) = v {
            rec[k] = v.clone();
        }
    }
    println!("{rec}");
}

#[derive(Clone)]
struct Cfg {
    enabled: bool,
    url: String,
    title: String,
    priority: String,
    tags: String,
    host_tag: Option<String>,
    timeout_s: f64,
    min_interval_s: f64,
    allow_http: bool,
}

fn header_ok(v: &str, maxlen: usize) -> bool {
    !v.is_empty() && v.len() <= maxlen && v.chars().all(|c| (' '..'\x7f').contains(&c))
}

/// Config aus dem Credential (Unit) oder direkt aus der Datei (manuell als
/// root). None = keine.
fn read_config_bytes() -> Result<Option<Vec<u8>>, String> {
    let cred = std::env::var("CREDENTIALS_DIRECTORY").ok();
    let path = match &cred {
        Some(d) => format!("{d}/config"),
        None => std::env::var("ALARM_FALLBACK_CONFIG")
            .unwrap_or_else(|_| "/etc/privatius/alarm-fallback.json".into()),
    };
    let raw = match std::fs::read(&path) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("Config nicht lesbar".into()),
    };
    if raw.len() > 65536 {
        return Err("Config größer als 64 KiB".into());
    }
    let t = String::from_utf8_lossy(&raw);
    let t = t.trim();
    if t.is_empty() || t == "fehlt" {
        return Ok(None); // Vorgabewert der Unit: keine Config hinterlegt
    }
    Ok(Some(raw))
}

fn parse_config(raw: &[u8]) -> Result<Cfg, String> {
    let user = nwg::strict_json::parse_strict(&String::from_utf8_lossy(raw))
        .map_err(|e| format!("kein gültiges JSON: {e}"))?;
    let obj = user.as_object().ok_or("Config muss ein JSON-Objekt sein")?;
    let mut cfg = Cfg {
        enabled: true,
        url: String::new(),
        title: "privatius Alarm".into(),
        priority: "urgent".into(),
        tags: "rotating_light".into(),
        host_tag: None,
        timeout_s: 20.0,
        min_interval_s: MIN_INTERVAL,
        allow_http: false,
    };
    for (k, v) in obj {
        if k.starts_with('_') {
            continue;
        }
        match k.as_str() {
            "enabled" => {
                cfg.enabled = v
                    .as_bool()
                    .ok_or("enabled und allow_http müssen true oder false sein")?
            }
            "allow_http" => {
                cfg.allow_http = v
                    .as_bool()
                    .ok_or("enabled und allow_http müssen true oder false sein")?
            }
            "url" => cfg.url = v.as_str().unwrap_or_default().to_string(),
            "title" => cfg.title = v.as_str().unwrap_or_default().to_string(),
            "priority" => cfg.priority = v.as_str().unwrap_or_default().to_string(),
            "tags" => cfg.tags = v.as_str().unwrap_or_default().to_string(),
            "host_tag" => cfg.host_tag = v.as_str().map(str::to_string),
            "timeout_s" => cfg.timeout_s = v.as_f64().ok_or("timeout_s: Zahl zwischen 1 und 60")?,
            "min_interval_s" => {
                cfg.min_interval_s = v.as_f64().ok_or("min_interval_s: Zahl >= 3600")?
            }
            "token" => {
                return Err(
                    "token gehört nicht in die JSON, sondern ins Credential alarm-fallback-token"
                        .into(),
                )
            }
            _ => return Err(format!("unbekannter Schlüssel {k:?} (Tippfehler?)")),
        }
    }
    if !cfg.enabled {
        return Ok(cfg);
    }
    let url = cfg.url.clone();
    if url.len() > 512
        || !url.is_ascii()
        || url.chars().any(|c| " \t\r\n".contains(c))
        || url.is_empty()
    {
        return Err("url fehlt oder ist ungültig".into());
    }
    // URL zerlegen (scheme, Host, keine Zugangsdaten, kein Fragment)
    let (scheme, rest) = url
        .split_once("://")
        .ok_or("url muss mit https:// beginnen und einen Host haben")?;
    if !["https", "http"].contains(&scheme) {
        return Err("url muss mit https:// beginnen und einen Host haben".into());
    }
    let hostport = rest.split(['/', '?', '#']).next().unwrap_or("");
    if hostport.is_empty() {
        return Err("url muss mit https:// beginnen und einen Host haben".into());
    }
    if hostport.contains('@') {
        return Err("keine Zugangsdaten oder Fragmente in der url (Token: Credential)".into());
    }
    if let Some((h, p)) = hostport.rsplit_once(':') {
        if p.parse::<u16>().is_err() {
            return Err("ungültiger Port in der url".into());
        }
        if h.is_empty() {
            return Err("url muss mit https:// beginnen und einen Host haben".into());
        }
    }
    if url.contains('#') {
        return Err("keine Zugangsdaten oder Fragmente in der url (Token: Credential)".into());
    }
    if scheme == "http" && !cfg.allow_http {
        return Err("http:// nur mit \"allow_http\": true (z. B. ntfy über NetBird)".into());
    }
    if !header_ok(&cfg.title, 100) {
        return Err("title: 1-100 druckbare ASCII-Zeichen".into());
    }
    if !PRIORITIES.contains(&cfg.priority.as_str()) {
        return Err("priority: min|low|default|high|urgent|max oder 1-5".into());
    }
    if !header_ok(&cfg.tags, 100) {
        return Err("tags: 1-100 druckbare ASCII-Zeichen".into());
    }
    if let Some(h) = &cfg.host_tag {
        if h.is_empty() || h.len() > 64 || h.chars().any(|c| c.is_control()) {
            return Err("host_tag: 1-64 druckbare Zeichen".into());
        }
    }
    if !(1.0..=60.0).contains(&cfg.timeout_s) {
        return Err("timeout_s: Zahl zwischen 1 und 60".into());
    }
    if cfg.min_interval_s < MIN_INTERVAL {
        return Err(format!("min_interval_s: Zahl >= {MIN_INTERVAL}"));
    }
    Ok(cfg)
}

/// Token aus dem Credential (Vorgabewert der Unit „fehlt“ = kein Token).
fn read_token() -> Result<Option<String>, String> {
    let Ok(dir) = std::env::var("CREDENTIALS_DIRECTORY") else {
        return Ok(None);
    };
    let Ok(raw) = std::fs::read(format!("{dir}/alarm-fallback-token")) else {
        return Ok(None);
    };
    let tok = String::from_utf8_lossy(&raw).trim().to_string();
    if tok.is_empty() || tok == "fehlt" {
        return Ok(None);
    }
    if raw.len() > 4096 || !header_ok(&tok, 4096) {
        return Err("Token ungültig (nur druckbares ASCII, keine Zeilenumbrüche)".into());
    }
    Ok(Some(tok))
}

/// Marker des Brokers prüfen. None = keiner/ungültig (protokolliert).
fn read_marker(now: f64) -> Option<Value> {
    let marker = std::env::var("ALARM_FALLBACK_MARKER")
        .unwrap_or_else(|_| "/run/privatius-alarm-fallback/marker.json".into());
    let owner = std::env::var("ALARM_FALLBACK_MARKER_OWNER").unwrap_or_else(|_| "sigbroker".into());
    let Some(uid) = nwg::unix::user_uid(&owner) else {
        log(
            "marker_ungueltig",
            &[("why", Some(json!(format!("Benutzer {owner} unbekannt"))))],
        );
        return None;
    };
    // SAFETY: open() mit O_NOFOLLOW auf den geprüften Marker-Pfad, liefert nur einen fd.
    // nosemgrep
    let fd = unsafe {
        let c = std::ffi::CString::new(marker.as_bytes()).unwrap();
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        log("kein_marker", &[]);
        return None;
    }
    let res: Result<Value, &str> = (|| {
        // SAFETY: fstat schreibt in das lokal angelegte, korrekt dimensionierte
        // libc::stat; fd ist der per open(O_NOFOLLOW) geöffnete Deskriptor.
        // nosemgrep
        unsafe {
            let mut st: libc::stat = std::mem::zeroed();
            if libc::fstat(fd, &mut st) != 0
                || (st.st_mode & libc::S_IFMT) != libc::S_IFREG
                || st.st_uid != uid
                || st.st_size > MARKER_MAX_BYTES as i64
            {
                return Err("keine reguläre Datei des Brokers oder zu groß");
            }
        }
        let mut raw = vec![0u8; MARKER_MAX_BYTES + 1];
        // SAFETY: read() füllt höchstens raw.len() Bytes in den reservierten Puffer;
        // das Ergebnis wird auf n gekürzt.
        // SAFETY: close() auf den offenen, lokalen fd (genau einmal).
        let n = unsafe { libc::read(fd, raw.as_mut_ptr() as *mut _, raw.len()) }; // nosemgrep
        unsafe { libc::close(fd) }; // nosemgrep
        if n < 0 {
            return Err("Lesefehler");
        }
        raw.truncate(n as usize);
        let m: Value = serde_json::from_slice(&raw).map_err(|_| "kein JSON")?;
        let num = |v: &Value| v.is_number();
        if m.get("v").and_then(|v| v.as_i64()) != Some(1)
            || !m
                .get("open")
                .map(|v| v.is_u64() && v.as_u64().unwrap() >= 1 && v.as_u64().unwrap() <= 100000)
                .unwrap_or(false)
            || !m.get("since").map(num).unwrap_or(false)
            || !m.get("ts").map(num).unwrap_or(false)
        {
            return Err("Felder");
        }
        let (since, ts) = (m["since"].as_f64().unwrap(), m["ts"].as_f64().unwrap());
        if !(since <= ts + 5.0 && now - MARKER_MAX_AGE <= ts && ts <= now + 300.0) {
            return Err("Zeitpunkte unplausibel oder Marker zu alt");
        }
        Ok(m)
    })();
    match res {
        Ok(m) => Some(m),
        Err(why) => {
            log("marker_ungueltig", &[("why", Some(json!(why)))]);
            None
        }
    }
}

fn state_dir() -> String {
    std::env::var("STATE_DIRECTORY")
        .unwrap_or_else(|_| "/var/lib/privatius-alarm-fallback".into())
        .split(':')
        .next()
        .unwrap_or("/var/lib/privatius-alarm-fallback")
        .to_string()
}

fn load_state() -> Value {
    std::fs::read_to_string(format!("{}/state.json", state_dir()))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .filter(|v: &Value| v.is_object())
        .unwrap_or(json!({}))
}

fn save_state(st: &Value) -> std::io::Result<()> {
    let path = format!("{}/state.json", state_dir());
    let tmp = format!("{path}.tmp");
    std::fs::write(&tmp, st.to_string())?;
    let f = std::fs::File::open(&tmp)?;
    // SAFETY: fsync auf den offenen Datei-Deskriptor (kein Std-Äquivalent).
    unsafe { libc::fsync(f.as_raw_fd_use()) }; // nosemgrep
    std::fs::rename(&tmp, &path)
}

// kleine Hilfs-Wrapper für fsync (kein direktes Std-Äquivalent)
trait RawFdUse {
    fn as_raw_fd_use(&self) -> i32;
}
impl RawFdUse for std::fs::File {
    fn as_raw_fd_use(&self) -> i32 {
        std::os::fd::AsRawFd::as_raw_fd(self)
    }
}

/// `%H:%M` bzw. `%d.%m. %H:%M` in Ortszeit.
fn since_text(since: f64, now: f64) -> String {
    // nosemgrep
    unsafe {
        let fmt = |t: libc::time_t, date: bool| {
            let mut tm: libc::tm = std::mem::zeroed();
            libc::localtime_r(&t, &mut tm);
            if date {
                format!(
                    "{:02}.{:02}. {:02}:{:02}",
                    tm.tm_mday,
                    tm.tm_mon + 1,
                    tm.tm_hour,
                    tm.tm_min
                )
            } else {
                format!("{:02}:{:02}", tm.tm_hour, tm.tm_min)
            }
        };
        let (a, b) = (
            fmt(since as libc::time_t, true),
            fmt(now as libc::time_t, true),
        );
        if a[..6] == b[..6] {
            fmt(since as libc::time_t, false)
        } else {
            a
        }
    }
}

/// Fürs Log nur der Host (das ntfy-Topic im Pfad kann ein Geheimnis sein).
fn url_host(cfg: &Cfg) -> String {
    cfg.url
        .split("://")
        .nth(1)
        .unwrap_or("?")
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("?")
        .to_string()
}

/// Ein HTTP-POST per reqwest: rustls, KEIN Proxy aus der Umgebung, KEINE
/// Weiterleitungen (3xx → Fehler). Nur https (http nur mit allow_http —
/// reqwest http legt das Schema der URL fest).
fn post(cfg: &Cfg, token: Option<&str>, text: &str) -> Result<u16, String> {
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs_f64(cfg.timeout_s))
        .build()
        .map_err(|e| e.to_string())?;
    let mut req = client
        .post(&cfg.url)
        .header("Content-Type", "text/plain; charset=utf-8")
        .header("Title", &cfg.title)
        .header("Priority", &cfg.priority)
        .header("Tags", &cfg.tags)
        .header("User-Agent", format!("privatius-alarm-fallback/{VERSION}"))
        .body(text.to_string());
    if let Some(t) = token {
        req = req.header("Authorization", format!("Bearer {t}"));
    }
    let resp = req.send().map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let _ = resp.text();
    Ok(status)
}

fn main() -> std::process::ExitCode {
    // Operator-CLI (systemd-Fallback-Dienst): Argumente sind auf die feste
    // Positivliste --check/--test geprüft, keine Fernangriffsfläche.
    let args: Vec<String> = std::env::args().skip(1).collect(); // nosemgrep
    if !args.is_empty() && !["--check", "--test"].contains(&args[0].as_str()) || args.len() > 1 {
        eprintln!("Aufruf: privatius-alarm-fallback [--check | --test]");
        return std::process::ExitCode::from(2);
    }
    let mode = args.first().map(String::as_str).unwrap_or("run");
    let now = now_f64();
    let raw = match read_config_bytes() {
        Ok(r) => r,
        Err(e) => {
            log("config_fehler", &[("error", Some(json!(e)))]);
            return std::process::ExitCode::from(1);
        }
    };
    let Some(raw) = raw else {
        log(
            "aus",
            &[(
                "why",
                Some(json!(
                    "keine Config (/etc/privatius/alarm-fallback.json fehlt oder ist leer)"
                )),
            )],
        );
        return std::process::ExitCode::SUCCESS;
    };
    let cfg = match parse_config(&raw) {
        Ok(c) => c,
        Err(e) => {
            log("config_fehler", &[("error", Some(json!(e)))]);
            return std::process::ExitCode::from(1);
        }
    };
    if !cfg.enabled {
        log("aus", &[("why", Some(json!("enabled: false")))]);
        return std::process::ExitCode::SUCCESS;
    }
    let token = match read_token() {
        Ok(t) => t,
        Err(e) => {
            log("config_fehler", &[("error", Some(json!(e)))]);
            return std::process::ExitCode::from(1);
        }
    };
    let host = cfg.host_tag.clone().unwrap_or_else(|| hostname());
    if mode == "--check" {
        log(
            "config_ok",
            &[
                ("host", Some(json!(url_host(&cfg)))),
                ("token", Some(json!(token.is_some()))),
                ("min_interval_s", Some(json!(cfg.min_interval_s))),
            ],
        );
        return std::process::ExitCode::SUCCESS;
    }
    let text = if mode == "--test" {
        format!("Test des Alarm-Rückfallkanals auf {host} — kein Alarm.")
    } else {
        let Some(marker) = read_marker(now) else {
            return std::process::ExitCode::SUCCESS;
        };
        let st = load_state();
        let last_sent = st.get("sent").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let last_try = st.get("attempt").and_then(|v| v.as_f64()).unwrap_or(0.0);
        if now - last_sent < cfg.min_interval_s {
            log(
                "rate_limit",
                &[
                    ("why", Some(json!("letzte Meldung zu kurz her"))),
                    ("vor_s", Some(json!((now - last_sent) as i64))),
                    ("open", Some(json!(marker["open"].as_u64().unwrap()))),
                ],
            );
            return std::process::ExitCode::SUCCESS;
        }
        if now - last_try < ATTEMPT_INTERVAL {
            log(
                "rate_limit",
                &[
                    ("why", Some(json!("letzter Versuch zu kurz her"))),
                    ("vor_s", Some(json!((now - last_try) as i64))),
                    ("open", Some(json!(marker["open"].as_u64().unwrap()))),
                ],
            );
            return std::process::ExitCode::SUCCESS;
        }
        let mut st2 = st.clone();
        st2["attempt"] = json!(now);
        if let Err(e) = save_state(&st2) {
            // Ohne Zustand kein verlässliches Rate-Limit -> lieber nicht senden.
            log(
                "state_fehler",
                &[("error", Some(json!(e.kind().to_string())))],
            );
            return std::process::ExitCode::from(1);
        }
        let n = marker["open"].as_u64().unwrap_or(1);
        let seit = since_text(marker["since"].as_f64().unwrap_or(now), now);
        format!(
            "Alarm auf {host} — Signal-Zustellung gestört seit {seit}, {n} {} offen",
            if n == 1 { "Alarm" } else { "Alarme" }
        )
    };
    let status = match post(&cfg, token.as_deref(), &text) {
        Ok(s) => s,
        Err(e) => {
            log(
                "fehlgeschlagen",
                &[
                    ("host", Some(json!(url_host(&cfg)))),
                    (
                        "error",
                        Some(json!(e.chars().take(200).collect::<String>())),
                    ),
                ],
            );
            return std::process::ExitCode::from(1);
        }
    };
    if !(200..300).contains(&status) {
        log(
            "fehlgeschlagen",
            &[
                ("host", Some(json!(url_host(&cfg)))),
                ("status", Some(json!(status))),
            ],
        );
        return std::process::ExitCode::from(1);
    }
    if mode == "run" {
        if let Some(marker) = read_marker(now) {
            let mut st = load_state();
            st["sent"] = json!(now);
            let _ = save_state(&st);
            log(
                "gesendet",
                &[
                    ("host", Some(json!(url_host(&cfg)))),
                    ("status", Some(json!(status))),
                    ("open", Some(json!(marker["open"].as_u64().unwrap_or(0)))),
                    (
                        "since",
                        Some(json!(marker["since"]
                            .as_f64()
                            .map(|s| (s * 1000.0).round() / 1000.0)
                            .unwrap_or(0.0))),
                    ),
                ],
            );
        }
    } else {
        log(
            "test_gesendet",
            &[
                ("host", Some(json!(url_host(&cfg)))),
                ("status", Some(json!(status))),
            ],
        );
    }
    std::process::ExitCode::SUCCESS
}

fn hostname() -> String {
    let mut buf = [0u8; 256];
    // nosemgrep
    unsafe {
        if libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) == 0 {
            let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            String::from_utf8_lossy(&buf[..end]).into_owned()
        } else {
            String::from("localhost")
        }
    }
}
