//! # signal-broker — schmaler Benachrichtigungsdienst vor signal-cli
//!
//! Rust-Portierung von `opt/privatius/signal-broker/signal_broker.py` (v1.2.0),
//! drop-in: gleiche Config (`/etc/privatius/signal-broker.json`), gleicher
//! Socket (`/run/signal-broker/notify.sock`, systemd-Socket-Activation),
//! gleiches Protokoll, gleiche Logs, gleiche Spool-/Marker-Formate.
//!
//! Warum ein Broker statt direktem Zugriff auf signal-cli:
//! Wer den signal-cli-JSON-RPC-Socket erreicht, kann an BELIEBIGE Nummern
//! senden, Nachrichten lesen, Geräte verknüpfen, Kontakte/Gruppen ändern.
//! Der Broker bietet genau EINE Operation an: Text an den fest konfigurierten
//! Empfänger. Clients (Gruppe „notify“) bekommen keinerlei Zugriff auf
//! signal-cli selbst.
//!
//! ## Protokoll (Unix-Socket, eine JSON-Zeile rein, eine raus)
//! ```text
//! -> {"text": "...", "level": "info"|"warn"|"alarm"}
//! <- {"ok": true, "id": "<hex>"}  |  {"ok": false, "error": "..."}
//! -> {"op": "ping"}
//! <- {"ok": true, "signal": true|false, "queued": n, "spooled": n}
//! ```
//!
//! ## Schnittstelle zu signal-cli
//! Der Broker spricht JSON-RPC über den Unix-Socket (`signal-cli daemon
//! --socket`, Standard `/run/signal-cli/socket`, Config `signal_socket`):
//! je Sendung EINE kurze Verbindung mit
//! `{"jsonrpc":"2.0","id":n,"method":"send","params":{"recipient":["<E.164>"],"message":"…"}}`
//! als EINER JSON-Zeile. signal-cli schickt auf offenen Verbindungen auch
//! ungefragt `receive`-Notifications — Antworten mit fremdem `id` werden
//! übersprungen. Die Zustellung gilt erst als bestätigt, wenn das
//! `send`-Ergebnis für mindestens einen Empfänger `"type":"SUCCESS"` meldet
//! (ältere Versionen ohne `results`: ein `timestamp` genügt) — erst dann wird
//! die Spool-Datei gelöscht ([`send_confirmed`]).
//!
//! ## Schutzfunktionen
//! * Empfänger nur aus der Config, nie vom Client
//! * Absender-Identität per `SO_PEERCRED` (uid), nicht vom Client behauptet
//! * Größenlimit Anfrage (8 KiB) und Text (`max_len` Zeichen, Rest gekürzt)
//! * Steuerzeichen entfernt (außer `\n` `\t`), Secret-Muster redaktiert
//! * Rate-Limit: Token-Bucket global + pro uid; „alarm“ hat eigene Buckets
//!   (pro uid + großzügige globale Obergrenze), damit Info-Spam keine Alarme
//!   verdrängt und kein einzelner Absender die Alarme der anderen aufbraucht
//! * „alarm“ von uids in `downgrade_alarm_uids` (Standard: 1000 = hermes)
//!   wird als „warn“ zugestellt (das Modell soll den Alarmweg von root und
//!   den Systemdiensten nicht belegen können)
//! * Dedup: identischer Text derselben uid innerhalb `dedup_seconds`;
//!   Unterdrücktes wird gezählt und der nächsten Nachricht als
//!   „(+N unterdrückt)“ angehängt — nichts verschwindet still
//! * Zustellung asynchron über eine Queue mit Retry/Backoff; Queue begrenzt
//! * Persistenter Spool für „alarm“/„warn“ (atomar, 0600; verdrängt wird
//!   zuerst die älteste Warnung, nie ein Alarm für eine Warnung); erst nach
//!   bestätigter Zustellung gelöscht; beim Start/periodisch neu zugestellt
//! * Zweiter, inhaltsfreier Alarmkanal: ist ein Alarm seit `fallback_after_s`
//!   unzugestellt und scheitert Signal weiterhin, schreibt der Broker
//!   `/run/privatius-alarm-fallback/marker.json` (nur Anzahl und Zeitpunkte,
//!   KEIN Text) — `privatius-alarm-fallback.path` startet darauf den
//!   ntfy-Rückfallkanal
//! * Audit-Log nach stdout: uid, Level, Länge, sha256-Präfix, Ergebnis —
//!   NICHT der Nachrichtentext

use nwg::log::{log, now_f64};
use nwg::redact::{sanitize, secret_patterns};
use nwg::unix::{self, peer_uid, sd_notify, uid_name};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const VERSION: &str = nwg::VERSION;

// ============================================================================
// Config

/// Spool-Dateiname: `<ms seit Epoche>-<level>-<id>.json`.
fn spool_name_re() -> regex::Regex {
    regex::Regex::new(r"^([0-9]{13})-(alarm|warn)-([0-9a-f]{12})\.json$").unwrap()
}

const LEVELS: [(&str, &str); 3] = [("info", ""), ("warn", "⚠️ "), ("alarm", "🚨 ALARM: ")];
const FALLBACK_RUNDIR: &str = "privatius-alarm-fallback";
const FALLBACK_MARKER: &str = "marker.json";

#[derive(Clone, Copy)]
struct BucketCfg {
    capacity: f64,
    per_hour: f64,
}

/// Config: Defaults (siehe `broker_defaults.json`) überschrieben durch die
/// JSON-Datei; `rate` wird je Unterschlüssel gemischt. Streng geprüft — ein
/// Tippfehler soll laut scheitern, nicht still eine Schutzfunktion abschalten.
#[derive(Clone)]
struct Cfg {
    recipient: String,
    account: Option<String>,
    signal_socket: String,
    listen_socket: Option<String>,
    host_tag: String,
    max_request_bytes: usize,
    max_len: usize,
    dedup_seconds: f64,
    queue_max: usize,
    send_timeout: f64,
    retries: u32,
    downgrade_alarm_uids: Vec<u32>,
    rate_global: BucketCfg,
    rate_per_uid: BucketCfg,
    rate_alarm: BucketCfg,
    rate_alarm_global: BucketCfg,
    spool_dir: Option<String>,
    spool_max_files: usize,
    spool_max_file_bytes: usize,
    spool_max_age_s: f64,
    spool_retry_s: f64,
    spool_retry_max_s: f64,
    fallback_dir: Option<String>,
    fallback_after_s: f64,
    fallback_repeat_s: f64,
}

fn defaults() -> Value {
    serde_json::from_str(include_str!("broker_defaults.json")).unwrap()
}

impl Cfg {
    fn load(path: &str) -> Result<Cfg, String> {
        let raw = std::fs::read(path).map_err(|e| format!("config: {e}"))?;
        let user: Value =
            serde_json::from_slice(&raw).map_err(|e| format!("config: kein gültiges JSON: {e}"))?;
        let mut cfg = defaults();
        let obj = user.as_object().ok_or("config: JSON-Objekt erwartet")?;
        for (k, v) in obj {
            if k == "rate" {
                if let (Some(dst), Some(src)) = (
                    cfg.get_mut("rate").and_then(|r| r.as_object_mut()),
                    v.as_object(),
                ) {
                    for (rk, rv) in src {
                        let e = dst.entry(rk.clone()).or_insert(json!({}));
                        if let (Some(eo), Some(rvo)) = (e.as_object_mut(), rv.as_object()) {
                            for (kk, vv) in rvo {
                                eo.insert(kk.clone(), vv.clone());
                            }
                        }
                    }
                }
            } else {
                cfg.as_object_mut().unwrap().insert(k.clone(), v.clone());
            }
        }
        let e164 = regex::Regex::new(r"^\+[1-9]\d{6,14}$").unwrap();
        let recipient = cfg["recipient"]
            .as_str()
            .map(str::to_string)
            .unwrap_or_default();
        if !e164.is_match(&recipient) {
            return Err("config: recipient fehlt oder ist keine E.164-Nummer".into());
        }
        let account = match &cfg["account"] {
            Value::Null => None,
            v => {
                let s = v.as_str().unwrap_or("");
                if !e164.is_match(s) {
                    return Err("config: account ist keine E.164-Nummer".into());
                }
                Some(s.to_string())
            }
        };
        let dg = match cfg["downgrade_alarm_uids"].as_array() {
            Some(a) if a.iter().all(|v| v.is_u64()) => {
                a.iter().map(|v| v.as_u64().unwrap() as u32).collect()
            }
            _ => {
                return Err(
                    "config: downgrade_alarm_uids muss eine Liste von uids (Zahlen) sein".into(),
                )
            }
        };
        for k in [
            "spool_max_files",
            "spool_max_file_bytes",
            "spool_max_age_s",
            "spool_retry_s",
            "spool_retry_max_s",
            "fallback_after_s",
            "fallback_repeat_s",
        ] {
            if !cfg[k].is_number() || cfg[k].as_f64().map(|v| v <= 0.0).unwrap_or(true) {
                return Err(format!("config: {k} muss eine positive Zahl sein"));
            }
        }
        let num = |k: &str| cfg[k].as_f64().unwrap_or(0.0);
        if num("spool_max_files") < 2.0 || num("spool_max_file_bytes") < 1024.0 {
            return Err("config: spool_max_files >= 2 und spool_max_file_bytes >= 1024".into());
        }
        for k in ["spool_dir", "fallback_dir"] {
            let ok = cfg[k].is_null()
                || cfg[k].as_str() == Some("auto")
                || cfg[k].as_str().map(|s| s.starts_with('/')).unwrap_or(false);
            if !ok {
                return Err(format!(
                    "config: {k} muss \"auto\", null oder ein absoluter Pfad sein"
                ));
            }
        }
        let bucket = |k: &str| BucketCfg {
            capacity: cfg["rate"][k]["capacity"].as_f64().unwrap_or(10.0),
            per_hour: cfg["rate"][k]["per_hour"].as_f64().unwrap_or(60.0),
        };
        Ok(Cfg {
            recipient,
            account,
            signal_socket: cfg["signal_socket"]
                .as_str()
                .unwrap_or("/run/signal-cli/socket")
                .into(),
            listen_socket: cfg["listen_socket"].as_str().map(str::to_string),
            host_tag: cfg["host_tag"].as_str().unwrap_or("").into(),
            max_request_bytes: cfg["max_request_bytes"].as_u64().unwrap_or(8192) as usize,
            max_len: cfg["max_len"].as_u64().unwrap_or(2000) as usize,
            dedup_seconds: cfg["dedup_seconds"].as_f64().unwrap_or(600.0),
            queue_max: cfg["queue_max"].as_u64().unwrap_or(50) as usize,
            send_timeout: cfg["send_timeout"].as_f64().unwrap_or(30.0),
            retries: cfg["retries"].as_u64().unwrap_or(4) as u32,
            downgrade_alarm_uids: dg,
            rate_global: bucket("global"),
            rate_per_uid: bucket("per_uid"),
            rate_alarm: bucket("alarm"),
            rate_alarm_global: bucket("alarm_global"),
            spool_dir: match &cfg["spool_dir"] {
                Value::Null => None,
                Value::String(s) if s == "auto" => {
                    let sd = std::env::var("STATE_DIRECTORY").unwrap_or_default();
                    let first = sd.split(':').next().unwrap_or("");
                    if first.starts_with('/') {
                        Some(format!("{first}/spool"))
                    } else {
                        None
                    }
                }
                Value::String(s) => Some(s.clone()),
                _ => None,
            },
            spool_max_files: num("spool_max_files") as usize,
            spool_max_file_bytes: num("spool_max_file_bytes") as usize,
            spool_max_age_s: num("spool_max_age_s"),
            spool_retry_s: num("spool_retry_s"),
            spool_retry_max_s: num("spool_retry_max_s"),
            fallback_dir: match &cfg["fallback_dir"] {
                Value::Null => None,
                Value::String(s) if s == "auto" => {
                    let rd = std::env::var("RUNTIME_DIRECTORY").unwrap_or_default();
                    rd.split(':')
                        .find(|d| {
                            d.starts_with('/')
                                && Path::new(d)
                                    .file_name()
                                    .map(|f| f == FALLBACK_RUNDIR)
                                    .unwrap_or(false)
                        })
                        .map(str::to_string)
                }
                Value::String(s) => Some(s.clone()),
                _ => None,
            },
            fallback_after_s: num("fallback_after_s"),
            fallback_repeat_s: num("fallback_repeat_s"),
        })
    }
}

// ============================================================================
// Redaktion — gemeinsam mit email-gateway in nwg::redact

// ============================================================================
// Rate-Limit

/// Token-Bucket: `capacity` = Burst, `per_hour` = Nachfüllrate.
struct Bucket {
    capacity: f64,
    per_hour: f64,
    tokens: f64,
    stamp: Instant,
}

impl Bucket {
    fn new(c: BucketCfg) -> Self {
        Bucket {
            capacity: c.capacity,
            per_hour: c.per_hour,
            tokens: c.capacity,
            stamp: Instant::now(),
        }
    }
    fn refill(&mut self, now: Instant) {
        self.tokens = self.capacity.min(
            self.tokens + now.duration_since(self.stamp).as_secs_f64() * self.per_hour / 3600.0,
        );
        self.stamp = now;
    }
}

/// Rate-Limiter: global + pro uid für info/warn, PRO uid + globale Obergrenze
/// für alarm (ein gemeinsamer Alarm-Bucket ließe sich von jedem notify-Mitglied
/// leeren und hätte echte Alarme — Firewall, PIN-Sperre, Notaus — verdrängt).
struct RateLimiter {
    global: Mutex<Bucket>,
    alarm_global: Mutex<Bucket>,
    alarm_uid: Mutex<HashMap<u32, Bucket>>,
    per_uid: Mutex<HashMap<u32, Bucket>>,
    cfg_alarm: BucketCfg,
    cfg_per_uid: BucketCfg,
}

impl RateLimiter {
    fn new(c: &Cfg) -> Self {
        RateLimiter {
            global: Mutex::new(Bucket::new(c.rate_global)),
            alarm_global: Mutex::new(Bucket::new(c.rate_alarm_global)),
            alarm_uid: Mutex::new(HashMap::new()),
            per_uid: Mutex::new(HashMap::new()),
            cfg_alarm: c.rate_alarm,
            cfg_per_uid: c.rate_per_uid,
        }
    }
    fn allow(&self, uid: u32, level: &str) -> bool {
        let now = Instant::now();
        if level == "alarm" {
            let mut ab = self.alarm_uid.lock().unwrap();
            let ab = ab.entry(uid).or_insert_with(|| Bucket::new(self.cfg_alarm));
            ab.refill(now);
            let mut ag = self.alarm_global.lock().unwrap();
            ag.refill(now);
            if ab.tokens >= 1.0 && ag.tokens >= 1.0 {
                ab.tokens -= 1.0;
                ag.tokens -= 1.0;
                return true;
            }
            false
        } else {
            let mut ub = self.per_uid.lock().unwrap();
            let ub = ub
                .entry(uid)
                .or_insert_with(|| Bucket::new(self.cfg_per_uid));
            ub.refill(now);
            let mut g = self.global.lock().unwrap();
            g.refill(now);
            if ub.tokens >= 1.0 && g.tokens >= 1.0 {
                ub.tokens -= 1.0;
                g.tokens -= 1.0;
                return true;
            }
            false
        }
    }
}

// ============================================================================
// signal-cli-Client

/// Minimaler JSON-RPC-Client für `signal-cli daemon --socket`.
///
/// Eine Verbindung pro Sendung: signal-cli schickt auf offenen Verbindungen
/// auch `receive`-Notifications; kurze Verbindungen halten das sauber.
struct SignalRpc {
    path: String,
    account: Option<String>,
    timeout: f64,
    next_id: AtomicU64,
}

impl SignalRpc {
    fn new(path: &str, account: Option<&str>, timeout: f64) -> Self {
        SignalRpc {
            path: path.into(),
            account: account.map(str::to_string),
            timeout,
            next_id: AtomicU64::new(1),
        }
    }

    /// Eine JSON-RPC-Anfrage als EINE Zeile; Antwort mit passendem `id`
    /// (Zeilen mit fremdem `id` — receive-Notifications — werden ignoriert).
    fn call(&self, method: &str, mut params: Value) -> Result<Value, String> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if let Some(acc) = &self.account {
            if params.get("account").is_none() {
                params["account"] = json!(acc);
            }
        }
        let req = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let mut s = UnixStream::connect(&self.path).map_err(|e| format!("Verbindung: {e}"))?;
        s.set_read_timeout(Some(Duration::from_secs_f64(self.timeout)))
            .ok();
        s.set_write_timeout(Some(Duration::from_secs_f64(self.timeout)))
            .ok();
        let mut line = req.to_string().into_bytes();
        line.push(b'\n');
        s.write_all(&line).map_err(|e| format!("senden: {e}"))?;
        let deadline = Instant::now() + Duration::from_secs_f64(self.timeout);
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = buf.drain(..=pos).collect();
                let msg: Value = match serde_json::from_slice(&line[..line.len() - 1]) {
                    Ok(v) => v,
                    Err(_) => continue, // keine JSON-Zeile: überlesen
                };
                if msg.get("id").and_then(|v| v.as_u64()) != Some(id) {
                    continue; // Notification o. ä. — ignorieren
                }
                if let Some(err) = msg.get("error") {
                    return Err(format!(
                        "signal-cli: {}",
                        err.get("message").cloned().unwrap_or(err.clone())
                    ));
                }
                return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err("signal-cli antwortet nicht".into());
            }
            s.set_read_timeout(Some(left)).ok();
            match s.read(&mut chunk) {
                Ok(0) => return Err("signal-cli hat die Verbindung geschlossen".into()),
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    return Err("signal-cli antwortet nicht".into())
                }
                Err(e) => return Err(format!("lesen: {e}")),
            }
        }
    }
}

// ============================================================================
// Job & Spool

/// Eine angenommene Nachricht auf dem Weg zum Empfänger.
struct Job {
    jid: String,
    uid: u32,
    level: String,
    text: String,
    attempts: u32,
    /// Annahmezeitpunkt (Wanduhr, übersteht Neustarts)
    ts: f64,
    /// Name der Spool-Datei (None = nur RAM)
    spool: Option<String>,
    /// wie viele „unterdrückt“ render() angehängt hat (erst nach bestätigter
    /// Zustellung zurückgesetzt)
    noted: u32,
}

/// Persistenter Spool: eine Datei je alarm/warn-Nachricht
/// (`<ms>-<level>-<id>.json`, Inhalt `{"v":1,"id","uid","level","text","ts"}`).
/// Schreiben atomar (O_EXCL-Tempdatei, fsync, rename, fsync des Verzeichnisses),
/// Modus 0600, alles relativ zu einem Verzeichnis-fd mit O_NOFOLLOW.
struct Spool {
    dfd: i32,
    entries: HashMap<String, (String, f64)>, // Name -> (level, ts)
    max_files: usize,
    max_bytes: usize,
    max_len: usize,
}

impl Spool {
    fn open(
        path: &str,
        max_files: usize,
        max_bytes: usize,
        max_len: usize,
    ) -> std::io::Result<Spool> {
        std::fs::create_dir_all(path)?;
        let c = std::ffi::CString::new(path).unwrap();
        // SAFETY: stat() schreibt in das lokal angelegte, korrekt dimensionierte
        // libc::stat; chmod läuft auf dem geprüften Spool-Verzeichnis (0o700, nur Owner).
        // nosemgrep
        unsafe {
            let mut st: libc::stat = std::mem::zeroed();
            if libc::stat(c.as_ptr(), &mut st) != 0 || (st.st_mode & libc::S_IFMT) != libc::S_IFDIR
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    "kein Verzeichnis",
                ));
            }
            if st.st_uid != libc::geteuid() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    "kein eigenes Verzeichnis",
                ));
            }
            if st.st_mode & 0o077 != 0 {
                libc::chmod(c.as_ptr(), 0o700);
            }
        }
        // SAFETY: open() mit O_NOFOLLOW|O_CLOEXEC auf konstanten Pfad, liefert nur einen fd.
        // nosemgrep
        let dfd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if dfd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut sp = Spool {
            dfd,
            entries: HashMap::new(),
            max_files,
            max_bytes,
            max_len,
        };
        sp.scan();
        Ok(sp)
    }

    fn scan(&mut self) {
        let re = spool_name_re();
        for name in self.listdir() {
            if name.starts_with(".tmp-") {
                self.unlink(&name); // Rest eines abgebrochenen Schreibens
                continue;
            }
            if let Some(m) = re.captures(&name) {
                let ms: f64 = m[1].parse().unwrap_or(0.0);
                let level = m[2].to_string();
                self.entries.insert(name, (level, ms / 1000.0));
            } else {
                let cut: String = name.chars().take(60).collect();
                log("spool_fremd", &[("name", Some(json!(cut)))]); // liegen lassen, nie zustellen
            }
        }
    }

    fn listdir(&self) -> Vec<String> {
        let mut out = Vec::new();
        // nosemgrep
        unsafe {
            let dir = libc::fdopendir(libc::dup(self.dfd));
            if dir.is_null() {
                return out;
            }
            loop {
                let ent = libc::readdir(dir);
                if ent.is_null() {
                    break;
                }
                let name = std::ffi::CStr::from_ptr((*ent).d_name.as_ptr())
                    .to_string_lossy()
                    .into_owned();
                if name != "." && name != ".." {
                    out.push(name);
                }
            }
            libc::closedir(dir);
        }
        out
    }

    fn unlink(&self, name: &str) {
        let c = std::ffi::CString::new(name).unwrap();
        // SAFETY: unlinkat relativ zum eigenen Verzeichnis-fd, Name ohne NUL aus CString.
        unsafe { libc::unlinkat(self.dfd, c.as_ptr(), 0) }; // nosemgrep
    }

    fn fsync_dir(&self) {
        // SAFETY: fsync auf dem offenen, eigenen Verzeichnis-fd.
        unsafe { libc::fsync(self.dfd) }; // nosemgrep
    }

    fn count(&self, level: Option<&str>) -> usize {
        self.entries
            .values()
            .filter(|(lv, _)| level.is_none_or(|l| lv == l))
            .count()
    }

    fn alarm_ts(&self) -> Vec<f64> {
        self.entries
            .values()
            .filter(|(lv, _)| lv == "alarm")
            .map(|(_, ts)| *ts)
            .collect()
    }

    /// Zustellreihenfolge: Alarme vor Warnungen, jeweils die älteste zuerst.
    fn ordered(&self) -> Vec<String> {
        let mut v: Vec<String> = self.entries.keys().cloned().collect();
        v.sort_by_key(|n| {
            (
                prio(&self.entries[n].0),
                self.entries[n].1 as u64,
                n.clone(),
            )
        });
        v
    }

    /// Wer weichen muss, wenn der Spool voll ist: die älteste Warnung; nur wenn
    /// ein ALARM kommt und nur Alarme da sind, der älteste Alarm. Für eine
    /// Warnung weicht nie ein Alarm.
    fn victim(&self, new_level: &str) -> Option<String> {
        let warns: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, (lv, _))| lv == "warn")
            .map(|(n, _)| n.clone())
            .collect();
        let pool: Vec<String> = if !warns.is_empty() {
            warns
        } else if new_level == "alarm" {
            self.entries.keys().cloned().collect()
        } else {
            Vec::new()
        };
        pool.into_iter()
            .min_by_key(|n| (self.entries[n].1 as u64, n.clone()))
    }

    fn add(&mut self, job: &mut Job) -> bool {
        let mk = |text: &str| json!({"v": 1, "id": job.jid, "uid": job.uid, "level": job.level, "text": text, "ts": job.ts});
        let mut data = serde_json::to_vec(&mk(&job.text)).unwrap();
        if data.len() > self.max_bytes {
            // UTF-8 höchstens 4 Byte je Zeichen, \n/\t als Escape 2 Byte:
            // so passt es sicher.
            let cut = 64.max((self.max_bytes - 512) / 4);
            let text: String = job.text.chars().take(cut).collect();
            let text = format!("{}…", text.trim_end());
            data = serde_json::to_vec(&mk(&text)).unwrap();
            if data.len() > self.max_bytes {
                log(
                    "spool_skip",
                    &[
                        ("id", Some(json!(job.jid))),
                        ("level", Some(json!(job.level))),
                        ("why", Some(json!("zu_gross"))),
                    ],
                );
                return false;
            }
        }
        while self.entries.len() >= self.max_files {
            let Some(victim) = self.victim(&job.level) else {
                log(
                    "spool_full",
                    &[
                        ("id", Some(json!(job.jid))),
                        ("level", Some(json!(job.level))),
                        ("files", Some(json!(self.entries.len()))),
                    ],
                );
                return false;
            };
            let (lv, ts) = self.entries[&victim].clone();
            self.remove(&victim);
            log(
                "spool_evicted",
                &[
                    ("level", Some(json!(lv))),
                    ("age_s", Some(json!(now_f64() - ts))),
                    ("for_id", Some(json!(job.jid))),
                    ("for_level", Some(json!(job.level))),
                ],
            );
        }
        let name = format!(
            "{:013}-{}-{}.json",
            (job.ts * 1000.0) as u64,
            job.level,
            job.jid
        );
        let tmp = format!(".tmp-{name}");
        let ctmp = std::ffi::CString::new(tmp.as_bytes()).unwrap();
        // SAFETY: openat relativ zum eigenen dfd mit O_EXCL|O_NOFOLLOW (atomar, Modus 0600).
        // nosemgrep
        let fd = unsafe {
            libc::openat(
                self.dfd,
                ctmp.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return false;
        }
        let ok = (|| -> bool {
            let mut off = 0usize;
            // SAFETY: write() schreibt aus dem Slice ab off mit passender Länge;
            // Teilschreiber werden in der Schleife behandelt.
            // nosemgrep
            unsafe {
                while off < data.len() {
                    let n = libc::write(fd, data[off..].as_ptr() as *const _, data.len() - off);
                    if n <= 0 {
                        return false;
                    }
                    off += n as usize;
                }
                libc::fsync(fd);
            }
            true
        })();
        // SAFETY: close() auf den offenen, lokalen fd (genau einmal).
        unsafe { libc::close(fd) }; // nosemgrep
        if !ok {
            self.unlink(&tmp);
            return false;
        }
        let cname = std::ffi::CString::new(name.as_bytes()).unwrap();
        // SAFETY: renameat atomar innerhalb desselben eigenen Verzeichnisses.
        let renamed =
            unsafe { libc::renameat(self.dfd, ctmp.as_ptr(), self.dfd, cname.as_ptr()) == 0 }; // nosemgrep
        if !renamed {
            self.unlink(&tmp);
            return false;
        }
        self.fsync_dir();
        self.entries
            .insert(name.clone(), (job.level.clone(), job.ts));
        job.spool = Some(name);
        true
    }

    fn remove(&mut self, name: &str) {
        self.entries.remove(name);
        self.unlink(name);
        self.fsync_dir();
    }

    /// Datei lesen und prüfen; Kaputtes wird protokolliert und entfernt (nie
    /// zugestellt). Der Text wird erneut bereinigt (idempotent): was zugestellt
    /// wird, lief immer durch sanitize().
    fn load(&mut self, name: &str, pats: &[(regex::Regex, &'static str)]) -> Option<Job> {
        let re = spool_name_re();
        let m = re.captures(name);
        let cname = std::ffi::CString::new(name).ok()?;
        // nosemgrep
        let fd = unsafe {
            libc::openat(
                self.dfd,
                cname.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            self.entries.remove(name);
            return None;
        }
        let res: Result<Job, String> = (|| {
            // SAFETY: fstat schreibt in das lokal angelegte, korrekt dimensionierte
            // libc::stat; fd ist der per openat geprüft geöffnete Deskriptor.
            // nosemgrep
            unsafe {
                let mut st: libc::stat = std::mem::zeroed();
                if libc::fstat(fd, &mut st) != 0
                    || (st.st_mode & libc::S_IFMT) != libc::S_IFREG
                    || st.st_size > self.max_bytes as i64
                {
                    return Err("keine reguläre Datei oder zu groß".into());
                }
            }
            let mut raw = vec![0u8; self.max_bytes + 1];
            // SAFETY: read() füllt höchstens raw.len() Bytes in den reservierten Puffer;
            // das Ergebnis wird auf n gekürzt.
            // SAFETY: close() auf den offenen, lokalen fd (genau einmal).
            let n = unsafe { libc::read(fd, raw.as_mut_ptr() as *mut _, raw.len()) }; // nosemgrep
            unsafe { libc::close(fd) }; // nosemgrep
            if n < 0 {
                return Err("Lesefehler".into());
            }
            raw.truncate(n as usize);
            let rec: Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
            let m = m.as_ref().ok_or("ungültiger Name")?;
            if rec.get("v").and_then(|v| v.as_i64()) != Some(1)
                || rec.get("id").and_then(|v| v.as_str()) != Some(&m[3])
                || rec.get("level").and_then(|v| v.as_str()) != Some(&m[2])
                || !rec.get("uid").map(|v| v.is_u64()).unwrap_or(false)
                || !rec.get("text").map(|v| v.is_string()).unwrap_or(false)
                || !rec.get("ts").map(|v| v.is_number()).unwrap_or(false)
            {
                return Err("ungültiger Inhalt".into());
            }
            let text = sanitize(rec["text"].as_str().unwrap_or(""), self.max_len, pats);
            if text.is_empty() {
                return Err("leerer Text".into());
            }
            Ok(Job {
                jid: rec["id"].as_str().unwrap().into(),
                uid: rec["uid"].as_u64().unwrap() as u32,
                level: rec["level"].as_str().unwrap().into(),
                text,
                attempts: 0,
                ts: rec["ts"].as_f64().unwrap_or(0.0),
                spool: Some(name.to_string()),
                noted: 0,
            })
        })();
        match res {
            Ok(j) => Some(j),
            Err(e) => {
                let cut: String = name.chars().take(60).collect();
                log(
                    "spool_defekt",
                    &[("name", Some(json!(cut))), ("error", Some(json!(e)))],
                );
                self.remove(name);
                None
            }
        }
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        // SAFETY: close() auf den eigenen dfd; Drop läuft genau einmal.
        unsafe { libc::close(self.dfd) }; // nosemgrep
    }
}

fn prio(level: &str) -> u8 {
    match level {
        "alarm" => 0,
        _ => 1,
    }
}

// ============================================================================
// Broker

/// Erst eine Bestätigung von signal-cli löscht eine Spool-Datei:
/// `{"timestamp":…,"results":[{"type":"SUCCESS",…}]}`; ohne einen Erfolg
/// meldet es (JSON-RPC) einen Fehler. Ältere Versionen ohne `results`:
/// `timestamp` genügt.
fn send_confirmed(res: &Value) -> bool {
    if let Some(results) = res.get("results").and_then(|r| r.as_array()) {
        return results
            .iter()
            .any(|r| r.get("type").and_then(|t| t.as_str()) == Some("SUCCESS"));
    }
    res.get("timestamp").is_some()
}

struct Broker {
    cfg: Cfg,
    rpc: SignalRpc,
    limiter: RateLimiter,
    queue_tx: std::sync::mpsc::SyncSender<Job>,
    queue_len: Arc<(Mutex<usize>, Condvar)>,
    recent: Mutex<HashMap<(u32, String), Instant>>,
    suppressed: Mutex<u32>,
    pats: Vec<(regex::Regex, &'static str)>,
    spool: Option<Mutex<Spool>>,
    inflight: Mutex<HashSet<String>>,
    spool_wake: Arc<(Mutex<bool>, Condvar)>,
    signal_ok: Mutex<Option<bool>>,
    started: Instant,
    fb_last: Mutex<Option<Instant>>,
    stopping: Arc<AtomicBool>,
}

impl Broker {
    fn new(
        cfg: Cfg,
        queue_tx: std::sync::mpsc::SyncSender<Job>,
        queue_len: Arc<(Mutex<usize>, Condvar)>,
    ) -> Broker {
        let pats = secret_patterns();
        let spool = cfg.spool_dir.as_ref().and_then(|d| {
            match Spool::open(
                d,
                cfg.spool_max_files,
                cfg.spool_max_file_bytes,
                cfg.max_len,
            ) {
                Ok(s) => Some(Mutex::new(s)),
                Err(e) => {
                    // Lieber ohne Spool weiter zustellen als gar nicht: laut protokollieren.
                    log(
                        "spool_error",
                        &[
                            ("path", Some(json!(d))),
                            ("error", Some(json!(e.to_string()))),
                        ],
                    );
                    None
                }
            }
        });
        Broker {
            rpc: SignalRpc::new(&cfg.signal_socket, cfg.account.as_deref(), cfg.send_timeout),
            limiter: RateLimiter::new(&cfg),
            queue_tx,
            queue_len,
            recent: Mutex::new(HashMap::new()),
            suppressed: Mutex::new(0),
            pats,
            spool,
            inflight: Mutex::new(HashSet::new()),
            spool_wake: Arc::new((Mutex::new(false), Condvar::new())),
            signal_ok: Mutex::new(None),
            started: Instant::now(),
            fb_last: Mutex::new(None),
            stopping: Arc::new(AtomicBool::new(false)),
            cfg,
        }
    }

    // --- Client-Seite -------------------------------------------------------

    /// Eine Client-Verbindung: genau eine JSON-Zeile Anfrage, eine Antwort.
    fn handle(&self, mut stream: UnixStream) {
        let uid = peer_uid(&stream).unwrap_or(u32::MAX);
        let mut reader = unix::LineReader::new();
        let resp: Option<Value> = (|| {
            let line = match reader.readline(&mut stream, self.cfg.max_request_bytes, 5.0) {
                Ok(Some(l)) => l,
                Ok(None) => return None,
                Err(_) => return Some(json!({"ok": false, "error": "Anfrage zu groß"})),
            };
            let req: Value = match serde_json::from_slice(&line) {
                Ok(v) => v,
                Err(_) => return Some(json!({"ok": false, "error": "kein gültiges JSON"})),
            };
            if !req.is_object() {
                return Some(json!({"ok": false, "error": "JSON-Objekt erwartet"}));
            }
            Some(self.dispatch(uid, &req))
        })();
        let resp = match resp {
            Some(r) => r,
            None => return, // Timeout/EOF: still schließen
        };
        let mut out = serde_json::to_string(&resp).unwrap().into_bytes();
        out.push(b'\n');
        let _ = stream.write_all(&out);
    }

    fn dispatch(&self, uid: u32, req: &Value) -> Value {
        if req.get("op").and_then(|v| v.as_str()) == Some("ping") {
            let ok = self.rpc.call("version", json!({})).is_ok();
            let queued = *self.queue_len.0.lock().unwrap();
            let spooled = self
                .spool
                .as_ref()
                .map(|s| s.lock().unwrap().count(None))
                .unwrap_or(0);
            return json!({"ok": true, "signal": ok, "queued": queued, "spooled": spooled});
        }
        let text = req.get("text").cloned().unwrap_or(Value::Null);
        let requested = req
            .get("level")
            .and_then(|v| v.as_str())
            .unwrap_or("info")
            .to_string();
        if !LEVELS.iter().any(|(l, _)| *l == requested) {
            return json!({"ok": false, "error": "level muss info, warn oder alarm sein"});
        }
        // alarm von downgrade_alarm_uids (Standard hermes) wird zu warn — zählt
        // damit im normalen pro-uid-Bucket und kann die Alarm-Buckets von root
        // und den Systemdiensten nicht belegen.
        let level: &str = if requested == "alarm" && self.cfg.downgrade_alarm_uids.contains(&uid) {
            "warn"
        } else {
            requested.as_str()
        };
        let text = match text.as_str() {
            Some(t) if !t.trim().is_empty() => t,
            _ => return json!({"ok": false, "error": "text fehlt"}),
        };
        let clean = sanitize(text, self.cfg.max_len, &self.pats);
        if clean.is_empty() {
            return json!({"ok": false, "error": "text ist nach Bereinigung leer"});
        }

        let digest = hex::encode(Sha256::digest(clean.as_bytes()));
        let user = uid_name(uid);
        let key = (uid, digest.clone());
        {
            let mut recent = self.recent.lock().unwrap();
            recent.retain(|_, t| t.elapsed().as_secs_f64() <= self.cfg.dedup_seconds);
            if recent.contains_key(&key) {
                *self.suppressed.lock().unwrap() += 1;
                log(
                    "suppressed",
                    &[
                        ("uid", Some(json!(uid))),
                        ("user", Some(json!(user))),
                        ("level", Some(json!(level))),
                        ("why", Some(json!("duplicate"))),
                        ("sha", Some(json!(&digest[..12]))),
                    ],
                );
                return json!({"ok": false, "error": "Duplikat, unterdrückt", "suppressed": true});
            }
        }
        if !self.limiter.allow(uid, level) {
            *self.suppressed.lock().unwrap() += 1;
            log(
                "suppressed",
                &[
                    ("uid", Some(json!(uid))),
                    ("user", Some(json!(user))),
                    ("level", Some(json!(level))),
                    ("why", Some(json!("rate"))),
                    ("sha", Some(json!(&digest[..12]))),
                ],
            );
            return json!({"ok": false, "error": "Rate-Limit, unterdrückt", "suppressed": true});
        }

        let jid = unix::urandom_hex(6);
        let mut job = Job {
            jid: jid.clone(),
            uid,
            level: level.into(),
            text: clean.clone(),
            attempts: 0,
            ts: now_f64(),
            spool: None,
            noted: 0,
        };
        // alarm/warn zuerst in den Spool (Text ist hier schon redigiert).
        // Schlägt das fehl (Platte voll, Spool voll mit Alarmen), geht die
        // Nachricht wie bisher nur über die RAM-Warteschlange.
        let mut spooled = false;
        if level == "alarm" || level == "warn" {
            if let Some(sp) = &self.spool {
                spooled = sp.lock().unwrap().add(&mut job);
            }
        }
        let queued = match self.queue_tx.try_send(job) {
            Ok(()) => {
                let (l, c) = &*self.queue_len;
                *l.lock().unwrap() += 1;
                c.notify_all();
                true
            }
            Err(_) => false,
        };
        if !queued {
            if !spooled {
                *self.suppressed.lock().unwrap() += 1;
                log(
                    "suppressed",
                    &[
                        ("uid", Some(json!(uid))),
                        ("user", Some(json!(user))),
                        ("level", Some(json!(level))),
                        ("why", Some(json!("queue_full"))),
                        ("sha", Some(json!(&digest[..12]))),
                    ],
                );
                return json!({"ok": false, "error": "Warteschlange voll", "suppressed": true});
            }
            let (w, c) = &*self.spool_wake;
            *w.lock().unwrap() = true; // nur im Spool: der Spool-Durchlauf stellt zu
            c.notify_all();
        }
        self.recent.lock().unwrap().insert(key, Instant::now());
        let mut extra: Vec<(&str, Value)> = vec![
            ("id", json!(jid)),
            ("uid", json!(uid)),
            ("user", json!(user)),
            ("level", json!(level)),
            ("len", json!(clean.chars().count())),
            ("sha", json!(&digest[..12])),
        ];
        if requested != level {
            extra.push(("requested", json!(requested)));
        }
        if spooled {
            extra.push(("spooled", json!(true)));
        }
        if !queued {
            extra.push(("queued", json!(false)));
        }
        nwg::log::logv("accepted", &extra);
        let mut resp = json!({"ok": true, "id": jid});
        if requested != level {
            resp["level"] = json!(level); // Client sieht die Herabstufung
        }
        resp
    }

    // --- Zustellung ---------------------------------------------------------

    /// Nachricht rendern: Host-Tag, Level-Präfix, ggf. „(+N unterdrückt)“,
    /// bei Verspätung (>120 s) den Annahmezeitpunkt, Absender als uid-Name.
    fn render(&self, job: &mut Job) -> String {
        let prefix = LEVELS
            .iter()
            .find(|(l, _)| *l == job.level)
            .map(|(_, p)| *p)
            .unwrap_or("");
        let head = format!("[{}] {}", self.cfg.host_tag, prefix);
        let src = uid_name(job.uid);
        let mut body = job.text.clone();
        job.noted = *self.suppressed.lock().unwrap();
        if job.noted > 0 {
            body.push_str(&format!("\n(+{} unterdrückt)", job.noted));
        }
        if job.ts > 0.0 && now_f64() - job.ts > 120.0 {
            body.push_str(&format!(
                "\n(verspätet zugestellt, angenommen {})",
                local_dt(job.ts)
            ));
        }
        format!("{head}{body}\n— {src}")
    }

    /// Ein Zustellversuch. → (bestätigt, Fehler, timestamp von signal-cli).
    fn send_once(&self, job: &mut Job) -> (bool, Option<String>, Option<Value>) {
        let rendered = self.render(job);
        match self.rpc.call(
            "send",
            json!({"recipient": [self.cfg.recipient], "message": rendered}),
        ) {
            Err(e) => {
                *self.signal_ok.lock().unwrap() = Some(false);
                let cut: String = e.chars().take(200).collect();
                (false, Some(cut), None)
            }
            Ok(res) => {
                if !send_confirmed(&res) {
                    *self.signal_ok.lock().unwrap() = Some(false);
                    (
                        false,
                        Some("signal-cli hat die Zustellung nicht bestätigt".into()),
                        None,
                    )
                } else {
                    *self.signal_ok.lock().unwrap() = Some(true);
                    (true, None, res.get("timestamp").cloned())
                }
            }
        }
    }

    fn delivered(&self, job: &Job) {
        {
            let mut s = self.suppressed.lock().unwrap();
            *s = s.saturating_sub(job.noted);
        }
        if let (Some(name), Some(sp)) = (&job.spool, &self.spool) {
            sp.lock().unwrap().remove(name);
        }
    }

    /// Zustellversuche mit Backoff (min(60, 2^attempts) Sekunden); gibt die
    /// RAM-Nachricht nach `retries` Versuchen auf, Gespooltes bleibt liegen
    /// („parked“) und wird vom Spool-Durchlauf erneut versucht.
    fn deliver_with_retries(&self, mut job: Job) {
        let name = job.spool.clone();
        if let Some(n) = &name {
            self.inflight.lock().unwrap().insert(n.clone());
        }
        loop {
            if let (Some(n), Some(sp)) = (&job.spool, &self.spool) {
                if !sp.lock().unwrap().entries.contains_key(n) {
                    job.spool = None; // inzwischen verdrängt: weiter wie RAM-Nachricht
                }
            }
            job.attempts += 1;
            let (ok, err, ts) = self.send_once(&mut job);
            if ok {
                log(
                    "sent",
                    &[
                        ("id", Some(json!(job.jid))),
                        ("attempts", Some(json!(job.attempts))),
                        ("ts_signal", ts),
                    ],
                );
                self.delivered(&job);
                break;
            }
            if job.attempts >= self.cfg.retries {
                let spooled = job
                    .spool
                    .as_ref()
                    .map(|n| {
                        self.spool
                            .as_ref()
                            .map(|s| s.lock().unwrap().entries.contains_key(n))
                            .unwrap_or(false)
                    })
                    .unwrap_or(false);
                if spooled {
                    log(
                        "parked",
                        &[
                            ("id", Some(json!(job.jid))),
                            ("level", Some(json!(job.level))),
                            ("attempts", Some(json!(job.attempts))),
                            ("error", Some(json!(err))),
                        ],
                    );
                } else {
                    log(
                        "failed",
                        &[
                            ("id", Some(json!(job.jid))),
                            ("attempts", Some(json!(job.attempts))),
                            ("error", Some(json!(err))),
                        ],
                    );
                }
                break;
            }
            let delay = 60u64.min(1u64 << job.attempts.min(6));
            log(
                "retry",
                &[
                    ("id", Some(json!(job.jid))),
                    ("attempts", Some(json!(job.attempts))),
                    ("delay", Some(json!(delay))),
                    ("error", Some(json!(err))),
                ],
            );
            std::thread::sleep(Duration::from_secs(delay));
            if self.stopping.load(Ordering::SeqCst) {
                break;
            }
        }
        if let Some(n) = &name {
            self.inflight.lock().unwrap().remove(n);
        }
        let (l, c) = &*self.queue_len;
        let mut n = l.lock().unwrap();
        *n = n.saturating_sub(1);
        c.notify_all();
    }

    // --- Spool und zweiter Alarmkanal --------------------------------------

    /// Ein Durchlauf über den Spool: Alarme zuerst, älteste zuerst, je ein
    /// Versuch. → false beim ersten Fehlschlag (Signal gestört: Backoff).
    fn spool_round(&self) -> bool {
        let Some(sp) = &self.spool else { return true };
        let names = sp.lock().unwrap().ordered();
        for name in names {
            if self.stopping.load(Ordering::SeqCst) {
                return true;
            }
            let meta = sp.lock().unwrap().entries.get(&name).cloned();
            let Some((level, ts)) = meta else { continue };
            if self.inflight.lock().unwrap().contains(&name) {
                continue;
            }
            let age = now_f64() - ts;
            if age > self.cfg.spool_max_age_s {
                sp.lock().unwrap().remove(&name);
                log(
                    "spool_expired",
                    &[
                        ("level", Some(json!(level))),
                        ("age_s", Some(json!(age as i64))),
                    ],
                );
                continue;
            }
            let job = sp.lock().unwrap().load(&name, &self.pats);
            let Some(mut job) = job else { continue };
            self.inflight.lock().unwrap().insert(name.clone());
            job.attempts = 1;
            let (ok, err, sig_ts) = self.send_once(&mut job);
            self.inflight.lock().unwrap().remove(&name);
            if !ok {
                let (alarms, total) = {
                    let s = sp.lock().unwrap();
                    (s.count(Some("alarm")), s.count(None))
                };
                log(
                    "spool_retry_failed",
                    &[
                        ("id", Some(json!(job.jid))),
                        ("level", Some(json!(level))),
                        ("age_s", Some(json!(age as i64))),
                        ("error", Some(json!(err))),
                        ("open_alarms", Some(json!(alarms))),
                        ("spooled", Some(json!(total))),
                    ],
                );
                return false;
            }
            log(
                "sent",
                &[
                    ("id", Some(json!(job.jid))),
                    ("from_spool", Some(json!(true))),
                    ("age_s", Some(json!(age as i64))),
                    ("ts_signal", Some(json!(sig_ts))),
                ],
            );
            self.delivered(&job);
        }
        true
    }

    /// Marker für den zweiten Alarmkanal schreiben, wenn ein Alarm seit
    /// `fallback_after_s` nicht zugestellt ist und der letzte Versuch
    /// gescheitert ist. Inhalt: nur Anzahl und Zeitpunkte, nie Text.
    /// Höchstens einmal je `fallback_repeat_s`.
    fn check_fallback(&self) {
        let (Some(sp), Some(dir)) = (&self.spool, &self.cfg.fallback_dir) else {
            return;
        };
        let alarms = sp.lock().unwrap().alarm_ts();
        if alarms.is_empty() {
            let mut fb = self.fb_last.lock().unwrap();
            if fb.is_some() {
                log("fallback_cleared", &[]);
                *fb = None;
            }
            return;
        }
        let now = now_f64();
        let oldest = alarms.iter().cloned().fold(f64::INFINITY, f64::min);
        if now - oldest < self.cfg.fallback_after_s
            || *self.signal_ok.lock().unwrap() != Some(false)
        {
            return;
        }
        // Kurz nach dem Start (Boot: signal-cli fährt noch hoch) nicht sofort auslösen.
        if self.started.elapsed().as_secs_f64() < self.cfg.fallback_after_s.min(120.0) {
            return;
        }
        {
            let fb = self.fb_last.lock().unwrap();
            if let Some(last) = *fb {
                if last.elapsed().as_secs_f64() < self.cfg.fallback_repeat_s {
                    return;
                }
            }
        }
        let rec = json!({"v": 1, "open": alarms.len(), "since": (oldest * 1000.0).round() / 1000.0, "ts": (now * 1000.0).round() / 1000.0});
        if let Err(e) = write_marker(dir, rec.to_string().as_bytes()) {
            log("fallback_error", &[("error", Some(json!(e.to_string())))]);
            return;
        }
        *self.fb_last.lock().unwrap() = Some(Instant::now());
        log(
            "fallback_marker",
            &[
                ("open_alarms", Some(json!(alarms.len()))),
                ("since_s", Some(json!(now - oldest))),
            ],
        );
    }
}

/// Marker atomar ins Fallback-Verzeichnis schreiben (O_NOFOLLOW, 0644 für den
/// DynamicUser von privatius-alarm-fallback; Inhalt ist inhaltsfrei).
fn write_marker(dir: &str, data: &[u8]) -> std::io::Result<()> {
    let cdir = std::ffi::CString::new(dir).unwrap();
    // nosemgrep
    unsafe {
        let dfd = libc::open(
            cdir.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        );
        if dfd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let tmp = format!(".tmp-{}", unix::urandom_hex(4));
        let ctmp = std::ffi::CString::new(tmp.as_bytes()).unwrap();
        let fd = libc::openat(
            dfd,
            ctmp.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        );
        if fd < 0 {
            libc::close(dfd);
            return Err(std::io::Error::last_os_error());
        }
        let mut off = 0usize;
        while off < data.len() {
            let n = libc::write(fd, data[off..].as_ptr() as *const _, data.len() - off);
            if n <= 0 {
                libc::close(fd);
                libc::unlinkat(dfd, ctmp.as_ptr(), 0);
                libc::close(dfd);
                return Err(std::io::Error::last_os_error());
            }
            off += n as usize;
        }
        libc::fchmod(fd, 0o644); // lesbar für den DynamicUser; Inhalt ist inhaltsfrei
        libc::fsync(fd);
        libc::close(fd);
        let cname = std::ffi::CString::new(FALLBACK_MARKER).unwrap();
        if libc::renameat(dfd, ctmp.as_ptr(), dfd, cname.as_ptr()) != 0 {
            libc::unlinkat(dfd, ctmp.as_ptr(), 0);
            libc::close(dfd);
            return Err(std::io::Error::last_os_error());
        }
        libc::close(dfd);
    }
    Ok(())
}

/// `%d.%m. %H:%M` in Ortszeit (für „verspätet zugestellt“).
fn local_dt(ts: f64) -> String {
    // nosemgrep
    unsafe {
        let t = ts as libc::time_t;
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&t, &mut tm).is_null() {
            return String::new();
        }
        format!(
            "{:02}.{:02}. {:02}:{:02}",
            tm.tm_mday,
            tm.tm_mon + 1,
            tm.tm_hour,
            tm.tm_min
        )
    }
}

// ============================================================================
// Start

static STOPPING_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_term(_sig: libc::c_int) {
    STOPPING_FLAG.store(true, Ordering::SeqCst);
}

/// Spool beim Start (nach 1 s) und dann alle `spool_retry_s` zustellen; bei
/// Fehlern verdoppelt sich der Abstand bis `spool_retry_max_s`. Alle ≤30 s
/// den zweiten Alarmkanal prüfen.
fn spool_worker(b: &Arc<Broker>) {
    let base = b.cfg.spool_retry_s;
    let cap = b.cfg.spool_retry_max_s;
    let mut delay = base;
    let mut next_round = Instant::now() + Duration::from_secs_f64(base.min(1.0));
    loop {
        if b.stopping.load(Ordering::SeqCst) {
            return;
        }
        {
            let (w, c) = &*b.spool_wake;
            let mut w = w.lock().unwrap();
            if *w {
                *w = false;
                let cand = Instant::now() + Duration::from_secs_f64(base.min(1.0));
                if cand < next_round {
                    next_round = cand;
                }
                c.notify_all();
            }
        }
        if Instant::now() >= next_round {
            let ok = b.spool_round();
            delay = if ok { base } else { cap.min(delay * 2.0) };
            next_round = Instant::now() + Duration::from_secs_f64(delay);
        }
        b.check_fallback();
        let wait = 0.05f64.max(30.0_f64.min((next_round - Instant::now()).as_secs_f64()));
        let (w, c) = &*b.spool_wake;
        let g = w.lock().unwrap();
        if !*g {
            let (g, _) = c.wait_timeout(g, Duration::from_secs_f64(wait)).unwrap();
            drop(g);
        }
    }
}

fn main() {
    let cfg_path = std::env::var("SIGNAL_BROKER_CONFIG")
        .unwrap_or_else(|_| "/etc/privatius/signal-broker.json".into());
    let cfg = match Cfg::load(&cfg_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("config ungültig: {e}");
            std::process::exit(1);
        }
    };
    let (queue_tx, queue_rx) = std::sync::mpsc::sync_channel::<Job>(cfg.queue_max);
    let queue_len = Arc::new((Mutex::new(0usize), Condvar::new()));
    let broker = Arc::new(Broker::new(cfg.clone(), queue_tx, queue_len.clone()));

    let listener: UnixListener = match unix::systemd_listen_socket() {
        Some(l) => l,
        None => {
            let Some(path) = broker.cfg.listen_socket.clone() else {
                eprintln!("kein Socket von systemd und kein listen_socket konfiguriert");
                std::process::exit(1);
            };
            match unix::bind_unix(&path, 0o660) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("listen_socket: {e}");
                    std::process::exit(1);
                }
            }
        }
    };

    // Zustellung (RAM-Queue) und Spool-Durchlauf/Fallback als eigene Threads.
    let b = broker.clone();
    std::thread::spawn(move || {
        while let Ok(job) = queue_rx.recv() {
            if b.stopping.load(Ordering::SeqCst) {
                break;
            }
            b.deliver_with_retries(job);
        }
    });
    let b2 = broker.clone();
    std::thread::spawn(move || spool_worker(&b2));

    // nosemgrep
    unsafe {
        libc::signal(
            libc::SIGTERM,
            handle_term as *const () as libc::sighandler_t,
        );
        libc::signal(libc::SIGINT, handle_term as *const () as libc::sighandler_t);
    }

    let spool_path = broker.cfg.spool_dir.clone();
    let spooled = broker
        .spool
        .as_ref()
        .map(|s| s.lock().unwrap().count(None))
        .unwrap_or(0);
    let spooled_alarms = broker
        .spool
        .as_ref()
        .map(|s| s.lock().unwrap().count(Some("alarm")))
        .unwrap_or(0);
    let tail: String = cfg
        .recipient
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    log(
        "start",
        &[
            ("version", Some(json!(VERSION))),
            ("recipient_tail", Some(json!(tail))),
            ("signal_socket", Some(json!(cfg.signal_socket))),
            (
                "spool",
                Some(spool_path.clone().map(Value::String).unwrap_or(Value::Null)),
            ),
            ("spooled", Some(json!(spooled))),
            ("spooled_alarms", Some(json!(spooled_alarms))),
            ("fallback", Some(json!(cfg.fallback_dir.is_some()))),
        ],
    );
    if broker.spool.is_none() {
        log("spool_off", &[("hinweis", Some(json!("ohne Spool: alarm/warn nur im RAM, kein zweiter Alarmkanal (StateDirectory=signal-broker fehlt?)")))]);
    }
    sd_notify("READY=1");

    // Nicht blockierend akzeptieren, damit SIGTERM/SIGINT die Schleife sofort
    // beenden (kein wartender accept, der das Signal verschluckt).
    listener.set_nonblocking(true).ok();
    loop {
        if STOPPING_FLAG.load(Ordering::SeqCst) {
            break;
        }
        match listener.accept() {
            Ok((s, _)) => {
                s.set_nonblocking(false).ok();
                let b = broker.clone();
                std::thread::spawn(move || b.handle(s));
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    }

    sd_notify("STOPPING=1");
    broker.stopping.store(true, Ordering::SeqCst);
    {
        let (w, c) = &*broker.spool_wake;
        *w.lock().unwrap() = true;
        c.notify_all();
    }
    // Bereits angenommene Nachrichten noch bis zu 20 s zustellen (alarm/warn
    // bleiben sonst im Spool).
    {
        let (l, c) = &*queue_len;
        let mut n = l.lock().unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while *n > 0 && Instant::now() < deadline {
            let (g, _) = c.wait_timeout(n, Duration::from_millis(250)).unwrap();
            n = g;
        }
        if *n > 0 {
            log("stop_with_pending", &[("pending", Some(json!(*n)))]);
        }
    }
    let spooled = broker
        .spool
        .as_ref()
        .map(|s| s.lock().unwrap().count(None))
        .unwrap_or(0);
    log("stop", &[("spooled", Some(json!(spooled)))]);
}
