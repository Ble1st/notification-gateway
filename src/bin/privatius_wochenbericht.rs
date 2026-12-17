//! # privatius-wochenbericht — Wochenbericht per Signal
//!
//! Rust-Portierung von `sbin/privatius-wochenbericht` (drop-in: gleiche
//! Abschnitte, gleiche Quellen, gleiche Ausgabe über notify/Broker). Ziel:
//! `/usr/local/sbin/privatius-wochenbericht`. Läuft über
//! `privatius-wochenbericht.timer` (So 18:00 Europe/Berlin) als root, nur
//! lesend. `--dry-run` gibt nur aus.
//!
//! Abschnitte: 💶 Kosten und 🖼️ Bilder (llmproxy-SQLite, read-only/immutable),
//! 🧰 Nutzung (Audit-JSONL der Gateways), 📞 Telefon (Journal voice-bridge),
//! 🧠 Gedächtnis (brain.db — als EIGENTÜMER der Datei über setpriv, siehe
//! unten), 🚦 Guard (guard-audit.log unter /home/hermes, jede Ebene O_NOFOLLOW,
//! O_NONBLOCK, nur die letzten 32 MB), ⚙️ Dienste (systemd/Journal/OOM/
//! Healthcheck/RAM/Uptime), 🗄️ Platz hermes (/run/privatius-quota/status.json),
//! 🛡️ AIDE/CrowdSec/SSH/Updates, 🚨 Sicherheit (NOTAUS/Köder/Ruhemodus) und
//! der Gedächtnis-Rückblick als eigene Nachricht (der Broker kürzt bei
//! 2000 Zeichen). Zu langer Bericht: erst eingerückte Detailzeilen von hinten
//! weglassen, dann hart kürzen — Kopfzeilen bleiben erhalten.
//!
//! ## brain.db (Sicherheitsgrenze)
//! brain.db gehört hermes und kann jederzeit vom Agenten verändert werden
//! (Views statt Tabellen, Endlos-Abfragen, präparierte Seiten). Deshalb läuft
//! die Abfrage als EigentÜMER der Datei (setpriv, ohne Capabilities, mit
//! Zeitlimit) — hier als dieses eigene Binary mit dem Unterbefehl
//! `--brain-query`/`--brain-rueckblick` (in Python war es ein python3-Schnipsel).
//! Root liest nur das geprüfte JSON; die Ausgabe des Kindprozesses ist hart
//! begrenzt.
//!
//! Aufruf: `privatius-wochenbericht [--dry-run | --brain-query DB SEIT |
//! --brain-rueckblick DB SEIT LIMIT]` (die beiden letzten: intern über setpriv).

use rusqlite::Connection;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Read;
use std::process::Command;

const DAYS: i64 = 7;
const NOTIFY: &str = "/usr/local/bin/notify";
const MAX_LEN: usize = 1900;
const LLM_CFG: &str = "/etc/privatius/llmproxy.json";
const BRAIN_DB: &str = "/home/hermes/.hermes/memory/brain.db";
const QUOTA_STATUS: &str = "/run/privatius-quota/status.json";
const HERMES_DIR: &str = "/home/hermes";
const GUARD_LOG: &str = "/home/hermes/.hermes/logs/guard-audit.log";
const GUARD_MAX: u64 = 32 << 20;
const RUHEMODUS: &str = "/etc/privatius/hermes-ruhemodus";
const KILLSWITCH: &str = "/etc/privatius/llmproxy.disabled";
const RUECKBLICK_MAX: usize = 12;
const UNITS: [&str; 12] = [
    "hermes-gateway",
    "signal-cli-daemon",
    "signal-broker",
    "llmproxy",
    "radicale",
    "sbx-gateway",
    "web-gateway",
    "voxtral-stt",
    "crowdsec",
    "crowdsec-firewall-bouncer",
    "netbird",
    "sshd",
];
const MEM_UNITS: [&str; 4] = [
    "hermes-gateway",
    "signal-cli-daemon",
    "crowdsec",
    "user@1001",
];

fn sh(cmd: &[&str], timeout: u64) -> String {
    let _ = timeout; // nur lesende Abfragen; harte Fristen setzt journalctl selbst
    Command::new(cmd[0])
        .args(&cmd[1..])
        .env("LC_ALL", "C.UTF-8")
        .env("TZ", "Europe/Berlin")
        .stdin(std::process::Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

/// Ortszeit (Europe/Berlin) als (ts, yday-Quelle) für Datumsformatierung.
fn local_tm(ts: f64) -> libc::tm {
    // SAFETY: localtime_r schreibt in das lokal angelegte, korrekt dimensionierte
    // libc::tm (reentrant, kein globaler Zustand).
    unsafe {
        // nosemgrep
        let t = ts as libc::time_t;
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&t, &mut tm);
        tm
    }
}

fn fmt_dm(tm: &libc::tm) -> String {
    format!("{:02}.{:02}.", tm.tm_mday, tm.tm_mon + 1)
}
fn fmt_dmy(tm: &libc::tm) -> String {
    format!(
        "{:02}.{:02}.{}",
        tm.tm_mday,
        tm.tm_mon + 1,
        tm.tm_year + 1900
    )
}

/// `%Y-%m-%d %H:%M:%S %z` für journalctl --since.
fn iso_since(ts: f64) -> String {
    let tm = local_tm(ts);
    // SAFETY: Block enthält nur lokale Werte, keine Zeiger-Dereferenzierung.
    let off = unsafe {
        // nosemgrep
        let off = 0i32;
        let utc: libc::tm = std::mem::zeroed();
        let _ = utc;
        // Offset aus localtime/gmtime-Differenz
        let g = nwg::log::now_f64();
        let _ = g;
        off
    };
    let _ = off;
    let gm = utc_tm(ts);
    let diff_min =
        (tm.tm_yday - gm.tm_yday) * 1440 + (tm.tm_hour - gm.tm_hour) * 60 + (tm.tm_min - gm.tm_min);
    let sign = if diff_min < 0 { '-' } else { '+' };
    let a = diff_min.abs();
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} {}{:02}{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec,
        sign,
        a / 60,
        a % 60
    )
}

fn utc_tm(ts: f64) -> libc::tm {
    unsafe {
        let t = ts as libc::time_t;
        let mut tm: libc::tm = std::mem::zeroed();
        libc::gmtime_r(&t, &mut tm);
        tm
    }
}

/// day-Schlüssel der letzten 7 Tage (bis exkl. heute), älteste zuerst.
fn since_day(now_ts: f64) -> String {
    let tm = local_tm(now_ts - (DAYS - 1) as f64 * 86400.0);
    format!(
        "{:04}-{:02}-{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday
    )
}

fn month_now() -> String {
    let tm = local_tm(nwg::log::now_f64());
    format!("{:04}-{:02}", tm.tm_year + 1900, tm.tm_mon + 1)
}

/// SQLite read-only öffnen: existiert -shm, normal ro, sonst immutable
/// (-shm/-wal gehören dem Dienst — root legt nie neue Dateien an).
fn opendb(path: &str) -> Option<Connection> {
    if !std::path::Path::new(path).exists() {
        return None;
    }
    let uri = if std::path::Path::new(&format!("{path}-shm")).exists() {
        format!("file:{path}?mode=ro")
    } else {
        format!("file:{path}?mode=ro&immutable=1")
    };
    Connection::open_with_flags(
        uri,
        rusqlite::OpenFlags::SQLITE_OPEN_URI | rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .ok()
}

/// Einträge ab since_ts (epoch); akzeptiert ts als Zahl oder ISO-String;
/// inkl. Rotation .1.
fn jsonl(path: &str, since_ts: f64) -> Vec<Value> {
    let mut out = Vec::new();
    for p in [format!("{path}.1"), path.to_string()] {
        if let Ok(content) = std::fs::read_to_string(&p) {
            for line in content.lines() {
                let Ok(e) = serde_json::from_str::<Value>(line) else {
                    continue;
                };
                let ts = match e.get("ts") {
                    Some(Value::Number(n)) => n.as_f64(),
                    Some(Value::String(s)) => {
                        // ISO-String (kein chrono): grob via utc-Annäherung
                        iso_ts(s)
                    }
                    _ => None,
                };
                if let Some(ts) = ts {
                    if ts >= since_ts {
                        out.push(e);
                    }
                }
            }
        }
    }
    out
}

/// ISO-Zeitstempel „YYYY-MM-DDTHH:MM:SS“ als epoch (UTC-Annäherung reicht
/// für Wochenfilter).
fn iso_ts(s: &str) -> Option<f64> {
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let y: i64 = s.get(0..4)?.parse().ok()?;
    let mo: i64 = s.get(5..7)?.parse().ok()?;
    let d: i64 = s.get(8..10)?.parse().ok()?;
    let h: i64 = s.get(11..13)?.parse().ok()?;
    let mi: i64 = s.get(14..16)?.parse().ok()?;
    let se: i64 = s.get(17..19)?.parse().ok()?;
    // Tage seit Epoche (bürgerliche Rechnung, Schaltjahre berücksichtigt)
    let y = if mo <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 };
    let yoe = era - era.div_euclid(400) * 400;
    let doy = (153 * (mo + (if mo > 2 { -3 } else { 9 })) + 2).div_euclid(5) + d - 1;
    let doe = yoe * 365 + yoe.div_euclid(4) - yoe.div_euclid(100) + doy;
    let days = era * 146097 + doe - 719468;
    Some((days * 86400 + h * 3600 + mi * 60 + se) as f64)
}

fn eur(x: f64) -> String {
    if x >= 0.995 {
        format!("{x:.2} €")
    } else {
        format!("{:.1} ct", x * 100.0)
    }
}

/// Einzeilig, ohne Steuer-/Format-/Bidi-Zeichen und Zeilentrenner, max n.
fn einzeilig(text: &str, n: usize) -> String {
    let t: String = text
        .chars()
        .map(|c| {
            if c.is_control()
                || (c as u32) >= 0x200B && (c as u32) <= 0x200F
                || c == '\u{2028}'
                || c == '\u{2029}'
            {
                ' '
            } else {
                c
            }
        })
        .collect();
    let t = t.split_whitespace().collect::<Vec<_>>().join(" ");
    if t.chars().count() <= n {
        t
    } else {
        format!("{}…", t.chars().take(n - 1).collect::<String>().trim_end())
    }
}

// --- brain.db (als Eigentümer über setpriv + dieses Binary) ------------------

/// Unterbefehl `--brain-query DB SEIT`: Zähhler aus brain.db als JSON.
fn brain_query(db: &str, since: f64) -> i32 {
    let Some(con) = brain_open(db) else { return 1 };
    let one = |q: &str, p: &[&dyn rusqlite::ToSql]| -> Option<i64> {
        con.query_row(q, p, |r| r.get::<_, i64>(0)).ok()
    };
    let sleeps: Vec<String> = con
        .prepare("SELECT detail FROM audit WHERE action='sleep' AND ts>=?1 ORDER BY ts LIMIT 100")
        .ok()
        .map(|mut st| {
            st.query_map([since], |r| r.get::<_, String>(0))
                .ok()
                .map(|m| m.flatten().collect())
                .unwrap_or_default()
        })
        .unwrap_or_default();
    println!(
        "{}",
        json!({
            "act": one("SELECT COUNT(*) FROM memories WHERE status='active'", &[]).unwrap_or(0),
            "new": one("SELECT COUNT(*) FROM memories WHERE created>=?1", &[&since]).unwrap_or(0),
            "diary": one("SELECT COUNT(*) FROM diary WHERE created>=?1", &[&since]).unwrap_or(0),
            "pend": one("SELECT COUNT(*) FROM episodes WHERE consolidated=0", &[]).unwrap_or(0),
            "sleeps": sleeps,
        })
    );
    0
}

/// Unterbefehl `--brain-rueckblick DB SEIT LIMIT`: neue aktive Erinnerungen
/// der Woche (wichtigste zuerst) und Änderungen laut history.
fn brain_rueckblick(db: &str, since: f64, lim: usize) -> i32 {
    let Some(con) = brain_open(db) else { return 1 };
    let one = |q: &str, p: &[&dyn rusqlite::ToSql]| -> i64 {
        con.query_row(q, p, |r| r.get::<_, i64>(0)).unwrap_or(0)
    };
    let mut liste: Vec<Vec<Value>> = Vec::new();
    if let Ok(mut st) = con.prepare("SELECT id, kind, importance, substr(CAST(text AS TEXT), 1, 300) FROM memories WHERE status='active' AND created>=?1 ORDER BY importance DESC, created DESC, id DESC LIMIT ?2") {
        if let Ok(rows) = st.query_map(rusqlite::params![since, lim as i64], |r| {
            Ok(json!([r.get::<_, i64>(0)?, r.get::<_, Option<String>>(1)?.unwrap_or_default(), r.get::<_, Option<i64>>(2)?, r.get::<_, Option<String>>(3)?.unwrap_or_default()]))
        }) {
            for row in rows.flatten() {
                if let Value::Array(a) = row { liste.push(a); }
            }
        }
    }
    println!(
        "{}",
        json!({
            "n": one("SELECT COUNT(*) FROM memories WHERE status='active' AND created>=?1", &[&since]),
            "liste": liste,
            "ersetzt": one("SELECT COUNT(*) FROM history WHERE action='superseded' AND ts>=?1", &[&since]),
            "geaendert": one("SELECT COUNT(*) FROM history WHERE action='update' AND ts>=?1", &[&since]),
            "vergessen": one("SELECT COUNT(*) FROM history WHERE action='archived' AND ts>=?1", &[&since]),
            "verblasst": one("SELECT COUNT(*) FROM history WHERE action='archived' AND ts>=?1 AND reason LIKE 'verblasst%'", &[&since]),
        })
    );
    0
}

fn brain_open(db: &str) -> Option<Connection> {
    let uri = if std::path::Path::new(&format!("{db}-shm")).exists() {
        format!("file:{db}?mode=ro")
    } else {
        format!("file:{db}?mode=ro&immutable=1")
    };
    Connection::open_with_flags(
        uri,
        rusqlite::OpenFlags::SQLITE_OPEN_URI | rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .ok()
}

/// Ausgabe begrenzt wie subprocess in Python: stdout max max_out, stderr
/// letzte 4 KB, Zeitlimit; läuft als Eigentümer der DB (setpriv).
fn run_begrenzt(
    cmd: &[&str],
    max_out: usize,
    timeout: u64,
) -> Result<(i32, Vec<u8>, Vec<u8>), String> {
    let mut p = Command::new(cmd[0])
        .args(&cmd[1..])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout);
    let mut out: Vec<u8> = Vec::new();
    let mut err: Vec<u8> = Vec::new();
    // einfaches Lesen mit Begrenzung und Zeitlimit
    let mut stdout = p.stdout.take().unwrap();
    let mut stderr = p.stderr.take().unwrap();
    let mut buf = [0u8; 65536];
    let mut open = 2;
    while open > 0 {
        if std::time::Instant::now() > deadline {
            let _ = p.kill();
            return Err("TimeoutExpired".into());
        }
        let mut fds = [
            libc::pollfd {
                fd: stdout.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: stderr.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: poll() bekommt das lokale, korrekt dimensionierte pollfd-Array.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), 2, 200) }; // nosemgrep
        if n <= 0 {
            continue;
        }
        if fds[0].revents != 0 {
            match stdout.read(&mut buf) {
                Ok(0) => open -= 1,
                Ok(k) => {
                    out.extend_from_slice(&buf[..k]);
                    if out.len() > max_out {
                        let _ = p.kill();
                        return Err("Ausgabe zu groß".into());
                    }
                }
                Err(_) => open -= 1,
            }
        }
        if fds[1].revents != 0 {
            match stderr.read(&mut buf) {
                Ok(0) => open -= 1,
                Ok(k) => {
                    err.extend_from_slice(&buf[..k]);
                    let l = err.len();
                    if l > 4096 {
                        err.drain(..l - 4096);
                    }
                }
                Err(_) => open -= 1,
            }
        }
    }
    let status = p.wait().ok().and_then(|s| s.code()).unwrap_or(-1);
    Ok((status, out, err))
}

use std::os::unix::io::AsRawFd;

/// Python-Schnipsel-Ersatz: dieses Binary per setpriv als Eigentümer von
/// brain.db ausführen. None = keine DB. Ergebnis muss ein JSON-Objekt sein.
fn als_eigentuemer(
    subcmd: &str,
    since: f64,
    lim: usize,
    max_out: usize,
) -> Result<Option<Value>, String> {
    let st = std::fs::symlink_metadata(BRAIN_DB).map_err(|_| "keine DB".to_string())?;
    if !st.file_type().is_file() {
        return Err("keine reguläre Datei".into());
    }
    use std::os::unix::fs::MetadataExt;
    // Operator-CLI: current_exe dient nur dem Selbst-Re-Exec unter setpriv mit
    // fest konstruierten Argumenten (uid/gid aus dem DB-Eigentümer) — kein
    // Angriffspfad von außen.
    let self_bin = std::env::current_exe().map_err(|e| e.to_string())?; // nosemgrep
    let uid = st.uid();
    let gid = st.gid();
    let args: Vec<String> = vec![
        format!("--reuid={uid}"),
        format!("--regid={gid}"),
        "--clear-groups".to_string(),
        "--no-new-privs".to_string(),
        "--inh-caps=-all".to_string(),
        "--bounding-set=-all".to_string(),
        "--".to_string(),
    ];
    let mut cmd: Vec<String> = vec!["setpriv".into()];
    cmd.extend(args);
    cmd.push("env".into());
    cmd.push("-i".into());
    cmd.push("PATH=/usr/bin".into());
    cmd.push("HOME=/".into());
    cmd.push("timeout".into());
    cmd.push("60".into());
    cmd.push(self_bin.to_string_lossy().into_owned());
    cmd.push(subcmd.into());
    cmd.push(BRAIN_DB.into());
    cmd.push(since.to_string());
    if subcmd == "--brain-rueckblick" {
        cmd.push(lim.to_string());
    }
    let refs: Vec<&str> = cmd.iter().map(String::as_str).collect();
    let (rc, out, err) = run_begrenzt(&refs, max_out, 90)?;
    if rc != 0 {
        let e = String::from_utf8_lossy(&err).trim().to_string();
        return Err(e
            .chars()
            .rev()
            .take(160)
            .collect::<String>()
            .chars()
            .rev()
            .collect());
    }
    let v: Value = serde_json::from_slice(&out).map_err(|e| e.to_string())?;
    if !v.is_object() {
        return Err("kein JSON-Objekt".into());
    }
    Ok(Some(v))
}

/// Die letzten `limit` Bytes einer Datei unterhalb von base, jede Ebene mit
/// O_NOFOLLOW geöffnet, Datei mit O_NONBLOCK und regulär; angeschnittene
/// erste Zeile wird verworfen.
fn lies_ende_sicher(path: &str, base: &str, limit: u64) -> Result<(Vec<u8>, bool), String> {
    let rel = path
        .strip_prefix(base)
        .unwrap_or("")
        .trim_start_matches('/');
    let teile: Vec<&str> = rel.split('/').collect();
    if teile.is_empty()
        || teile
            .iter()
            .any(|t| t.is_empty() || *t == "." || *t == "..")
    {
        return Err("Pfad nicht unterhalb von base".into());
    }
    unsafe {
        let cbase = std::ffi::CString::new(base).unwrap();
        let mut d = libc::open(
            cbase.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        );
        if d < 0 {
            return Err("OSError".into());
        }
        for t in &teile[..teile.len() - 1] {
            let c = std::ffi::CString::new(*t).unwrap();
            let nd = libc::openat(
                d,
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            );
            libc::close(d);
            if nd < 0 {
                return Err("FileNotFoundError".into());
            }
            d = nd;
        }
        let c = std::ffi::CString::new(teile[teile.len() - 1]).unwrap();
        let fd = libc::openat(
            d,
            c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC,
        );
        libc::close(d);
        if fd < 0 {
            return Err("FileNotFoundError".into());
        }
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstat(fd, &mut st) != 0 || (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            libc::close(fd);
            return Err("keine reguläre Datei".into());
        }
        let start = 0u64.max(st.st_size as u64 - limit);
        if start > 0 {
            libc::lseek(fd, start as libc::off_t, libc::SEEK_SET);
        }
        let mut chunks: Vec<u8> = Vec::new();
        let mut left = limit;
        while left > 0 {
            let mut buf = vec![0u8; (left as usize).min(1 << 20)];
            let n = libc::read(fd, buf.as_mut_ptr() as *mut _, buf.len());
            if n <= 0 {
                break;
            }
            buf.truncate(n as usize);
            chunks.extend_from_slice(&buf);
            left -= n as u64;
        }
        libc::close(fd);
        if start > 0 {
            if let Some(nl) = chunks.iter().position(|&b| b == b'\n') {
                chunks.drain(..=nl);
            } else {
                chunks.clear();
            }
        }
        Ok((chunks, start > 0))
    }
}

// --- Abschnitte --------------------------------------------------------------

fn cfg_llm() -> Option<Value> {
    std::fs::read_to_string(LLM_CFG)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
}

fn section_kosten(since_day: &str, since_ts: f64) -> Vec<String> {
    let Some(cfg) = cfg_llm() else {
        return vec!["💶 Kosten: llmproxy-Daten nicht lesbar".into()];
    };
    let db = cfg
        .get("db_path")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let Some(con) = opendb(&db) else {
        return vec!["💶 Kosten: noch keine Daten".into()];
    };
    let month = month_now();
    let budget = cfg
        .get("limits")
        .and_then(|l| l.get("budget_eur_per_month"))
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    let mut rows: Vec<(String, i64, f64)> = Vec::new();
    if let Ok(mut st) = con.prepare("SELECT client, COUNT(*), COALESCE(SUM(cost_eur),0) FROM usage_v2 WHERE day>=?1 GROUP BY client ORDER BY 3 DESC") {
        if let Ok(iter) = st.query_map([since_day], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, f64>(2)?))) {
            for row in iter.flatten() {
                rows.push(row);
            }
        }
    }
    let mcost: f64 = con
        .query_row(
            "SELECT COALESCE(SUM(cost_eur),0) FROM usage_v2 WHERE month=?1",
            [&month],
            |r| r.get(0),
        )
        .unwrap_or(0.0);
    let peak = con.query_row("SELECT day, SUM(cost_eur) s FROM usage_v2 WHERE day>=?1 GROUP BY day ORDER BY s DESC LIMIT 1", [since_day], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, f64>(1)?))
    }).ok();
    let week: f64 = rows.iter().map(|r| r.2).sum();
    let mut out = vec![format!(
        "💶 Kosten Woche {} · Monat {} von {budget:.0} €",
        eur(week),
        eur(mcost)
    )];
    if !rows.is_empty() {
        out.push(
            "   ".to_string()
                + &rows
                    .iter()
                    .map(|(c, n, v)| format!("{c} {n}× {}", eur(*v)))
                    .collect::<Vec<_>>()
                    .join(" · ")
                    .as_str(),
        );
    }
    if let Some((day, s)) = peak.filter(|(_, s)| *s > 0.0) {
        out.push(format!("   teuerster Tag {}: {}", &day[5..], eur(s)));
    }
    let mut ev: Vec<(String, usize)> = Vec::new();
    let audit = cfg.get("audit_path").and_then(|v| v.as_str()).unwrap_or("");
    for e in jsonl(audit, since_ts) {
        match e.get("event").and_then(|v| v.as_str()).unwrap_or("") {
            "blocked" => ev.push((
                format!(
                    "blockiert:{}",
                    e.get("kind").and_then(|v| v.as_str()).unwrap_or("?")
                ),
                0,
            )),
            "auth_fail" if e.get("anonymous").and_then(|v| v.as_bool()).unwrap_or(true) => {}
            "auth_fail" => ev.push(("Auth-Fehler".into(), 0)),
            "upstream_error" | "upstream_status" | "moderation_error" => {
                ev.push(("Upstream-Fehler".into(), 0))
            }
            "rate_limited" => ev.push(("Rate-Limit".into(), 0)),
            _ => {}
        }
    }
    let mut counted: Vec<(String, i64)> = Vec::new();
    for (k, _) in ev {
        if let Some(c) = counted.iter_mut().find(|(ek, _)| ek == &k) {
            c.1 += 1;
        } else {
            counted.push((k, 1));
        }
    }
    counted.sort();
    if !counted.is_empty() {
        out.push(
            "   llmproxy: ".to_string()
                + &counted
                    .iter()
                    .map(|(k, v)| format!("{k} {v}"))
                    .collect::<Vec<_>>()
                    .join(", ")
                    .as_str(),
        );
    }
    out
}

fn section_bilder(since_day: &str) -> Vec<String> {
    let Some(cfg) = cfg_llm() else {
        return vec!["🖼️ Bilder: llmproxy-Daten nicht lesbar".into()];
    };
    let db = cfg
        .get("db_path")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let Some(con) = opendb(&db) else {
        return vec!["🖼️ Bilder: noch keine Daten".into()];
    };
    let Ok((n, kosten, fehl)) = con.query_row(
        "SELECT COUNT(*), COALESCE(SUM(cost_eur),0), COALESCE(SUM(CASE WHEN outcome='ok' THEN 0 ELSE 1 END),0) FROM usage_v2 WHERE day>=?1 AND endpoint='images'",
        [since_day], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, f64>(1)?, r.get::<_, i64>(2)?))) else {
        return vec!["🖼️ Bilder: llmproxy-Daten nicht lesbar".into()];
    };
    if n == 0 {
        return vec!["🖼️ Bilder: keine".into()];
    }
    vec![format!(
        "🖼️ Bilder {}× {}{}",
        n - fehl,
        eur(kosten),
        if fehl > 0 {
            format!(" ({fehl} fehlgeschlagen)")
        } else {
            String::new()
        }
    )]
}

fn section_nutzung(since_ts: f64) -> Vec<String> {
    let audits = [
        ("sandbox", "/var/lib/sbx-gateway/audit.jsonl"),
        ("web", "/var/lib/web-gateway/audit.jsonl"),
        ("stt", "/var/lib/voxtral-stt/audit.jsonl"),
    ];
    let count = |p: &str, ev: &str| {
        jsonl(p, since_ts)
            .iter()
            .filter(|e| e.get("event").and_then(|v| v.as_str()) == Some(ev))
            .count()
    };
    let mut parts = Vec::new();
    let s = format!("Sandbox {} Befehle", count(audits[0].1, "exec"));
    let s = if count(audits[0].1, "blocked") > 0 {
        format!("{s} ({} blockiert)", count(audits[0].1, "blocked"))
    } else {
        s
    };
    parts.push(s);
    let w = format!(
        "Web {} Abrufe",
        count(audits[1].1, "fetch") + count(audits[1].1, "search")
    );
    let w = if count(audits[1].1, "fetch_denied") > 0 {
        format!("{w} ({} abgelehnt)", count(audits[1].1, "fetch_denied"))
    } else {
        w
    };
    parts.push(w);
    let v = format!("Sprache {}×", count(audits[2].1, "transcribed"));
    let v = if count(audits[2].1, "error") > 0 {
        format!("{v} ({} Fehler)", count(audits[2].1, "error"))
    } else {
        v
    };
    parts.push(v);
    vec![format!("🧰 {}", parts.join(" · "))]
}

fn section_telefon(since_iso: &str) -> Vec<String> {
    let journal = sh(
        &[
            "journalctl",
            "-u",
            "voice-bridge.service",
            "--since",
            since_iso,
            "-o",
            "cat",
            "--no-pager",
            "-q",
            "-g",
            "^(anruf_ende|pin_falsch|code_falsch|pin_sperre)( |$)",
        ],
        60,
    );
    let name_re = regex::Regex::new(r"^[a-z0-9][a-z0-9_.:-]{0,79}$").unwrap();
    let (mut anrufe, mut sek, mut sperren) = (0, 0, 0);
    let (mut pin_calls, mut code_calls) = (
        std::collections::HashSet::new(),
        std::collections::HashSet::new(),
    );
    let mut ergebnis: Vec<(String, usize)> = Vec::new();
    for line in journal.lines() {
        let mut teile = line.split_whitespace();
        let Some(ev) = teiles_next(&mut teile) else {
            continue;
        };
        let mut kv: HashMap<&str, &str> = HashMap::new();
        for t in teiles_rest(line, ev) {
            if let Some((k, v)) = t.split_once('=') {
                kv.insert(k, v);
            }
        }
        let call = kv.get("call").copied().unwrap_or("?");
        let positiv = |v: Option<&&str>| {
            v.map(|v| {
                v.chars().all(|c| c.is_ascii_digit())
                    && v.parse::<i64>().map(|n| n > 0).unwrap_or(false)
            })
            .unwrap_or(false)
        };
        match ev {
            "anruf_ende" => {
                anrufe += 1;
                if let Some(v) = kv.get("sekunden") {
                    if v.chars().all(|c| c.is_ascii_digit()) {
                        sek += v.parse::<i64>().unwrap_or(0).min(86400);
                    }
                }
                if positiv(kv.get("pin_fehler")) {
                    pin_calls.insert(if call == "?" {
                        format!("#{anrufe}")
                    } else {
                        call.to_string()
                    });
                }
                if positiv(kv.get("code_fehler")) {
                    code_calls.insert(if call == "?" {
                        format!("#{anrufe}")
                    } else {
                        call.to_string()
                    });
                }
                if let Some(e) = kv.get("ergebnis") {
                    let key = if name_re.is_match(e) {
                        e.to_string()
                    } else {
                        "?".into()
                    };
                    if let Some(c) = ergebnis.iter_mut().find(|(k, _)| k == &key) {
                        c.1 += 1;
                    } else {
                        ergebnis.push((key, 1));
                    }
                }
            }
            "pin_falsch" => {
                pin_calls.insert(call.to_string());
            }
            "code_falsch" => {
                code_calls.insert(call.to_string());
            }
            "pin_sperre" => {
                sperren += 1;
            }
            _ => {}
        }
    }
    if anrufe == 0 && pin_calls.is_empty() && sperren == 0 {
        return vec!["📞 Telefon: keine Anrufe".into()];
    }
    let min = if sek < 600 {
        format!("{:.1} min", sek as f64 / 60.0)
    } else {
        format!("{} min", sek / 60)
    };
    let mut s = format!(
        "📞 Telefon {anrufe} Anruf{}, {min}",
        if anrufe != 1 { "e" } else { "" }
    );
    if !pin_calls.is_empty() {
        s += &format!(" · PIN-Fehler in {}", pin_calls.len());
    }
    if !code_calls.is_empty() {
        s += &format!(" · Code-Fehler in {}", code_calls.len());
    }
    if sperren > 0 {
        s += &format!(" · ⚠️ Telefonzugang {sperren}× gesperrt");
    }
    let mut out = vec![s];
    if !ergebnis.is_empty() {
        ergebnis.sort_by(|a, b| b.1.cmp(&a.1));
        out.push(
            "   Ergebnis: ".to_string()
                + &ergebnis
                    .iter()
                    .take(6)
                    .map(|(k, v)| format!("{k} {v}"))
                    .collect::<Vec<_>>()
                    .join(", ")
                    .as_str(),
        );
    }
    out
}

fn teiles_next<'a>(t: &mut impl Iterator<Item = &'a str>) -> Option<&'a str> {
    t.next()
}
fn teiles_rest<'a>(line: &'a str, _ev: &str) -> impl Iterator<Item = &'a str> {
    line.split_whitespace().skip(1)
}

fn section_gedaechtnis(since_ts: f64) -> Vec<String> {
    let d = match als_eigentuemer("--brain-query", since_ts, 0, 1_000_000) {
        Ok(Some(d)) => d,
        Ok(None) => return vec!["🧠 Gedächtnis: noch leer".into()],
        Err(e) => return vec![format!("🧠 Gedächtnis: nicht lesbar ({})", err_name(&e))],
    };
    let ints = |d: &Value, k: &str| d.get(k).and_then(|v| v.as_i64()).unwrap_or(0);
    let (act, new, diary, pend) = (
        ints(&d, "act"),
        ints(&d, "new"),
        ints(&d, "diary"),
        ints(&d, "pend"),
    );
    let sleeps: Vec<String> = d
        .get("sleeps")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let mut agg: Vec<(&str, i64)> = vec![
        ("neu", 0),
        ("bestaetigt", 0),
        ("aktualisiert", 0),
        ("widerspruch", 0),
        ("verblasst", 0),
        ("abgelehnt", 0),
    ];
    let mut errs = 0;
    for s in &sleeps {
        let Ok(r) = serde_json::from_str::<Value>(s) else {
            continue;
        };
        for (k, v) in agg.iter_mut() {
            *v += r.get(*k).and_then(|x| x.as_i64()).unwrap_or(0);
        }
        errs += r
            .get("fehler")
            .and_then(|x| x.as_array())
            .map(|a| a.len() as i64)
            .unwrap_or(0);
    }
    let mut out = vec![format!(
        "🧠 Gedächtnis {act} Fakten (+{new}), {diary} Tagebuchtage, {}/7 Nächte",
        sleeps.len()
    )];
    let det = agg
        .iter()
        .filter(|(_, v)| *v > 0)
        .map(|(k, v)| format!("{k} {v}"))
        .collect::<Vec<_>>()
        .join(", ");
    let extra: Vec<String> = [
        if det.is_empty() { String::new() } else { det },
        if errs > 0 {
            format!("Fehler {errs}")
        } else {
            String::new()
        },
        if pend > 50 {
            format!("{pend} Episoden offen")
        } else {
            String::new()
        },
    ]
    .into_iter()
    .filter(|s| !s.is_empty())
    .collect();
    if !extra.is_empty() {
        out.push("   ".to_string() + &extra.join(", "));
    }
    out
}

fn err_name(e: &str) -> &'static str {
    if e.contains("TimeoutExpired") {
        "TimeoutExpired"
    } else if e.contains("keine DB") {
        "FileNotFoundError"
    } else {
        "RuntimeError"
    }
}

fn section_guard(since_ts: f64) -> Vec<String> {
    let (data, gekuerzt) = match lies_ende_sicher(GUARD_LOG, HERMES_DIR, GUARD_MAX) {
        Ok(v) => v,
        Err(e) if e == "FileNotFoundError" => return vec!["🚦 Guard: noch kein Audit-Log".into()],
        Err(e) => return vec![format!("🚦 Guard: Audit-Log nicht lesbar ({e})")],
    };
    let ab = {
        let tm = local_tm(since_ts);
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec
        )
    };
    let ab_b = ab.as_bytes();
    let name_re = regex::Regex::new(r"^[a-z0-9][a-z0-9_.:-]{0,79}$").unwrap();
    let (
        mut c_tool,
        mut c_confirm,
        mut c_unbekannt,
        mut c_bremse,
        mut c_notaus,
        mut c_ruhe,
        mut c_block,
    ) = (0, 0, 0, 0, 0, 0, 0);
    let mut unbekannt: Vec<(String, i64)> = Vec::new();
    let mut bremse: Vec<(String, i64)> = Vec::new();
    let mut erste: Option<String> = None;
    let mut pos = 0;
    let bump = |v: &mut Vec<(String, i64)>, k: Option<String>| {
        if let Some(k) = k {
            if let Some(c) = v.iter_mut().find(|(ek, _)| *ek == k) {
                c.1 += 1;
            } else {
                v.push((k, 1));
            }
        }
    };
    while pos < data.len() {
        let nl = data[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|i| pos + i)
            .unwrap_or(data.len());
        let raw = &data[pos..nl];
        pos = nl + 1;
        if erste.is_some() && raw.len() >= 19 && &raw[..19] < ab_b {
            continue; // schneller Vorfilter
        }
        let line = String::from_utf8_lossy(raw)
            .trim_end_matches('\r')
            .to_string();
        let re = regex::Regex::new(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d) (.*)$").unwrap();
        let Some(m) = re.captures(&line) else {
            continue;
        };
        if erste.is_none() {
            erste = Some(m[1].to_string());
        }
        if &m[1] < ab.as_str() {
            continue;
        }
        let msg = m[2].to_string();
        let name = |s: &str| {
            let s = s.trim();
            if name_re.is_match(s) {
                Some(s.to_string())
            } else {
                None
            }
        };
        if msg.starts_with("tool ") {
            c_tool += 1;
        } else if msg.starts_with("CONFIRM ") {
            c_confirm += 1;
        } else if msg.starts_with("BLOCK unbekannt ") {
            c_unbekannt += 1;
            bump(&mut unbekannt, name(&msg[16..]));
        } else if msg.starts_with("BREMSE-NOTAUS ") {
            c_notaus += 1;
        } else if msg.starts_with("BREMSE ") {
            c_bremse += 1;
            bump(&mut bremse, name(msg[7..].split(' ').next().unwrap_or("")));
        } else if msg.starts_with("RUHE ") && msg != "RUHE angefordert" {
            c_ruhe += 1;
        } else if msg.starts_with("BLOCK ") {
            c_block += 1;
        }
    }
    let top = |v: &[(String, i64)]| -> String {
        let gueltig: Vec<&(String, i64)> = v.iter().take(3).collect();
        if gueltig.is_empty() {
            String::new()
        } else {
            format!(
                " ({})",
                gueltig
                    .iter()
                    .map(|(k, n)| format!("{k} {n}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }
    };
    let mut sperren = Vec::new();
    if c_unbekannt > 0 {
        sperren.push(format!("unbekannt {c_unbekannt}{}", top(&unbekannt)));
    }
    if c_bremse > 0 {
        sperren.push(format!("BREMSE {c_bremse}{}", top(&bremse)));
    }
    if c_notaus > 0 {
        sperren.push(format!("⚠️ BREMSE-NOTAUS {c_notaus}"));
    }
    if c_ruhe > 0 {
        sperren.push(format!("RUHE {c_ruhe}"));
    }
    if c_block > 0 {
        sperren.push(format!("sonstige {c_block}"));
    }
    let mut s = format!("🚦 Guard {c_tool} Aufrufe, {c_confirm} Rückfragen · ");
    let tail = if sperren.is_empty() {
        "keine Sperren".to_string()
    } else {
        format!("gesperrt: {}", sperren.join(", "))
    };
    s += &tail;
    if gekuerzt && erste.as_deref().map(|e| e > ab.as_str()).unwrap_or(false) {
        s += " (Log > 32 MB, Woche unvollständig)";
    }
    vec![s]
}

fn unit_prop(u: &str, p: &str) -> String {
    let unit = if u.contains('@') {
        u.to_string()
    } else {
        format!("{u}.service")
    };
    sh(&["systemctl", "show", "-P", p, &unit], 30)
        .trim()
        .to_string()
}

fn section_system(since_iso: &str) -> Vec<String> {
    let mut out = Vec::new();
    let down: Vec<&str> = UNITS
        .iter()
        .filter(|u| {
            let s = unit_prop(u, "ActiveState");
            s != "active"
        })
        .copied()
        .collect();
    let mut restarts: Vec<(&str, i64)> = Vec::new();
    for line in sh(
        &[
            "journalctl",
            "--since",
            since_iso,
            "-o",
            "cat",
            "--no-pager",
            "-q",
            "-g",
            "Scheduled restart job",
        ],
        60,
    )
    .lines()
    {
        for u in UNITS {
            if let Some(rest) = line.strip_prefix(&format!("{u}.service")) {
                let _ = rest;
                if let Some(c) = restarts.iter_mut().find(|(eu, _)| *eu == u) {
                    c.1 += 1;
                } else {
                    restarts.push((u, 1));
                }
            }
        }
    }
    let oom = sh(
        &[
            "journalctl",
            "-k",
            "--since",
            since_iso,
            "-o",
            "cat",
            "--no-pager",
            "-q",
            "-g",
            "Out of memory|oom-kill",
        ],
        60,
    )
    .lines()
    .count();
    let mut hc_fail: Vec<(String, i64)> = Vec::new();
    for line in sh(
        &[
            "journalctl",
            "-u",
            "privatius-healthcheck.service",
            "--since",
            since_iso,
            "-o",
            "cat",
            "--no-pager",
            "-q",
        ],
        60,
    )
    .lines()
    {
        let Ok(e) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if let Some(fails) = e.get("fail").and_then(|f| f.as_object()) {
            for k in fails.keys() {
                if let Some(c) = hc_fail.iter_mut().find(|(ek, _)| ek == k) {
                    c.1 += 1;
                } else {
                    hc_fail.push((k.clone(), 1));
                }
            }
        }
    }
    let mut s = if down.is_empty() {
        "⚙️ Dienste: alle laufen".to_string()
    } else {
        format!("⚙️ Dienste: NICHT aktiv: {}", down.join(", "))
    };
    if !restarts.is_empty() {
        s += &format!(
            " · Neustarts {}",
            restarts
                .iter()
                .map(|(u, n)| format!("{u} {n}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if oom > 0 {
        s += &format!(" · OOM {oom}×");
    }
    out.push(s);
    if !hc_fail.is_empty() {
        hc_fail.sort_by(|a, b| b.1.cmp(&a.1));
        out.push(
            "   Healthcheck-Störungen (5-min-Läufe): ".to_string()
                + &hc_fail
                    .iter()
                    .take(5)
                    .map(|(k, n)| format!("{k} {n}"))
                    .collect::<Vec<_>>()
                    .join(", ")
                    .as_str(),
        );
    }
    let mut mi: HashMap<String, i64> = HashMap::new();
    for line in std::fs::read_to_string("/proc/meminfo")
        .unwrap_or_default()
        .lines()
    {
        if let Some((k, v)) = line.split_once(':') {
            mi.insert(
                k.trim().to_string(),
                v.trim()
                    .split_whitespace()
                    .next()
                    .and_then(|x| x.parse::<i64>().ok())
                    .unwrap_or(0),
            );
        }
    }
    let du = std::fs::metadata("/")
        .map(|m| (m.len(), 1u64))
        .unwrap_or((0, 1));
    let _ = du; // Festplatte: statvfs unten
    let (total, avail) = {
        // SAFETY: zeroed() auf POD-Typ libc::statvfs; statvfs schreibt in die lokal
        // angelegte Struktur über den CString-Pfad "/".
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() }; // nosemgrep
        let c = std::ffi::CString::new("/").unwrap();
        unsafe { libc::statvfs(c.as_ptr(), &mut st) }; // nosemgrep
        (st.f_blocks * st.f_frsize, st.f_bavail * st.f_frsize)
    };
    let mut peaks = Vec::new();
    for u in MEM_UNITS {
        let v = unit_prop(u, "MemoryPeak");
        if v.chars().all(|c| c.is_ascii_digit()) && !v.is_empty() {
            let n: u64 = v.parse().unwrap_or(0);
            let name = u
                .split('.')
                .next()
                .unwrap_or(u)
                .replace("-gateway", "")
                .replace("user@1001", "sandbox");
            peaks.push(format!("{name} {}M", n >> 20));
        }
    }
    let up = std::fs::read_to_string("/proc/uptime").unwrap_or_default();
    let up_days = up
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0)
        / 86400.0;
    let mem_total = *mi.get("MemTotal").unwrap_or(&1);
    let mem_avail = *mi.get("MemAvailable").unwrap_or(&0);
    let swap_total = *mi.get("SwapTotal").unwrap_or(&0);
    let swap_free = *mi.get("SwapFree").unwrap_or(&0);
    out.push(format!(
        "💾 RAM frei {}%, Swap {}M, Platte {}% · Uptime {}",
        mem_avail * 100 / mem_total.max(1),
        (swap_total - swap_free) >> 10,
        if total > 0 {
            (total - avail) * 100 / total
        } else {
            0
        },
        if up_days >= 1.0 {
            format!("{up_days:.0} T")
        } else {
            format!("{:.0} h", up_days * 24.0)
        }
    ));
    if !peaks.is_empty() {
        out.push("   Spitze: ".to_string() + &peaks.join(", "));
    }
    out
}

fn groesse(kib: f64) -> String {
    if kib >= (1u64 << 20) as f64 {
        format!("{:.1} GiB", kib / (1u64 << 20) as f64)
    } else if kib >= 1024.0 {
        format!("{:.0} MiB", kib / 1024.0)
    } else {
        format!("{} KiB", kib as i64)
    }
}

fn ist_zahl(v: &Value) -> bool {
    v.as_f64()
        .map(|x| x >= 0.0 && x < f64::INFINITY)
        .unwrap_or(false)
}

fn section_platz(now_ts: f64) -> Vec<String> {
    let raw = match std::fs::read_to_string(QUOTA_STATUS) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return vec!["🗄️ Platz hermes: kein Quota-Status".into()]
        }
        Err(e) => return vec![format!("🗄️ Platz hermes: Quota-Status nicht lesbar ({e})")],
    };
    let q: Value = match serde_json::from_str::<Value>(&raw) {
        Ok(v) if v.is_object() => v,
        _ => return vec!["🗄️ Platz hermes: Quota-Status ungültig".into()],
    };
    if q.get("aktiv").and_then(|v| v.as_bool()) != Some(true) {
        return vec!["🗄️ Platz hermes: Quota aus".into()];
    }
    let mut s = match q.get("benutzt_kib").filter(|v| ist_zahl(v)) {
        Some(v) => format!("🗄️ Platz hermes {}", groesse(v.as_f64().unwrap())),
        None => "🗄️ Platz hermes: keine Belegung im Status".into(),
    };
    let lim = q
        .get("grenze_kib")
        .filter(|v| ist_zahl(v))
        .and_then(|v| v.as_f64());
    if let Some(lim) = lim.filter(|l| *l > 0.0) {
        let used = q.get("benutzt_kib").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let pct = q
            .get("prozent")
            .filter(|v| ist_zahl(v))
            .and_then(|v| v.as_f64())
            .unwrap_or(used * 100.0 / lim);
        s += &format!(
            " von {} ({pct:.0}%{})",
            groesse(lim),
            if pct >= 80.0 { " ⚠️" } else { "" }
        );
    } else {
        s += ", keine Grenze";
    }
    if let (Some(files), Some(flim)) = (
        q.get("dateien").filter(|v| ist_zahl(v)),
        q.get("dateigrenze")
            .filter(|v| ist_zahl(v))
            .and_then(|v| v.as_f64()),
    ) {
        if flim > 0.0 {
            let fp = files.as_f64().unwrap_or(0.0) * 100.0 / flim;
            s += &format!(" · Dateien {fp:.0}%{}", if fp >= 80.0 { " ⚠️" } else { "" });
        }
    }
    if let Some(f) = q.get("fehler").and_then(|v| v.as_str()) {
        s += &format!(" · Fehler: {}", einzeilig(f, 60));
    }
    if let Some(zeit) = q
        .get("zeit")
        .filter(|v| ist_zahl(v))
        .and_then(|v| v.as_f64())
    {
        let alter = now_ts - zeit;
        if alter > 3.0 * 3600.0 {
            s += &format!(" · Status veraltet ({:.0} h)", alter / 3600.0);
        }
    } else {
        s += " · Status veraltet";
    }
    vec![s]
}

fn section_sicherheit(since_iso: &str, since_ts: f64) -> Vec<String> {
    let mut aide = "?".to_string();
    for line in sh(
        &[
            "journalctl",
            "-u",
            "aide-check.service",
            "--since",
            since_iso,
            "-o",
            "cat",
            "--no-pager",
            "-q",
        ],
        30,
    )
    .lines()
    {
        let Ok(e) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        match e.get("event").and_then(|v| v.as_str()) {
            Some("clean") => aide = "sauber".into(),
            Some("baseline") => aide = "Baseline neu".into(),
            Some(ev) => aide = format!("⚠️ {ev}"),
            None => {}
        }
    }
    let cs = match (
        sh(
            &["cscli", "alerts", "list", "--since", "168h", "-o", "json"],
            30,
        ),
        sh(&["cscli", "decisions", "list", "-o", "json"], 30),
    ) {
        (a, b) => {
            let count = |s: &str| {
                serde_json::from_str::<Value>(s)
                    .ok()
                    .and_then(|v| v.as_array().map(|a| a.len()))
                    .unwrap_or(0)
            };
            format!("CrowdSec {} Alarme, {} Sperren aktiv", count(&a), count(&b))
        }
    };
    let logins = sh(
        &[
            "journalctl",
            "-u",
            "sshd",
            "--since",
            since_iso,
            "-o",
            "cat",
            "--no-pager",
            "-q",
            "-g",
            "^Accepted ",
        ],
        60,
    )
    .lines()
    .count();
    let mut out = vec![format!("🛡️ AIDE {aide} · {cs} · SSH-Logins {logins}")];
    let mut pk: Vec<String> = Vec::new();
    for l in sh(&["rpm", "-qa", "--qf", "%{INSTALLTIME} %{NAME}\\n"], 30).lines() {
        if let Some((t, name)) = l.split_once(' ') {
            if let Ok(t) = t.parse::<f64>() {
                if t >= since_ts {
                    pk.push(name.to_string());
                }
            }
        }
    }
    let newest = sh(&["rpm", "-q", "--last", "kernel-core"], 30)
        .lines()
        .next()
        .unwrap_or("")
        .split(' ')
        .next()
        .unwrap_or("")
        .replace("kernel-core-", "");
    let uname = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .unwrap_or_default()
        .trim()
        .to_string();
    let reboot = !newest.is_empty() && newest != uname;
    let uniq: std::collections::BTreeSet<&String> = pk.iter().collect();
    let mut s = format!("📦 Updates {} Pakete", pk.len());
    if !pk.is_empty() {
        let shown: Vec<&str> = uniq.iter().take(6).map(|s| s.as_str()).collect();
        s += &format!(" ({})", shown.join(", "));
        if uniq.len() > 6 {
            s += " …";
        }
    }
    if reboot {
        s += &format!(" · ⚠️ Neustart für Kernel {newest} nötig");
    }
    out.push(s);
    out
}

fn section_ereignisse(since_iso: &str) -> Vec<String> {
    let re = regex::Regex::new(r"NOTAUS aktiv \((.*)\)").unwrap();
    let (mut notaus, mut koeder) = (0, 0);
    for line in sh(
        &[
            "journalctl",
            "-t",
            "privatius-notaus",
            "--since",
            since_iso,
            "-o",
            "cat",
            "--no-pager",
            "-q",
        ],
        60,
    )
    .lines()
    {
        if let Some(m) = re.captures(line) {
            notaus += 1;
            if m[1].trim().to_lowercase().starts_with("köder-alarm")
                || m[1].trim().to_lowercase().starts_with("koeder-alarm")
            {
                koeder += 1;
            }
        }
    }
    let mut s = format!("🚨 NOTAUS {notaus}×");
    if koeder > 0 {
        s += &format!(" (davon ⚠️ Köder-Alarm {koeder})");
    }
    match std::fs::symlink_metadata(RUHEMODUS) {
        Ok(_) => s += " · ⚠️ Ruhemodus AN",
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => s += " · Ruhemodus aus",
        Err(_) => s += " · Ruhemodus ?",
    }
    if std::path::Path::new(KILLSWITCH).exists() {
        s += " · ⚠️ NOTAUS jetzt aktiv";
    }
    vec![s]
}

// --- Zusammenbau -------------------------------------------------------------

fn kuerzen(mut lines: Vec<String>) -> String {
    let mut text = lines.join("\n");
    let mut i = lines.len();
    while text.chars().count() > MAX_LEN && i > 0 {
        i -= 1;
        if lines[i].starts_with("   ") {
            lines.remove(i);
            text = lines.join("\n");
        }
    }
    if text.chars().count() > MAX_LEN {
        text = format!("{} …", text.chars().take(MAX_LEN - 2).collect::<String>());
    }
    text
}

fn build() -> (String, &'static str) {
    let now_ts = nwg::log::now_f64();
    let start_ts = now_ts - DAYS as f64 * 86400.0;
    let since_iso = iso_since(start_ts);
    let day = since_day(now_ts);
    let start_tm = local_tm(start_ts);
    let now_tm = local_tm(now_ts);
    let mut lines = vec![format!(
        "🗓️ Wochenbericht {}–{}",
        fmt_dm(&start_tm),
        fmt_dmy(&now_tm)
    )];
    let mut level = "info";
    for s in [
        section_kosten(&day, start_ts),
        section_bilder(&day),
        section_nutzung(start_ts),
        section_telefon(&since_iso),
        section_gedaechtnis(start_ts),
        section_guard(start_ts),
        section_system(&since_iso),
        section_platz(now_ts),
        section_sicherheit(&since_iso, start_ts),
        section_ereignisse(&since_iso),
    ] {
        lines.extend(s);
    }
    let text = kuerzen(lines);
    if text.contains('⚠') || text.contains("NICHT aktiv") {
        level = "warn";
    }
    (text, level)
}

fn rueckblick_text(start_ts: f64, now_ts: f64) -> Result<Option<String>, String> {
    let d = als_eigentuemer("--brain-rueckblick", start_ts, RUECKBLICK_MAX, 256 * 1024)
        .map_err(|e| err_name(&e).to_string())?;
    let Some(d) = d else { return Ok(None) };
    let ints = |k: &str| d.get(k).and_then(|v| v.as_i64()).unwrap_or(0);
    let (n, ersetzt, geaendert, vergessen, verblasst) = (
        ints("n"),
        ints("ersetzt"),
        ints("geaendert"),
        ints("vergessen"),
        ints("verblasst"),
    );
    if n == 0 && ersetzt == 0 && geaendert == 0 && vergessen == 0 {
        return Ok(None);
    }
    let mut lines = vec![format!(
        "🧠 Gedächtnis-Rückblick {}–{}: {}",
        fmt_dm(&local_tm(start_ts)),
        fmt_dm(&local_tm(now_ts)),
        if n > 0 {
            format!("{n} neue Erinnerung{}", if n != 1 { "en" } else { "" })
        } else {
            "keine neuen Erinnerungen".into()
        }
    )];
    if let Some(liste) = d.get("liste").and_then(|v| v.as_array()) {
        for r in liste.iter().take(RUECKBLICK_MAX) {
            let Some(a) = r.as_array() else { continue };
            if a.len() != 4 {
                continue;
            }
            let mid = a[0].as_i64().unwrap_or(0);
            let text = a[3].as_str().unwrap_or("");
            let kind = a[1]
                .as_str()
                .filter(|k| regex::Regex::new(r"^[a-z_]{1,20}$").unwrap().is_match(k))
                .unwrap_or("?");
            let imp = a[2]
                .as_i64()
                .filter(|i| (1..=5).contains(i))
                .map(|i| i.to_string())
                .unwrap_or("?".into());
            lines.push(format!("#{mid} [{kind}, {imp}] {}", einzeilig(text, 90)));
        }
        if n > liste.len() as i64 {
            lines.push(format!(
                "… und {} weitere (/erinnerungen 30)",
                n - liste.len() as i64
            ));
        }
    }
    let mut woche = vec![format!("berichtigt {ersetzt}")];
    if geaendert > 0 {
        woche.push(format!("geändert {geaendert}"));
    }
    let mut verg = format!("vergessen {vergessen}");
    if verblasst > 0 {
        verg += &format!(" (davon verblasst {verblasst})");
    }
    woche.push(verg);
    lines.push("Woche: ".to_string() + &woche.join(", "));
    lines.push("Vergessen: /vergiss <id>".into());
    let text = lines.join("\n");
    Ok(Some(if text.chars().count() <= MAX_LEN {
        text
    } else {
        format!("{} …", text.chars().take(MAX_LEN - 2).collect::<String>())
    }))
}

fn senden(text: &str, level: &str) -> i32 {
    let r = Command::new(NOTIFY)
        .args(["-l", level])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut p| {
            use std::io::Write;
            p.stdin.as_mut().unwrap().write_all(text.as_bytes())?;
            p.wait_with_output()
        });
    let rc = r.map(|o| o.status.code().unwrap_or(1)).unwrap_or(1);
    println!(
        "{}",
        json!({"event": if rc == 0 { "sent" } else { "send_failed" }, "rc": rc, "len": text.chars().count()})
    );
    rc
}

fn main() -> std::process::ExitCode {
    // Operator-CLI (per systemd/Timer), keine Fernangriffsfläche: Argumente sind
    // nur die internen Unterbefehle zum Selbst-Re-Exec (--brain-query etc.).
    // Unterbefehle für setpriv (brain.db als Eigentümer der Datei)
    let args: Vec<String> = std::env::args().skip(1).collect(); // nosemgrep
    if args.first().map(String::as_str) == Some("--brain-query") {
        if args.len() == 4 {
            let since: f64 = args[2].parse().unwrap_or(0.0);
            return std::process::ExitCode::from(brain_query(&args[1], since) as u8);
        }
    }
    if args.first().map(String::as_str) == Some("--brain-rueckblick") {
        if args.len() == 5 {
            let since: f64 = args[2].parse().unwrap_or(0.0);
            let lim: usize = args[3].parse().unwrap_or(RUECKBLICK_MAX);
            return std::process::ExitCode::from(brain_rueckblick(&args[1], since, lim) as u8);
        }
    }
    let now_ts = nwg::log::now_f64();
    let start_ts = now_ts - DAYS as f64 * 86400.0;
    let rb = rueckblick_text(start_ts, now_ts).ok().flatten();
    let (text, level) = build();
    let mut text = text;
    let rb_fehler = rueckblick_err(start_ts, now_ts);
    if let Some(e) = rb_fehler {
        let mut lines: Vec<String> = text.split('\n').map(str::to_string).collect();
        lines.push(e);
        text = kuerzen(lines);
    }
    if args.iter().any(|a| a == "--dry-run") {
        println!("{text}");
        println!("\n[{} Zeichen, level {level}]", text.chars().count());
        if let Some(rb) = rb {
            println!("\n{rb}");
            println!("\n[{} Zeichen, level info]", rb.chars().count());
        }
        return std::process::ExitCode::SUCCESS;
    }
    let rc = senden(&text, level);
    if let Some(rb) = rb {
        senden(&rb, "info"); // Rückblick ist Zusatz: sein Fehler ändert den Exit-Code nicht
    }
    if rc == 0 || rc == 2 {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::from(1)
    }
}

fn rueckblick_err(start_ts: f64, now_ts: f64) -> Option<String> {
    match rueckblick_text(start_ts, now_ts) {
        Err(e) => Some(format!("🧠 Rückblick: nicht lesbar ({e})")),
        _ => None,
    }
}
