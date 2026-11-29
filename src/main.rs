//! email_broker 1.0 — schmaler E-Mail-Gateway (Senden an feste Empfaenger, Empfangen nur lesend).
//! Muster wie signal-broker: keine Empfaengeradresse in der Anfrage, SO_PEERCRED-Auth,
//! Spool mit Retry, inhaltsfreies Audit. Nur senden und lesen — kein Loeschen, keine Anhänge.
//!
//! Protokoll (Unix-Socket, JSON pro Zeile, Antwort JSON pro Zeile):
//!   {"op": "ping"}
//!   {"op": "send", "text": "...", "level": "info"|"warn"|"alarm", "subject": "optional"}
//!   {"op": "overview", "limit": 10}
//!   {"op": "read", "uid": 123}
//!
//! Secrets: EMAIL_SECRETS_DIR (oder CREDENTIALS_DIRECTORY) mit smtp-password / imap-password.
//! Config:   EMAIL_BROKER_CONFIG (JSON), Schluessel siehe defaults().

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const VERSION: &str = "1.0.0";

fn defaults() -> Value {
    json!({
        "listen_socket": "/run/sockets/email.sock",
        "allowed_uids": [1000],
        "host_tag": "privatius",
        "max_request_bytes": 65536,
        "max_len": 8000,
        "sender_name": "privatius",
        "sender_addr": null,
        "recipients": [],
        "smtp": {"host": null, "port": 587, "mode": "starttls", "user": null},
        "imap": {"host": null, "port": 993, "mode": "tls", "user": null},
        "spool_dir": null,
        "spool_max_age_s": 7 * 86400,
        "overview_max": 25,
        "rate": {"per_hour": 20, "capacity": 5},
        "allow_insecure_for_tests": false
    })
}

fn merge(base: &Value, over: &Value) -> Value {
    match (base, over) {
        (Value::Object(b), Value::Object(o)) => {
            let mut out = b.clone();
            for (k, v) in o {
                out.insert(k.clone(), merge(out.get(k).unwrap_or(&Value::Null), v));
            }
            Value::Object(out)
        }
        _ => over.clone(),
    }
}

fn load_config() -> Result<Value, String> {
    let p = std::env::var("EMAIL_BROKER_CONFIG")
        .map_err(|_| "EMAIL_BROKER_CONFIG fehlt".to_string())?;
    let raw = std::fs::read_to_string(&p).map_err(|e| e.to_string())?;
    let user: Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    let cfg = merge(&defaults(), &user);
    let sa = cfg["sender_addr"].as_str().unwrap_or("");
    if sa.is_empty() {
        return Err("sender_addr fehlt (Pflicht)".into());
    }
    let rcpt = cfg["recipients"].as_array().cloned().unwrap_or_default();
    if rcpt.is_empty() || rcpt.iter().any(|r| r.as_str().map(|s| s.is_empty()).unwrap_or(true)) {
        return Err("recipients fehlt (Pflicht, feste Empfaenger)".into());
    }
    Ok(cfg)
}

fn read_secret(name: &str) -> Option<String> {
    let d = std::env::var("EMAIL_SECRETS_DIR")
        .or_else(|_| std::env::var("CREDENTIALS_DIRECTORY")).ok()?;
    let p = Path::new(&d).join(name);
    std::fs::read_to_string(p).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn b64(s: &str) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let b = s.as_bytes();
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = ((c[0] as u32) << 16)
            | ((*c.get(1).unwrap_or(&0) as u32) << 8)
            | (*c.get(2).unwrap_or(&0) as u32);
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if c.len() > 1 { T[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if c.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
    }
    out
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn now_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis()
}

struct Log;

impl Log {
    fn ev(event: &str, kw: Value) {
        let rec = json!({"ts": now_ms(), "event": event, "v": 1, "kw": kw});
        eprintln!("{rec}");
    }
}

// --- TCP/TLS-Stream ---------------------------------------------------------------------------

enum Sock {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl Read for Sock {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Sock::Plain(s) => s.read(buf),
            Sock::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Sock {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Sock::Plain(s) => s.write(buf),
            Sock::Tls(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Sock::Plain(s) => s.flush(),
            Sock::Tls(s) => s.flush(),
        }
    }
}

fn tls_wrap(stream: TcpStream, host: &str) -> Result<Sock, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = host.to_string().try_into().map_err(|e| format!("servername: {e:?}"))?;
    let conn = rustls::ClientConnection::new(std::sync::Arc::new(cfg), server)
        .map_err(|e| e.to_string())?;
    Ok(Sock::Tls(Box::new(rustls::StreamOwned::new(conn, stream))))
}

// --- SMTP --------------------------------------------------------------------------------------

// Der BufReader-Umbau oben ist zu umstaendlich — deshalb hier die echte Implementierung
// mit einem einzigen ownschaftlichen Sock pro Verbindung:

struct Conn {
    sock: Sock,
}

impl Conn {
    fn new(host: &str, port: u16, mode: &str) -> Result<Conn, String> {
        let plain = TcpStream::connect((host, port)).map_err(|e| e.to_string())?;
        let sock = Sock::Plain(plain);
        Ok(Conn { sock })
    }

    fn send(&mut self, line: &str) -> Result<(), String> {
        self.sock.write_all(format!("{line}\r\n").as_bytes()).map_err(|e| e.to_string())
    }

    fn read_line(&mut self) -> Result<String, String> {
        let mut b = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let n = self.sock.read(&mut byte).map_err(|e| e.to_string())?;
            if n == 0 || byte[0] == b'\n' {
                break;
            }
            if byte[0] != b'\r' {
                b.push(byte[0]);
            }
        }
        String::from_utf8(b).map_err(|e| e.to_string())
    }

    fn read_until(&mut self, codes: &[&str]) -> Result<Vec<String>, String> {
        let mut lines = Vec::new();
        loop {
            let l = self.read_line()?;
            let done = codes.iter().any(|c| l.starts_with(c))
                && l.chars().nth(3) != Some('-');
            lines.push(l);
            if done {
                return Ok(lines);
            }
        }
    }

    fn starttls(&mut self, host: &str) -> Result<(), String> {
        let stream = match std::mem::replace(&mut self.sock, Sock::Plain(TcpStream::connect(("127.0.0.1", 1)).unwrap())) {
            Sock::Plain(s) => s,
            _ => return Err("STARTTLS: bereits TLS".into()),
        };
        self.sock = tls_wrap(stream, host)?;
        Ok(())
    }

    fn read_literal(&mut self, n: usize) -> Result<String, String> {
        let mut buf = vec![0u8; n];
        let mut read = 0;
        while read < n {
            let r = self.sock.read(&mut buf[read..]).map_err(|e| e.to_string())?;
            if r == 0 {
                return Err("literal unvollstaendig".into());
            }
            read += r;
        }
        Ok(String::from_utf8_lossy(&buf).to_string())
    }
}

fn smtp_send(cfg: &Value, subject: &str, body: &str) -> Result<(), String> {
    let s = &cfg["smtp"];
    let host = s["host"].as_str().unwrap_or("127.0.0.1");
    let port = s["port"].as_u64().unwrap_or(587) as u16;
    let mode = s["mode"].as_str().unwrap_or("starttls");
    if host.is_empty() {
        return Err("smtp.host fehlt".into());
    }
    let mut c = Conn::new(host, port, mode)?;
    c.read_until(&["220"])?;
    let ehlo = format!("EHLO {}", cfg["host_tag"].as_str().unwrap_or("privatius"));
    c.send(&ehlo)?;
    let caps = c.read_until(&["250"])?;
    let has_starttls = caps.iter().any(|l| l.to_uppercase().contains("STARTTLS"));
    if mode == "starttls" {
        if !has_starttls {
            return Err("STARTTLS vom Relay nicht angeboten".into());
        }
        c.send("STARTTLS")?;
        c.read_until(&["220"])?;
        c.starttls(host)?;
        c.send(&ehlo)?;
        c.read_until(&["250"])?;
    }
    if let Some(user) = s["user"].as_str() {
        if let Some(pass) = read_secret("smtp-password") {
            c.send(&format!("AUTH LOGIN"))?;
            c.read_until(&["334"])?;
            c.send(&b64(user))?;
            c.read_until(&["334"])?;
            c.send(&b64(&pass))?;
            c.read_until(&["235"])?;
        }
    }
    c.send(&format!("MAIL FROM:<{}>", cfg["sender_addr"].as_str().unwrap_or("")))?;
    c.read_until(&["250"])?;
    for r in cfg["recipients"].as_array().unwrap() {
        c.send(&format!("RCPT TO:<{}>", r.as_str().unwrap_or("")))?;
        c.read_until(&["250"])?;
    }
    c.send("DATA")?;
    c.read_until(&["354"])?;
    let from = format!("{}: {} <{}>", "From",
        cfg["sender_name"].as_str().unwrap_or("privatius"), cfg["sender_addr"].as_str().unwrap_or(""));
    let to = format!("To: {}", cfg["recipients"].as_array().unwrap()
        .iter().map(|r| format!("<{}>", r.as_str().unwrap_or(""))).collect::<Vec<_>>().join(", "));
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let days = secs / 86400;
    let (y, mo, d) = civil_from_days(days as i64);
    let months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let date = format!("Date: {d:02} {} {y} {:02}:{:02}:{:02} +0000",
        months[(mo as usize - 1).min(11)], (secs % 86400) / 3600, (secs % 3600) / 60, secs % 60);
    let mut data = String::new();
    for l in [from, to, format!("Subject: {subject}"), date, "MIME-Version: 1.0".to_string(),
              "Content-Type: text/plain; charset=UTF-8".to_string()] {
        data.push_str(&l);
        data.push_str("\r\n");
    }
    data.push_str("\r\n");
    for l in body.lines() {
        let l = l.replace('\r', "").replace('\n', "");
        // SMTP-Dot-Stuffing: Zeile mit fuehrendem Punkt verdoppeln (RFC 5321 4.5.2)
        if l.starts_with('.') {
            data.push('.');
        }
        data.push_str(&l);
        data.push_str("\r\n");
    }
    data.push_str(".\r\n");
    c.sock.write_all(data.as_bytes()).map_err(|e| e.to_string())?;
    c.read_until(&["250"])?;
    c.send("QUIT")?;
    let _ = c.read_until(&["221"]);
    Ok(())
}

// --- IMAP (nur lesend) --------------------------------------------------------------------------

fn imap_connect(cfg: &Value) -> Result<(Conn, String), String> {
    let s = &cfg["imap"];
    let host = s["host"].as_str().unwrap_or("");
    if host.is_empty() {
        return Err("imap.host fehlt".into());
    }
    let port = s["port"].as_u64().unwrap_or(993) as u16;
    let mode = s["mode"].as_str().unwrap_or("tls").to_string();
    let mut c = Conn::new(host, port, &mode)?;
    if mode == "starttls" {
        c.read_line()?;
        c.send("A0 STARTTLS")?;
        c.read_until(&["A0"])?;
        c.starttls(host)?;
    } else {
        if mode == "tls" {
            c.starttls(host)?;
        }
        c.read_line()?;
    }
    let user = s["user"].as_str().unwrap_or("");
    let pass = read_secret("imap-password").unwrap_or_default();
    let tag = "A1";
    c.send(&format!("{tag} LOGIN {user} {pass}"))?;
    let resp = c.read_until(&[tag])?;
    if resp.iter().any(|l| l.contains(" OK")) {
        Ok((c, "A".to_string()))
    } else {
        Err(format!("IMAP-Login abgelehnt: {resp:?}"))
    }
}

fn imap_read_line(c: &mut Conn) -> Result<String, String> {
    c.read_line()
}

fn imap_overview(cfg: &Value, limit: usize) -> Result<Value, String> {
    let (mut c, _) = imap_connect(cfg)?;
    c.send("A2 SELECT INBOX")?;
    let resp = c.read_until(&["A2"])?;
    let exists = resp.iter().find_map(|l| {
        let p: Vec<&str> = l.split(' ').collect();
        if p.len() >= 3 && p[2] == "EXISTS" {
            p[1].parse::<usize>().ok()
        } else { None }
    }).unwrap_or(0);
    let mut out = Vec::new();
    if exists > 0 {
        let start = exists.saturating_sub(limit) + 1;
        c.send(&format!("A3 FETCH {start}:* (UID BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])"))?;
        loop {
            let l = imap_read_line(&mut c)?;
            if l.starts_with("A3 ") {
                break;
            }
            let Some(uidp) = l.find("UID ") else { continue };
            let uid: String = l[uidp + 4..].chars().take_while(|c| c.is_ascii_digit()).collect();
            let Some(lp) = l.find('{') else { continue };
            let n: usize = l[lp + 1..].chars().take_while(|c| c.is_ascii_digit()).collect::<String>()
                .parse().unwrap_or(0);
            let headers = c.read_literal(n)?;
            let _ = imap_read_line(&mut c)?;   // Abschluss ")"
            let mut from = String::new();
            let mut subject = String::new();
            let mut date = String::new();
            for h in headers.lines() {
                let hl = h.to_lowercase();
                if hl.starts_with("from:") { from = h[5..].trim().to_string(); }
                else if hl.starts_with("subject:") { subject = h[8..].trim().to_string(); }
                else if hl.starts_with("date:") { date = h[5..].trim().to_string(); }
            }
            out.push(json!({"uid": uid, "from": from, "subject": subject, "date": date}));
        }
    }
    c.send("A4 LOGOUT")?;
    let _ = c.read_until(&["A4"]);
    Ok(json!({"ok": true, "messages": out}))
}

fn imap_read(cfg: &Value, uid: &str) -> Result<Value, String> {
    let (mut c, _) = imap_connect(cfg)?;
    c.send("A2 SELECT INBOX")?;
    c.read_until(&["A2"])?;
    c.send(&format!("A3 UID FETCH {uid} (BODY.PEEK[])"))?;
    let mut headers = String::new();
    let mut body = String::new();
    let mut in_body = false;
    loop {
        let l = imap_read_line(&mut c)?;
        if l.starts_with("A3 ") {
            break;
        }
        if !in_body {
            if let Some(lp) = l.find('{') {
                let n: usize = l[lp + 1..].chars().take_while(|c| c.is_ascii_digit())
                    .collect::<String>().parse().unwrap_or(0);
                let raw = c.read_literal(n)?;
                let _ = imap_read_line(&mut c)?;
                let mut parts = raw.splitn(2, "\r\n\r\n");
                headers = parts.next().unwrap_or("").to_string();
                body = parts.next().unwrap_or("").to_string();
                in_body = true;
                continue;
            }
        }
    }
    let mut from = String::new();
    let mut subject = String::new();
    let mut date = String::new();
    for h in headers.lines() {
        let hl = h.to_lowercase();
        if hl.starts_with("from:") { from = h[5..].trim().to_string(); }
        else if hl.starts_with("subject:") { subject = h[8..].trim().to_string(); }
        else if hl.starts_with("date:") { date = h[5..].trim().to_string(); }
    }
    c.send("A4 LOGOUT")?;
    let _ = c.read_until(&["A4"]);
    Ok(json!({"ok": true, "uid": uid, "from": from, "subject": subject, "date": date,
              "text": body.trim().to_string()}))
}

// --- Broker -------------------------------------------------------------------------------------

struct Rate {
    tokens: f64,
    last: std::time::Instant,
}

fn peer_uid(s: &UnixStream) -> u32 {
    unsafe {
        let mut cred: libc::ucred = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED,
                         &mut cred as *mut libc::ucred as *mut libc::c_void, &mut len);
        cred.uid
    }
}

fn spool_write(dir: &str, id: &str, level: &str, subject: &str, text: &str) -> Result<(), String> {
    let path = Path::new(dir).join(format!("{id}.json"));
    let rec = json!({"id": id, "ts": now_ms(), "level": level, "subject": subject, "text": text});
    let tmp = Path::new(dir).join(format!(".{id}.tmp"));
    std::fs::write(&tmp, rec.to_string()).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &path).map_err(|e| e.to_string())
}

fn spool_retry(cfg: &Value) {
    let Some(dir) = cfg["spool_dir"].as_str().map(str::to_string) else { return };
    let cfg = cfg.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(60));
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for e in entries.flatten() {
            let p = e.path();
            if p.extension().map(|x| x != "json").unwrap_or(true) {
                continue;
            }
            let Ok(raw) = std::fs::read_to_string(&p) else { continue };
            let Ok(rec) = serde_json::from_str::<Value>(&raw) else { continue };
            if now_ms() as u64 > rec["ts"].as_u64().unwrap_or(0) + (cfg["spool_max_age_s"].as_u64().unwrap_or(604800) * 1000) {
                let _ = std::fs::remove_file(&p);
                Log::ev("spool_expired", json!({"id": rec["id"]}));
                continue;
            }
            match smtp_send(&cfg, rec["subject"].as_str().unwrap_or(""), rec["text"].as_str().unwrap_or("")) {
                Ok(()) => {
                    let _ = std::fs::remove_file(&p);
                    Log::ev("spool_sent", json!({"id": rec["id"]}));
                }
                Err(e) => Log::ev("spool_retry_failed", json!({"id": rec["id"], "err": e})),
            }
        }
    });
}

fn main() {
    let cfg = match load_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("config ungueltig: {e}");
            std::process::exit(1);
        }
    };
    let sock_path = cfg["listen_socket"].as_str().unwrap_or("/run/sockets/email.sock").to_string();
    if let Some(dir) = Path::new(&sock_path).parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::remove_file(&sock_path);
    let listener = match UnixListener::bind(&sock_path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("socket {sock_path}: {e}");
            std::process::exit(1);
        }
    };
    println!("email_broker {VERSION} listening on {sock_path}");
    Log::ev("startup", json!({"version": VERSION, "recipients": cfg["recipients"].as_array().map(|a| a.len())}));
    spool_retry(&cfg);
    let rate = std::sync::Arc::new(Mutex::new(Rate { tokens: 5.0, last: std::time::Instant::now() }));
    let sent_total = std::sync::Arc::new(AtomicU64::new(0));
    for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        let cfg = cfg.clone();
        let uid = peer_uid(&s);
        let rate = rate.clone();
        let sent = sent_total.clone();
        std::thread::spawn(move || {
            let allowed = cfg["allowed_uids"].as_array().map(|a| a.iter()
                .filter_map(|v| v.as_u64()).any(|v| v == uid as u64)).unwrap_or(false);
            let line = {
                let mut buf = String::new();
                if s.read_to_string(&mut buf).is_err() {
                    return;
                }
                buf
            };
            let resp: Value = if !allowed {
                Log::ev("reject", json!({"uid": uid, "why": "uid"}));
                json!({"ok": false, "error": "nicht berechtigt"})
            } else {
                match serde_json::from_str::<Value>(line.trim()) {
                    Ok(req) => dispatch(&cfg, req, uid, &rate, &sent),
                    Err(_) => json!({"ok": false, "error": "kein gueltiges JSON"}),
                }
            };
            let _ = s.write_all((resp.to_string() + "\n").as_bytes());
        });
    }
}

fn dispatch(cfg: &Value, req: Value, uid: u32, rate: &Mutex<Rate>, sent: &AtomicU64) -> Value {
    let op = req["op"].as_str().unwrap_or("");
    match op {
        "ping" => json!({"ok": true, "version": VERSION}),
        "send" => {
            let text = req["text"].as_str().unwrap_or("").to_string();
            let level = req["level"].as_str().unwrap_or("info").to_string();
            if !["info", "warn", "alarm"].contains(&level.as_str()) {
                return json!({"ok": false, "error": "level muss info, warn oder alarm sein"});
            }
            if text.trim().is_empty() {
                return json!({"ok": false, "error": "text fehlt"});
            }
            let text: String = text.chars().take(cfg["max_len"].as_u64().unwrap_or(8000) as usize).collect();
            let subject = req["subject"].as_str().unwrap_or("")
                .chars().take(120).collect::<String>();
            let subject = if subject.is_empty() {
                format!("[{}] {}", cfg["host_tag"].as_str().unwrap_or("privatius"),
                        level.to_uppercase())
            } else { subject };
            {
                let mut r = rate.lock().unwrap();
                let now = std::time::Instant::now();
                r.tokens = (r.tokens + now.duration_since(r.last).as_secs_f64()
                    * cfg["rate"]["per_hour"].as_f64().unwrap_or(20.0) / 3600.0)
                    .min(cfg["rate"]["capacity"].as_f64().unwrap_or(5.0));
                r.last = now;
                if r.tokens < 1.0 {
                    Log::ev("suppressed", json!({"uid": uid, "why": "rate"}));
                    return json!({"ok": false, "error": "Rate-Limit, unterdrückt", "suppressed": true});
                }
                r.tokens -= 1.0;
            }
            let id = format!("{:x}", now_ms() as u64 ^ rand_simple());
            if let Some(dir) = cfg["spool_dir"].as_str() {
                if let Err(e) = spool_write(dir, &id, &level, &subject, &text) {
                    Log::ev("spool_error", json!({"err": e}));
                }
            }
            match smtp_send(cfg, &subject, &text) {
                Ok(()) => {
                    sent.fetch_add(1, Ordering::Relaxed);
                    Log::ev("sent", json!({"uid": uid, "level": level, "id": id, "len": text.len()}));
                    json!({"ok": true, "id": id, "sent": true})
                }
                Err(e) => {
                    Log::ev("send_failed", json!({"uid": uid, "id": id, "err": e}));
                    if cfg["spool_dir"].as_str().is_some() {
                        json!({"ok": true, "id": id, "sent": false, "queued": true})
                    } else {
                        json!({"ok": false, "error": format!("SMTP: {e}")})
                    }
                }
            }
        }
        "overview" => {
            let limit = req["limit"].as_u64().unwrap_or(10).min(cfg["overview_max"].as_u64().unwrap_or(25)) as usize;
            match imap_overview(cfg, limit) {
                Ok(v) => v,
                Err(e) => {
                    Log::ev("imap_error", json!({"op": "overview", "err": e}));
                    json!({"ok": false, "error": e})
                }
            }
        }
        "read" => {
            let uidm = req["uid"].as_str().unwrap_or("").to_string();
            if uidm.is_empty() || !uidm.chars().all(|c| c.is_ascii_digit()) {
                return json!({"ok": false, "error": "uid fehlt/ungültig"});
            }
            match imap_read(cfg, &uidm) {
                Ok(v) => v,
                Err(e) => {
                    Log::ev("imap_error", json!({"op": "read", "err": e}));
                    json!({"ok": false, "error": e})
                }
            }
        }
        _ => json!({"ok": false, "error": "unbekannte Operation"}),
    }
}

fn rand_simple() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().subsec_nanos() as u64
}
