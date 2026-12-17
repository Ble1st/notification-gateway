//! # privatius-signal-setpin — Signal-PIN (Registrierungssperre) setzen/entfernen
//!
//! Rust-Portierung von `sbin/privatius-signal-setpin` (drop-in: gleiche
//! Aufrufe, gleiche Ausgaben). Ziel: `/usr/local/sbin/privatius-signal-setpin`.
//!
//! Warum: Eine Telefonnummer ist kein sicherer Besitznachweis. Wer die Nummer
//! übernimmt (SIM-Tausch, abgefangene SMS, Rufumleitung für den Sprachanruf-
//! Code), kann den Signal-Account des Servers auf einem eigenen Gerät NEU
//! REGISTRIEREN: dann gehen alle Alarme an ihn. Mit Registrierungssperre
//! verlangt Signal bei einer Neuregistrierung zusätzlich diese PIN. Grenze
//! (Signal-Regel): die Sperre verfällt nach 7 Tagen Inaktivität — signal-cli
//! läuft als Daemon und hält den Account aktiv.
//!
//! ## Schnittstelle zu signal-cli
//! Direkter JSON-RPC über den Unix-Socket (`/run/signal-cli/socket`) als root:
//! `setPin`/`removePin` mit einer JSON-Zeile; receive-Notifications auf
//! derselben Verbindung werden übersprungen (Zeilen mit fremdem `id`). Hermes
//! kann setPin/removePin nicht: der signal-rpc-filter sperrt beide Methoden
//! immer (mit Alarm).
//!
//! Sicherheit: PIN nur vom Terminal (`/dev/tty`) ohne Echo; nie als Argument,
//! nie aus der Umgebung, nie aus einer Pipe. Die PIN steht in keiner Ausgabe
//! und keinem Log; Fehlertexte von signal-cli werden gekürzt.
//!
//! Aufruf (als root): `privatius-signal-setpin [--remove] [--socket PFAD]
//! [--account +49…]`.

use std::io::Write;
use std::os::unix::net::UnixStream;

const SOCK: &str = "/run/signal-cli/socket";
const TIMEOUT: u64 = 90; // setPin spricht mit den Signal-Servern (SVR): kann dauern
const MIN_LEN: usize = 6;
const MAX_LEN: usize = 64;

/// Eine Zeile vom Terminal ohne Echo. Kein TTY → Abbruch (kein Rückfall auf stdin).
fn read_secret(prompt: &str) -> Result<String, String> {
    let ctty = std::ffi::CString::new("/dev/tty").unwrap();
    // SAFETY: open() auf die Konstante /dev/tty, liefert nur einen fd.
    let fd = unsafe { libc::open(ctty.as_ptr(), libc::O_RDWR | libc::O_NOCTTY) }; // nosemgrep
    if fd < 0 {
        return Err(
            "Abbruch: kein Terminal (/dev/tty). Die PIN wird nur interaktiv gelesen.".into(),
        );
    }
    // SAFETY: termios-Zugriffe nutzen lokal angelegte, korrekt dimensionierte  // nosemgrep: unsafe-usage
    // Strukturen; fd gehört exklusiv diesem Block (from_raw_fd übergibt ihn an
    // die File-Wrapper, die ihn beim Drop schließen).
    unsafe {
        let mut old: libc::termios = std::mem::zeroed();
        if libc::isatty(fd) != 1 || libc::tcgetattr(fd, &mut old) != 0 {
            libc::close(fd);
            return Err("Abbruch: /dev/tty ist kein Terminal.".into());
        }
        let mut new = old;
        new.c_lflag &= !(libc::ECHO | libc::ECHONL);
        libc::tcsetattr(fd, libc::TCSAFLUSH, &new);
        let wfd = libc::dup(fd);
        let mut w = std::fs::File::from_raw_fd(wfd);
        let _ = w.write_all(prompt.as_bytes());
        let mut r = std::fs::File::from_raw_fd(fd);
        let mut buf = Vec::new();
        let mut chunk = [0u8; 256];
        while !buf.ends_with(b"\n") && buf.len() < 1024 {
            let n = match r.read(&mut chunk) {
                Ok(n) => n,
                Err(_) => break,
            };
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        libc::tcsetattr(fd, libc::TCSAFLUSH, &old);
        let _ = w.write_all(b"\n");
        drop(r);
        drop(w);
        String::from_utf8(buf)
            .map(|s| s.trim_end_matches(['\r', '\n']).to_string())
            .map_err(|_| "Abbruch: Eingabe ist kein UTF-8.".into())
    }
}

use std::io::Read;
use std::os::unix::io::FromRawFd;

/// PIN-Qualität: Länge, keine Leerzeichen am Rand/Steuerzeichen, keine
/// einfachen Zahlenfolgen.
fn pin_problem(pin: &str) -> Option<String> {
    if !(MIN_LEN..=MAX_LEN).contains(&pin.chars().count()) {
        return Some(format!(
            "PIN muss {MIN_LEN} bis {MAX_LEN} Zeichen haben (Signal selbst verlangt mindestens 4)."
        ));
    }
    if pin != pin.trim() || pin.chars().any(|c| c.is_control()) {
        return Some("PIN ohne Leerzeichen am Anfang/Ende und ohne Steuerzeichen.".into());
    }
    if pin.chars().all(|c| c.is_ascii_digit())
        && (pin.chars().collect::<std::collections::HashSet<_>>().len() == 1
            || pin == "0123456789012345678909876543210"
            || "0123456789012345678909876543210".contains(pin))
    {
        return Some("PIN zu einfach (gleiche Ziffern oder Zahlenfolge).".into());
    }
    None
}

/// Eine JSON-RPC-Anfrage an signal-cli; receive-Notifications auf derselben
/// Verbindung werden übersprungen. Fehlertext von signal-cli wird gekürzt.
fn rpc(
    sock_path: &str,
    method: &str,
    params: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    let rid = format!(
        "setpin-{}-{}",
        std::process::id(),
        nwg::log::now_f64() as u64
    );
    let req = serde_json::json!({"jsonrpc": "2.0", "id": rid, "method": method, "params": params});
    let mut s = UnixStream::connect(sock_path)
        .map_err(|_| format!("signal-cli nicht erreichbar ({sock_path}). Läuft signal-cli-daemon.service? Als root aufgerufen?"))?;
    s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .ok();
    let mut line = req.to_string().into_bytes();
    line.push(b'\n');
    s.write_all(&line).map_err(|e| e.to_string())?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(TIMEOUT);
    let mut buf: Vec<u8> = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return Err(format!("keine Antwort von signal-cli in {TIMEOUT} s — Ergebnis unbekannt, Journal von signal-cli-daemon prüfen."));
        }
        s.set_read_timeout(Some(left)).ok();
        let mut chunk = [0u8; 65536];
        match s.read(&mut chunk) {
            Ok(0) => {
                return Err(
                    "signal-cli hat die Verbindung geschlossen — Ergebnis unbekannt.".into(),
                )
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue
            }
            Err(e) => return Err(e.to_string()),
        }
        while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = buf.drain(..=pos).collect();
            let Ok(msg) = serde_json::from_slice::<serde_json::Value>(&line[..line.len() - 1])
            else {
                continue;
            };
            if msg.get("id").and_then(|v| v.as_str()) != Some(&rid) {
                continue; // z. B. eingehende Nachrichten (receive)
            }
            if let Some(err) = msg.get("error") {
                let text = err.get("message").and_then(|m| m.as_str()).unwrap_or("");
                let clean: String = text
                    .chars()
                    .map(|c| if c.is_control() { ' ' } else { c })
                    .take(300)
                    .collect();
                return Err(format!(
                    "signal-cli meldet einen Fehler (Code {}): {}",
                    err.get("code").map(|c| c.to_string()).unwrap_or("?".into()),
                    clean
                ));
            }
            return Ok(msg.get("result").cloned().unwrap_or(serde_json::json!({})));
        }
        if buf.len() > 8 * 1024 * 1024 {
            buf.clear();
        }
    }
}

fn main() -> std::process::ExitCode {
    // Operator-CLI (sudo/interaktiv): Argumente sind auf die feste Positivliste
    // (--remove/--socket/--account) geprüft, account zudem per E.164-Regex validiert.
    let args: Vec<String> = std::env::args().skip(1).collect(); // nosemgrep
    let mut remove = false;
    let mut socket = SOCK.to_string();
    let mut account: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--remove" => {
                remove = true;
                i += 1;
            }
            "--socket" if i + 1 < args.len() => {
                socket = args[i + 1].clone();
                i += 2;
            }
            "--account" if i + 1 < args.len() => {
                account = Some(args[i + 1].clone());
                i += 2;
            }
            _ => {
                eprintln!(
                    "Aufruf: privatius-signal-setpin [--remove] [--socket PFAD] [--account +49…]"
                );
                return std::process::ExitCode::from(2);
            }
        }
    }
    // SAFETY: geteuid() liest nur die effektive uid des Prozesses, keine Zeiger.  // nosemgrep: unsafe-usage
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("Bitte als root aufrufen (sudo): nur root erreicht den Socket von signal-cli.");
        return std::process::ExitCode::from(2);
    }
    let mut params = serde_json::json!({});
    if let Some(a) = &account {
        if !regex::Regex::new(r"^\+[1-9]\d{6,14}$").unwrap().is_match(a) {
            eprintln!("--account muss eine E.164-Nummer sein (+49…).");
            return std::process::ExitCode::from(2);
        }
        params["account"] = serde_json::json!(a);
    }
    if remove {
        println!("Registrierungssperre ENTFERNEN. Danach kann jeder, der die Nummer des Bot-Accounts übernimmt (SIM-Tausch, SMS-Code), den Account neu registrieren.");
        match read_secret("Zum Bestätigen ENTFERNEN eingeben: ") {
            Ok(s) if s == "ENTFERNEN" => {}
            Ok(_) => {
                println!("Abgebrochen, nichts geändert.");
                return std::process::ExitCode::from(1);
            }
            Err(e) => {
                eprintln!("{e}");
                return std::process::ExitCode::from(1);
            }
        }
        if let Err(e) = rpc(&socket, "removePin", &params) {
            eprintln!("{e}");
            return std::process::ExitCode::from(1);
        }
        println!(
            "OK: Registrierungssperre entfernt (removePin). Neu setzen: privatius-signal-setpin"
        );
        return std::process::ExitCode::SUCCESS;
    }
    println!("Registrierungssperre (Signal-PIN) für den Bot-Account setzen.\n  Schützt gegen Neuregistrierung der Nummer durch Fremde (SIM-Tausch, abgefangene SMS).\n  Verfällt nach 7 Tagen Inaktivität des Accounts (Signal-Regel) — signal-cli hält ihn aktiv.\n  PIN im Passwortmanager ablegen: sie wird für eine eigene Neuregistrierung gebraucht.\n  {MIN_LEN}-{MAX_LEN} Zeichen, Buchstaben erlaubt. Entfernen: privatius-signal-setpin --remove");
    let pin = match read_secret("Neue PIN: ") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return std::process::ExitCode::from(1);
        }
    };
    if let Some(p) = pin_problem(&pin) {
        eprintln!("Abbruch: {p}");
        return std::process::ExitCode::from(1);
    }
    match read_secret("PIN wiederholen: ") {
        Ok(p) if p == pin => {}
        Ok(_) => {
            eprintln!("Abbruch: die Eingaben stimmen nicht überein, nichts geändert.");
            return std::process::ExitCode::from(1);
        }
        Err(e) => {
            eprintln!("{e}");
            return std::process::ExitCode::from(1);
        }
    }
    params["pin"] = serde_json::json!(pin);
    let res = rpc(&socket, "setPin", &params);
    params.as_object_mut().unwrap().remove("pin");
    drop(pin);
    if let Err(e) = res {
        eprintln!("{e}");
        return std::process::ExitCode::from(1);
    }
    println!("OK: Registrierungssperre gesetzt (setPin). signal-cli hat die PIN bestätigt.\n  Prüfen lässt sie sich nicht abfragen; bei einer Neuregistrierung: signal-cli verify --pin.");
    std::process::ExitCode::SUCCESS
}
