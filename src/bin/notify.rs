//! # notify — Client für den signal-broker
//!
//! Rust-Portierung von `sbin/notify` (drop-in: gleicher Aufruf, gleiche
//! Exit-Codes). Ziel: `/usr/local/bin/notify` (root:root 0755).
//!
//! ```text
//! notify "Text"                 # level info
//! notify -l alarm "Text"        # info | warn | alarm
//! echo "Text" | notify -l warn  # Text von stdin
//! notify --ping                 # Broker + signal-cli erreichbar?
//! ```
//!
//! Berechtigt ist, wer den Socket `/run/signal-broker/notify.sock` öffnen
//! darf: root und Gruppe „notify“. Das Protokoll zum Broker ist eine JSON-
//! Zeile (siehe `bin/signal_broker`); der Broker stellt danach über die
//! signal-cli-JSON-RPC-Schnittstelle zu — dieser Client hat NIEMALS direkten
//! Kontakt zu signal-cli.
//!
//! Exit: 0 angenommen, 1 Fehler, 2 unterdrückt (Rate-Limit/Duplikat),
//! 3 Broker nicht erreichbar.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;

const SOCK: &str = "/run/signal-broker/notify.sock";

fn main() -> std::process::ExitCode {
    // Operator-CLI: Argumente sind der Nachrichtentext bzw. die feste Positivliste
    // (-l/--level info|warn|alarm, --ping, --socket); level wird unten validiert.
    let args: Vec<String> = std::env::args().skip(1).collect(); // nosemgrep
    let mut level = "info".to_string();
    let mut ping = false;
    let mut socket = SOCK.to_string();
    let mut text: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-l" | "--level" if i + 1 < args.len() => {
                level = args[i + 1].clone();
                i += 2;
            }
            "--ping" => {
                ping = true;
                i += 1;
            }
            "--socket" if i + 1 < args.len() => {
                socket = args[i + 1].clone();
                i += 2;
            }
            a => {
                if a.starts_with('-') && a.len() > 1 {
                    eprintln!("Aufruf: notify [-l info|warn|alarm] TEXT | --ping");
                    return std::process::ExitCode::from(2);
                }
                text.push(a.to_string());
                i += 1;
            }
        }
    }
    if !["info", "warn", "alarm"].contains(&level.as_str()) {
        eprintln!("level muss info, warn oder alarm sein");
        return std::process::ExitCode::from(2);
    }

    let req = if ping {
        serde_json::json!({"op": "ping"})
    } else {
        let t = if !text.is_empty() {
            text.join(" ")
        } else {
            let mut buf = String::new();
            if std::io::stdin().read_to_string(&mut buf).is_err() || buf.len() > 16384 {
                eprintln!("notify: kein Text");
                return std::process::ExitCode::from(1);
            }
            buf
        };
        if t.trim().is_empty() {
            eprintln!("notify: kein Text");
            return std::process::ExitCode::from(1);
        }
        serde_json::json!({"text": t, "level": level})
    };

    let mut s = match UnixStream::connect(&socket) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("notify: Broker nicht erreichbar: {e}");
            return std::process::ExitCode::from(3);
        }
    };
    if s.set_read_timeout(Some(std::time::Duration::from_secs(15)))
        .is_err()
    {
        eprintln!("notify: Broker nicht erreichbar");
        return std::process::ExitCode::from(3);
    }
    let mut out = req.to_string().into_bytes();
    out.push(b'\n');
    if s.write_all(&out).is_err() {
        eprintln!("notify: Broker nicht erreichbar");
        return std::process::ExitCode::from(3);
    }
    let mut buf = Vec::new();
    if s.read_to_end(&mut buf).is_err() && buf.is_empty() {
        eprintln!("notify: Broker nicht erreichbar");
        return std::process::ExitCode::from(3);
    }
    let resp: serde_json::Value = match serde_json::from_slice(&buf) {
        Ok(v) => v,
        Err(_) => {
            eprintln!("notify: ungültige Antwort vom Broker");
            return std::process::ExitCode::from(1);
        }
    };
    if resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        if ping {
            let signal = resp
                .get("signal")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let queued = resp.get("queued").and_then(|v| v.as_i64()).unwrap_or(0);
            println!(
                "broker ok, signal-cli {}queue {queued}",
                if signal { "ok, " } else { "NICHT erreichbar, " }
            );
            return if signal {
                std::process::ExitCode::SUCCESS
            } else {
                std::process::ExitCode::from(1)
            };
        }
        return std::process::ExitCode::SUCCESS;
    }
    let err = resp.get("error").and_then(|v| v.as_str()).unwrap_or("");
    eprintln!("notify: {err}");
    if resp
        .get("suppressed")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        std::process::ExitCode::from(2)
    } else {
        std::process::ExitCode::from(1)
    }
}
