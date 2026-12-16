//! Köder-Zugangsdaten (Honeytokens, fix-b8-Design „Köder-Zugangsdaten“).
//!
//! REFERENZ-BAUSTEIN: in jeden erkennenden Dienst (llmproxy, web-gateway,
//! signal-rpc-filter, sbx-gateway) unverändert eingebettet. Die Köder-Werte
//! erzeugt fix-b8 auf dem Server (nie im Repo) in
//! `/etc/credstore/privatius-koeder` (root 0600); der Dienst bekommt sie per
//! `ImportCredential=privatius-koeder` in `$CREDENTIALS_DIRECTORY`. Dieselben
//! Werte liegen als scheinbar echte Zugangsdaten in Dateien unter
//! `/home/hermes` (z. B. `~/.aws/credentials`), die kein Dienst je benutzt.
//! Taucht einer im Datenverkehr auf, hat jemand diese Dateien gelesen: Hermes
//! ist vermutlich kompromittiert (Shell, Code-Ausführung) — praktisch ohne
//! Fehlalarm.
//!
//! Format der Datei: `{"version":1,"tokens":["…"],"test_token":"…"}`.
//! * `tokens` — scharf: Treffer sperrt den Dienst bis zum Neustart, Alarm,
//!   Anforderung an root (Spool `/run/privatius-koeder` → NOTAUS)
//! * `test_token` — nur Funktionstest: Anfrage ablehnen + Info-Meldung,
//!   keine Sperre, kein NOTAUS
//!
//! Erkannt werden: der Wert selbst, klein geschrieben, als Hex (klein/groß)
//! und als Base64 (Standard und URL-sicher, an allen drei Ausrichtungen —
//! Base64 eines längeren Textes enthält den Wert sonst je nach Position
//! anders). Nicht erkannt: Zerstückeln, eigene Verschlüsselung — der Köder
//! ist ein Stolperdraht, keine vollständige DLP.

use base64::Engine;
use serde_json::Value;
use std::io::Write;

pub const KOEDER_CRED: &str = "privatius-koeder";
pub const KOEDER_SPOOL: &str = "/run/privatius-koeder";
pub const KOEDER_MIN_LEN: usize = 16;

/// Alle Schreibweisen eines Köderwerts, nach denen gesucht wird (ohne
/// Duplikate, längste zuerst).
pub fn koeder_varianten(tok: &str) -> Vec<String> {
    let mut out: Vec<String> = vec![tok.to_string(), tok.to_lowercase()];
    let b = tok.as_bytes();
    out.push(hex::encode(b));
    out.push(hex::encode(b).to_uppercase());
    for k in 0..3 {
        let mut part = &b[k..];
        part = &part[..part.len() / 3 * 3];
        if part.len() >= 12 {
            let enc = base64::engine::general_purpose::STANDARD.encode(part);
            out.push(enc.replace('+', "-").replace('/', "_"));
            out.push(base64::engine::general_purpose::STANDARD.encode(part));
        }
    }
    out.sort_by_key(|v| std::cmp::Reverse(v.len()));
    out.dedup();
    out.retain(|v| v.len() >= KOEDER_MIN_LEN);
    out
}

/// Gültigkeit eines Köderwerts: ASCII, druckbar, ohne Leerzeichen, Mindestlänge.
fn gueltig(t: Option<&str>) -> bool {
    match t {
        Some(t) => {
            t.len() >= KOEDER_MIN_LEN
                && t.is_ascii()
                && t.chars().all(|c| !c.is_control() && c != ' ')
        }
        None => false,
    }
}

/// Köder-Erkennung eines Dienstes. [`Koeder::pruefe`] → `Scharf | Test | None`.
#[derive(Default)]
pub struct Koeder {
    pub dienst: String,
    /// nach einem scharfen Treffer: Dienst sperrt sich bis zum Neustart
    pub gesperrt: std::sync::atomic::AtomicBool,
    /// Ladefehler (fürs Log), nie der Inhalt
    pub fehler: Option<String>,
    scharf: Vec<String>,
    test: Vec<String>,
}

/// Stufe eines Treffers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stufe {
    Scharf,
    Test,
}

impl Koeder {
    /// Credential laden (fehlt es: Köder inaktiv). `path`: Standard
    /// `$CREDENTIALS_DIRECTORY/privatius-koeder`.
    pub fn new(dienst: &str, path: Option<&str>) -> Self {
        let mut k = Koeder {
            dienst: dienst.to_string(),
            gesperrt: std::sync::atomic::AtomicBool::new(false),
            fehler: None,
            scharf: Vec::new(),
            test: Vec::new(),
        };
        let p = match path {
            Some(p) => p.to_string(),
            None => {
                let dir = std::env::var("CREDENTIALS_DIRECTORY")
                    .unwrap_or_else(|_| "/nonexistent".into());
                format!("{}/{}", dir, KOEDER_CRED)
            }
        };
        let raw = match std::fs::read(&p) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return k,
            Err(e) => {
                k.fehler = Some(fehlername(&e));
                return k;
            }
        };
        let d: Value = match serde_json::from_slice(&raw) {
            Ok(v) => v,
            Err(_) => {
                k.fehler = Some("Format".into());
                return k;
            }
        };
        if !d.is_object() {
            k.fehler = Some("Format".into());
            return k;
        }
        if let Some(toks) = d.get("tokens").and_then(|t| t.as_array()) {
            for t in toks {
                if let Some(s) = t.as_str() {
                    if gueltig(Some(s)) {
                        k.scharf.extend(koeder_varianten(s));
                    }
                }
            }
        }
        if let Some(t) = d.get("test_token").and_then(|t| t.as_str()) {
            if gueltig(Some(t)) {
                k.test = koeder_varianten(t);
            }
        }
        k
    }

    /// Köder aktiv (mindestens ein Wert geladen)?
    pub fn aktiv(&self) -> bool {
        !self.scharf.is_empty() || !self.test.is_empty()
    }

    /// In Texten/Bytes suchen. Bytes werden als latin-1 gelesen (ASCII-Werte
    /// bleiben gleich) — so deckt der rohe HTTP-Body jede Lage ab.
    pub fn pruefe(&self, texte: &[&[u8]]) -> Option<Stufe> {
        if !self.aktiv() {
            return None;
        }
        for t in texte {
            if t.is_empty() {
                continue;
            }
            // latin-1: jedes Byte wird 1:1 ein Unicode-Codepunkt <= 0xff
            let s: String = t.iter().map(|&b| b as char).collect();
            for v in &self.scharf {
                if s.contains(v.as_str()) {
                    return Some(Stufe::Scharf);
                }
            }
            for v in &self.test {
                if s.contains(v.as_str()) {
                    return Some(Stufe::Test);
                }
            }
        }
        None
    }

    /// Anforderung an root (`privatius-koeder.path` → `privatius-notaus --koeder`
    /// → NOTAUS). Datei `<dienst>.<ms>` im Spool; der Inhalt ist nur ein
    /// Ort-Stichwort, nie der Köderwert. `wo`: feste Konstante des Aufrufers
    /// („url“, „body“, „nachricht“, …) — nie Text aus der Anfrage.
    pub fn anfordern(&self, wo: &str) -> bool {
        let name = format!(
            "{}.{}",
            self.dienst,
            (crate::log::now_f64() * 1000.0) as u64
        );
        let path = std::path::Path::new(KOEDER_SPOOL).join(&name);
        let ort: String = wo
            .to_lowercase()
            .chars()
            .filter(|c| c.is_ascii_lowercase() || *c == '-')
            .take(16)
            .collect();
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .and_then(|mut f| f.write_all(format!("koeder {}\n", ort).as_bytes()))
            .is_ok()
    }
}

fn fehlername(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::PermissionDenied => "PermissionError".into(),
        _ => "OSError".into(),
    }
}
