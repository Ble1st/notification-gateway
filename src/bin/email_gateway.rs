//! # email-gateway — zweiter Nachrichtenkanal: E-Mail senden und empfangen
//!
//! Erweiterung des privatius-Nachrichtenkanals um E-Mail. Der Gateway läuft
//! als eigener Dienst (`email-gateway.service`) und stellt vier Pfade bereit:
//!
//! ## 1. Senden mit Signal-Freigabe (der entscheidende Pfad)
//!
//! Eine E-Mail wird **niemals direkt** abgeschickt. Der Ablauf:
//!
//! ```text
//! Hermes/Client          email-gateway                signal-broker      Signal-Besitzer
//!      |  {"op":"mail",        |                            |                 |
//!      |   "to","subject",     |  Freigabe-Anfrage (warn)   |                 |
//!      |   "text"} ------>     | -------------------------> | ------------->  |
//!      |                      |  Token T erzeugt,          |                 |
//!      |  <- {"state":        |  Entwurf wartet            |  /jaemail T /   |
//!      |     "freigabe_       |                            |  /neinemail T   |
//!      |     ausstehend"}     |                            |      |          |
//!      |                      |  <-- Filter-Feed (receive) | <---------------|
//!      |                      |      signal-rpc-filter-feed.sock             |
//!      |                      |  SMTP-Versand nur bei "/jaemail T"           |
//! ```
//!
//! * Client schickt eine JSON-Zeile an den Notify-Socket
//!   `/run/email-gateway/notify.sock`:
//!   `{"op":"mail","to":"chef@example.net","subject":"...","text":"..."}`
//! * Der Gateway prüft `to` gegen `allowed_to` (Allowlist), redigiert den
//!   Text (Geheimnis-Muster), erzeugt ein 6-Zeichen-Token und speichert den
//!   Entwurf im Zustandsverzeichnis (`pending/<token>.json`).
//! * Über den signal-broker geht eine Freigabe-Anfrage an die Signal-Nummer
//!   des Besitzers: „E-Mail an {to} … antworte /jaemail {token} oder /neinemail {token}“.
//! * Der Besitzer antwortet **per Signal**. Die Antwort läuft über signal-cli
//!   → signal-rpc-filter (SSE) → Lese-Feed `signal-rpc-filter-feed.sock` als
//!   JSON-RPC-Notification `{"jsonrpc":"2.0","method":"receive","params":{...}}`.
//!   Der email-gateway ist Client dieses Feeds und wertet nur Umschläge von
//!   `confirm_numbers` mit dem passenden Token aus.
//! * „/jaemail {token}“ → SMTP-Versand (lettre, STARTTLS/rustls) und Bestätigung
//!   per Signal; „/neinemail {token}“ → Entwurf verworfen. Nach `confirm_timeout_s`
//!   läuft die Freigabe ab (Entwurf gelöscht, Signal-Hinweis).
//!
//! ## 2. Empfangen (IMAP) und Weitergabe an Signal
//!
//! Ein Poll-Thread holt per IMAP (TLS via rustls, `imap`-Crate ohne
//! OpenSSL-Abhängigkeit) neue Nachrichten per UID-Tracking (`UID n:*`,
//!persistiert im Zustandsverzeichnis). Nur Absender aus `allowed_from` werden
//! verarbeitet; Anhänge werden verworfen (nur Anzahl im Log). Jede
//! freigegebene Mail wird an den signal-broker weitergegeben (level `warn`
//! bei Betreff-Präfix aus `forward_warn_prefix`, sonst `info`) — der Besitzer
//! liest seine E-Mail damit **auf dem Handy über Signal**.
//!
//! ## 3. Lese-Schnittstelle für Hermes
//!
//! Empfangene (und freigegebene) Mails erscheinen zusätzlich als JSON-Zeilen
//! auf dem Feed-Socket `/run/email-gateway/feed.sock` (systemd-Socket-
//! Aktivierung, `SO_PEERCRED`-Prüfung auf `feed_user`, Standard „hermes“):
//!
//! ```json
//! {"jsonrpc":"2.0","method":"mail","params":{"from":"...","subject":"...","text":"...","ts":123.45}}
//! ```
//!
//! Damit kann Hermes E-Mails **lesen** (read-only, eine Richtung, wie der
//! rebootd-Feed des signal-rpc-filter).
//!
//! ## 4. Einfache Benachrichtigungen (Durchreichung)
//!
//! `{"text":"...","level":"info"|"warn"|"alarm"}` wird unverändert an den
//! signal-broker durchgereicht (gleiches Protokoll wie `sbin/notify`);
//! `{"op":"ping"}` testet Erreichbarkeit und Konfiguration.
//!
//! ## Sicherheit
//!
//! * Kein Mail-Inhalt im JSON-Log — nur Absender/Empfänger, Betreff-Länge,
//!   Token-Präfix, Ereignis-Grund.
//! * Alle Texte (SMTP-Versand, Signal-Weitergabe, Feed) durchlaufen
//!   [`nwg::redact::sanitize`] mit den Geheimnis-Mustern des Brokers.
//! * Passwort nie in der Konfiguration: systemd-Credential `email-password`
//!   (`$CREDENTIALS_DIRECTORY`) oder Umgebungsvariable `EMAIL_PASSWORD`
//!   (nur für Tests).
//! * `smtp`/`imap` mit `allow_insecure` nur für Loopback-Tests; Produktiv
//!   erzwingt STARTTLS/TLS mit webpki-Wurzelzertifikaten (rustls, kein
//!   OpenSSL im System nötig).
//!
//! ## Aufruf
//!
//! ```text
//! email-gateway                # Dauerdienst (Sockets via systemd oder Konfig)
//! email-gateway --check-config # Konfiguration nur prüfen
//! email-gateway --inject-mail DATEI  # gespeicherte EML wie empfangen verarbeiten (Test)
//! ```
//!
//! Konfiguration: `/opt/privatius/email-gateway/email-gateway.json`
//! (überschreibbar mit `EMAIL_GATEWAY_CFG`); siehe `email-gateway.json.example`.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use serde_json::{json, Value};

use nwg::log::{log, now_f64};
use nwg::redact::{sanitize, secret_patterns};
use nwg::strict_json::parse_strict;
use nwg::unix::{bind_unix, peer_uid, systemd_listen_sockets, urandom_hex, user_uid, LineReader};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const TEXT_MAX: usize = 65536;
const BETREFF_MAX: usize = 998;

// ============================================================================
// Konfiguration

/// Laufzeitkonfiguration aus `email-gateway.json` (strict geparsed).
#[derive(Clone)]
struct Cfg {
    socket: String,
    feed_socket: String,
    feed_user: String,
    inbox_uid: Option<u64>,
    smtp_host: String,
    smtp_port: u16,
    smtp_user: String,
    smtp_from: String,
    allow_insecure: bool,
    imap_host: String,
    imap_port: u16,
    imap_user: String,
    imap_mailbox: String,
    poll_s: f64,
    allowed_to: Vec<String>,
    allowed_from: Vec<String>,
    confirm_numbers: Vec<String>,
    confirm_socket: String,
    broker_socket: String,
    confirm_timeout_s: f64,
    forward_warn_prefix: Vec<String>,
}

impl Cfg {
    /// Konfiguration laden und streng validieren (Pflichtfelder, Bereiche).
    fn load() -> Result<Cfg, String> {
        let pfad = std::env::var("EMAIL_GATEWAY_CFG")
            .unwrap_or_else(|_| "/opt/privatius/email-gateway/email-gateway.json".into());
        let roh =
            std::fs::read_to_string(&pfad).map_err(|e| format!("Konfiguration {pfad}: {e}"))?;
        let v = parse_strict(&roh).map_err(|e| format!("Konfiguration kein strict-JSON: {e}"))?;
        let c = Cfg {
            socket: v
                .get("socket")
                .and_then(Value::as_str)
                .unwrap_or("/run/email-gateway/notify.sock")
                .to_string(),
            feed_socket: v
                .get("feed_socket")
                .and_then(Value::as_str)
                .unwrap_or("/run/email-gateway/feed.sock")
                .to_string(),
            inbox_uid: v.get("inbox_uid").and_then(Value::as_u64),
            feed_user: v
                .get("feed_user")
                .and_then(Value::as_str)
                .unwrap_or("hermes")
                .to_string(),
            smtp_host: v
                .get("smtp_host")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            smtp_port: v.get("smtp_port").and_then(Value::as_u64).unwrap_or(587) as u16,
            smtp_user: v
                .get("smtp_user")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            smtp_from: v
                .get("smtp_from")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            allow_insecure: v
                .get("allow_insecure")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            imap_host: v
                .get("imap_host")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            imap_port: v.get("imap_port").and_then(Value::as_u64).unwrap_or(993) as u16,
            imap_user: v
                .get("imap_user")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            imap_mailbox: v
                .get("imap_mailbox")
                .and_then(Value::as_str)
                .unwrap_or("INBOX")
                .to_string(),
            poll_s: v.get("poll_s").and_then(Value::as_f64).unwrap_or(60.0),
            allowed_to: str_liste(&v, "allowed_to"),
            allowed_from: str_liste(&v, "allowed_from"),
            confirm_numbers: str_liste(&v, "confirm_numbers"),
            confirm_socket: v
                .get("confirm_socket")
                .and_then(Value::as_str)
                .unwrap_or("/run/signal-rpc-filter-feed/feed.sock")
                .to_string(),
            broker_socket: v
                .get("broker_socket")
                .and_then(Value::as_str)
                .unwrap_or("/run/signal-broker/notify.sock")
                .to_string(),
            confirm_timeout_s: v
                .get("confirm_timeout_s")
                .and_then(Value::as_f64)
                .unwrap_or(600.0),
            forward_warn_prefix: str_liste(&v, "forward_warn_prefix"),
        };
        if c.smtp_host.is_empty() {
            return Err("smtp_host fehlt".into());
        }
        if c.imap_host.is_empty() {
            return Err("imap_host fehlt".into());
        }
        if c.smtp_from.is_empty() {
            return Err("smtp_from fehlt".into());
        }
        if c.allowed_to.is_empty() {
            return Err("allowed_to fehlt (keine Versand-Erlaubnis konfiguriert)".into());
        }
        if c.confirm_numbers.is_empty() {
            return Err("confirm_numbers fehlt (niemand kann E-Mails freigeben)".into());
        }
        if c.poll_s < 10.0 {
            return Err("poll_s muss >= 10 sein".into());
        }
        if c.confirm_timeout_s < 30.0 {
            return Err("confirm_timeout_s muss >= 30 sein".into());
        }
        Ok(c)
    }
}

/// String-Array aus der Konfiguration (nur Objektschlüssel, keine Objekte).
fn str_liste(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Geheimnis-Muster (einmalig kompiliert) für [`sanitize`].
fn muster() -> &'static Vec<(regex::Regex, &'static str)> {
    static M: OnceLock<Vec<(regex::Regex, &'static str)>> = OnceLock::new();
    M.get_or_init(secret_patterns)
}

// ============================================================================
// Passwort (systemd-Credential, nie im Repo oder Config)

/// SMTP-/IMAP-Passwort: `$CREDENTIALS_DIRECTORY/email-password`, sonst
/// Umgebungsvariable `EMAIL_PASSWORD` (Tests). Ohne Passwort kein
/// Login-Versuch.
fn lade_passwort() -> Result<String, String> {
    if let Ok(dir) = std::env::var("CREDENTIALS_DIRECTORY") {
        let p = PathBuf::from(dir).join("email-password");
        if let Ok(t) = std::fs::read_to_string(&p) {
            let t = t.trim().to_string();
            if !t.is_empty() {
                return Ok(t);
            }
        }
    }
    std::env::var("EMAIL_PASSWORD").map_err(|_| {
        "kein Passwort (CREDENTIALS_DIRECTORY/email-password oder EMAIL_PASSWORD)".into()
    })
}

// ============================================================================
// Feed an Hermes (read-only, SO_PEERCRED)

/// Verteiler für verbundene Hermes-Clients: schreibt je eine JSON-Zeile pro
/// Ereignis an alle; tote Verbindungen fliegen raus.
#[derive(Default)]
struct FeedHub {
    kunden: Mutex<Vec<UnixStream>>,
}

impl FeedHub {
    /// Eine Zeile an alle Hermes-Clients senden (best effort).
    fn sende(&self, zeile: &[u8]) {
        let mut k = self.kunden.lock().unwrap();
        let mut i = 0;
        while i < k.len() {
            let ok = k[i].write_all(zeile).and_then(|_| k[i].flush()).is_ok();
            if !ok {
                k.swap_remove(i);
            } else {
                i += 1;
            }
        }
    }
}

/// Feed-Zeile im JSON-RPC-Stil des rebootd-Feeds (für Hermes).
fn feed_zeile(von: &str, betreff: &str, text: &str, ts: f64) -> Vec<u8> {
    let z = json!({
        "jsonrpc": "2.0",
        "method": "mail",
        "params": {"from": von, "subject": betreff, "text": text, "ts": ts},
    });
    let mut b = z.to_string().into_bytes();
    b.push(b'\n');
    b
}

// ============================================================================
// Ausstehende E-Mail-Entwürfe (Freigabe-Loop)

/// Ein wartender Entwurf; Inhalt nur im Zustandsverzeichnis, nie im Log.
#[derive(Clone)]
struct Entwurf {
    to: String,
    subject: String,
    text: String,
    ts: f64,
}

/// Token → Entwurf; persistiert unter `<state>/pending/<token>.json`, damit
/// ein Neustart laufende Freigaben nicht verliert.
struct Pending {
    map: Mutex<HashMap<String, Entwurf>>,
    dir: PathBuf,
}

impl Pending {
    /// Vorhandene Entwürfe vom Datenträger laden (Fehler still: Log reicht).
    fn laden(dir: PathBuf) -> Pending {
        let mut map = HashMap::new();
        if let Ok(e) = std::fs::read_dir(&dir) {
            for p in e.flatten() {
                let name = p.file_name().to_string_lossy().to_string();
                if !name.ends_with(".json") {
                    continue;
                }
                let tok = name.trim_end_matches(".json").to_string();
                if let Ok(roh) = std::fs::read_to_string(p.path()) {
                    if let Ok(v) = parse_strict(&roh) {
                        if let (Some(to), Some(subject), Some(text), Some(ts)) = (
                            v.get("to").and_then(Value::as_str),
                            v.get("subject").and_then(Value::as_str),
                            v.get("text").and_then(Value::as_str),
                            v.get("ts").and_then(Value::as_f64),
                        ) {
                            map.insert(
                                tok,
                                Entwurf {
                                    to: to.into(),
                                    subject: subject.into(),
                                    text: text.into(),
                                    ts,
                                },
                            );
                        }
                    }
                }
            }
        }
        Pending {
            map: Mutex::new(map),
            dir,
        }
    }

    /// Neuen Entwurf anlegen (Token 6 Hex-Zeichen aus /dev/urandom) und
    /// persistieren. → Token.
    fn neu(&self, to: &str, subject: &str, text: &str) -> String {
        let tok = urandom_hex(3);
        let e = Entwurf {
            to: to.into(),
            subject: subject.into(),
            text: text.into(),
            ts: now_f64(),
        };
        let pfad = self.dir.join(format!("{tok}.json"));
        let v = json!({"to": e.to, "subject": e.subject, "text": e.text, "ts": e.ts});
        let _ = std::fs::write(&pfad, v.to_string());
        self.map.lock().unwrap().insert(tok.clone(), e);
        tok
    }

    /// Entwurf entnehmen (aus Map und Datenträger). → Entwurf, falls vorhanden.
    fn nehmen(&self, tok: &str) -> Option<Entwurf> {
        let e = self.map.lock().unwrap().remove(tok)?;
        let _ = std::fs::remove_file(self.dir.join(format!("{tok}.json")));
        Some(e)
    }

    /// Abgelaufene Entwürfe auflisten und entfernen (ohne Inhalt).
    fn abgelaufen(&self, dauer: f64) -> Vec<String> {
        let jetzt = now_f64();
        let mut map = self.map.lock().unwrap();
        let alt: Vec<String> = map
            .iter()
            .filter(|(_, e)| jetzt - e.ts > dauer)
            .map(|(k, _)| k.clone())
            .collect();
        for tok in &alt {
            map.remove(tok);
            let _ = std::fs::remove_file(self.dir.join(format!("{tok}.json")));
        }
        alt
    }
}

// ============================================================================
// Broker-Client (gleiche JSON-Zeilen-Protokoll wie sbin/notify)

/// Eine Nachricht an den signal-broker (level info|warn|alarm) und die
/// Antwort des Brokers parsen. Der Gateway hat — wie notify — niemals
/// direkten Kontakt zu signal-cli.
fn broker_sende(socket: &str, text: &str, level: &str) -> Result<Value, String> {
    let mut s = UnixStream::connect(socket).map_err(|e| format!("Broker-Socket {socket}: {e}"))?;
    let req = json!({"text": text, "level": level});
    let zeile = format!("{}\n", req);
    let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
    s.write_all(zeile.as_bytes())
        .map_err(|e| format!("senden: {e}"))?;
    let mut lr = LineReader::new();
    let antwort = lr
        .readline(&mut s, 65536, 10.0)
        .map_err(|e| format!("Antwort: {e}"))?;
    let b = antwort.ok_or("Broker: keine Antwort")?;
    parse_strict(std::str::from_utf8(&b).map_err(|_| "Antwort kein UTF-8".to_string())?)
        .map_err(|e| format!("Antwort kein strict-JSON: {e}"))
}

/// `user@host` in eine lettre-Adresse zerlegen (keine Anzeigenamen).
fn addr(s: &str) -> Result<lettre::Address, String> {
    let (u, d) = s
        .split_once('@')
        .ok_or_else(|| format!("Adresse ohne @: {s}"))?;
    lettre::Address::new(u, d).map_err(|e| format!("Adresse {s} ungültig: {e}"))
}

/// Trait-Objekt für IMAP-Ströme (TCP oder rustls-TLS in einem Typ).
trait ImapStream: Read + Write {}
impl<T: Read + Write> ImapStream for T {}

// ============================================================================
// SMTP-Versand (lettre; STARTTLS mit rustls, allow_insecure nur für Tests)

/// Eine E-Mail über den konfigurierten SMTP-Server einreichen.
/// Adressen einfach als `user@host` (keine Anzeigenamen); Text redigiert.
fn smtp_sende(cfg: &Cfg, pw: &str, to: &str, subject: &str, text: &str) -> Result<(), String> {
    use lettre::message::{header::ContentType, Mailbox};
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::{Message, SmtpTransport, Transport};

    let from = addr(&cfg.smtp_from)?;
    let to_addr = addr(to)?;
    let msg = Message::builder()
        .from(Mailbox::new(None, from))
        .to(Mailbox::new(None, to_addr))
        .subject(subject)
        .header(ContentType::TEXT_PLAIN)
        .body(text.to_string())
        .map_err(|e| format!("E-Mail bauen: {e}"))?;
    let mut tr = if cfg.allow_insecure {
        SmtpTransport::builder_dangerous(cfg.smtp_host.clone()).port(cfg.smtp_port)
    } else {
        SmtpTransport::starttls_relay(&cfg.smtp_host)
            .map_err(|e| format!("STARTTLS: {e}"))?
            .port(cfg.smtp_port)
    };
    tr = tr.credentials(Credentials::new(cfg.smtp_user.clone(), pw.to_string()));
    let tr = tr.build();
    tr.send(&msg).map_err(|e| format!("SMTP: {e}"))?;
    Ok(())
}

// ============================================================================
// EML-Auswertung (mail-parser; Anhänge werden ignoriert/gezählt)

/// Geparste E-Mail: (Absender, Betreff, text/plain-Text, Anzahl Anhänge).
fn eml_parsen(bytes: &[u8]) -> Result<(String, String, String, usize), String> {
    use mail_parser::{Address, MessageParser};
    let msg = MessageParser::default()
        .parse(bytes)
        .ok_or("EML nicht parsebar")?;
    let von = msg
        .from()
        .and_then(|a| match a {
            Address::List(l) => l
                .first()
                .and_then(|x| x.address.as_ref())
                .map(|c| c.to_string()),
            Address::Group(g) => g
                .first()
                .and_then(|grp| grp.addresses.first().and_then(|x| x.address.as_ref()))
                .map(|c| c.to_string()),
        })
        .unwrap_or_default();
    let betreff = msg.subject().unwrap_or_default().to_string();
    let text = msg.body_text(0).map(|t| t.to_string()).unwrap_or_default();
    let anhaenge = msg.attachments().count();
    Ok((von, betreff, text, anhaenge))
}

// ============================================================================
// Empfangsverarbeitung: Freigabe → Signal-Weitergabe → Hermes-Feed

/// v1.3.0: die letzten erlaubten Mails (geschwärzt) für `{"op":"posteingang"}`,
/// persistiert unter `<state>/posteingang.json`.
const POSTEINGANG_MAX: usize = 20;
static POSTEINGANG: Mutex<()> = Mutex::new(());

fn posteingang_lesen() -> Vec<Value> {
    std::fs::read_to_string(zustand_dir().join("posteingang.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default()
}

fn posteingang_merken(von: &str, betreff: &str, text: &str, anhaenge: usize, ts: f64) {
    let _g = POSTEINGANG.lock().unwrap();
    let mut l = posteingang_lesen();
    l.push(json!({"from": von, "subject": betreff, "text": text, "anhaenge": anhaenge, "ts": ts}));
    let weg = l.len().saturating_sub(POSTEINGANG_MAX);
    l.drain(..weg);
    let pfad = zustand_dir().join("posteingang.json");
    let tmp = zustand_dir().join("posteingang.json.neu");
    if std::fs::write(&tmp, Value::Array(l).to_string())
        .and_then(|_| std::fs::rename(&tmp, &pfad))
        .is_err()
    {
        log("posteingang", &[("ok", Some(json!(false)))]);
    }
}

/// Nur die in `inbox_uid` eingetragene uid (SO_PEERCRED) darf lesen; ohne Eintrag niemand.
fn posteingang_op(inbox_uid: Option<u64>, v: &Value, uid: u32) -> Value {
    if inbox_uid != Some(uid as u64) {
        log("posteingang_abgelehnt", &[("uid", Some(json!(uid)))]);
        return json!({"ok": false, "error": "nicht erlaubt"});
    }
    let n = v
        .get("anzahl")
        .and_then(Value::as_u64)
        .unwrap_or(5)
        .clamp(1, POSTEINGANG_MAX as u64) as usize;
    let _g = POSTEINGANG.lock().unwrap();
    let mails: Vec<Value> = posteingang_lesen().into_iter().rev().take(n).collect();
    json!({"ok": true, "mails": mails})
}

#[cfg(test)]
mod posteingang_tests {
    use super::*;
    #[test]
    fn nur_eingetragene_uid() {
        assert_eq!(posteingang_op(None, &json!({}), 10000)["ok"], json!(false));
        assert_eq!(
            posteingang_op(Some(10000), &json!({}), 1000)["ok"],
            json!(false)
        );
        assert_eq!(
            posteingang_op(Some(10000), &json!({}), 10000)["ok"],
            json!(true)
        );
    }
}

/// Eine erlaubte Mail weitergeben: an den signal-broker (level warn bei
/// Betreff-Präfix) und an alle Hermes-Feed-Clients. → Ok.
fn verarbeite_eingang(
    cfg: &Cfg,
    hub: &FeedHub,
    von: &str,
    betreff: &str,
    text: &str,
    anhaenge: usize,
) -> Result<(), String> {
    let pats = muster();
    let text = sanitize(text, TEXT_MAX, pats);
    let betreff_s = sanitize(betreff, BETREFF_MAX, pats);
    let level = if cfg
        .forward_warn_prefix
        .iter()
        .any(|p| betreff_s.to_uppercase().starts_with(&p.to_uppercase()))
    {
        "warn"
    } else {
        "info"
    };
    let kurz: String = if text.len() > 4000 {
        text.chars().take(4000).collect()
    } else {
        text.clone()
    };
    let zeile = format!("E-Mail von {von} | {betreff_s}\n{kurz}");
    broker_sende(&cfg.broker_socket, &zeile, level)?;
    let ts = now_f64();
    posteingang_merken(von, &betreff_s, &text, anhaenge, ts);
    let z = feed_zeile(von, &betreff_s, &text, ts);
    hub.sende(&z);
    log(
        "mail_weitergegeben",
        &[
            ("from", Some(json!(von))),
            ("betreff_len", Some(json!(betreff_s.len()))),
            ("anhaenge", Some(json!(anhaenge))),
            ("level", Some(json!(level))),
        ],
    );
    Ok(())
}

/// v1.3.1: Hinweis auf eine verworfene Mail (fremder Absender): Absender und die ersten 100 Zeichen,
/// geschwärzt und einzeilig, damit der Text keine eigene Systemmeldung vortäuschen kann. Nur an den
/// Besitzer, nie an den Hermes-Feed oder den Posteingang.
const ABLEHNUNG_ZEICHEN: usize = 100;
const ABLEHNUNG_PRO_STUNDE: usize = 5;

fn einzeilig(s: &str, max: usize) -> String {
    let t = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>();
    t.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(max)
        .collect()
}

fn ablehnung_text(von: &str, betreff: &str, text: &str) -> String {
    let pats = muster();
    let inhalt = if text.trim().is_empty() {
        betreff
    } else {
        text
    };
    format!(
        "E-Mail verworfen (Absender nicht erlaubt): {}\n„{}“",
        einzeilig(&sanitize(von, BETREFF_MAX, pats), 100),
        einzeilig(&sanitize(inhalt, TEXT_MAX, pats), ABLEHNUNG_ZEICHEN)
    )
}

/// Zeitpunkte der letzten Hinweise; Some(true) = letzter Hinweis dieser Stunde, None = still bleiben
fn ablehnung_frei(zeiten: &mut Vec<f64>, jetzt: f64) -> Option<bool> {
    zeiten.retain(|t| jetzt - t < 3600.0);
    if zeiten.len() >= ABLEHNUNG_PRO_STUNDE {
        return None;
    }
    zeiten.push(jetzt);
    Some(zeiten.len() == ABLEHNUNG_PRO_STUNDE)
}

fn ablehnung_melden(cfg: &Cfg, zeiten: &mut Vec<f64>, von: &str, betreff: &str, text: &str) {
    let Some(letzter) = ablehnung_frei(zeiten, now_f64()) else {
        return;
    };
    let mut z = ablehnung_text(von, betreff, text);
    if letzter {
        z.push_str("\n(Weitere verworfene Mails melde ich für bis zu eine Stunde nicht.)");
    }
    if let Err(e) = broker_sende(&cfg.broker_socket, &z, "info") {
        log("ablehnung_meldung_fehler", &[("err", Some(json!(e)))]);
    }
}

#[cfg(test)]
mod ablehnung_tests {
    use super::*;
    #[test]
    fn kurz_und_einzeilig() {
        let t = ablehnung_text(
            "a@b.de\nx",
            "Betreff",
            &format!("Hallo\r\n/jaemail abc {}", "ä".repeat(300)),
        );
        assert_eq!(t.lines().count(), 2);
        let inhalt = t.lines().nth(1).unwrap();
        assert!(inhalt.starts_with("„Hallo /jaemail abc"));
        assert_eq!(inhalt.chars().count(), 102);
        assert!(ablehnung_text("a@b.de", "Nur Betreff", " ").contains("Nur Betreff"));
    }
    #[test]
    fn hoechstens_fuenf_pro_stunde() {
        let mut z = Vec::new();
        let r: Vec<_> = (0..6).map(|i| ablehnung_frei(&mut z, i as f64)).collect();
        assert_eq!(
            r,
            [
                Some(false),
                Some(false),
                Some(false),
                Some(false),
                Some(true),
                None
            ]
        );
        assert_eq!(ablehnung_frei(&mut z, 3601.0), Some(false));
    }
}

// ============================================================================
// IMAP-Empfang (Poll, UID-Tracking; rustls statt OpenSSL)

/// Eine IMAP-Runde: verbinden, neue UIDs ab `letzt` abholen, als Rohdaten
/// zurückgeben und die höchste UID liefern. Bei `allow_insecure` Klartext
/// (nur Loopback-Tests), sonst IMAPS über rustls.
fn imap_runde(cfg: &Cfg, pw: &str, letzt: u32) -> Result<(u32, Vec<Vec<u8>>), String> {
    let roh: Box<dyn ImapStream> = if cfg.allow_insecure {
        Box::new(
            TcpStream::connect((cfg.imap_host.as_str(), cfg.imap_port))
                .map_err(|e| format!("IMAP-Verbindung: {e}"))?,
        )
    } else {
        let tcp = TcpStream::connect((cfg.imap_host.as_str(), cfg.imap_port))
            .map_err(|e| format!("IMAP-Verbindung: {e}"))?;
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let conf = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from(cfg.imap_host.clone())
            .map_err(|_| "IMAP-Host kein gültiger ServerName".to_string())?;
        let conn = rustls::ClientConnection::new(std::sync::Arc::new(conf), name)
            .map_err(|e| format!("TLS: {e}"))?;
        Box::new(rustls::StreamOwned::new(conn, tcp))
    };
    let client = imap::Client::new(roh);
    let mut session = client
        .login(&cfg.imap_user, pw)
        .map_err(|e| format!("IMAP-Login: {}", e.0))?;
    session
        .select(&cfg.imap_mailbox)
        .map_err(|e| format!("IMAP-Postfach: {e}"))?;
    let such = format!("UID {}:*", letzt + 1);
    let uids = session
        .uid_search(&such)
        .map_err(|e| format!("IMAP-Suche: {e}"))?;
    let mut neue: Vec<Vec<u8>> = Vec::new();
    let mut hoechste = letzt;
    for uid in uids {
        if uid <= letzt {
            continue;
        }
        let fetches = session
            .uid_fetch(uid.to_string(), "(BODY.PEEK[])")
            .map_err(|e| format!("IMAP-Fetch: {e}"))?;
        if let Some(b) = fetches.iter().next().and_then(|f| f.body()) {
            neue.push(b.to_vec());
        }
        session
            .uid_store(uid.to_string(), "+FLAGS (\\Seen)")
            .map_err(|e| format!("IMAP-Seen: {e}"))?;
        hoechste = hoechste.max(uid);
    }
    let _ = session.logout();
    Ok((hoechste, neue))
}

/// Zustandsverzeichnis: `STATE_DIRECTORY` (systemd) sonst `./state`.
fn zustand_dir() -> PathBuf {
    std::env::var_os("STATE_DIRECTORY")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("state"))
}

// ============================================================================
// Signal-Freigabe: Auswertung des Filter-Feeds

/// Freigabe-Antwort auswerten: → Some(true) genehmigt, Some(false) abgelehnt,
/// None keine Freigabe-Antwort.
///
/// v1.2.2: nur noch die Befehle `/jaemail {token}` und `/neinemail {token}`
/// (genau zwei Wörter, Groß-/Kleinschreibung egal). Vorher galt jede Nachricht
/// mit einem 6-stelligen Hex-Wort als Freigabe, außer sie enthielt NEIN/NO/STOP.
/// Als Slash-Befehl landet die Antwort außerdem nicht beim Sprachmodell, Hermes
/// bestätigt sie nur (Befehle im privatius-guard).
fn freigabe_auswerten(cfg: &Cfg, nummer: &str, text: &str) -> Option<(String, bool)> {
    if !cfg.confirm_numbers.iter().any(|n| n == nummer) {
        return None;
    }
    freigabe_befehl(text)
}

fn freigabe_befehl(text: &str) -> Option<(String, bool)> {
    let mut w = text.split_whitespace();
    let (befehl, token) = (w.next()?.to_lowercase(), w.next()?.to_lowercase());
    if w.next().is_some() || token.len() != 6 || !token.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    match befehl.as_str() {
        "/jaemail" => Some((token, true)),
        "/neinemail" => Some((token, false)),
        _ => None,
    }
}

#[cfg(test)]
mod freigabe_tests {
    use super::freigabe_befehl;
    #[test]
    fn nur_befehle_zaehlen() {
        assert_eq!(
            freigabe_befehl("/jaemail d51334"),
            Some(("d51334".into(), true))
        );
        assert_eq!(
            freigabe_befehl(" /NeinEmail  D51334 "),
            Some(("d51334".into(), false))
        );
        assert_eq!(freigabe_befehl("JA d51334"), None);
        assert_eq!(freigabe_befehl("schau mal abc123"), None);
        assert_eq!(freigabe_befehl("/jaemail d51334 bitte"), None);
        assert_eq!(freigabe_befehl("/jaemail xyz123"), None);
        assert_eq!(freigabe_befehl("/jaemail"), None);
    }
}

// ============================================================================
// Notify-Socket (Hermes/Programme → email-gateway)

/// Eine Client-Verbindung am Notify-Socket abarbeiten: genau eine JSON-Zeile
/// rein, eine JSON-Zeile raus.
fn handle_notify(cfg: Arc<Cfg>, hub: Arc<FeedHub>, pending: Arc<Pending>, stream: UnixStream) {
    let uid = peer_uid(&stream).unwrap_or(u32::MAX);
    let mut s = stream;
    let mut lr = LineReader::new();
    let Some(zeile) = lr.readline(&mut s, 1048576, 30.0).ok().flatten() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(&zeile) else {
        let _ = s.write_all(b"{\"ok\":false,\"error\":\"kein UTF-8\"}\n");
        return;
    };
    let v = match parse_strict(text) {
        Ok(v) => v,
        Err(e) => {
            log(
                "notify_abgelehnt",
                &[
                    ("uid", Some(json!(uid))),
                    ("why", Some(json!("kein_json"))),
                    ("err", Some(json!(e.to_string()))),
                ],
            );
            let _ = s.write_all(b"{\"ok\":false,\"error\":\"kein strict-JSON\"}\n");
            return;
        }
    };
    let antwort = match v.get("op").and_then(Value::as_str) {
        Some("ping") => json!({"ok": true, "version": VERSION}),
        Some("mail") => mail_beantragen(&cfg, &pending, &v, uid),
        Some("inject") => inject_op(&cfg, &hub, &v),
        Some("posteingang") => posteingang_op(cfg.inbox_uid, &v, uid),
        _ => {
            if v.get("text").and_then(Value::as_str).is_some() {
                let level = v.get("level").and_then(Value::as_str).unwrap_or("info");
                if !["info", "warn", "alarm"].contains(&level) {
                    json!({"ok": false, "error": "level muss info, warn oder alarm sein"})
                } else {
                    let t = v["text"].as_str().unwrap_or("");
                    let t = sanitize(t, TEXT_MAX, muster());
                    match broker_sende(&cfg.broker_socket, &t, level) {
                        Ok(a) => a,
                        Err(e) => json!({"ok": false, "error": e}),
                    }
                }
            } else {
                json!({"ok": false, "error": "unbekannte Anfrage (op: mail|ping oder text/level)"})
            }
        }
    };
    let mut out = antwort.to_string().into_bytes();
    out.push(b'\n');
    let _ = s.write_all(&out);
}

/// E-Mail-Versand beantragen: Allowlist, Redaktion, Entwurf + Token,
/// Freigabe-Anfrage über den Broker. → Client-Antwort.
fn mail_beantragen(cfg: &Cfg, pending: &Pending, v: &Value, uid: u32) -> Value {
    // v1.3.0: ohne "to" gilt der einzige erlaubte Empfänger
    let einziger = (cfg.allowed_to.len() == 1).then(|| cfg.allowed_to[0].as_str());
    let Some(to) = v.get("to").and_then(Value::as_str).or(einziger) else {
        return json!({"ok": false, "error": "to fehlt"});
    };
    if !cfg.allowed_to.iter().any(|a| a.eq_ignore_ascii_case(to)) {
        log(
            "mail_abgelehnt",
            &[
                ("uid", Some(json!(uid))),
                ("why", Some(json!("empfaenger_nicht_erlaubt"))),
            ],
        );
        return json!({"ok": false, "error": "Empfänger nicht in allowed_to"});
    }
    let betreff = sanitize(
        v.get("subject")
            .and_then(Value::as_str)
            .unwrap_or("(ohne Betreff)"),
        BETREFF_MAX,
        muster(),
    );
    let Some(rohtext) = v.get("text").and_then(Value::as_str) else {
        return json!({"ok": false, "error": "text fehlt"});
    };
    if rohtext.trim().is_empty() {
        return json!({"ok": false, "error": "text leer"});
    }
    let text = sanitize(rohtext, TEXT_MAX, muster());
    let tok = pending.neu(to, &betreff, &text);
    let frage = format!(
        "E-Mail-Freigabe: An {to} | Betreff: {betreff} | Senden: /jaemail {tok}   Verwerfen: /neinemail {tok}"
    );
    match broker_sende(&cfg.broker_socket, &frage, "warn") {
        Ok(a) if a.get("ok").and_then(Value::as_bool).unwrap_or(false) => {
            log(
                "mail_freigabe_angefragt",
                &[
                    ("uid", Some(json!(uid))),
                    ("to", Some(json!(to))),
                    ("token", Some(json!(tok))),
                ],
            );
            json!({"ok": true, "state": "freigabe_ausstehend", "token": tok, "timeout_s": cfg.confirm_timeout_s})
        }
        Ok(a) => {
            let _ = pending.nehmen(&tok);
            json!({"ok": false, "error": a.get("error").and_then(Value::as_str).unwrap_or("Broker lehnte ab")})
        }
        Err(e) => {
            let _ = pending.nehmen(&tok);
            json!({"ok": false, "error": e})
        }
    }
}

/// Wiederholungspfad am Notify-Socket: eine gespeicherte EML-Datei wie eine
/// empfangene Mail verarbeiten (Allowlist → Signal-Weitergabe → Hermes-Feed).
/// Deckt den Fall „IMAP war down“ ab und macht die Kette testbar.
fn inject_op(cfg: &Cfg, hub: &FeedHub, v: &Value) -> Value {
    let Some(pfad) = v.get("path").and_then(Value::as_str) else {
        return json!({"ok": false, "error": "path fehlt"});
    };
    let bytes = match std::fs::read(pfad) {
        Ok(b) => b,
        Err(e) => return json!({"ok": false, "error": format!("Lesen {pfad}: {e}")}),
    };
    let Ok((von, betreff, text, anhaenge)) = eml_parsen(&bytes) else {
        return json!({"ok": false, "error": "EML nicht parsebar"});
    };
    if !cfg
        .allowed_from
        .iter()
        .any(|a| a.eq_ignore_ascii_case(&von))
    {
        log(
            "mail_ignoriert",
            &[
                ("from", Some(json!(von))),
                ("why", Some(json!("absender_nicht_erlaubt"))),
            ],
        );
        return json!({"ok": false, "error": "Absender nicht in allowed_from"});
    }
    match verarbeite_eingang(cfg, hub, &von, &betreff, &text, anhaenge) {
        Ok(()) => json!({"ok": true, "from": von}),
        Err(e) => json!({"ok": false, "error": e}),
    }
}

// ============================================================================
// Hintergrund-Threads

/// Thread: Signal-Freigaben. Verbindung zum Lese-Feed des signal-rpc-filter
/// (`confirm_socket`) halten, JSON-Zeilen auswerten, bei „/jaemail {token}“
/// SMTP-Versand, bei „/neinemail {token}“ verwerfen.
fn confirm_thread(cfg: Arc<Cfg>, pending: Arc<Pending>) {
    let pw = lade_passwort().unwrap_or_default();
    loop {
        let mut s = match UnixStream::connect(&cfg.confirm_socket) {
            Ok(s) => s,
            Err(_) => {
                std::thread::sleep(Duration::from_secs(5));
                continue;
            }
        };
        log("confirm_feed", &[("ok", Some(json!(true)))]);
        let mut lr = LineReader::new();
        loop {
            let Some(zeile) = lr.readline(&mut s, 1048576, 3600.0).ok().flatten() else {
                break;
            };
            let Ok(text) = std::str::from_utf8(&zeile) else {
                continue;
            };
            let Ok(v) = parse_strict(text) else { continue };
            if v.get("method").and_then(Value::as_str) != Some("receive") {
                continue;
            }
            let Some(env) = v.get("params").and_then(|p| p.get("envelope")) else {
                continue;
            };
            let nummer = env
                .get("sourceNumber")
                .or_else(|| env.get("source"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            let Some(msg) = env
                .get("dataMessage")
                .and_then(|d| d.get("message"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            let Some((tok, ok)) = freigabe_auswerten(&cfg, nummer, msg) else {
                continue;
            };
            let Some(e) = pending.nehmen(&tok) else {
                continue;
            };
            if ok {
                match smtp_sende(&cfg, &pw, &e.to, &e.subject, &e.text) {
                    Ok(()) => {
                        log(
                            "mail_gesendet",
                            &[("to", Some(json!(e.to))), ("token", Some(json!(tok)))],
                        );
                        let n = format!("E-Mail an {} versendet (Freigabe {}).", e.to, tok);
                        let _ = broker_sende(&cfg.broker_socket, &n, "info");
                    }
                    Err(f) => {
                        log(
                            "mail_versand_fehler",
                            &[("token", Some(json!(tok))), ("err", Some(json!(f)))],
                        );
                        let n = format!("E-Mail-Versand fehlgeschlagen (Freigabe {}): {}", tok, f);
                        let _ = broker_sende(&cfg.broker_socket, &n, "warn");
                    }
                }
            } else {
                log("mail_abgelehnt_signal", &[("token", Some(json!(tok)))]);
                let n = format!("E-Mail-Versand abgelehnt (Freigabe {}).", tok);
                let _ = broker_sende(&cfg.broker_socket, &n, "info");
            }
        }
        log(
            "confirm_feed",
            &[
                ("ok", Some(json!(false))),
                ("reason", Some(json!("verbindung_ende"))),
            ],
        );
        std::thread::sleep(Duration::from_secs(5));
    }
}

/// Thread: IMAP-Poll. Neue Mails ab der letzten UID, Absender-Allowlist,
/// Weitergabe an Signal + Hermes, UID-Fortschritt im Zustandsverzeichnis.
fn imap_thread(cfg: Arc<Cfg>, hub: Arc<FeedHub>) {
    let uid_pfad = zustand_dir().join("imap_uid");
    let mut hinweise: Vec<f64> = Vec::new();
    let mut letzt: u32 = std::fs::read_to_string(&uid_pfad)
        .ok()
        .and_then(|t| t.trim().parse().ok())
        .unwrap_or(0);
    loop {
        let pw = match lade_passwort() {
            Ok(p) => p,
            Err(e) => {
                log("imap_paused", &[("reason", Some(json!(e)))]);
                std::thread::sleep(Duration::from_secs(cfg.poll_s as u64));
                continue;
            }
        };
        match imap_runde(&cfg, &pw, letzt) {
            Ok((neu_hoechste, mails)) => {
                for b in &mails {
                    match eml_parsen(b) {
                        Ok((von, betreff, text, anhaenge)) => {
                            if !cfg
                                .allowed_from
                                .iter()
                                .any(|a| a.eq_ignore_ascii_case(&von))
                            {
                                log(
                                    "mail_ignoriert",
                                    &[
                                        ("from", Some(json!(von))),
                                        ("why", Some(json!("absender_nicht_erlaubt"))),
                                    ],
                                );
                                ablehnung_melden(&cfg, &mut hinweise, &von, &betreff, &text);
                                continue;
                            }
                            if let Err(e) =
                                verarbeite_eingang(&cfg, &hub, &von, &betreff, &text, anhaenge)
                            {
                                log(
                                    "mail_weitergabe_fehler",
                                    &[("from", Some(json!(von))), ("err", Some(json!(e)))],
                                );
                            }
                        }
                        Err(e) => log("mail_parse_fehler", &[("err", Some(json!(e)))]),
                    }
                }
                if neu_hoechste > letzt {
                    letzt = neu_hoechste;
                    let _ = std::fs::write(&uid_pfad, letzt.to_string());
                }
            }
            Err(e) => log("imap_fehler", &[("err", Some(json!(e)))]),
        }
        std::thread::sleep(Duration::from_secs(cfg.poll_s as u64));
    }
}

/// Thread: Freigabe-Timeouts. Abgelaufene Entwürfe entfernen und per Signal
/// melden (der Besitzer erfährt, dass nichts gesendet wurde).
fn timeout_thread(cfg: Arc<Cfg>, pending: Arc<Pending>) {
    loop {
        for tok in pending.abgelaufen(cfg.confirm_timeout_s) {
            log("mail_freigabe_abgelaufen", &[("token", Some(json!(tok)))]);
            let n = format!("E-Mail-Freigabe {tok} abgelaufen, nichts gesendet.");
            let _ = broker_sende(&cfg.broker_socket, &n, "info");
        }
        std::thread::sleep(Duration::from_secs(30));
    }
}

/// Thread: Hermes-Feed-Socket. Akzeptiert Clients nur mit uid 0 oder
/// `feed_user` (SO_PEERCRED), registriert sie im Hub.
fn feed_server_thread(cfg: Arc<Cfg>, hub: Arc<FeedHub>, feed_fd: Option<UnixListener>) {
    let l: UnixListener = match feed_fd {
        Some(l) => l,
        None => match bind_unix(&cfg.feed_socket, 0o660) {
            Ok(l) => l,
            Err(e) => {
                log(
                    "feed_socket",
                    &[
                        ("ok", Some(json!(false))),
                        ("err", Some(json!(e.to_string()))),
                    ],
                );
                return;
            }
        },
    };
    loop {
        let Ok(s) = l.accept() else { continue };
        let uid = peer_uid(&s.0).unwrap_or(u32::MAX);
        let erlaubt = uid == 0 || user_uid(&cfg.feed_user) == Some(uid);
        if !erlaubt {
            log("feed_client_abgelehnt", &[("uid", Some(json!(uid)))]);
            continue;
        }
        hub.kunden.lock().unwrap().push(s.0);
        log("feed_client", &[("uid", Some(json!(uid)))]);
    }
}

// ============================================================================
// Hauptprogramm

fn main() -> std::process::ExitCode {
    // Operator-CLI: Argumente sind auf die feste Positivliste beschränkt
    // (--check-config, --inject-mail PFAD); Konfiguration kommt aus der
    // systemd-Unit-Umgebung, keine Fernangriffsfläche.
    let args: Vec<String> = std::env::args().skip(1).collect(); // nosemgrep
    if args.iter().any(|a| a == "--check-config") {
        return match Cfg::load() {
            Ok(c) => {
                println!(
                    "Konfiguration ok (feed_user={}, poll={}s, Freigabe-Nummern={})",
                    c.feed_user,
                    c.poll_s,
                    c.confirm_numbers.len()
                );
                std::process::ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Konfigurationsfehler: {e}");
                std::process::ExitCode::from(1)
            }
        };
    }
    if let Some(i) = args.iter().position(|a| a == "--inject-mail") {
        let Some(pfad) = args.get(i + 1) else {
            eprintln!("Aufruf: email-gateway --inject-mail DATEI");
            return std::process::ExitCode::from(2);
        };
        return inject_mail(&pfad);
    }
    if !args.is_empty() {
        eprintln!("Aufruf: email-gateway [--check-config | --inject-mail DATEI]");
        return std::process::ExitCode::from(2);
    }

    let cfg = match Cfg::load() {
        Ok(c) => Arc::new(c),
        Err(e) => {
            eprintln!("Konfigurationsfehler: {e}");
            return std::process::ExitCode::from(1);
        }
    };
    let hub = Arc::new(FeedHub::default());
    let pending = Arc::new(Pending::laden(zustand_dir().join("pending")));
    let _ = std::fs::create_dir_all(&pending.dir);

    let mut notify_fd: Option<UnixListener> = None;
    let mut feed_fd: Option<UnixListener> = None;
    for (n, l) in systemd_listen_sockets() {
        if n.contains("feed") {
            feed_fd = Some(l);
        } else if notify_fd.is_none() {
            notify_fd = Some(l);
        }
    }
    let l: UnixListener = match notify_fd {
        Some(l) => l,
        None => match bind_unix(&cfg.socket, 0o666) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("Notify-Socket {}: {e}", cfg.socket);
                return std::process::ExitCode::from(1);
            }
        },
    };
    log(
        "start",
        &[
            ("version", Some(json!(VERSION))),
            ("socket", Some(json!(cfg.socket.clone()))),
            ("feed", Some(json!(cfg.feed_socket.clone()))),
        ],
    );

    {
        let (c, p) = (cfg.clone(), pending.clone());
        std::thread::spawn(move || confirm_thread(c, p));
    }
    {
        let (c, h) = (cfg.clone(), hub.clone());
        std::thread::spawn(move || imap_thread(c, h));
    }
    {
        let (c, p) = (cfg.clone(), pending.clone());
        std::thread::spawn(move || timeout_thread(c, p));
    }
    {
        let (c, h) = (cfg.clone(), hub.clone());
        std::thread::spawn(move || feed_server_thread(c, h, feed_fd));
    }

    nwg::unix::sd_notify("READY=1");
    for s in l.incoming() {
        let (c, p, h) = (cfg.clone(), pending.clone(), hub.clone());
        if let Ok(stream) = s {
            std::thread::spawn(move || handle_notify(c, h, p, stream));
        }
    }
    std::process::ExitCode::SUCCESS
}

/// Test-/Wartungspfad: eine gespeicherte EML-Datei wie eine empfangene Mail
/// verarbeiten (Allowlist → Signal-Weitergabe → Hermes-Feed). Kein IMAP nötig.
fn inject_mail(pfad: &str) -> std::process::ExitCode {
    let cfg = match Cfg::load() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Konfigurationsfehler: {e}");
            return std::process::ExitCode::from(1);
        }
    };
    let bytes = match std::fs::read(pfad) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("Lesen {pfad}: {e}");
            return std::process::ExitCode::from(1);
        }
    };
    let (von, betreff, text, anhaenge) = match eml_parsen(&bytes) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("EML: {e}");
            return std::process::ExitCode::from(1);
        }
    };
    if !cfg
        .allowed_from
        .iter()
        .any(|a| a.eq_ignore_ascii_case(&von))
    {
        eprintln!("Absender {von} nicht in allowed_from");
        return std::process::ExitCode::from(3);
    }
    let hub = FeedHub::default();
    if let Err(e) = verarbeite_eingang(&cfg, &hub, &von, &betreff, &text, anhaenge) {
        eprintln!("Weitergabe fehlgeschlagen: {e}");
        return std::process::ExitCode::from(1);
    }
    println!("Weitergegeben: {von} | {betreff}");
    std::process::ExitCode::SUCCESS
}
