//! # signal-rpc-filter — Filter vor der JSON-RPC-HTTP-Schnittstelle von signal-cli
//!
//! Rust-Portierung von `opt/privatius/signal-rpc-filter/signal_rpc_filter.py`
//! (v1.2.0), drop-in: gleiche Config (`/etc/privatius/signal-rpc-filter.json`),
//! gleiche Ports (Hermes → 8085 → Filter → signal-cli 8086), gleiche
//! JSON-RPC-Fehlercodes, gleiche Audit-Events, gleicher Lese-Feed.
//!
//! Warum: signal-cli `--http` ist die volle Kontrolle über den Signal-Account
//! (an beliebige Nummern senden, fremdes Gerät verknüpfen, Account abmelden,
//! Nummer wechseln, Profil/PIN ändern, jede Datei als Anhang verschicken).
//! Dieser Filter ist die Grenze auf Betriebssystem-Ebene: signal-cli lauscht
//! auf 127.0.0.1:8086, Hermes spricht weiter mit 127.0.0.1:8085 und erreicht
//! dort nur noch den Filter.
//!
//! ## Schnittstelle zu signal-cli (HTTP, JSON-RPC)
//! * `POST /api/v1/rpc` — genau EINE JSON-RPC-Anfrage je Aufruf
//!   (`Content-Type: application/json`, `Content-Length` Pflicht). signal-cli
//!   (Jackson) liest mehrere JSON-Werte hintereinander: der Filter
//!   serialisiert die GEPRÜFTE Anfrage neu und leitet genau dieses eine
//!   Objekt weiter — kein Parser-Unterschied (doppelte Schlüssel,
//!   Folgedaten, Kodierung) als Umweg.
//! * `GET /api/v1/check` — Health-Check (durchgereicht).
//! * `GET /api/v1/events` — SSE-Strom der eingehenden Nachrichten:
//!   `id:<n>`, `event:receive`, `data:{"account":…,"envelope":{…}}`,
//!   Leerzeile; Keepalive `:`; `Last-Event-ID` liefert Verpasstes nach.
//!   Ereignisweise gefiltert (`incoming_only_allowed`): nur Absender aus
//!   `allowed_recipients` (direkt oder per ACI-UUID aufgelöst) bzw.
//!   `allowed_groups` erreichen Hermes.
//! * `listContacts` (resolve_uuids) — Nummer↔ACI-UUID-Paare aus dem
//!   Empfänger-Speicher von signal-cli, höchstens 1× je Intervall.
//!
//! ## Prüfung von /api/v1/rpc
//! * Rahmen: Content-Length Pflicht (chunked wird abgelehnt), Obergrenze
//!   `max_body_bytes`, Host-Header wie bei signal-cli, strenges UTF-8, keine
//!   doppelten JSON-Schlüssel, keine Batches, nur jsonrpc/method/params/id.
//! * hard_deny: immer abgelehnt (auch audit), Alarm über den signal-broker;
//!   die eingebaute Liste ist nicht abschaltbar.
//! * allow: bekannte Methoden; unbekannte: enforce → abgelehnt, audit →
//!   durchgelassen und protokolliert.
//! * Empfänger (immer): send/sendTyping/sendReceipt/sendReaction/remoteDelete
//!   nur an allowed_recipients (E.164/ACI-UUID) bzw. allowed_groups; username,
//!   noteToSelf, Story-Ziele gesperrt; account-Parameter muss passen.
//! * Anhänge (immer): nur data:-URIs (strenger als signal-cli: Werte ohne
//!   Steuerzeichen, % nur als %XX — signal-cli liest sonst einen DATEI-Pfad);
//!   Größe (dekodiert) und Anzahl begrenzt.
//! * Köder (Honeytokens): jeder rohe Body VOR Parser/Policy; Treffer scharf →
//!   jede weitere RPC-Anfrage wird bis zum Neustart abgelehnt (Empfang,
//!   check und der Besitzer-Feed laufen weiter — darüber hebt der Besitzer
//!   den NOTAUS auf), test → nur diese Anfrage.
//!
//! ## Lese-Feed für privatius-reboot
//! Unix-Socket von systemd (`signal-rpc-filter-feed.socket`): nur die uid von
//! `feed_user` (SO_PEERCRED), nur Umschläge des Besitzers, als JSON-Zeile wie
//! die receive-Notification von signal-cli. Vom Feed führt kein Weg zu
//! signal-cli; ein Client, der schreibt, wird getrennt.
//!
//! Ablehnung: HTTP 200 mit JSON-RPC-Fehler -32001 und deutschem Text;
//! signal-cli nicht erreichbar: 502/-32002; überlastet: 503/-32003. Jede
//! Antwort mit `Connection: close` (kein Request-Smuggling).
//!
//! Audit: eine JSON-Zeile pro Anfrage nach stdout — Methode, Entscheidung,
//! Grund, Anzahl Empfänger (maskiert), Anhänge. NIE Nachrichtentext.
//!
//! Aufruf: `signal-rpc-filter [run | check-config [PFAD]]`;
//! `SIGHUP` lädt die Config neu (kaputt → alte bleibt).

use nwg::koeder::{Koeder, Stufe};
use nwg::log::log;
use nwg::strict_json;
use serde_json::{json, Value};
use sha2::Digest;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const VERSION: &str = nwg::VERSION;
const MIB: usize = 1024 * 1024;
const MAX_HEADER_BYTES: usize = 16384;
const SSE_WRITE_TIMEOUT_S: u64 = 600;
const RESOLVE_MAX_BYTES: usize = 16 * MIB;
const SSE_MAX_EVENT_BYTES: usize = 2 * MIB;
const FEED_MAX_CLIENTS: usize = 4;
const FEED_CLIENT_MAX_BUF: usize = 4 * MIB;
const FEED_UP_IDLE_S: u64 = 120;
const FEED_BACKOFF_MAX_S: f64 = 30.0;
const ENVELOPE_KEYS: [&str; 10] = [
    "source",
    "sourceNumber",
    "sourceUuid",
    "dataMessage",
    "editMessage",
    "syncMessage",
    "storyMessage",
    "typingMessage",
    "receiptMessage",
    "callMessage",
];

/// Immer gesperrt (auch audit), mit Alarm; die Config kann nur ERGÄNZEN.
/// Liste aus dem Sicherheitsreview, ergänzt um Nummernwechsel, updateDevice,
/// link, terminateGroup, sendStory und startCall/acceptCall.
const HARD_DENY: [&str; 37] = [
    "addDevice",
    "removeDevice",
    "listDevices",
    "updateDevice",
    "startLink",
    "finishLink",
    "link",
    "register",
    "verify",
    "unregister",
    "deleteLocalAccountData",
    "startChangeNumber",
    "finishChangeNumber",
    "updateAccount",
    "updateConfiguration",
    "setPin",
    "removePin",
    "updateProfile",
    "block",
    "unblock",
    "updateContact",
    "removeContact",
    "trust",
    "updateGroup",
    "joinGroup",
    "quitGroup",
    "terminateGroup",
    "sendSyncRequest",
    "sendContacts",
    "uploadStickerPack",
    "addStickerPack",
    "submitRateLimitChallenge",
    "sendPaymentNotification",
    "sendMessageRequestResponse",
    "sendStory",
    "startCall",
    "acceptCall",
];

/// Kanonische erlaubte Parameter je Methode (signal-cli SendCommand & Co.);
/// Schlüssel klein, ohne „-“/„_“, Plural-s entfernt.
fn params_map() -> HashMap<&'static str, Vec<&'static str>> {
    let mut m = HashMap::new();
    m.insert(
        "send",
        vec![
            "account",
            "recipient",
            "groupid",
            "username",
            "notetoself",
            "notifyself",
            "message",
            "attachment",
            "attachmentdimension",
            "attachmentblurhash",
            "voicenote",
            "viewonce",
            "mention",
            "textstyle",
            "quotetimestamp",
            "quoteauthor",
            "quotemessage",
            "quotemention",
            "quotetextstyle",
            "previewurl",
            "previewtitle",
            "previewdescription",
            "previewimage",
            "storytimestamp",
            "storyauthor",
            "edittimestamp",
            "timestamp",
            "nourgent",
        ],
    );
    m.insert(
        "sendTyping",
        vec!["account", "recipient", "groupid", "stop"],
    );
    m.insert(
        "sendReceipt",
        vec!["account", "recipient", "targettimestamp", "type"],
    );
    m.insert(
        "sendReaction",
        vec![
            "account",
            "recipient",
            "groupid",
            "username",
            "notetoself",
            "notifyself",
            "emoji",
            "targetauthor",
            "targettimestamp",
            "remove",
            "story",
        ],
    );
    m.insert(
        "remoteDelete",
        vec![
            "account",
            "recipient",
            "groupid",
            "username",
            "notetoself",
            "targettimestamp",
        ],
    );
    m
}

const READ_ONLY: [&str; 6] = [
    "getAttachment",
    "listGroups",
    "listContacts",
    "getUserStatus",
    "version",
    "listIdentities",
];
const STORY_KEYS: [&str; 3] = ["story", "storytimestamp", "storyauthor"];
const PATH_HINTS: [&str; 6] = ["attach", "image", "avatar", "file", "path", "sticker"];

fn known_keys() -> std::collections::HashSet<String> {
    let mut s = std::collections::HashSet::new();
    for v in params_map().values() {
        for k in v {
            s.insert(k.to_string());
        }
    }
    for k in [
        "number",
        "id",
        "name",
        "detailed",
        "allrecipient",
        "blocked",
    ] {
        s.insert(k.to_string());
    }
    s
}

// ============================================================================
// Regexes

fn re_e164() -> regex::Regex {
    regex::Regex::new(r"^\+[1-9][0-9]{6,14}$").unwrap()
}
fn re_uuid() -> regex::Regex {
    regex::Regex::new(
        r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$",
    )
    .unwrap()
}
fn re_group() -> regex::Regex {
    regex::Regex::new(r"^[A-Za-z0-9+/=_-]{16,128}$").unwrap()
}
fn re_method() -> regex::Regex {
    regex::Regex::new(r"^[A-Za-z][A-Za-z0-9]{0,63}$").unwrap()
}
fn re_att_id() -> regex::Regex {
    regex::Regex::new(r"^[A-Za-z0-9_+=-][A-Za-z0-9_.+=-]{0,254}$").unwrap()
}
fn re_digits() -> regex::Regex {
    regex::Regex::new(r"^[0-9]{1,15}$").unwrap()
}
fn re_query() -> regex::Regex {
    regex::Regex::new(r"^[A-Za-z0-9%+=&._~:-]{0,512}$").unwrap()
}
fn re_event_id() -> regex::Regex {
    regex::Regex::new(r"^[A-Za-z0-9._:-]{1,128}$").unwrap()
}
fn re_user() -> regex::Regex {
    regex::Regex::new(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}$").unwrap()
}
/// JSON-Escapes, die druckbares ASCII ergeben (\/, \u00XX) — nur dann ein
/// zweiter Köder-Durchlauf über das neu serialisierte Objekt.
fn re_koeder_esc() -> regex::bytes::Regex {
    regex::bytes::Regex::new(r"\\(?:/|u00[2-7][0-9A-Fa-f])").unwrap()
}

/// data:{typ}/{subtyp}[;k=v]*;base64 — enger als signal-cli (DataURI.java):
/// Werte ohne „;“, „,“ und Steuerzeichen, „%“ nur als %XX, base64 streng.
fn re_data_hdr() -> regex::Regex {
    regex::Regex::new(r"data:[A-Za-z0-9!#$&^_.+-]{1,127}/[A-Za-z0-9!#$&^_.+-]{1,127}(;[A-Za-z0-9!#$&^_.+-]{1,64}=[^;,%\x00-\x1f\x7f]{1,255})*;base64").unwrap()
}
fn re_b64() -> regex::Regex {
    regex::Regex::new(r"^[A-Za-z0-9+/]+={0,2}$").unwrap()
}

// ============================================================================
// Config

/// Die Werte wirken erst nach einem Neustart (Socket, Semaphoren).
const RESTART_KEYS: [&str; 4] = [
    "listen",
    "max_connections",
    "max_sse_streams",
    "max_inflight_body_bytes",
];

#[derive(Clone)]
struct Cfg {
    raw: Value,
    listen: String,
    upstream: String,
    listen_addr: (String, u16),
    upstream_addr: (String, u16),
    account: String,
    mode: String,
    allowed_recipients: Vec<String>,
    allowed_groups: Vec<String>,
    allow: Vec<String>,
    hard_deny: Vec<String>,
    resolve_uuids: bool,
    resolve_min_interval_s: u64,
    max_body_bytes: usize,
    max_attachment_bytes: usize,
    max_attachments: usize,
    max_inflight_body_bytes: usize,
    max_connections: usize,
    max_sse_streams: usize,
    header_timeout_s: u64,
    body_timeout_s: u64,
    client_io_timeout_s: u64,
    upstream_connect_timeout_s: u64,
    upstream_read_timeout_s: u64,
    check_timeout_s: u64,
    startup_upstream_wait_s: u64,
    notify_socket: String,
    alarm_dedup_s: u64,
    alarm_on_policy_deny: bool,
    incoming_only_allowed: bool,
    feed_user: String,
    /// Lese-Feed ohne systemd (Container): selbst binden, z. B. /run/sockets/rpc-filter-feed.sock
    feed_socket: Option<String>,
}

fn defaults_raw() -> Value {
    serde_json::from_str(r#"{
        "listen": "127.0.0.1:8085", "upstream": "127.0.0.1:8086", "account": null,
        "mode": "enforce", "allowed_recipients": [], "allowed_groups": [],
        "allow": ["send", "sendTyping", "sendReceipt", "sendReaction", "remoteDelete", "getAttachment",
                  "listGroups", "listContacts", "getUserStatus", "version", "listIdentities"],
        "hard_deny": [], "resolve_uuids": true, "resolve_min_interval_s": 60,
        "max_body_bytes": 37748736, "max_attachment_bytes": 26214400, "max_attachments": 32,
        "max_inflight_body_bytes": 41943040, "max_connections": 32, "max_sse_streams": 4,
        "header_timeout_s": 10, "body_timeout_s": 60, "client_io_timeout_s": 30,
        "upstream_connect_timeout_s": 5, "upstream_read_timeout_s": 180, "check_timeout_s": 10,
        "startup_upstream_wait_s": 60, "notify_socket": "/run/signal-broker/notify.sock",
        "alarm_dedup_s": 3600, "alarm_on_policy_deny": true,
        "incoming_only_allowed": true, "feed_user": "rebootd", "feed_socket": null
    }"#).unwrap()
}

fn parse_addr(v: &Value) -> Option<(String, u16)> {
    let s = v.as_str()?;
    let (host, port) = s.rsplit_once(':')?;
    let ip: IpAddr = host.parse().ok()?;
    if !ip.is_loopback() || !ip.is_ipv4() {
        return None;
    }
    let p: u16 = port.parse().ok()?;
    if port.len() > 5 || p == 0 {
        return None;
    }
    Some((host.to_string(), p))
}

/// Empfänger fürs Log maskieren: `+49…001`, UUID `a1b2…e9f`, sonst Hash-Präfix.
fn mask(v: &str) -> String {
    if re_e164().is_match(v) {
        format!(
            "{}…{}",
            &v[..3.min(v.len())],
            &v[v.len().saturating_sub(3)..]
        )
    } else if re_uuid().is_match(v) {
        format!(
            "{}…{}",
            &v[..4.min(v.len())],
            &v[v.len().saturating_sub(3)..]
        )
    } else {
        let mut h = sha2::Sha256::new();
        h.update(v.as_bytes());
        format!("#{}", &hex::encode(h.finalize())[..8])
    }
}

fn mask_group(v: &str) -> String {
    if re_group().is_match(v) {
        format!("{}…", &v[..6.min(v.len())])
    } else {
        mask(v)
    }
}

/// Config prüfen (Default-Overlay, unbekannte Schlüssel sind Fehler,
/// `_…`-Schlüssel sind Kommentare).
fn load_config(path: &str) -> Result<Cfg, String> {
    let raw = std::fs::read(path).map_err(|e| format!("{e}"))?;
    if raw.len() > MIB {
        return Err("Config größer als 1 MiB".into());
    }
    let text = std::string::String::from_utf8(raw).map_err(|_| "kein gültiges JSON".to_string())?;
    let user = strict_json::parse_strict(&text).map_err(|e| format!("kein gültiges JSON: {e}"))?;
    let obj = user.as_object().ok_or("Config muss ein JSON-Objekt sein")?;
    let mut cfg = defaults_raw();
    let mut errs: Vec<String> = Vec::new();
    for (k, v) in obj {
        if k.starts_with('_') {
            continue; // Kommentare wie "_hinweis_…"
        }
        if cfg.get(k).is_none() {
            errs.push(format!("unbekannter Schlüssel {k:?} (Tippfehler?)"));
            continue;
        }
        cfg[k.clone()] = v.clone();
    }
    let account = cfg["account"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_default();
    if !re_e164().is_match(&account) {
        errs.push("account fehlt oder ist keine E.164-Nummer".into());
    }
    if !["enforce", "audit"].contains(&cfg["mode"].as_str().unwrap_or("")) {
        errs.push("mode muss 'enforce' oder 'audit' sein".into());
    }
    let listen = parse_addr(&cfg["listen"]);
    let upstream = parse_addr(&cfg["upstream"]);
    let int_limits: [(&str, i64, i64); 14] = [
        ("max_body_bytes", 1024, 128 * MIB as i64),
        ("max_attachment_bytes", 0, 100 * MIB as i64),
        ("max_attachments", 0, 100),
        ("max_inflight_body_bytes", 1024, 192 * MIB as i64),
        ("max_connections", 2, 256),
        ("max_sse_streams", 1, 16),
        ("header_timeout_s", 1, 120),
        ("body_timeout_s", 1, 600),
        ("client_io_timeout_s", 1, 600),
        ("upstream_connect_timeout_s", 1, 60),
        ("upstream_read_timeout_s", 1, 3600),
        ("check_timeout_s", 1, 120),
        ("startup_upstream_wait_s", 0, 600),
        ("alarm_dedup_s", 0, 86400),
    ];
    for (k, lo, hi) in int_limits {
        match cfg[k].as_i64() {
            Some(v) if (lo..=hi).contains(&v) => {}
            _ => errs.push(format!(
                "{k} muss eine ganze Zahl zwischen {lo} und {hi} sein"
            )),
        }
    }
    if cfg["resolve_min_interval_s"]
        .as_i64()
        .map(|v| (5..=3600).contains(&v))
        .unwrap_or(false)
    {
        // ok
    } else {
        errs.push("resolve_min_interval_s muss eine ganze Zahl zwischen 5 und 3600 sein".into());
    }
    for k in [
        "resolve_uuids",
        "alarm_on_policy_deny",
        "incoming_only_allowed",
    ] {
        if !cfg[k].is_boolean() {
            errs.push(format!("{k} muss true oder false sein"));
        }
    }
    if cfg["notify_socket"]
        .as_str()
        .map(|s| s.starts_with('/'))
        .unwrap_or(false)
    {
        // ok
    } else {
        errs.push("notify_socket muss ein absoluter Pfad sein".into());
    }
    let feed_user = cfg["feed_user"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_default();
    if !re_user().is_match(&feed_user) {
        errs.push("feed_user muss ein Benutzername sein (z. B. \"rebootd\")".into());
    }
    match &cfg["feed_socket"] {
        Value::Null => {}
        Value::String(s) if s.starts_with('/') && !s.contains("..") => {}
        _ => errs.push("feed_socket muss null oder ein absoluter Pfad sein".into()),
    }
    let mut lists: HashMap<&str, Vec<String>> = HashMap::new();
    for key in ["allowed_recipients", "allowed_groups", "allow", "hard_deny"] {
        match cfg[key].as_array() {
            Some(a)
                if a.iter()
                    .all(|x| x.as_str().map(|s| !s.is_empty()).unwrap_or(false)) =>
            {
                lists.insert(
                    key,
                    a.iter().map(|x| x.as_str().unwrap().to_string()).collect(),
                );
            }
            _ => errs.push(format!("{key} muss eine Liste nicht-leerer Strings sein")),
        }
    }
    if !errs.is_empty() {
        return Err(errs.join("; "));
    }
    let listen = listen.ok_or("listen muss 'IPv4-Loopback:Port' sein, z.B. \"127.0.0.1:8085\"")?;
    let upstream =
        upstream.ok_or("upstream muss 'IPv4-Loopback:Port' sein, z.B. \"127.0.0.1:8086\"")?;
    if listen.1 == upstream.1 {
        errs.push("listen und upstream haben denselben Port (Filter würde sich selbst aufrufen oder läge auf dem Port von signal-cli)".into());
    }
    let rcpts = lists["allowed_recipients"].clone();
    if rcpts.is_empty() {
        errs.push("allowed_recipients ist leer".into());
    }
    for r in &rcpts {
        if !(re_e164().is_match(r) || re_uuid().is_match(r)) {
            errs.push(format!(
                "allowed_recipients: {} ist weder E.164-Nummer noch UUID",
                mask(r)
            ));
        }
    }
    for g in &lists["allowed_groups"] {
        if !re_group().is_match(g) {
            errs.push(format!(
                "allowed_groups: {} sieht nicht wie eine Gruppen-ID aus",
                mask_group(g)
            ));
        }
    }
    for m in lists["allow"].iter().chain(lists["hard_deny"].iter()) {
        if !re_method().is_match(m) {
            errs.push(format!("ungültiger Methodenname {m:?}"));
        }
    }
    let deny_lc: std::collections::HashSet<String> = HARD_DENY
        .iter()
        .map(|m| m.to_lowercase())
        .chain(lists["hard_deny"].iter().map(|m| m.to_lowercase()))
        .collect();
    let both: Vec<String> = lists["allow"]
        .iter()
        .filter(|m| deny_lc.contains(&m.to_lowercase()))
        .cloned()
        .collect();
    if !both.is_empty() {
        errs.push(format!(
            "in allow, aber gesperrt (hard_deny): {}",
            both.join(", ")
        ));
    }
    let mib = cfg["max_inflight_body_bytes"].as_u64().unwrap() as usize;
    let mb = cfg["max_body_bytes"].as_u64().unwrap() as usize;
    if mib < mb {
        errs.push("max_inflight_body_bytes muss >= max_body_bytes sein".into());
    }
    let mab = cfg["max_attachment_bytes"].as_u64().unwrap() as usize;
    if mb < mab * 4 / 3 {
        errs.push("max_body_bytes ist kleiner als max_attachment_bytes als base64 (x4/3)".into());
    }
    if !errs.is_empty() {
        return Err(errs.join("; "));
    }
    Ok(Cfg {
        listen: cfg["listen"].as_str().unwrap().into(),
        upstream: cfg["upstream"].as_str().unwrap().into(),
        listen_addr: listen,
        upstream_addr: upstream,
        account,
        mode: cfg["mode"].as_str().unwrap().into(),
        allowed_recipients: rcpts,
        allowed_groups: lists["allowed_groups"].clone(),
        allow: lists["allow"].clone(),
        hard_deny: lists["hard_deny"].clone(),
        resolve_uuids: cfg["resolve_uuids"].as_bool().unwrap(),
        resolve_min_interval_s: cfg["resolve_min_interval_s"].as_u64().unwrap(),
        max_body_bytes: mb,
        max_attachment_bytes: mab,
        max_attachments: cfg["max_attachments"].as_u64().unwrap() as usize,
        max_inflight_body_bytes: mib,
        max_connections: cfg["max_connections"].as_u64().unwrap() as usize,
        max_sse_streams: cfg["max_sse_streams"].as_u64().unwrap() as usize,
        header_timeout_s: cfg["header_timeout_s"].as_u64().unwrap(),
        body_timeout_s: cfg["body_timeout_s"].as_u64().unwrap(),
        client_io_timeout_s: cfg["client_io_timeout_s"].as_u64().unwrap(),
        upstream_connect_timeout_s: cfg["upstream_connect_timeout_s"].as_u64().unwrap(),
        upstream_read_timeout_s: cfg["upstream_read_timeout_s"].as_u64().unwrap(),
        check_timeout_s: cfg["check_timeout_s"].as_u64().unwrap(),
        startup_upstream_wait_s: cfg["startup_upstream_wait_s"].as_u64().unwrap(),
        notify_socket: cfg["notify_socket"].as_str().unwrap().into(),
        alarm_dedup_s: cfg["alarm_dedup_s"].as_u64().unwrap(),
        alarm_on_policy_deny: cfg["alarm_on_policy_deny"].as_bool().unwrap(),
        incoming_only_allowed: cfg["incoming_only_allowed"].as_bool().unwrap(),
        feed_user,
        feed_socket: cfg["feed_socket"].as_str().map(str::to_string),
        raw: cfg,
    })
}

/// Config-Zusammenfassung fürs Start-/Reload-Log (Account maskiert).
fn summary(cfg: &Cfg) -> Vec<(&'static str, Value)> {
    let uuids = cfg
        .allowed_recipients
        .iter()
        .filter(|r| re_uuid().is_match(r))
        .count();
    let hard_deny_n = HARD_DENY.len() + cfg.hard_deny.len();
    vec![
        ("mode", json!(cfg.mode)),
        ("listen", json!(cfg.listen)),
        ("upstream", json!(cfg.upstream)),
        ("account", json!(mask(&cfg.account))),
        ("recipients", json!(cfg.allowed_recipients.len())),
        ("recipient_uuids", json!(uuids)),
        ("groups", json!(cfg.allowed_groups.len())),
        ("allow", json!(cfg.allow.len())),
        ("hard_deny", json!(hard_deny_n)),
        ("resolve_uuids", json!(cfg.resolve_uuids)),
        ("incoming_only_allowed", json!(cfg.incoming_only_allowed)),
        ("feed_user", json!(cfg.feed_user)),
    ]
}

// ============================================================================
// Policy

/// Abgelehnte Anfrage. `kind` steuert den Alarm: hard → alarm,
/// recipient/attachment/policy → warn (wenn alarm_on_policy_deny), info → keiner.
#[derive(Debug, Clone)]
struct Deny {
    reason: String,
    kind: Kind,
    detail: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    Hard,
    Recipient,
    Attachment,
    Policy,
    Info,
}

impl Kind {
    fn as_str(&self) -> &'static str {
        match self {
            Kind::Hard => "hard",
            Kind::Recipient => "recipient",
            Kind::Attachment => "attachment",
            Kind::Policy => "policy",
            Kind::Info => "info",
        }
    }
}

/// Schlüssel kanonisch: klein, ohne „-“/„_“, Plural-s entfernt. signal-cli
/// (JsonRpcNamespace) liest z. B. „group-id“, „groupId“, „group-ids“ und
/// „groupIds“ — alle werden zu „groupid“ geprüft.
fn canon(k: &str) -> String {
    let mut c: String = k
        .chars()
        .filter(|ch| *ch != '-' && *ch != '_')
        .map(|ch| ch.to_ascii_lowercase())
        .collect();
    if !known_keys().contains(&c) && c.ends_with('s') && known_keys().contains(&c[..c.len() - 1]) {
        c.pop();
    }
    c
}

/// UUIDs klein (Java ist unabhängig von Groß/klein); sonst exakt. Bewusst
/// KEINE weitere Normalisierung: weitergeleitet wird der Originalstring, und
/// nur eindeutige Formen können mit der Freigabe übereinstimmen.
fn canon_recipient(v: &str) -> String {
    if re_uuid().is_match(v) {
        v.to_lowercase()
    } else {
        v.to_string()
    }
}

/// signal-cli nimmt String oder Liste; alles andere wird abgelehnt.
fn as_str_list(v: &Value, what: &str) -> Result<Vec<String>, Deny> {
    match v {
        Value::String(s) => Ok(vec![s.clone()]),
        Value::Array(a) if a.iter().all(|x| x.is_string()) => {
            Ok(a.iter().map(|x| x.as_str().unwrap().to_string()).collect())
        }
        _ => Err(Deny {
            reason: format!("Parameter {what} hat einen ungültigen Typ"),
            kind: Kind::Policy,
            detail: None,
        }),
    }
}

/// noteToSelf/story: alles außer false/null gilt als gesetzt (vorsichtig).
fn requested(v: &Value) -> bool {
    !(v.is_null() || v.as_bool() == Some(false))
}

/// Dekodierte Größe eines data:-URI; alles andere (Pfad, file:, http, kaputt)
/// → Deny. Wichtig: signal-cli liest einen Wert als DATEI, sobald
/// DataURI.of() scheitert — deshalb strenger als signal-cli.
fn data_uri_size(s: &Value, what: &str) -> Result<usize, Deny> {
    let s = match s.as_str() {
        Some(s) => s,
        None => {
            return Err(Deny {
                reason: format!("{what}: nur data:-URIs erlaubt (keine Pfade oder URLs)"),
                kind: Kind::Attachment,
                detail: None,
            })
        }
    };
    if !s.starts_with("data:") {
        return Err(Deny {
            reason: format!("{what}: nur data:-URIs erlaubt (keine Pfade oder URLs)"),
            kind: Kind::Attachment,
            detail: None,
        });
    }
    let comma = s[..s.len().min(1600)].find(',');
    let Some(comma) = comma else {
        return Err(Deny {
            reason: format!("{what}: ungültiger data:-URI (MIME-Typ und base64 Pflicht)"),
            kind: Kind::Attachment,
            detail: None,
        });
    };
    if !re_data_hdr().is_match(&s[..comma]) {
        return Err(Deny {
            reason: format!("{what}: ungültiger data:-URI (MIME-Typ und base64 Pflicht)"),
            kind: Kind::Attachment,
            detail: None,
        });
    }
    let data = &s[comma + 1..];
    let n = data.len();
    if n == 0 || n % 4 != 0 || !re_b64().is_match(data) {
        return Err(Deny {
            reason: format!("{what}: ungültige base64-Daten"),
            kind: Kind::Attachment,
            detail: None,
        });
    }
    let pad = if s.ends_with("==") {
        2
    } else if s.ends_with('=') {
        1
    } else {
        0
    };
    Ok(n / 4 * 3 - pad)
}

/// Zähhler je Anfrage fürs Audit (Empfänger maskiert, Gruppen, aufgelöste
/// UUIDs, Anhänge, Anhang-Bytes).
#[derive(Default, Clone)]
struct Stats {
    rcpt: Vec<String>,
    groups: usize,
    resolved: usize,
    att: usize,
    att_bytes: usize,
}

/// Die eigentliche Policy: hard_deny, account, Empfänger, Gruppen, Parameter,
/// Anhänge, eingehende Umschläge.
struct Policy {
    c: Arc<Cfg>,
    recipients: std::collections::HashSet<String>,
    groups: std::collections::HashSet<String>,
    allow: std::collections::HashSet<String>,
    allow_lc: std::collections::HashSet<String>,
    hard_deny_lc: std::collections::HashSet<String>,
}

impl Policy {
    fn new(c: Arc<Cfg>) -> Policy {
        Policy {
            recipients: c
                .allowed_recipients
                .iter()
                .map(|r| canon_recipient(r))
                .collect(),
            groups: c.allowed_groups.iter().cloned().collect(),
            allow: c.allow.iter().cloned().collect(),
            allow_lc: c.allow.iter().map(|m| m.to_lowercase()).collect(),
            hard_deny_lc: HARD_DENY
                .iter()
                .map(|m| m.to_lowercase())
                .chain(c.hard_deny.iter().map(|m| m.to_lowercase()))
                .collect(),
            c,
        }
    }

    /// → Ok((Entscheidung, Grund)) oder Err(Deny). `st` sammelt Zähler.
    fn evaluate(
        &self,
        method: &Value,
        params: &Value,
        st: &mut Stats,
    ) -> Result<(&'static str, Option<String>), Deny> {
        let Some(method) = method.as_str() else {
            return Err(Deny {
                reason: "ungültiger Methodenname".into(),
                kind: Kind::Info,
                detail: None,
            });
        };
        if !re_method().is_match(method) {
            return Err(Deny {
                reason: "ungültiger Methodenname".into(),
                kind: Kind::Info,
                detail: None,
            });
        }
        let ml = method.to_lowercase();
        if self.hard_deny_lc.contains(&ml) {
            return Err(Deny {
                reason: format!("Methode {method} ist gesperrt"),
                kind: Kind::Hard,
                detail: None,
            });
        }
        self.check_account(params)?;
        if self.allow.contains(method) {
            let obj = params.as_object().cloned().unwrap_or_default();
            let pm = params_map();
            if pm.contains_key(method) || READ_ONLY.contains(&method) {
                self.check_flat(&obj)?;
            }
            if let Some(allowed) = pm.get(method) {
                self.check_policed(method, &obj, allowed, st)?;
            } else if READ_ONLY.contains(&method) {
                self.check_read_only(method, &obj)?;
            } else {
                self.walk(params, st, 0)?;
            }
            return Ok(("ok", None));
        }
        if self.allow_lc.contains(&ml) {
            return Err(Deny {
                reason: "Methodenname in abweichender Schreibweise".into(),
                kind: Kind::Info,
                detail: None,
            });
        }
        if self.c.mode == "audit" {
            self.walk(params, st, 0)?;
            return Ok((
                "unbekannt",
                Some("unbekannte Methode, audit: durchgelassen".into()),
            ));
        }
        Err(Deny {
            reason: "unbekannte Methode (enforce)".into(),
            kind: Kind::Info,
            detail: None,
        })
    }

    fn check_account(&self, params: &Value) -> Result<(), Deny> {
        if let Some(obj) = params.as_object() {
            for (k, v) in obj {
                if canon(k) == "account"
                    && !v.is_null()
                    && v.as_str() != Some(self.c.account.as_str())
                {
                    return Err(Deny {
                        reason: "falscher account-Parameter".into(),
                        kind: Kind::Policy,
                        detail: None,
                    });
                }
            }
        }
        Ok(())
    }

    fn recipient_ok(&self, cr: &str, st: &mut Stats, resolver: &Resolver) -> bool {
        if self.recipients.contains(cr) {
            return true;
        }
        if self.c.resolve_uuids && resolver.allows(self, cr) {
            st.resolved += 1;
            return true;
        }
        false
    }

    /// Empfänger-Felder, gemeinsam für die geprüften Methoden und den
    /// rekursiven Weg. → Anzahl Ziele.
    fn target(
        &self,
        c: &str,
        v: &Value,
        st: &mut Stats,
        resolver: &Resolver,
    ) -> Result<usize, Deny> {
        if c == "recipient" || c == "number" {
            let mut n = 0;
            for r in as_str_list(v, c)? {
                let cr = canon_recipient(&r);
                st.rcpt.push(mask(&cr));
                if !self.recipient_ok(&cr, st, resolver) {
                    return Err(Deny {
                        reason: "Empfänger nicht freigegeben".into(),
                        kind: Kind::Recipient,
                        detail: Some(mask(&cr)),
                    });
                }
                n += 1;
            }
            return Ok(n);
        }
        if c == "groupid" {
            let gs = as_str_list(v, c)?;
            st.groups += gs.len();
            for g in &gs {
                if !self.groups.contains(g) {
                    return Err(Deny {
                        reason: "Gruppe nicht freigegeben".into(),
                        kind: Kind::Recipient,
                        detail: Some(mask_group(g)),
                    });
                }
            }
            return Ok(gs.len());
        }
        if c == "username" {
            if !as_str_list(v, c)?.is_empty() {
                return Err(Deny {
                    reason: "Benutzername als Empfänger ist gesperrt".into(),
                    kind: Kind::Recipient,
                    detail: None,
                });
            }
            return Ok(0);
        }
        if c == "notetoself" {
            if requested(v) {
                return Err(Deny {
                    reason: "noteToSelf ist gesperrt".into(),
                    kind: Kind::Recipient,
                    detail: None,
                });
            }
            return Ok(0);
        }
        if STORY_KEYS.contains(&c) {
            if requested(v) {
                return Err(Deny {
                    reason: "Story-Ziele sind gesperrt".into(),
                    kind: Kind::Recipient,
                    detail: None,
                });
            }
            return Ok(0);
        }
        Ok(0)
    }

    /// Parameter der bekannten Methoden sind argparse-Argumente: Skalar oder
    /// Liste von Skalaren — Verschachteltes wird abgelehnt.
    fn check_flat(&self, obj: &serde_json::Map<String, Value>) -> Result<(), Deny> {
        for (k, v) in obj {
            let items: Vec<&Value> = match v {
                Value::Array(a) => a.iter().collect(),
                other => vec![other],
            };
            for x in items {
                if x.is_object() || x.is_array() {
                    return Err(Deny {
                        reason: format!(
                            "Parameter {:?} hat einen ungültigen Typ",
                            &k[..k.len().min(40)]
                        ),
                        kind: Kind::Policy,
                        detail: None,
                    });
                }
            }
        }
        Ok(())
    }

    fn check_policed(
        &self,
        method: &str,
        obj: &serde_json::Map<String, Value>,
        allowed: &[&str],
        st: &mut Stats,
    ) -> Result<(), Deny> {
        let resolver = RESOLVER.get().unwrap();
        let mut targets = 0;
        let (mut n_att, mut att_bytes) = (0, 0);
        for (k, v) in obj {
            let c = canon(k);
            if !allowed.contains(&c.as_str()) {
                let cut: String = k.chars().take(40).collect();
                return Err(Deny {
                    reason: format!("Parameter {cut:?} ist für {method} nicht erlaubt"),
                    kind: Kind::Policy,
                    detail: None,
                });
            }
            if v.is_null() {
                continue;
            }
            targets += self.target(&c, v, st, &resolver)?;
            if c == "attachment" {
                for a in as_str_list(v, &c)? {
                    att_bytes += data_uri_size(&Value::String(a), "Anhang")?;
                    n_att += 1;
                    st.att = n_att;
                    st.att_bytes = att_bytes;
                }
            } else if c == "previewimage" {
                for a in as_str_list(v, &c)? {
                    att_bytes += data_uri_size(&Value::String(a), "previewImage")?;
                    st.att_bytes = att_bytes;
                }
            }
        }
        if targets == 0 {
            return Err(Deny {
                reason: "kein erlaubter Empfänger angegeben".into(),
                kind: Kind::Policy,
                detail: None,
            });
        }
        if n_att > self.c.max_attachments {
            return Err(Deny {
                reason: format!("zu viele Anhänge (max. {})", self.c.max_attachments),
                kind: Kind::Attachment,
                detail: None,
            });
        }
        if att_bytes > self.c.max_attachment_bytes {
            return Err(Deny {
                reason: format!(
                    "Anhänge zu groß (max. {} Bytes)",
                    self.c.max_attachment_bytes
                ),
                kind: Kind::Attachment,
                detail: None,
            });
        }
        Ok(())
    }

    fn check_read_only(
        &self,
        method: &str,
        obj: &serde_json::Map<String, Value>,
    ) -> Result<(), Deny> {
        if method == "getAttachment" {
            // Die ID wird bei signal-cli zum Dateinamen im Anhang-Ordner:
            // kein "/", kein "..".
            for (k, v) in obj {
                if canon(k) == "id" && !v.is_null() {
                    let ok = v
                        .as_str()
                        .map(|s| re_att_id().is_match(s) && !s.contains(".."))
                        .unwrap_or(false);
                    if !ok {
                        return Err(Deny {
                            reason: "getAttachment: ungültige Anhang-ID".into(),
                            kind: Kind::Policy,
                            detail: None,
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// Für Methoden ohne eigene Regeln: Empfänger- und Pfadfelder überall
    /// prüfen (rekursiv, Tiefe begrenzt).
    fn walk(&self, obj: &Value, st: &mut Stats, depth: u32) -> Result<(), Deny> {
        if depth > 8 {
            return Err(Deny {
                reason: "Parameter zu tief verschachtelt".into(),
                kind: Kind::Policy,
                detail: None,
            });
        }
        match obj {
            Value::Object(m) => {
                let resolver = RESOLVER.get().unwrap();
                for (k, v) in m {
                    if v.is_null() {
                        continue;
                    }
                    let c = canon(k);
                    self.target(&c, v, st, &resolver)?;
                    if PATH_HINTS.iter().any(|h| c.contains(h)) {
                        for s in strings(v, 0) {
                            let cut: String = k.chars().take(40).collect();
                            st.att_bytes +=
                                data_uri_size(&Value::String(s), &format!("Parameter {cut:?}"))?;
                            st.att += 1;
                        }
                    }
                    self.walk(v, st, depth + 1)?;
                }
            }
            Value::Array(a) => {
                for x in a {
                    self.walk(x, st, depth + 1)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    // --- eingehend (SSE / Feed) ---

    /// Absender (sourceNumber/sourceUuid/source) freigegeben — direkt oder
    /// über die von signal-cli aufgelöste UUID — oder (use_groups) alle
    /// Gruppen des Umschlags. → (durchlassen, Grund, maskierter Absender).
    fn envelope_allowed(
        &self,
        env: &Value,
        use_groups: bool,
    ) -> (bool, &'static str, Option<String>) {
        let mut ids: Vec<String> = Vec::new();
        for k in ["sourceNumber", "sourceUuid", "source"] {
            let v = env.get(k);
            if v.is_none() || v == Some(&Value::String(String::new())) {
                continue;
            }
            let Some(s) = v.and_then(|v| v.as_str()) else {
                return (false, "absender_ungueltig", None);
            };
            ids.push(canon_recipient(s));
        }
        let src = ids.first().map(|i| mask(i));
        if ids.iter().any(|i| self.recipients.contains(i)) {
            return (true, "absender", src);
        }
        let resolver = RESOLVER.get().unwrap();
        let mut dummy = Stats::default();
        if ids
            .iter()
            .any(|i| self.recipient_ok(i, &mut dummy, &resolver))
        {
            return (true, "absender_aufgeloest", src);
        }
        if use_groups {
            let groups = envelope_groups(env);
            if !groups.is_empty()
                && groups
                    .iter()
                    .all(|g| g.as_ref().map(|g| self.groups.contains(g)).unwrap_or(false))
            {
                return (true, "gruppe", src);
            }
        }
        (
            false,
            if ids.is_empty() {
                "ohne_absender"
            } else {
                "fremder_absender"
            },
            src,
        )
    }

    /// Ein SSE-Ereignis zu Hermes: durchlassen? (Keepalives laufen nicht
    /// hierüber.)
    fn incoming_event(&self, lines: &[Vec<u8>]) -> (bool, String, Option<String>) {
        let (kind, obj) = classify_event(lines);
        match kind.as_str() {
            "keine_daten" => return (true, kind, None),
            "ok" => {}
            _ => return (false, kind, None),
        }
        let obj = obj.unwrap();
        let env = if let Some(e) = obj.get("envelope") {
            if !e.is_object() {
                return (false, "umschlag_ungueltig".into(), None);
            }
            e.clone()
        } else if ENVELOPE_KEYS.iter().any(|k| obj.get(k).is_some()) {
            obj.clone() // so liest der Hermes-Adapter ein Objekt ohne „envelope“
        } else {
            return (true, "kein_umschlag".into(), None);
        };
        let (ok, why, src) = self.envelope_allowed(&env, true);
        (ok, why.to_string(), src)
    }

    /// Ein SSE-Ereignis für den Lese-Feed: nur Umschläge des Besitzers (keine
    /// Gruppenfreigabe), im Format der JSON-RPC-Notification von signal-cli.
    /// → (Zeile oder None, Grund, Absender).
    fn feed_line(&self, lines: &[Vec<u8>]) -> (Option<Vec<u8>>, String, Option<String>) {
        let (kind, obj) = classify_event(lines);
        if kind != "ok" {
            return (None, kind, None);
        }
        let obj = obj.unwrap();
        let Some(env) = obj.get("envelope").filter(|e| e.is_object()) else {
            return (None, "kein_umschlag".into(), None);
        };
        let (ok, why, src) = self.envelope_allowed(env, false);
        if !ok {
            return (None, why.to_string(), src);
        }
        let account = obj
            .get("account")
            .and_then(|a| a.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| self.c.account.clone());
        let line = json!({"jsonrpc": "2.0", "method": "receive", "params": {"envelope": env, "account": account}});
        let mut b = line.to_string().into_bytes(); // serde_json: ASCII-escapes, wie ensure_ascii
        b.push(b'\n');
        (Some(b), why.to_string(), src)
    }
}

fn strings(v: &Value, depth: u32) -> Vec<String> {
    let mut out = Vec::new();
    if depth > 8 {
        return out;
    }
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(a) => {
            for x in a {
                out.extend(strings(x, depth + 1));
            }
        }
        Value::Object(m) => {
            for x in m.values() {
                out.extend(strings(x, depth + 1));
            }
        }
        _ => {}
    }
    out
}

// ============================================================================
// SSE-Ereignisse

/// data-Zeilen eines Ereignisses wie der Hermes-Adapter erkennen und streng
/// parsen. → („ok“, Objekt) | („keine_daten“, None) | (Grund, None).
/// Strenger als Hermes: kein UTF-8, mehrere data-Zeilen, kein JSON-Objekt →
/// verwerfen.
fn classify_event(lines: &[Vec<u8>]) -> (String, Option<Value>) {
    let mut datas: Vec<String> = Vec::new();
    for line in lines {
        let Ok(text) = std::str::from_utf8(line) else {
            return ("kein_utf8".into(), None);
        };
        let t = text.trim();
        if t.starts_with("data:") {
            datas.push(t[5..].trim().to_string());
        }
    }
    if datas.is_empty() || (datas.len() == 1 && datas[0].is_empty()) {
        return ("keine_daten".into(), None);
    }
    if datas.len() > 1 {
        return ("mehrere_data".into(), None);
    }
    match strict_json::parse_strict(&datas[0]) {
        Ok(v) if v.is_object() => ("ok".into(), Some(v)),
        Ok(_) => ("kein_objekt".into(), None),
        Err(_) => ("kein_json".into(), None),
    }
}

/// Gruppen-IDs eines Umschlags (dataMessage/editMessage/syncMessage.sentMessage:
/// groupInfo.groupId, typingMessage/storyMessage: groupId). Nicht-Strings
/// werden zu None (nie freigegeben).
fn envelope_groups(env: &Value) -> Vec<Option<String>> {
    let mut found: Vec<Option<String>> = Vec::new();
    let data_msg = |dm: &Value, found: &mut Vec<Option<String>>| {
        if let Some(m) = dm.as_object() {
            for k in ["groupInfo", "groupV2"] {
                if let Some(g) = m.get(k) {
                    found.push(
                        g.as_object()
                            .and_then(|o| o.get("groupId"))
                            .and_then(|v| v.as_str())
                            .map(str::to_string),
                    );
                }
            }
        }
    };
    if let Some(dm) = env.get("dataMessage") {
        data_msg(dm, &mut found);
    }
    if let Some(em) = env.get("editMessage").and_then(|e| e.as_object()) {
        if let Some(dm) = em.get("dataMessage") {
            data_msg(dm, &mut found);
        }
    }
    if let Some(sm) = env.get("syncMessage").and_then(|s| s.as_object()) {
        if let Some(sent) = sm.get("sentMessage") {
            data_msg(sent, &mut found);
        }
    }
    for k in ["typingMessage", "storyMessage"] {
        if let Some(m) = env.get(k).and_then(|v| v.as_object()) {
            if m.get("groupId").map(|g| !g.is_null()).unwrap_or(false) {
                found.push(
                    m.get("groupId")
                        .and_then(|g| g.as_str())
                        .map(str::to_string),
                );
            }
        }
    }
    found
}

/// Feld „id“ eines Ereignisses (für Last-Event-ID beim Neuverbinden des Feeds).
fn event_id(lines: &[Vec<u8>]) -> Option<String> {
    let mut eid = None;
    for line in lines {
        if let Some(pos) = line.iter().position(|&b| b == b':') {
            let (name, value) = (&line[..pos], &line[pos + 1..]);
            if name == b"id" {
                let v = if value.starts_with(b" ") {
                    &value[1..]
                } else {
                    value
                };
                if let Ok(t) = std::str::from_utf8(v) {
                    if re_event_id().is_match(t) {
                        eid = Some(t.to_string());
                    }
                }
            }
        }
    }
    eid
}

/// Zerlegt den (dechunkten) SSE-Strom in Ereignisse, ohne Bytes zu ändern.
/// `feed()` → Liste von (Art, Rohbytes, Zeilen): „event“ / „comment“ /
/// „blank“ / „oversize“. Zeilenenden wie in der SSE-Spezifikation
/// (CRLF, LF oder CR); Speicher: höchstens max_event.
struct SseSplitter {
    buf: Vec<u8>,
    pos: usize,
    lines: Vec<Vec<u8>>,
    max: usize,
    skipping: bool,
    in_line: bool,
}

#[derive(PartialEq)]
enum SseKind {
    Event,
    Comment,
    Blank,
    Oversize,
}

impl SseSplitter {
    fn new(max: usize) -> Self {
        SseSplitter {
            buf: Vec::new(),
            pos: 0,
            lines: Vec::new(),
            max,
            skipping: false,
            in_line: false,
        }
    }

    fn take(&mut self) -> Vec<u8> {
        let raw = self.buf[..self.pos].to_vec();
        self.buf.drain(..self.pos);
        self.pos = 0;
        raw
    }

    fn feed(&mut self, data: &[u8]) -> Vec<(SseKind, Vec<u8>, Vec<Vec<u8>>)> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        loop {
            // Zeilenende suchen (CRLF | LF | CR)
            let mut hit: Option<(usize, usize)> = None;
            for i in self.pos..self.buf.len() {
                let b = self.buf[i];
                if b == b'\n' {
                    hit = Some((i, i + 1));
                    break;
                }
                if b == b'\r' {
                    if i + 1 < self.buf.len() && self.buf[i + 1] == b'\n' {
                        hit = Some((i, i + 2));
                    } else if i + 1 < self.buf.len() {
                        hit = Some((i, i + 1));
                    }
                    break;
                }
            }
            let Some((start, end)) = hit else { break };
            // Ein CR am Pufferende kann der Anfang von CRLF sein: auf mehr
            // Daten warten.
            if end == self.buf.len() && self.buf[start] == b'\r' {
                break;
            }
            let line = self.buf[self.pos..start].to_vec();
            self.pos = end;
            if self.in_line {
                self.in_line = false;
                self.take();
                continue;
            }
            if self.skipping {
                if line.is_empty() {
                    self.skipping = false;
                }
                self.take();
                continue;
            }
            if line.is_empty() {
                let raw = self.take();
                if raw.len() > self.max {
                    out.push((SseKind::Oversize, Vec::new(), Vec::new()));
                } else if !self.lines.is_empty() {
                    let lines = std::mem::take(&mut self.lines);
                    out.push((SseKind::Event, raw, lines));
                } else {
                    out.push((SseKind::Blank, raw, Vec::new()));
                }
                continue;
            }
            if self.lines.is_empty() && line.starts_with(b":") {
                out.push((SseKind::Comment, self.take(), Vec::new()));
                continue;
            }
            self.lines.push(line);
        }
        if self.buf.len() > self.max {
            if !self.skipping {
                self.skipping = true;
                self.lines.clear();
                out.push((SseKind::Oversize, Vec::new(), Vec::new()));
            }
            self.take(); // schon zerlegte Zeilen weg
            if self.buf.len() > self.max {
                // eine einzige riesige Zeile ohne Ende
                let keep_cr = self.buf.last() == Some(&b'\r');
                self.buf.clear();
                if keep_cr {
                    self.buf.push(b'\r');
                }
                self.in_line = true;
            }
        }
        out
    }
}

/// Verworfene Ereignisse zählen; ins Journal sofort beim ersten Mal je Grund,
/// sonst höchstens einmal pro Minute (Fremde können sonst das Journal fluten).
/// Nie Inhalte, Absender maskiert.
struct DropLog {
    event: &'static str,
    ctx: Vec<(&'static str, Value)>,
    counts: Mutex<HashMap<String, usize>>,
    last: Mutex<Option<Instant>>,
    seen: Mutex<std::collections::HashSet<String>>,
}

impl DropLog {
    fn new(event: &'static str, ctx: Vec<(&'static str, Value)>) -> Self {
        DropLog {
            event,
            ctx,
            counts: Mutex::new(HashMap::new()),
            last: Mutex::new(None),
            seen: Mutex::new(std::collections::HashSet::new()),
        }
    }
    fn drop_(&self, why: &str, src: Option<String>) {
        let mut counts = self.counts.lock().unwrap();
        *counts.entry(why.to_string()).or_insert(0) += 1;
        let now = Instant::now();
        let mut seen = self.seen.lock().unwrap();
        let fresh = !seen.contains(why);
        let since = self
            .last
            .lock()
            .unwrap()
            .map(|t| t.elapsed().as_secs_f64())
            .unwrap_or(f64::INFINITY);
        if fresh || since >= 60.0 {
            seen.insert(why.to_string());
            *self.last.lock().unwrap() = Some(now);
            let total: usize = counts.values().sum();
            let reasons: Value = counts
                .iter()
                .map(|(k, v)| (k.clone(), json!(v)))
                .collect::<serde_json::Map<String, Value>>()
                .into();
            drop(counts);
            let mut kw: Vec<(&str, Option<Value>)> = self
                .ctx
                .iter()
                .map(|(k, v)| (*k, Some(v.clone())))
                .collect();
            kw.push(("reason", Some(json!(why))));
            kw.push(("src", Some(src.map(Value::String).unwrap_or(Value::Null))));
            kw.push(("dropped", Some(json!(total))));
            kw.push(("reasons", Some(reasons)));
            log(self.event, &kw);
        }
    }
    fn total(&self) -> usize {
        self.counts.lock().unwrap().values().sum()
    }
    fn counts_snapshot(&self) -> Option<Value> {
        let c = self.counts.lock().unwrap();
        if c.is_empty() {
            None
        } else {
            Some(
                c.iter()
                    .map(|(k, v)| (k.clone(), json!(v)))
                    .collect::<serde_json::Map<String, Value>>()
                    .into(),
            )
        }
    }
}

// ============================================================================
// UUID-Auflösung

/// Nummer↔ACI-UUID der freigegebenen Empfänger, Quelle ist signal-cli selbst
/// (listContacts, Empfänger-Speicher — nie die Anfrage). Nachschlagen
/// höchstens einmal je `resolve_min_interval_s` (kein Verstärker für Hermes).
struct Resolver {
    lock: Mutex<ResolverState>,
}

struct ResolverState {
    pairs: std::collections::HashSet<(String, String)>,
    last: Option<Instant>,
}

impl Resolver {
    fn new() -> Self {
        Resolver {
            lock: Mutex::new(ResolverState {
                pairs: std::collections::HashSet::new(),
                last: None,
            }),
        }
    }
    fn known(&self, pol: &Policy, cr: &str) -> bool {
        self.known_locked(&self.lock.lock().unwrap(), pol, cr)
    }

    /// wie [`Resolver::known`], aber ohne eigenes Locken — der Aufrufer hält
    /// die Sperre schon (in `allows`).
    fn known_locked(&self, st: &ResolverState, pol: &Policy, cr: &str) -> bool {
        st.pairs.iter().any(|(num, uid)| {
            (cr == uid && pol.recipients.contains(num))
                || (cr == num && pol.recipients.contains(uid))
        })
    }

    fn allows(&self, pol: &Policy, cr: &str) -> bool {
        if !(re_uuid().is_match(cr) || re_e164().is_match(cr)) {
            return false;
        }
        if self.known(pol, cr) {
            return true;
        }
        let mut st = self.lock.lock().unwrap();
        if self.known_locked(&st, pol, cr) {
            return true;
        }
        if let Some(last) = st.last {
            if last.elapsed().as_secs_f64() < pol.c.resolve_min_interval_s as f64 {
                return false;
            }
        }
        self.refresh_locked(pol, "unbekannter Empfänger", &mut st);
        self.known_locked(&st, pol, cr)
    }

    fn refresh(&self, pol: &Policy, why: &str) {
        let mut st = self.lock.lock().unwrap();
        self.refresh_locked(pol, why, &mut st);
    }
    fn refresh_locked(&self, pol: &Policy, why: &str, st: &mut ResolverState) {
        st.last = Some(Instant::now());
        match fetch_contact_pairs(pol) {
            Err(e) => log(
                "resolve",
                &[
                    ("ok", Some(json!(false))),
                    ("why", Some(json!(why))),
                    ("error", Some(json!(e))),
                ],
            ),
            Ok((total, pairs)) => {
                st.pairs = pairs.clone();
                let uuids: Vec<Value> = pairs.iter().map(|(_, u)| json!(mask(u))).take(5).collect();
                log(
                    "resolve",
                    &[
                        ("ok", Some(json!(true))),
                        ("why", Some(json!(why))),
                        ("contacts", Some(json!(total))),
                        ("pairs", Some(json!(pairs.len()))),
                        (
                            "uuids",
                            Some(if uuids.is_empty() {
                                Value::Null
                            } else {
                                Value::Array(uuids)
                            }),
                        ),
                    ],
                );
            }
        }
    }
}

/// listContacts bei signal-cli → (Anzahl Einträge, {(Nummer, uuid)}), nur
/// Paare, deren Nummer oder UUID freigegeben ist. Gleiche Anfrage wie der
/// Hermes-Adapter (POST /api/v1/rpc).
fn fetch_contact_pairs(
    pol: &Policy,
) -> Result<(usize, std::collections::HashSet<(String, String)>), String> {
    let (host, port) = &pol.c.upstream_addr;
    let body =
        json!({"jsonrpc": "2.0", "id": "signal-rpc-filter-resolve", "method": "listContacts",
                      "params": {"account": pol.c.account, "allRecipients": true}})
        .to_string();
    let mut conn =
        TcpStream::connect((host.as_str(), *port)).map_err(|e| format!("Verbindung: {e}"))?;
    conn.set_read_timeout(Some(Duration::from_secs(pol.c.check_timeout_s)))
        .ok();
    let req = format!("POST /api/v1/rpc HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    conn.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    conn.write_all(body.as_bytes()).map_err(|e| e.to_string())?;
    let (status, _headers, rest) = read_head(
        &mut conn,
        Instant::now() + Duration::from_secs(pol.c.check_timeout_s),
    )?;
    if status != 200 {
        return Err(format!("HTTP {status}"));
    }
    let mut raw = rest;
    let deadline = Instant::now() + Duration::from_secs(pol.c.check_timeout_s);
    while raw.len() <= RESOLVE_MAX_BYTES && Instant::now() < deadline {
        let mut chunk = [0u8; 65536];
        conn.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))
            .ok();
        match conn.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    if raw.len() > RESOLVE_MAX_BYTES {
        return Err("Antwort zu groß".into());
    }
    let data: Value = serde_json::from_slice(&raw).map_err(|e| format!("Antwort: {e}"))?;
    let result = data
        .get("result")
        .and_then(|r| r.as_array())
        .ok_or("Antwort ohne result-Liste")?;
    let mut pairs = std::collections::HashSet::new();
    for c in result {
        if !c.is_object() {
            continue;
        }
        let num = c.get("number").and_then(|v| v.as_str());
        let mut sid = c
            .get("uuid")
            .and_then(|v| v.as_str())
            .or_else(|| c.get("serviceId").and_then(|v| v.as_str()));
        if sid.is_none() {
            sid = c
                .get("profile")
                .and_then(|p| p.get("serviceId"))
                .and_then(|v| v.as_str())
                .or_else(|| {
                    c.get("profile")
                        .and_then(|p| p.get("uuid"))
                        .and_then(|v| v.as_str())
                });
        }
        let (Some(num), Some(sid)) = (num, sid) else {
            continue;
        };
        if !re_e164().is_match(num) || !re_uuid().is_match(sid) {
            continue;
        }
        let sid = sid.to_lowercase();
        if pol.recipients.contains(num) || pol.recipients.contains(&sid) {
            pairs.insert((num.to_string(), sid));
        }
    }
    Ok((result.len(), pairs))
}

// Globaler Resolver (ein Prozess, wie in Python ein Objekt am Server).
static RESOLVER: std::sync::OnceLock<Resolver> = std::sync::OnceLock::new();

// ============================================================================
// Alarm über den signal-broker

/// Eine JSON-Zeile an den signal-broker (Protokoll wie /usr/local/bin/notify):
/// `{"text":…,"level":…}` → `{"ok":true}`.
fn notify_broker(sock_path: &str, text: &str, level: &str) -> (bool, Option<String>) {
    use std::os::unix::net::UnixStream;
    let Ok(mut s) = UnixStream::connect(sock_path) else {
        return (false, Some("Verbindung".into()));
    };
    s.set_read_timeout(Some(Duration::from_secs(10))).ok();
    let body = json!({"text": text, "level": level}).to_string();
    if s.write_all(format!("{body}\n").as_bytes()).is_err() {
        return (false, Some("senden".into()));
    }
    let mut buf = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while buf.len() < 4096 && !buf.ends_with(b"\n") && Instant::now() < deadline {
        let mut chunk = [0u8; 1024];
        s.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))
            .ok();
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    let resp: Value = serde_json::from_slice(&buf).unwrap_or(json!({}));
    if resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        (true, None)
    } else {
        let e = resp
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        (false, Some(e.chars().take(120).collect()))
    }
}

/// Alarme asynchron über den Broker; dedupliziert pro Schlüssel, Queue begrenzt.
struct Alarmer {
    tx: std::sync::mpsc::SyncSender<(String, String, String)>,
    last: Mutex<HashMap<String, Instant>>,
    policy: PolicyRef,
}

impl Alarmer {
    fn start(policy: PolicyRef) -> Alarmer {
        let (tx, rx): (std::sync::mpsc::SyncSender<(String, String, String)>, _) =
            std::sync::mpsc::sync_channel(50);
        let pol = policy.clone();
        std::thread::spawn(move || {
            while let Ok((key, text, level)) = rx.recv() {
                let sock = pol.read().unwrap().c.notify_socket.clone();
                let (ok, err) = notify_broker(&sock, &text, &level);
                log(
                    "alarm",
                    &[
                        ("key", Some(json!(key))),
                        ("level", Some(json!(level))),
                        ("ok", Some(json!(ok))),
                        ("error", Some(err.map(Value::String).unwrap_or(Value::Null))),
                    ],
                );
            }
        });
        Alarmer {
            tx,
            last: Mutex::new(HashMap::new()),
            policy,
        }
    }

    /// dedup=false/prefix=false für die Köder-Meldungen (jede wird gesendet,
    /// ihr Text nennt den Dienst schon; bei voller Queue wird bis zu 5 s
    /// gewartet statt verworfen).
    fn alarm(&self, key: &str, text: &str, level: &str, dedup: bool, prefix: bool) {
        if dedup {
            let dedup_s = self.policy.read().unwrap().c.alarm_dedup_s as f64;
            let mut last = self.last.lock().unwrap();
            if last
                .get(key)
                .map(|t| t.elapsed().as_secs_f64() < dedup_s)
                .unwrap_or(false)
            {
                log("alarm_suppressed", &[("key", Some(json!(key)))]);
                return;
            }
            last.insert(key.to_string(), Instant::now());
            if last.len() > 1000 {
                last.retain(|_, t| t.elapsed().as_secs_f64() < dedup_s);
            }
        }
        let item = (
            key.to_string(),
            if prefix {
                format!("signal-rpc-filter: {text}")
            } else {
                text.to_string()
            },
            level.to_string(),
        );
        // dedup: nicht warten; sonst bei voller Queue bis zu 5 s versuchen
        // statt zu verwerfen (wie queue.put(timeout=5) in Python)
        let mut res = self.tx.try_send(item.clone());
        if !dedup && res.is_err() {
            let deadline = Instant::now() + Duration::from_secs(5);
            while res.is_err() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(200));
                res = self.tx.try_send(item.clone());
            }
        }
        if res.is_err() {
            log("alarm_dropped", &[("key", Some(json!(key)))]);
        }
    }
}

/// Alarmtext laut fix-b8-Design. Ging die Anforderung an root nicht durch
/// (Spool nicht beschreibbar), steht das im Text — dann muss der Besitzer
/// selbst handeln.
fn koeder_alarmtext(dienst: &str, wo: &str, angefordert: bool) -> String {
    let notaus = if angefordert {
        "NOTAUS angefordert"
    } else {
        "NOTAUS-Anforderung FEHLGESCHLAGEN (bitte selbst NOTAUS auslösen)"
    };
    format!("KÖDER-ALARM: {dienst} hat Köder-Zugangsdaten in {wo} gesehen — Hermes vermutlich kompromittiert. {notaus}, {dienst} gesperrt bis Neustart.")
}

// ============================================================================
// HTTP-Basis

/// Status + Header einer Upstream-Antwort lesen (roher Socket, für SSE).
/// → (Status, Header klein, Restbytes).
fn read_head(
    s: &mut TcpStream,
    deadline: Instant,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), String> {
    let mut buf: Vec<u8> = Vec::new();
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("signal-cli: keine Antwort-Header".into());
        }
        s.set_read_timeout(Some(left)).ok();
        let mut chunk = [0u8; 65536];
        let n = s
            .read(&mut chunk)
            .map_err(|_| "signal-cli hat die Verbindung geschlossen".to_string())?;
        if n == 0 {
            return Err("signal-cli hat die Verbindung geschlossen".into());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 65536 {
            return Err("Antwort-Header zu groß".into());
        }
    }
    let pos = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let (head, rest) = (buf[..pos].to_vec(), buf[pos + 4..].to_vec());
    let text = String::from_utf8_lossy(&head);
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let re = regex::Regex::new(r"^HTTP/1\.[01] ([0-9]{3})(?: .*)?$").unwrap();
    let status = re
        .captures(status_line)
        .and_then(|m| m[1].parse().ok())
        .ok_or("ungültige Statuszeile")?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_lowercase(), v.trim().to_string()));
        } else if !line.is_empty() {
            return Err("ungültige Headerzeile".into());
        }
    }
    Ok((status, headers, rest))
}

fn header_all<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
        .collect()
}
fn header_one<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

/// Minimaler Dechunker (RFC 9112 7.1) für den SSE-Strom von signal-cli.
struct ChunkedDecoder {
    buf: Vec<u8>,
    left: usize,
    state: u8, // 0 size, 1 data, 2 crlf, 3 trailer
    done: bool,
}

impl ChunkedDecoder {
    fn new() -> Self {
        ChunkedDecoder {
            buf: Vec::new(),
            left: 0,
            state: 0,
            done: false,
        }
    }
    fn feed(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        self.buf.extend_from_slice(data);
        let mut out: Vec<u8> = Vec::new();
        while !self.done {
            match self.state {
                0 => {
                    let Some(i) = self.buf.windows(2).position(|w| w == b"\r\n") else {
                        if self.buf.len() > 1024 {
                            return Err("chunk-size-Zeile zu lang".into());
                        }
                        break;
                    };
                    let size = self.buf[..i].split(|&b| b == b';').next().unwrap().to_vec();
                    let size = String::from_utf8_lossy(&size).trim().to_string();
                    self.buf.drain(..i + 2);
                    if !regex::Regex::new(r"^[0-9A-Fa-f]{1,8}$")
                        .unwrap()
                        .is_match(&size)
                    {
                        return Err("ungültige chunk-size".into());
                    }
                    self.left = usize::from_str_radix(&size, 16).unwrap();
                    self.state = if self.left == 0 { 3 } else { 1 };
                }
                1 => {
                    if self.buf.is_empty() {
                        break;
                    }
                    let take = self.buf.len().min(self.left);
                    out.extend_from_slice(&self.buf[..take]);
                    self.buf.drain(..take);
                    self.left -= take;
                    if self.left == 0 {
                        self.state = 2;
                    } else {
                        break;
                    }
                }
                2 => {
                    if self.buf.len() < 2 {
                        break;
                    }
                    if &self.buf[..2] != b"\r\n" {
                        return Err("CRLF nach Chunk fehlt".into());
                    }
                    self.buf.drain(..2);
                    self.state = 0;
                }
                _ => {
                    let Some(i) = self.buf.windows(2).position(|w| w == b"\r\n") else {
                        if self.buf.len() > 8192 {
                            return Err("Trailer zu lang".into());
                        }
                        break;
                    };
                    let line = self.buf[..i].to_vec();
                    self.buf.drain(..i + 2);
                    if line.is_empty() {
                        self.done = true;
                    }
                }
            }
        }
        Ok(out)
    }
}

/// Content-Length-Körper oder „Ende = Verbindungsende“.
struct BodyDecoder {
    kind: u8, // 0 chunked, 1 length, 2 close
    dec: ChunkedDecoder,
    left: usize,
    done: bool,
}

impl BodyDecoder {
    fn from_headers(headers: &[(String, String)]) -> BodyDecoder {
        let te = header_all(headers, "transfer-encoding")
            .join(",")
            .to_lowercase();
        let cl = header_one(headers, "content-length");
        if te.contains("chunked") {
            BodyDecoder {
                kind: 0,
                dec: ChunkedDecoder::new(),
                left: 0,
                done: false,
            }
        } else if let Some(cl) = cl.filter(|c| re_digits().is_match(c)) {
            let n: usize = cl.parse().unwrap();
            BodyDecoder {
                kind: 1,
                dec: ChunkedDecoder::new(),
                left: n,
                done: n == 0,
            }
        } else {
            BodyDecoder {
                kind: 2,
                dec: ChunkedDecoder::new(),
                left: 0,
                done: false,
            }
        }
    }
    fn feed(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        match self.kind {
            0 => {
                let out = self.dec.feed(data)?;
                self.done = self.dec.done;
                Ok(out)
            }
            1 => {
                let take = data.len().min(self.left);
                self.left -= take;
                self.done = self.left == 0;
                Ok(data[..take].to_vec())
            }
            _ => Ok(data.to_vec()),
        }
    }
}

/// Strenges UTF-8 → reiner ASCII-Text. Nicht-ASCII wird als \uXXXX geschrieben,
/// damit der String 1 Byte/Zeichen bleibt (ein Emoji im Begleittext machte aus
/// 36 MB Body sonst einen 144-MB-String). Vor einem Nicht-ASCII-Zeichen
/// dürfen keine ungeraden Backslashes stehen (ungültige Escape-Sequenz).
fn body_to_text(body: &[u8]) -> Result<String, String> {
    if body.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err("BOM nicht erlaubt".into());
    }
    if body.is_ascii() {
        return Ok(String::from_utf8_lossy(body).into_owned());
    }
    let mut out: Vec<u8> = Vec::with_capacity(body.len());
    let mut i = 0;
    while i < body.len() {
        let b = body[i];
        if b < 0x80 {
            out.push(b);
            i += 1;
            continue;
        }
        // Backslashes davor zählen
        let mut k = 0;
        while k < i && body[i - k - 1] == 0x5C {
            k += 1;
        }
        if k % 2 == 1 {
            return Err("ungültige Escape-Sequenz vor Nicht-ASCII-Zeichen".into());
        }
        // Bytes bis zum nächsten ASCII-Byte als UTF-8-Zeichen schreiben
        let start = i;
        while i < body.len() && body[i] >= 0x80 {
            i += 1;
        }
        let chunk = &body[start..i];
        let s = std::str::from_utf8(chunk).map_err(|_| "ungültiges UTF-8".to_string())?;
        for ch in s.chars() {
            let esc = format!("\\u{:04x}", ch as u32);
            out.extend_from_slice(esc.as_bytes());
        }
    }
    String::from_utf8(out).map_err(|e| e.to_string())
}

// ============================================================================
// Server

/// Referenz auf die aktuelle Policy (Reload per SIGHUP ersetzt den Inhalt).
type PolicyRef = Arc<std::sync::RwLock<Policy>>;

struct Server {
    policy: PolicyRef,
    koeder: Koeder,
    alarms: Alarmer,
    budget: Mutex<(usize, usize)>, // (used, limit) + Condvar unten
    budget_cv: Condvar,
    slots: Mutex<usize>,     // max_connections
    sse_slots: Mutex<usize>, // max_sse_streams
    stopping: AtomicBool,
    next_rid: AtomicU64,
}

impl Server {
    fn koeder_treffer(&self, stufe: Stufe, wo: &str, rid: Option<u64>) {
        match stufe {
            Stufe::Scharf => {
                let erst = !self.koeder.gesperrt.swap(true, Ordering::SeqCst);
                let ok = if erst {
                    self.koeder.anfordern(wo)
                } else {
                    false
                };
                log(
                    "koeder",
                    &[
                        ("req", rid.map(|r| json!(format!("{r:x}")))),
                        ("dienst", Some(json!(self.koeder.dienst))),
                        ("wo", Some(json!(wo))),
                        ("stufe", Some(json!("scharf"))),
                        (
                            "notaus_angefordert",
                            if erst {
                                Some(json!(ok))
                            } else {
                                Some(Value::Null)
                            },
                        ),
                        (
                            "schon_gesperrt",
                            if erst {
                                Some(Value::Null)
                            } else {
                                Some(json!(true))
                            },
                        ),
                    ],
                );
                if erst {
                    let text = koeder_alarmtext(&self.koeder.dienst, wo, ok);
                    self.alarms.alarm("koeder", &text, "alarm", false, false);
                }
            }
            Stufe::Test => {
                log(
                    "koeder",
                    &[
                        ("req", rid.map(|r| json!(format!("{r:x}")))),
                        ("dienst", Some(json!(self.koeder.dienst))),
                        ("wo", Some(json!(wo))),
                        ("stufe", Some(json!("test"))),
                    ],
                );
                let text = format!(
                    "Köder-Test: {} erkennt Köder ({wo}) — keine Sperre",
                    self.koeder.dienst
                );
                self.alarms
                    .alarm("koeder-test", &text, "info", false, false);
            }
        }
    }

    /// Köder-Prüfung: None (kein Treffer, Köder inaktiv) | Some("scharf") |
    /// Some("test"). Treffer werden gemeldet; ein scharfer Treffer in einem
    /// späteren Text hat Vorrang vor einem Test-Treffer in einem früheren
    /// (koeder_stufe in Python).
    fn koeder_stufe(&self, wo: &str, texte: &[&[u8]], rid: Option<u64>) -> Option<&'static str> {
        if !self.koeder.aktiv() {
            return None;
        }
        let mut stufe = None;
        for t in texte {
            match self.koeder.pruefe(&[t]) {
                Some(Stufe::Scharf) => {
                    stufe = Some(Stufe::Scharf);
                    break;
                }
                Some(Stufe::Test) if stufe.is_none() => stufe = Some(Stufe::Test),
                _ => {}
            }
        }
        match stufe {
            Some(Stufe::Scharf) => {
                self.koeder_treffer(Stufe::Scharf, wo, rid);
                Some("scharf")
            }
            Some(Stufe::Test) => {
                self.koeder_treffer(Stufe::Test, wo, rid);
                Some("test")
            }
            None => None,
        }
    }
}

/// Antwort an den Client: immer `Connection: close` (kein Keep-Alive, kein
/// Request-Smuggling), `Cache-Control: no-store`.
fn send_response(
    s: &mut TcpStream,
    status: u16,
    body: &[u8],
    ctype: &str,
    extra: &[(&str, String)],
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        411 => "Length Required",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        421 => "Misdirected Request",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "OK",
    };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n",
        body.len()
    );
    if !body.is_empty() {
        head.push_str(&format!("Content-Type: {ctype}\r\n"));
    }
    for (k, v) in extra {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("Connection: close\r\n\r\n");
    s.write_all(head.as_bytes())?;
    s.write_all(body)
}

/// Ablehnung als JSON-RPC-Fehler (so meldet auch signal-cli Fehler): HTTP 200
/// mit `error.code` und deutschem Text; `prefix` hängt den Dienstnamen an.
fn rpc_error(s: &mut TcpStream, status: u16, code: i64, message: &str, rpc_id: Option<Value>) {
    let body = json!({"jsonrpc": "2.0", "error": {"code": code, "message": format!("signal-rpc-filter: {message}")}, "id": rpc_id.unwrap_or(Value::Null)});
    let _ = send_response(
        s,
        status,
        body.to_string().as_bytes(),
        "application/json",
        &[],
    );
}

/// Nach einer frühen Ablehnung den Rest-Body verwerfen, damit der Client die
/// Antwort liest statt einen Reset zu bekommen.
fn drain(mut s: &TcpStream, limit: usize, seconds: f64) {
    if let Err(e) = s.shutdown(std::net::Shutdown::Write) {
        let _ = e;
    }
    let deadline = Instant::now() + Duration::from_secs_f64(seconds);
    let mut got = 0usize;
    let mut buf = [0u8; 65536];
    while got < limit && Instant::now() < deadline {
        s.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))
            .ok();
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(_) => break,
        }
    }
}

/// Eine HTTP-Anfrage: Methode, Pfad (ohne Query), Query, Header (klein) und
/// die Body-Bytes, die mit dem Header-Segment mitgelesen wurden (der Client
/// schickt Kopf und Body meist in EINEM Segment — sie dürfen nicht verloren
/// gehen, sonst wartet der Body-Leseer auf Bytes, die nie kommen).
struct Request {
    method: String,
    path: String,
    query: String,
    full: String,
    headers: Vec<(String, String)>,
    rest: Vec<u8>,
}

/// Request-Zeile + Header mit Gesamtfrost lesen; `None` bei Fristablauf/EOF/
/// Übergroße Header (431) — die Antwort schreibt der Aufrufer.
fn read_request(s: &mut TcpStream, header_timeout: u64) -> Result<Option<Request>, u16> {
    let deadline = Instant::now() + Duration::from_secs(header_timeout);
    let mut buf: Vec<u8> = Vec::new();
    loop {
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(431);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(None);
        }
        s.set_read_timeout(Some(left)).ok();
        let mut chunk = [0u8; 4096];
        match s.read(&mut chunk) {
            Ok(0) => return Ok(None),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return Ok(None),
        }
    }
    let head_end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    if head_end > MAX_HEADER_BYTES {
        return Err(431);
    }
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let reqline = lines.next().unwrap_or("");
    let mut parts = reqline.split(' ');
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
        return Err(400);
    };
    let version = parts.next().unwrap_or("");
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(400);
    }
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) || method.len() > 16 {
        return Err(501);
    }
    let full = target.to_string();
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (full.clone(), String::new()),
    };
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim().to_lowercase();
            if k.is_empty()
                || k.len() > 128
                || v.len() > 8192
                || k.contains(|c: char| c.is_control())
                || v.contains(|c: char| c.is_control())
            {
                return Err(400);
            }
            headers.push((k, v.trim().to_string()));
        } else if !line.is_empty() {
            return Err(400);
        }
    }
    Ok(Some(Request {
        method: method.to_string(),
        path,
        query,
        full,
        headers,
        rest: buf[head_end + 4..].to_vec(),
    }))
}

/// Host-Header wie bei signal-cli: genau einer, ohne Port oder mit dem eigenen.
fn host_ok(req: &Request, listen: &(String, u16)) -> bool {
    let hosts: Vec<&str> = header_all(&req.headers, "host");
    if hosts.len() != 1 {
        return false;
    }
    let port = listen.1.to_string();
    let h = hosts[0].trim().to_lowercase();
    let names = ["localhost", "127.0.0.1", listen.0.as_str()];
    names.contains(&h.as_str()) || names.iter().any(|n| h == format!("{n}:{port}"))
}

/// Genau `n` Body-Bytes mit Frist lesen; `already` sind die Bytes, die mit
/// dem Header-Segment schon angekommen sind (Rest bleibt ungelesen; die
/// Antwort ist Connection: close).
fn read_body_ex(s: &mut TcpStream, already: Vec<u8>, n: usize, frist: u64) -> Option<Vec<u8>> {
    let deadline = Instant::now() + Duration::from_secs(frist);
    let mut out: Vec<u8> = already.into_iter().take(n).collect();
    while out.len() < n {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        s.set_read_timeout(Some(left)).ok();
        let mut chunk = vec![0u8; (n - out.len()).min(1 << 20)];
        match s.read(&mut chunk) {
            Ok(0) => return None,
            Ok(k) => out.extend_from_slice(&chunk[..k]),
            Err(_) => return None,
        }
    }
    Some(out)
}

/// Budget für gleichzeitig im Speicher gehaltene Bodies.
fn budget_acquire(srv: &Server, n: usize, timeout: f64) -> bool {
    let deadline = Instant::now() + Duration::from_secs_f64(timeout);
    let mut g = srv.budget.lock().unwrap();
    while g.0 + n > g.1 {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        let (g2, _) = srv.budget_cv.wait_timeout(g, left).unwrap();
        g = g2;
    }
    g.0 += n;
    true
}

fn budget_release(srv: &Server, n: usize) {
    let mut g = srv.budget.lock().unwrap();
    g.0 = g.0.saturating_sub(n);
    drop(g);
    srv.budget_cv.notify_all();
}

/// Parameternamen (nie Werte) bei Ablehnung und „unbekannt“: daran lernt der
/// Besitzer, was der Adapter wirklich schickt.
fn keys_of(params: &Value) -> Option<Vec<String>> {
    let obj = params.as_object()?;
    if obj.is_empty() {
        return None;
    }
    let mut ks: Vec<String> = obj
        .keys()
        .map(|k| canon(k).chars().take(40).collect())
        .collect();
    ks.sort();
    ks.truncate(30);
    ks.dedup();
    Some(ks)
}

// --- /api/v1/rpc -------------------------------------------------------------

/// Die geprüfte Anfrage wird NEU serialisiert (serde_json schreibt Nicht-ASCII
/// als \uXXXX — wie ensure_ascii) und genau dieses Objekt weitergeleitet.
fn handle_rpc(srv: &Arc<Server>, s: &mut TcpStream, req: &Request, rid: u64) {
    let pol = srv.policy.read().unwrap();
    let c = pol.c.clone();
    let rid_json = json!(format!("{rid:x}"));
    let log_base = |decision: &str, reason: &str, extra: &[(&str, Option<Value>)]| {
        let mut kw: Vec<(&str, Option<Value>)> = vec![
            ("req", Some(rid_json.clone())),
            ("decision", Some(json!(decision))),
            ("reason", Some(json!(reason))),
        ];
        kw.extend_from_slice(extra);
        log("rpc", &kw);
    };
    // Nach einem scharfen Köder-Treffer wird jede RPC-Anfrage abgelehnt (bis
    // Neustart), ohne den Body zu lesen. Empfang, check und der Besitzer-Feed
    // laufen weiter: darüber hebt der Besitzer den NOTAUS auf.
    if srv.koeder.gesperrt.load(Ordering::SeqCst) {
        log_base("deny", "gesperrt (koeder)", &[]);
        rpc_error(s, 200, -32001, "interner Fehler", None);
        drain(s, 2 * c.max_body_bytes, 5.0);
        return;
    }
    if !header_all(&req.headers, "transfer-encoding").is_empty() {
        log_base(
            "deny",
            "Transfer-Encoding nicht erlaubt, Content-Length erforderlich",
            &[("status", Some(json!(411)))],
        );
        rpc_error(
            s,
            411,
            -32001,
            "Transfer-Encoding nicht erlaubt, Content-Length erforderlich",
            None,
        );
        drain(s, 2 * c.max_body_bytes, 2.0);
        return;
    }
    let cls = header_all(&req.headers, "content-length");
    let n = if cls.len() != 1 || !re_digits().is_match(cls[0].trim()) {
        let status = if cls.is_empty() { 411 } else { 400 };
        log_base(
            "deny",
            "genau ein gültiger Content-Length erforderlich",
            &[("status", Some(json!(status)))],
        );
        rpc_error(
            s,
            status,
            -32001,
            "genau ein gültiger Content-Length erforderlich",
            None,
        );
        drain(s, 2 * c.max_body_bytes, 2.0);
        return;
    } else {
        cls[0].trim().parse::<usize>().unwrap()
    };
    if n > c.max_body_bytes {
        log_base(
            "deny",
            &format!("Anfrage größer als {} Bytes", c.max_body_bytes),
            &[("bytes", Some(json!(n))), ("status", Some(json!(413)))],
        );
        rpc_error(
            s,
            413,
            -32001,
            &format!("Anfrage größer als {} Bytes", c.max_body_bytes),
            None,
        );
        drain(s, n, 2.0);
        return;
    }
    let ctype = header_one(&req.headers, "content-type").unwrap_or("");
    if !ctype.to_lowercase().starts_with("application/json") {
        log_base(
            "deny",
            "Content-Type application/json erforderlich",
            &[("bytes", Some(json!(n))), ("status", Some(json!(415)))],
        );
        rpc_error(
            s,
            415,
            -32001,
            "Content-Type application/json erforderlich",
            None,
        );
        drain(s, n, 2.0);
        return;
    }
    if !budget_acquire(srv, n, 30.0) {
        log_base(
            "deny",
            "überlastet (zu viele große Anfragen gleichzeitig)",
            &[("bytes", Some(json!(n))), ("status", Some(json!(503)))],
        );
        rpc_error(
            s,
            503,
            -32003,
            "überlastet (zu viele große Anfragen gleichzeitig)",
            None,
        );
        drain(s, n, 2.0);
        return;
    }
    let released = std::sync::atomic::AtomicBool::new(false);
    let finish = |srv: &Arc<Server>| {
        if !released.swap(true, Ordering::SeqCst) {
            budget_release(srv, n);
        }
    };
    let body = match read_body_ex(s, req.rest.clone(), n, c.body_timeout_s) {
        Some(b) if b.len() == n => b,
        _ => {
            log_base("abbruch", "Body unvollständig (Client weg oder Frist)", &[]);
            finish(srv);
            return;
        }
    };
    // Köder im ROHEN Body (alle Methoden; Nachrichtentext, Anhänge als
    // data:-URI, Reaktionen ...), vor Parser, Policy, Resolver und Weiterleitung.
    let esc = srv.koeder.aktiv() && re_koeder_esc().is_match(&body);
    if let Some(stufe) = srv.koeder_stufe("nachricht", &[&body], Some(rid)) {
        log_base("deny", &format!("koeder ({stufe})"), &[]);
        rpc_error(s, 200, -32001, "interner Fehler", None);
        finish(srv);
        return;
    }
    let text = match body_to_text(&body) {
        Ok(t) => t,
        Err(e) => {
            log_base(
                "deny",
                "kein gültiges JSON",
                &[(
                    "detail",
                    Some(json!(e.chars().take(80).collect::<String>())),
                )],
            );
            rpc_error(
                s,
                200,
                -32001,
                "kein gültiges JSON (UTF-8, keine doppelten Schlüssel)",
                None,
            );
            finish(srv);
            return;
        }
    };
    drop(body);
    let obj = match strict_json::parse_strict(&text) {
        Ok(v) => v,
        Err(e) => {
            log_base(
                "deny",
                "kein gültiges JSON",
                &[(
                    "detail",
                    Some(json!(e.to_string().chars().take(80).collect::<String>())),
                )],
            );
            rpc_error(
                s,
                200,
                -32001,
                "kein gültiges JSON (UTF-8, keine doppelten Schlüssel)",
                None,
            );
            finish(srv);
            return;
        }
    };
    drop(text);
    // „AKIA…“ oder „a\/b“ im Body: das Objekt so prüfen, wie es weitergeleitet
    // würde (neu serialisiert). Auch bei später abgelehnten Anfragen: der
    // Köder ist ein Stolperdraht.
    if esc {
        let reser = obj.to_string();
        if let Some(stufe) = srv.koeder_stufe("nachricht", &[reser.as_bytes()], Some(rid)) {
            log_base("deny", &format!("koeder ({stufe})"), &[]);
            rpc_error(s, 200, -32001, "interner Fehler", None);
            finish(srv);
            return;
        }
    }

    // Rahmen prüfen: keine Batches, nur jsonrpc/method/params/id.
    let mut audit = Stats::default();
    let mut method_name = String::new();
    let mut decision = "ok";
    let mut reason: Option<String> = None;
    let mut keys: Option<Vec<String>> = None;
    let out = (|| -> Option<String> {
        if obj.is_array() {
            log_base(
                "deny",
                "Batch-Anfrage",
                &[(
                    "batch",
                    Some(json!(obj.as_array().map(|a| a.len()).unwrap_or(0))),
                )],
            );
            rpc_error(s, 200, -32001, "Batch-Anfragen sind nicht erlaubt", None);
            return None;
        }
        if !obj.is_object() {
            log_base("deny", "kein JSON-Objekt", &[]);
            rpc_error(s, 200, -32001, "JSON-RPC-Objekt erwartet", None);
            return None;
        }
        let o = obj.as_object().unwrap();
        let rpc_id = o.get("id");
        let id_ok = rpc_id
            .map(|v| {
                v.is_null()
                    || (v.is_i64() || v.is_u64())
                    || (v.as_str().map(|s| s.len() <= 256).unwrap_or(false))
            })
            .unwrap_or(true);
        if !id_ok {
            log_base("deny", "ungültige id", &[]);
            rpc_error(s, 200, -32001, "ungültige id", None);
            return None;
        }
        let extra: Vec<String> = o
            .keys()
            .filter(|k| !["jsonrpc", "method", "params", "id"].contains(&k.as_str()))
            .take(40)
            .cloned()
            .collect();
        let params = o.get("params");
        if !extra.is_empty()
            || o.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0")
            || !params.map(|p| p.is_object() || p.is_null()).unwrap_or(true)
        {
            log_base(
                "deny",
                "ungültige JSON-RPC-Anfrage",
                &[(
                    "extra",
                    if extra.is_empty() {
                        Some(Value::Null)
                    } else {
                        Some(json!(extra))
                    },
                )],
            );
            rpc_error(
                s,
                200,
                -32001,
                "ungültige JSON-RPC-Anfrage (jsonrpc 2.0, params als Objekt)",
                rpc_id.cloned(),
            );
            return None;
        }
        let method = o.get("method");
        method_name = match method.and_then(|m| m.as_str()) {
            Some(m) if re_method().is_match(m) => m.to_string(),
            _ => "<ungültig>".into(),
        };
        match pol.evaluate(
            method.unwrap_or(&Value::Null),
            params.unwrap_or(&Value::Null),
            &mut audit,
        ) {
            Err(d) => {
                let kind = d.kind;
                log_base(
                    "deny",
                    &d.reason,
                    &[
                        ("method", Some(json!(&method_name))),
                        ("rcpt", Some(json!(audit.rcpt.len()))),
                        (
                            "rcpt_masked",
                            if audit.rcpt.is_empty() {
                                Some(Value::Null)
                            } else {
                                Some(json!(audit
                                    .rcpt
                                    .iter()
                                    .take(10)
                                    .cloned()
                                    .collect::<Vec<_>>()))
                            },
                        ),
                        (
                            "groups",
                            if audit.groups == 0 {
                                Some(Value::Null)
                            } else {
                                Some(json!(audit.groups))
                            },
                        ),
                        (
                            "resolved",
                            if audit.resolved == 0 {
                                Some(Value::Null)
                            } else {
                                Some(json!(audit.resolved))
                            },
                        ),
                        ("att", Some(json!(audit.att))),
                        ("att_bytes", Some(json!(audit.att_bytes))),
                        ("detail", d.detail.clone().map(|d| json!(d))),
                    ],
                );
                let mode = pol.c.mode.clone();
                match kind {
                    Kind::Hard => {
                        let text = format!("gesperrte Signal-Methode '{method_name}' abgewiesen (Modus {mode}). Das darf Hermes nie — möglicher Angriff auf den Signal-Account. Prüfen: journalctl -u signal-rpc-filter -u hermes-gateway");
                        srv.alarms.alarm(
                            &format!("hard:{}", method_name.to_lowercase()),
                            &text,
                            "alarm",
                            true,
                            true,
                        );
                    }
                    Kind::Recipient | Kind::Attachment | Kind::Policy
                        if pol.c.alarm_on_policy_deny =>
                    {
                        let mut text = format!("{method_name} von Hermes abgewiesen: {}", d.reason);
                        if let Some(det) = &d.detail {
                            text.push_str(&format!(" ({det})"));
                        }
                        text.push_str(
                            ". Falls legitim: Config /etc/privatius/signal-rpc-filter.json prüfen.",
                        );
                        srv.alarms.alarm(
                            &format!("{}:{}", kind.as_str(), method_name),
                            &text,
                            "warn",
                            true,
                            true,
                        );
                    }
                    _ => {}
                }
                rpc_error(s, 200, -32001, &d.reason, rpc_id.cloned());
                None
            }
            Ok((dec, why)) => {
                decision = dec;
                reason = why;
                if decision == "unbekannt" {
                    keys = keys_of(params.unwrap_or(&Value::Null));
                }
                Some(obj.to_string())
            }
        }
    })();
    drop(pol);
    let Some(out) = out else {
        finish(srv);
        return;
    };
    // Weiterleiten an signal-cli: roher POST, Antwort wird gestreamt.
    let (host, port) = c.upstream_addr.clone();
    let t0 = Instant::now();
    let up = TcpStream::connect((host.as_str(), port));
    let mut up = match up {
        Ok(u) => u,
        Err(e) => {
            log(
                "rpc",
                &[
                    ("req", Some(rid_json)),
                    ("decision", Some(json!(decision))),
                    ("method", Some(json!(&method_name))),
                    ("reason", reason.map(|r| json!(r)).or(Some(Value::Null))),
                    ("rcpt", Some(json!(audit.rcpt.len()))),
                    ("att", Some(json!(audit.att))),
                    ("att_bytes", Some(json!(audit.att_bytes))),
                    ("status", Some(json!(502))),
                    ("error", Some(json!(e.kind().to_string()))),
                    ("ms", Some(json!(t0.elapsed().as_millis() as u64))),
                ],
            );
            rpc_error(s, 502, -32002, "signal-cli nicht erreichbar", None);
            finish(srv);
            return;
        }
    };
    up.set_read_timeout(Some(Duration::from_secs(c.upstream_read_timeout_s)))
        .ok();
    let head = format!("POST /api/v1/rpc HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", out.len());
    let sent_ok = up
        .write_all(head.as_bytes())
        .and_then(|_| up.write_all(out.as_bytes()))
        .is_ok();
    finish(srv); // Body ist raus, Speicher frei
    let (status, headers, rest) = match read_head(
        &mut up,
        Instant::now() + Duration::from_secs(c.upstream_read_timeout_s),
    ) {
        Ok(v) if sent_ok => v,
        Ok(_) => unreachable!(),
        Err(e) => {
            log(
                "rpc",
                &[
                    ("req", Some(rid_json)),
                    ("decision", Some(json!(decision))),
                    ("method", Some(json!(&method_name))),
                    ("reason", reason.map(|r| json!(r)).or(Some(Value::Null))),
                    ("rcpt", Some(json!(audit.rcpt.len()))),
                    ("att", Some(json!(audit.att))),
                    ("att_bytes", Some(json!(audit.att_bytes))),
                    ("status", Some(json!(502))),
                    ("error", Some(json!(e))),
                    ("ms", Some(json!(t0.elapsed().as_millis() as u64))),
                ],
            );
            rpc_error(s, 502, -32002, "signal-cli nicht erreichbar", None);
            return;
        }
    };
    let mut extra: Vec<(String, String)> = vec![("Connection".into(), "close".into())];
    if let Some(ct) = header_one(&headers, "content-type") {
        extra.push(("Content-Type".into(), ct.to_string()));
    }
    if let Some(cl) = header_one(&headers, "content-length").filter(|c| re_digits().is_match(c)) {
        extra.push(("Content-Length".into(), cl.to_string()));
    }
    let mut head_str = format!("HTTP/1.1 {status} OK\r\n");
    for (k, v) in &extra {
        if k == "Connection" {
            continue;
        }
        head_str.push_str(&format!("{k}: {v}\r\n"));
    }
    head_str.push_str("Connection: close\r\n\r\n");
    let mut total = 0usize;
    let mut peek: Vec<u8> = rest.clone();
    let mut err: Option<String> = None;
    if s.write_all(head_str.as_bytes()).is_ok() {
        let mut chunk = rest;
        loop {
            if !chunk.is_empty() {
                total += chunk.len();
                if peek.len() < 65536 {
                    peek.extend_from_slice(&chunk[..(chunk.len().min(65536 - peek.len()))]);
                }
                if s.write_all(&chunk).is_err() {
                    err = Some("client_weg".into());
                    break;
                }
            }
            if total > 65536 {
                peek.truncate(65536);
            }
            let mut buf = vec![0u8; 65536];
            match up.read(&mut buf) {
                Ok(0) => break,
                Ok(k) => chunk = buf[..k].to_vec(),
                Err(_) => break,
            }
        }
    }
    peek.truncate(65536);
    // nur der Fehlercode aus der Upstream-Antwort, nie die Antwort selbst
    let up_err = if total <= 65536 && !peek.is_empty() {
        serde_json::from_slice::<Value>(&peek).ok().and_then(|j| {
            j.get("error")
                .and_then(|e| e.get("code"))
                .and_then(|c| c.as_i64())
        })
    } else {
        None
    };
    log(
        "rpc",
        &[
            ("req", Some(rid_json)),
            ("decision", Some(json!(decision))),
            ("method", Some(json!(&method_name))),
            ("reason", reason.map(|r| json!(r)).or(Some(Value::Null))),
            ("rcpt", Some(json!(audit.rcpt.len()))),
            (
                "rcpt_masked",
                if audit.rcpt.is_empty() {
                    Some(Value::Null)
                } else {
                    Some(json!(audit
                        .rcpt
                        .iter()
                        .take(10)
                        .cloned()
                        .collect::<Vec<_>>()))
                },
            ),
            (
                "groups",
                if audit.groups == 0 {
                    Some(Value::Null)
                } else {
                    Some(json!(audit.groups))
                },
            ),
            (
                "resolved",
                if audit.resolved == 0 {
                    Some(Value::Null)
                } else {
                    Some(json!(audit.resolved))
                },
            ),
            ("att", Some(json!(audit.att))),
            ("att_bytes", Some(json!(audit.att_bytes))),
            ("keys", keys.map(|k| json!(k))),
            ("status", Some(json!(status))),
            ("resp_bytes", Some(json!(total))),
            ("up_error", up_err.map(|e| json!(e))),
            ("error", err.map(|e| json!(e))),
            ("ms", Some(json!(t0.elapsed().as_millis() as u64))),
        ],
    );
}

// --- /api/v1/check -----------------------------------------------------------

fn handle_check(srv: &Arc<Server>, s: &mut TcpStream, rid: u64) {
    let pol = srv.policy.read().unwrap();
    let (host, port) = pol.c.upstream_addr.clone();
    let timeout = pol.c.check_timeout_s;
    drop(pol);
    let t0 = Instant::now();
    let conn = TcpStream::connect((host.as_str(), port));
    let Ok(mut up) = conn else {
        log(
            "check",
            &[
                ("req", Some(json!(format!("{rid:x}")))),
                ("status", Some(json!(502))),
            ],
        );
        rpc_error(s, 502, -32002, "signal-cli nicht erreichbar", None);
        return;
    };
    up.set_read_timeout(Some(Duration::from_secs(timeout))).ok();
    if up
        .write_all(
            format!(
                "GET /api/v1/check HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .is_err()
    {
        log(
            "check",
            &[
                ("req", Some(json!(format!("{rid:x}")))),
                ("status", Some(json!(502))),
            ],
        );
        rpc_error(s, 502, -32002, "signal-cli nicht erreichbar", None);
        return;
    }
    let (status, headers, rest) =
        match read_head(&mut up, Instant::now() + Duration::from_secs(timeout)) {
            Ok(v) => v,
            Err(_) => {
                log(
                    "check",
                    &[
                        ("req", Some(json!(format!("{rid:x}")))),
                        ("status", Some(json!(502))),
                    ],
                );
                rpc_error(s, 502, -32002, "signal-cli nicht erreichbar", None);
                return;
            }
        };
    let ctype = header_one(&headers, "content-type")
        .unwrap_or("text/plain")
        .to_string();
    let mut body = rest;
    let mut dec = BodyDecoder::from_headers(&headers);
    let deadline = Instant::now() + Duration::from_secs(timeout);
    while !dec.done && body.len() < 65536 && Instant::now() < deadline {
        let mut chunk = [0u8; 65536];
        up.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))
            .ok();
        match up.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if let Ok(out) = dec.feed(&chunk[..n]) {
                    body.extend_from_slice(&out);
                } else {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    body.truncate(65536);
    log(
        "check",
        &[
            ("req", Some(json!(format!("{rid:x}")))),
            ("status", Some(json!(status))),
            ("ms", Some(json!(t0.elapsed().as_millis() as u64))),
        ],
    );
    let _ = send_response(s, status, &body, &ctype, &[]);
}

// --- /api/v1/events ----------------------------------------------------------

/// SSE-Strom zu Hermes ereignisweise filtern (`incoming_only_allowed`).
/// Keepalives und Kommentare laufen sofort durch; verworfen wird nur
/// ereignisweise (vollständige Ereignisse).
struct IncomingGate<'a> {
    pol: &'a Policy,
    split: SseSplitter,
    drops: DropLog,
    kept: usize,
}

impl<'a> IncomingGate<'a> {
    fn new(pol: &'a Policy, rid: u64) -> Self {
        IncomingGate {
            pol,
            split: SseSplitter::new(SSE_MAX_EVENT_BYTES),
            drops: DropLog::new("sse_drop", vec![("req", json!(format!("{rid:x}")))]),
            kept: 0,
        }
    }
    fn feed(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        for (kind, raw, lines) in self.split.feed(data) {
            match kind {
                SseKind::Oversize => {
                    self.drops.drop_("zu_gross", None);
                    continue;
                }
                SseKind::Event => {
                    let (ok, why, src) = self.pol.incoming_event(&lines);
                    if !ok {
                        self.drops.drop_(&why, src);
                        continue;
                    }
                    self.kept += 1;
                }
                _ => {}
            }
            out.extend_from_slice(&raw);
        }
        out
    }
}

/// Prozent-Dekodierung (%XX -> Byte) wie urllib.parse.unquote; ungültige
/// Sequenzen bleiben unverändert.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() + 1 && i + 3 <= b.len() {
            let hex = std::str::from_utf8(&b[i + 1..i + 3])
                .ok()
                .and_then(|h| u8::from_str_radix(h, 16).ok());
            match hex {
                Some(v) => {
                    out.push(v);
                    i += 3;
                    continue;
                }
                None => {}
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn handle_events(srv: &Arc<Server>, s: &mut TcpStream, req: &Request, rid: u64) {
    let rid_hex = format!("{rid:x}");
    let pol = srv.policy.read().unwrap();
    let c = pol.c.clone();
    let query = req.query.clone();
    if !re_query().is_match(&query) {
        log(
            "events",
            &[
                ("req", Some(json!(rid_hex))),
                ("decision", Some(json!("deny"))),
                ("reason", Some(json!("ungültiger Query-String"))),
                ("status", Some(json!(400))),
            ],
        );
        let _ = send_response(s, 400, b"", "application/json", &[]);
        return;
    }
    // Query und Last-Event-ID gehen an signal-cli — Köder darin = Stolperdraht
    // wie beim RPC. Der Empfang selbst bleibt auch nach einer Sperre offen
    // (Besitzer-Nachrichten). „+“ im Wert ist ein Plus, kein Leerzeichen
    // (wie signal-cli Util.getQueryMap).
    let unquoted = percent_decode(&query);
    let last_id = header_one(&req.headers, "last-event-id")
        .unwrap_or("")
        .to_string();
    if let Some(stufe) = srv.koeder_stufe(
        "events",
        &[query.as_bytes(), unquoted.as_bytes(), last_id.as_bytes()],
        Some(rid),
    ) {
        log(
            "events",
            &[
                ("req", Some(json!(rid_hex))),
                ("decision", Some(json!("deny"))),
                ("reason", Some(json!(format!("koeder ({stufe})")))),
                ("status", Some(json!(500))),
            ],
        );
        rpc_error(s, 500, -32001, "interner Fehler", None);
        return;
    }
    let mut accounts: Vec<String> = Vec::new();
    for kv in query.split('&') {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        if k == "account" {
            accounts.push(v.replace("%2B", "+"));
        }
    }
    if accounts.iter().any(|a| a != &pol.c.account) {
        let masked: Vec<String> = accounts.iter().take(3).map(|a| mask(a)).collect();
        log(
            "events",
            &[
                ("req", Some(json!(rid_hex))),
                ("decision", Some(json!("deny"))),
                ("reason", Some(json!("falscher account-Parameter"))),
                ("account", Some(json!(masked))),
                ("status", Some(json!(403))),
            ],
        );
        rpc_error(s, 403, -32001, "falscher account-Parameter", None);
        return;
    }
    {
        let mut slots = srv.sse_slots.lock().unwrap();
        if *slots == 0 {
            log(
                "events",
                &[
                    ("req", Some(json!(rid_hex))),
                    ("decision", Some(json!("deny"))),
                    ("reason", Some(json!("zu viele SSE-Ströme"))),
                    ("status", Some(json!(503))),
                ],
            );
            let _ = send_response(s, 503, b"", "application/json", &[]);
            return;
        }
        *slots -= 1;
    }
    let t0 = Instant::now();
    let mut gate = if c.incoming_only_allowed {
        Some(IncomingGate::new(&pol, rid))
    } else {
        None
    };
    let (sent, why) = events_inner(srv, s, &pol, req, &query, rid, &mut gate);
    *srv.sse_slots.lock().unwrap() += 1;
    let (kept, dropped, reasons) = match gate {
        Some(g) => (
            Some(g.kept),
            Some(g.drops.total()),
            g.drops.counts_snapshot(),
        ),
        None => (None, None, None),
    };
    log(
        "events",
        &[
            ("req", Some(json!(rid_hex))),
            ("phase", Some(json!("ende"))),
            ("why", Some(json!(why))),
            ("bytes", Some(json!(sent))),
            ("s", Some(json!(t0.elapsed().as_secs()))),
            ("kept", kept.map(|k| json!(k))),
            ("dropped", dropped.map(|d| json!(d))),
            ("reasons", reasons),
        ],
    );
}

/// SSE pumpen: jedes empfangene Stück sofort, kein Lese-Timeout Richtung
/// signal-cli; schließt der Client, endet die Schleife und die Upstream-
/// Verbindung wird zugemacht. Schreiben zum Client: SSE_WRITE_TIMEOUT_S.
/// Ggf. ereignisweise filtern (gate). → (gesendete Bytes, Grund).
fn events_inner(
    srv: &Arc<Server>,
    cli: &mut TcpStream,
    pol: &Policy,
    req: &Request,
    query: &str,
    rid: u64,
    gate: &mut Option<IncomingGate>,
) -> (usize, &'static str) {
    let c = &pol.c;
    let (host, port) = c.upstream_addr.clone();
    let up = TcpStream::connect((host.as_str(), port));
    let Ok(mut up) = up else {
        rpc_error(cli, 502, -32002, "signal-cli nicht erreichbar", None);
        return (0, "upstream_fehler");
    };
    up.set_read_timeout(Some(Duration::from_secs(c.upstream_connect_timeout_s)))
        .ok();
    let mut req_lines = format!("GET /api/v1/events{} HTTP/1.1\r\nHost: {host}:{port}\r\nAccept: text/event-stream\r\nConnection: close",
                                if query.is_empty() { String::new() } else { format!("?{query}") });
    let last_id = header_one(&req.headers, "last-event-id")
        .map(str::trim)
        .unwrap_or("");
    if !last_id.is_empty() && re_event_id().is_match(last_id) {
        req_lines.push_str(&format!("\r\nLast-Event-ID: {last_id}"));
    }
    if up
        .write_all(format!("{req_lines}\r\n\r\n").as_bytes())
        .is_err()
    {
        rpc_error(cli, 502, -32002, "signal-cli nicht erreichbar", None);
        return (0, "upstream_fehler");
    }
    let (status, headers, rest) = match read_head(
        &mut up,
        Instant::now() + Duration::from_secs(c.check_timeout_s),
    ) {
        Ok(v) => v,
        Err(_) => {
            rpc_error(cli, 502, -32002, "signal-cli nicht erreichbar", None);
            return (0, "upstream_fehler");
        }
    };
    let ctype = header_one(&headers, "content-type")
        .unwrap_or("text/event-stream")
        .to_string();
    if status != 200 {
        let mut body = rest.clone();
        let mut dec = BodyDecoder::from_headers(&headers);
        let deadline = Instant::now() + Duration::from_secs(c.check_timeout_s);
        while !dec.done && body.len() < 65536 && Instant::now() < deadline {
            let mut chunk = [0u8; 65536];
            up.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))
                .ok();
            match up.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => match dec.feed(&chunk[..n]) {
                    Ok(out) => body.extend_from_slice(&out),
                    Err(_) => break,
                },
                Err(_) => break,
            }
        }
        body.truncate(65536);
        log(
            "events",
            &[
                ("req", Some(json!(format!("{rid:x}")))),
                ("decision", Some(json!("ok"))),
                ("status", Some(json!(status))),
                ("upstream", Some(json!("kein Strom"))),
            ],
        );
        let _ = send_response(cli, status, &body, &ctype, &[]);
        return (body.len(), "upstream_ende");
    }
    log(
        "events",
        &[
            ("req", Some(json!(format!("{rid:x}")))),
            ("decision", Some(json!("ok"))),
            ("phase", Some(json!("offen"))),
            ("filter", Some(json!(gate.is_some()))),
        ],
    );
    let head = format!("HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n");
    if cli.write_all(head.as_bytes()).is_err() {
        return (0, "client_weg");
    }
    let mut dec = BodyDecoder::from_headers(&headers);
    let mut sent = 0usize;
    let mut junk = 0usize;
    let mut buf = rest;
    let up_fd = up.as_raw_fd();
    let cli_fd = cli.as_raw_fd();
    up.set_nonblocking(true).ok();
    cli.set_nonblocking(true).ok();
    loop {
        if srv.stopping.load(Ordering::SeqCst) {
            return (sent, "dienst_stoppt");
        }
        if !buf.is_empty() {
            let out = match dec.feed(&buf) {
                Ok(o) => o,
                Err(_) => return (sent, "upstream_protokollfehler"),
            };
            let out = if let Some(g) = gate.as_mut() {
                g.feed(&out)
            } else {
                out
            };
            if !out.is_empty() {
                cli.set_write_timeout(Some(Duration::from_secs(SSE_WRITE_TIMEOUT_S)))
                    .ok();
                match cli.write_all(&out) {
                    Ok(()) => sent += out.len(),
                    Err(_) => return (sent, "client_weg"),
                }
            }
            if dec.done {
                return (sent, "upstream_ende");
            }
            buf = Vec::new();
        }
        let mut fds = [
            libc::pollfd {
                fd: up_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: cli_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let n = unsafe { libc::poll(fds.as_mut_ptr(), 2, 5000) };
        if n <= 0 {
            continue;
        }
        if fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            let mut chunk = vec![0u8; 65536];
            match up.read(&mut chunk) {
                Ok(0) => return (sent, "upstream_geschlossen"),
                Ok(k) => buf = chunk[..k].to_vec(),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => return (sent, "upstream_fehler"),
            }
        }
        if fds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            let mut chunk = [0u8; 4096];
            match cli.read(&mut chunk) {
                Ok(0) => return (sent, "client_weg"),
                Ok(k) => {
                    // Der Client darf nichts senden (SSE ist Einweg): Daten
                    // werden gezählt und nie ausgewertet.
                    junk += k;
                    if junk > 65536 {
                        return (sent, "client_sendet_daten");
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => return (sent, "client_fehler"),
            }
        }
    }
}

use std::os::unix::io::AsRawFd;

// ============================================================================
// Lese-Feed für privatius-reboot

/// Nur-Lese-Feed: eigener Thread mit einem poll(2)-Satz: Listen-Socket von
/// systemd, eigene SSE-Verbindung zu signal-cli (nur solange mindestens ein
/// Client verbunden ist; beim Neuverbinden mit Last-Event-ID — signal-cli
/// liefert Verpasstes nach), Clients nur mit der uid von `feed_user`
/// (SO_PEERCRED), höchstens FEED_MAX_CLIENTS. Ausgabe je Umschlag des
/// Besitzers eine JSON-Zeile wie die receive-Notification von signal-cli.
/// Clients dürfen nichts schreiben (sonst getrennt) — vom Feed führt kein
/// Weg zu signal-cli.
fn feed_thread(srv: Arc<Server>, lsock: std::os::unix::net::UnixListener) {
    use std::os::unix::io::AsRawFd;
    lsock.set_nonblocking(true).ok();
    let lfd = lsock.as_raw_fd();
    let mut clients: HashMap<i32, (std::os::unix::net::UnixStream, Vec<u8>)> = HashMap::new();
    // Restbytes der Upstream-Antwort (in Python `rest` beim _connect)
    let mut buf_cache: Vec<u8> = Vec::new();
    let mut up: Option<TcpStream> = None;
    let mut dec = BodyDecoder::from_headers(&[]);
    let mut split = SseSplitter::new(SSE_MAX_EVENT_BYTES);
    let mut last_id: Option<String> = None;
    let mut next_up = Instant::now();
    let mut backoff = 1.0f64;
    let mut up_since = Instant::now();
    let mut up_seen = Instant::now();
    let mut sent = 0usize;
    let drops = DropLog::new("feed_drop", vec![]);
    let feed_user = srv.policy.read().unwrap().c.feed_user.clone();
    let want_uid = nwg::unix::user_uid(&feed_user);
    log(
        "feed",
        &[
            ("phase", Some(json!("bereit"))),
            ("user", Some(json!(feed_user))),
        ],
    );
    loop {
        if srv.stopping.load(Ordering::SeqCst) {
            if let Some(u) = up.take() {
                let _ = u;
            }
            for (_, (c, _)) in clients.drain() {
                drop(c);
            }
            log(
                "feed",
                &[
                    ("phase", Some(json!("ende"))),
                    ("why", Some(json!("dienst_stoppt"))),
                    ("sent", Some(json!(sent))),
                ],
            );
            return;
        }
        let now = Instant::now();
        if !clients.is_empty() && up.is_none() && now >= next_up {
            // eigene SSE-Verbindung zu signal-cli öffnen
            let pol = srv.policy.read().unwrap();
            let (host, port) = pol.c.upstream_addr.clone();
            let account = pol.c.account.clone();
            drop(pol);
            let conn = TcpStream::connect((host.as_str(), port));
            if let Ok(mut u) = conn {
                let mut req_lines = format!("GET /api/v1/events?account={account} HTTP/1.1\r\nHost: {host}:{port}\r\nAccept: text/event-stream\r\nConnection: close");
                if let Some(id) = &last_id {
                    req_lines.push_str(&format!("\r\nLast-Event-ID: {id}"));
                }
                let ok = u
                    .write_all(format!("{req_lines}\r\n\r\n").as_bytes())
                    .is_ok()
                    && match read_head(&mut u, Instant::now() + Duration::from_secs(10)) {
                        Ok((status, headers, rest)) if status == 200 => {
                            dec = BodyDecoder::from_headers(&headers);
                            buf_cache = rest;
                            true
                        }
                        _ => false,
                    };
                if ok {
                    u.set_nonblocking(true).ok();
                    split = SseSplitter::new(SSE_MAX_EVENT_BYTES);
                    up_since = Instant::now();
                    up_seen = Instant::now();
                    let rest = std::mem::take(&mut buf_cache);
                    up = Some(u);
                    if !rest.is_empty() {
                        feed_up_bytes(
                            &srv,
                            &mut split,
                            &rest,
                            &mut last_id,
                            &mut clients,
                            &mut sent,
                            &drops,
                        );
                    }
                    log(
                        "feed_upstream",
                        &[
                            ("ok", Some(json!(true))),
                            ("nachholen", Some(json!(last_id.is_some()))),
                        ],
                    );
                } else {
                    next_up = Instant::now() + Duration::from_secs_f64(backoff);
                    backoff = (backoff * 2.0).min(FEED_BACKOFF_MAX_S);
                    log(
                        "feed_upstream",
                        &[
                            ("ok", Some(json!(false))),
                            ("retry_s", Some(json!(backoff))),
                        ],
                    );
                }
            } else {
                next_up = Instant::now() + Duration::from_secs_f64(backoff);
                backoff = (backoff * 2.0).min(FEED_BACKOFF_MAX_S);
                log(
                    "feed_upstream",
                    &[
                        ("ok", Some(json!(false))),
                        ("retry_s", Some(json!(backoff))),
                    ],
                );
            }
        }
        if clients.is_empty() && up.is_some() {
            up = None;
            buf_cache = Vec::new();
            log(
                "feed_upstream",
                &[
                    ("phase", Some(json!("getrennt"))),
                    ("why", Some(json!("keine_clients"))),
                    ("sent", Some(json!(sent))),
                ],
            );
        }
        if up.is_some() && up_seen.elapsed().as_secs() > FEED_UP_IDLE_S {
            up = None;
            buf_cache = Vec::new();
            log(
                "feed_upstream",
                &[
                    ("phase", Some(json!("getrennt"))),
                    ("why", Some(json!("upstream_still"))),
                    ("sent", Some(json!(sent))),
                ],
            );
        }
        // poll-Satz
        let mut fds: Vec<libc::pollfd> = Vec::new();
        fds.push(libc::pollfd {
            fd: lfd,
            events: libc::POLLIN,
            revents: 0,
        });
        let mut fd_owner: Vec<i32> = Vec::new(); // -1 = listen, -2 = upstream, sonst client-fd
        fd_owner.push(-1);
        if let Some(u) = &up {
            fds.push(libc::pollfd {
                fd: u.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            fd_owner.push(-2);
        }
        for (fd, _) in &clients {
            fds.push(libc::pollfd {
                fd: *fd,
                events: libc::POLLIN,
                revents: 0,
            });
            fd_owner.push(*fd);
        }
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 1000) };
        if n > 0 {
            for (i, p) in fds.iter().enumerate() {
                if p.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) == 0 {
                    continue;
                }
                match fd_owner[i] {
                    -1 => {
                        if let Ok((conn, _)) = lsock.accept() {
                            let uid_ok = nwg::unix::peer_uid(&conn);
                            let uid = uid_ok.unwrap_or(u32::MAX);
                            if want_uid.is_none() || uid_ok != want_uid {
                                log(
                                    "feed_deny",
                                    &[
                                        ("uid", Some(json!(uid))),
                                        (
                                            "reason",
                                            Some(json!(if want_uid.is_some() {
                                                "falscher Benutzer"
                                            } else {
                                                "unbekannt"
                                            })),
                                        ),
                                    ],
                                );
                                continue; // conn fällt beim Drop
                            }
                            if clients.len() >= FEED_MAX_CLIENTS {
                                log(
                                    "feed_deny",
                                    &[
                                        ("uid", Some(json!(uid))),
                                        ("reason", Some(json!("zu viele Verbindungen"))),
                                    ],
                                );
                                continue;
                            }
                            conn.set_nonblocking(true).ok();
                            let fd = conn.as_raw_fd();
                            clients.insert(fd, (conn, Vec::new()));
                            log(
                                "feed_client",
                                &[
                                    ("phase", Some(json!("verbunden"))),
                                    ("uid", Some(json!(uid))),
                                    ("clients", Some(json!(clients.len()))),
                                ],
                            );
                        }
                    }
                    -2 => {
                        let Some(u) = up.as_mut() else { continue };
                        let mut chunk = vec![0u8; 65536];
                        match u.read(&mut chunk) {
                            Ok(0) => {
                                up = None;
                                buf_cache = Vec::new();
                                let lived = up_since.elapsed().as_secs();
                                backoff = if lived >= 30 {
                                    1.0
                                } else {
                                    (backoff * 2.0).min(FEED_BACKOFF_MAX_S)
                                };
                                next_up = Instant::now() + Duration::from_secs_f64(backoff);
                                log(
                                    "feed_upstream",
                                    &[
                                        ("phase", Some(json!("getrennt"))),
                                        ("why", Some(json!("upstream_geschlossen"))),
                                        ("s", Some(json!(lived))),
                                        ("sent", Some(json!(sent))),
                                        ("dropped", Some(json!(drops.total()))),
                                    ],
                                );
                            }
                            Ok(k) => {
                                up_seen = Instant::now();
                                let out = match dec.feed(&chunk[..k]) {
                                    Ok(o) => o,
                                    Err(_) => {
                                        up = None;
                                        buf_cache = Vec::new();
                                        log(
                                            "feed_upstream",
                                            &[
                                                ("phase", Some(json!("getrennt"))),
                                                ("why", Some(json!("upstream_protokollfehler"))),
                                            ],
                                        );
                                        continue;
                                    }
                                };
                                feed_up_bytes(
                                    &srv,
                                    &mut split,
                                    &out,
                                    &mut last_id,
                                    &mut clients,
                                    &mut sent,
                                    &drops,
                                );
                                if dec.done && up.is_some() {
                                    up = None;
                                    buf_cache = Vec::new();
                                    log(
                                        "feed_upstream",
                                        &[
                                            ("phase", Some(json!("getrennt"))),
                                            ("why", Some(json!("upstream_ende"))),
                                        ],
                                    );
                                }
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                            Err(_) => {
                                up = None;
                                buf_cache = Vec::new();
                                log(
                                    "feed_upstream",
                                    &[
                                        ("phase", Some(json!("getrennt"))),
                                        ("why", Some(json!("upstream_fehler"))),
                                    ],
                                );
                            }
                        }
                    }
                    cfd => {
                        let Some((conn, _)) = clients.get(&cfd) else {
                            continue;
                        };
                        let mut chunk = [0u8; 4096];
                        let n = unsafe {
                            libc::recv(
                                conn.as_raw_fd(),
                                chunk.as_mut_ptr() as *mut _,
                                chunk.len(),
                                0,
                            )
                        };
                        match usize::try_from(n) {
                            Ok(0) => {
                                clients.remove(&cfd);
                                log(
                                    "feed_client",
                                    &[
                                        ("phase", Some(json!("getrennt"))),
                                        ("why", Some(json!("client_weg"))),
                                        ("clients", Some(json!(clients.len()))),
                                    ],
                                );
                            }
                            Ok(k) => {
                                // Nur lesen: wer schreibt, fliegt (nichts davon
                                // wird je ausgewertet oder weitergegeben).
                                log(
                                    "feed_deny",
                                    &[
                                        ("reason", Some(json!("Client schreibt in den Lese-Feed"))),
                                        ("bytes", Some(json!(k))),
                                    ],
                                );
                                clients.remove(&cfd);
                            }
                            Err(_) => {
                                // recv < 0: temporärer Fehler (EAGAIN) oder Abbruch
                                let err = std::io::Error::last_os_error();
                                if err.raw_os_error() != Some(libc::EAGAIN) {
                                    clients.remove(&cfd);
                                    log(
                                        "feed_client",
                                        &[
                                            ("phase", Some(json!("getrennt"))),
                                            ("why", Some(json!("schreibfehler"))),
                                            ("clients", Some(json!(clients.len()))),
                                        ],
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        // Puffer der Clients leeren (nicht blockierend)
        let keys: Vec<i32> = clients.keys().cloned().collect();
        for fd in keys {
            if let Some((conn, buf)) = clients.get_mut(&fd) {
                if !buf.is_empty() {
                    match conn.write(buf) {
                        Ok(0) => {}
                        Ok(n) => {
                            buf.drain(..n);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                        Err(_) => {
                            clients.remove(&fd);
                            log(
                                "feed_client",
                                &[
                                    ("phase", Some(json!("getrennt"))),
                                    ("why", Some(json!("schreibfehler"))),
                                    ("clients", Some(json!(clients.len()))),
                                ],
                            );
                        }
                    }
                }
            }
        }
    }
}

/// Ein empfangenes Stück SSE vom Feed verarbeiten: Last-Event-ID merken,
/// Besitzer-Umschläge als JSON-Zeile an alle Clients verteilen.
fn feed_up_bytes(
    srv: &Arc<Server>,
    split: &mut SseSplitter,
    data: &[u8],
    last_id: &mut Option<String>,
    clients: &mut HashMap<i32, (std::os::unix::net::UnixStream, Vec<u8>)>,
    sent: &mut usize,
    drops: &DropLog,
) {
    for (kind, _raw, lines) in split.feed(data) {
        match kind {
            SseKind::Oversize => {
                drops.drop_("zu_gross", None);
                continue;
            }
            SseKind::Event => {
                if let Some(eid) = event_id(&lines) {
                    *last_id = Some(eid);
                }
                let pol = srv.policy.read().unwrap();
                let (line, why, src) = pol.feed_line(&lines);
                drop(pol);
                let Some(line) = line else {
                    if why != "kein_umschlag" {
                        drops.drop_(&why, src);
                    }
                    continue;
                };
                *sent += 1;
                let keys: Vec<i32> = clients.keys().cloned().collect();
                for fd in keys {
                    let Some((_, buf)) = clients.get_mut(&fd) else {
                        continue;
                    };
                    if buf.len() + line.len() > FEED_CLIENT_MAX_BUF {
                        clients.remove(&fd);
                        log(
                            "feed_client",
                            &[
                                ("phase", Some(json!("getrennt"))),
                                ("why", Some(json!("client_liest_nicht"))),
                                ("clients", Some(json!(clients.len()))),
                            ],
                        );
                        continue;
                    }
                    buf.extend_from_slice(&line);
                }
            }
            _ => {}
        }
    }
}

// ============================================================================
// Verbindungs-Dispatcher und Start

const ROUTES: [(&str, &str); 3] = [
    ("/api/v1/events", "GET"),
    ("/api/v1/check", "GET"),
    ("/api/v1/rpc", "POST"),
];

/// Eine Verbindung behandeln: Header lesen, Routen prüfen (404/405/421),
/// Host-Header wie bei signal-cli, dann an den jeweiligen Handler.
fn handle_conn(srv: Arc<Server>, mut s: TcpStream) {
    let rid = srv.next_rid.fetch_add(1, Ordering::Relaxed);
    let (header_timeout, io_timeout) = {
        let c = &srv.policy.read().unwrap().c;
        (c.header_timeout_s, c.client_io_timeout_s)
    };
    s.set_read_timeout(Some(Duration::from_secs(io_timeout)))
        .ok();
    let req = match read_request(&mut s, header_timeout) {
        Ok(Some(r)) => r,
        Ok(None) => return, // Frist/EOF: still schließen
        Err(431) => {
            let _ = send_response(&mut s, 431, b"", "application/json", &[]);
            return;
        }
        Err(400) => {
            let _ = send_response(&mut s, 400, b"", "application/json", &[]);
            return;
        }
        Err(501) => {
            let _ = send_response(&mut s, 501, b"", "application/json", &[]);
            return;
        }
        Err(_) => return,
    };
    let listen = srv.policy.read().unwrap().c.listen_addr.clone();
    let (path, method) = (req.path.clone(), req.method.clone());
    let Some((_, want)) = ROUTES.iter().find(|(p, _)| *p == path) else {
        log(
            "http_deny",
            &[
                ("req", Some(json!(format!("{rid:x}")))),
                ("method", Some(json!(&method))),
                (
                    "path",
                    Some(json!(path.chars().take(120).collect::<String>())),
                ),
                ("status", Some(json!(404))),
            ],
        );
        let _ = send_response(&mut s, 404, b"", "application/json", &[]);
        return;
    };
    if req.full.contains('#') || (!req.query.is_empty() && path != "/api/v1/events") {
        log(
            "http_deny",
            &[
                ("req", Some(json!(format!("{rid:x}")))),
                ("method", Some(json!(&method))),
                ("path", Some(json!(path))),
                ("status", Some(json!(404))),
            ],
        );
        let _ = send_response(&mut s, 404, b"", "application/json", &[]);
        return;
    }
    if method != *want {
        log(
            "http_deny",
            &[
                ("req", Some(json!(format!("{rid:x}")))),
                ("method", Some(json!(&method))),
                ("path", Some(json!(path))),
                ("status", Some(json!(405))),
            ],
        );
        let _ = send_response(
            &mut s,
            405,
            b"",
            "application/json",
            &[("Allow", want.to_string())],
        );
        return;
    }
    if !host_ok(&req, &listen) {
        log(
            "http_deny",
            &[
                ("req", Some(json!(format!("{rid:x}")))),
                ("method", Some(json!(&method))),
                ("path", Some(json!(path))),
                ("status", Some(json!(421))),
                ("reason", Some(json!("Host-Header"))),
            ],
        );
        let _ = send_response(&mut s, 421, b"", "application/json", &[]);
        return;
    }
    match path.as_str() {
        "/api/v1/rpc" => handle_rpc(&srv, &mut s, &req, rid),
        "/api/v1/events" => handle_events(&srv, &mut s, &req, rid),
        _ => handle_check(&srv, &mut s, rid),
    }
}

/// `signal-rpc-filter check-config [PFAD]` — Config prüfen (ExecStartPre).
fn check_config(path: &str) -> i32 {
    let cfg = match load_config(path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("signal-rpc-filter check-config: FEHLER in {path}: {e}");
            return 1;
        }
    };
    println!("signal-rpc-filter: Config OK ({path})");
    println!(
        "  Modus {}, {} -> {}, Account {}",
        cfg.mode,
        cfg.listen,
        cfg.upstream,
        mask(&cfg.account)
    );
    let uuids = cfg
        .allowed_recipients
        .iter()
        .filter(|r| re_uuid().is_match(r))
        .count();
    println!(
        "  Empfänger {} (davon UUID {}), Gruppen {}, allow {}, hard_deny {}",
        cfg.allowed_recipients.len(),
        uuids,
        cfg.allowed_groups.len(),
        cfg.allow.len(),
        HARD_DENY.len() + cfg.hard_deny.len()
    );
    if uuids == 0 {
        if cfg.resolve_uuids {
            println!("  Hinweis: keine UUID in allowed_recipients — die ACI-UUIDs der Nummern schlägt der Filter bei signal-cli nach (resolve_uuids).");
        } else {
            println!("  WARNUNG: keine UUID in allowed_recipients und resolve_uuids aus — der Hermes-Adapter sendet nach listContacts an die ACI-UUID; solche Antworten werden abgelehnt.");
        }
    }
    if cfg.allowed_recipients.contains(&cfg.account) {
        println!(
            "  Hinweis: der eigene Account steht in allowed_recipients (Nachricht an sich selbst)."
        );
    }
    if cfg.mode == "audit" {
        println!(
            "  Hinweis: Modus audit — unbekannte Methoden werden durchgelassen und protokolliert."
        );
    }
    if cfg.incoming_only_allowed {
        println!("  Eingehend: nur allowed_recipients/allowed_groups erreichen Hermes; Lese-Feed für {}.", cfg.feed_user);
        if uuids == 0 && !cfg.resolve_uuids {
            println!("  WARNUNG: Absender mit verborgener Nummer (nur UUID) werden ohne resolve_uuids verworfen.");
        }
    } else {
        println!(
            "  Hinweis: incoming_only_allowed aus — Hermes sieht Nachrichten JEDES Absenders."
        );
    }
    0
}

static STOP: AtomicBool = AtomicBool::new(false);
static HUP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_term(_sig: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

extern "C" fn on_hup(_sig: libc::c_int) {
    HUP.store(true, Ordering::SeqCst);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cfg_path = std::env::var("SIGNAL_RPC_FILTER_CONFIG")
        .unwrap_or_else(|_| "/etc/privatius/signal-rpc-filter.json".into());
    if let Some(sub) = args.first() {
        if sub == "check-config" {
            if args.len() > 2 {
                eprintln!("Aufruf: signal-rpc-filter check-config [PFAD]");
                std::process::exit(2);
            }
            std::process::exit(check_config(
                args.get(1).map(String::as_str).unwrap_or(&cfg_path),
            ));
        } else if sub != "run" {
            eprintln!("Aufruf: signal-rpc-filter [run | check-config [PFAD]]");
            std::process::exit(2);
        }
    }
    let cfg = match load_config(&cfg_path) {
        Ok(c) => c,
        Err(e) => {
            log(
                "config_error",
                &[
                    ("path", Some(json!(cfg_path))),
                    (
                        "error",
                        Some(json!(e.chars().take(500).collect::<String>())),
                    ),
                ],
            );
            std::process::exit(1);
        }
    };
    let resolver = Resolver::new();
    let _ = RESOLVER.set(resolver);
    let policy = Arc::new(std::sync::RwLock::new(Policy::new(Arc::new(cfg.clone()))));
    // Lese-Feed-Socket von systemd (falls übergeben; LISTEN_FDNAMES „feed“).
    let feed_sock = systemd_feed_socket().or_else(|| path_feed_socket(&cfg));
    let srv = Arc::new(Server {
        policy: policy.clone(),
        koeder: Koeder::new("signal-rpc-filter", None),
        alarms: Alarmer::start(policy.clone()),
        budget: Mutex::new((0, cfg.max_inflight_body_bytes)),
        budget_cv: Condvar::new(),
        slots: Mutex::new(cfg.max_connections),
        sse_slots: Mutex::new(cfg.max_sse_streams),
        stopping: AtomicBool::new(false),
        next_rid: AtomicU64::new(1),
    });
    let listener = match TcpListener::bind((cfg.listen_addr.0.as_str(), cfg.listen_addr.1)) {
        Ok(l) => l,
        Err(e) => {
            log(
                "bind_error",
                &[
                    ("listen", Some(json!(cfg.listen))),
                    ("error", Some(json!(e.to_string()))),
                    (
                        "hinweis",
                        Some(json!("läuft signal-cli noch auf diesem Port?")),
                    ),
                ],
            );
            std::process::exit(1);
        }
    };
    unsafe {
        libc::signal(libc::SIGTERM, on_term as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, on_term as *const () as libc::sighandler_t);
        libc::signal(libc::SIGHUP, on_hup as *const () as libc::sighandler_t);
    }
    if let Some(fs) = feed_sock {
        let srv2 = srv.clone();
        std::thread::spawn(move || feed_thread(srv2, fs));
    }
    {
        let mut kw: Vec<(&str, Option<Value>)> = vec![
            ("version", Some(json!(VERSION))),
            ("feed", Some(json!(feed_sock_present(&cfg)))),
        ];
        kw.extend(summary(&cfg).into_iter().map(|(k, v)| (k, Some(v))));
        log("start", &kw);
    }
    // Köder-Zustand einmal ins Log (inaktiv = Credential fehlt oder unbrauchbar).
    log(
        "koeder",
        &[
            ("dienst", Some(json!(srv.koeder.dienst))),
            (
                "msg",
                Some(json!(if srv.koeder.aktiv() {
                    "Köder: aktiv"
                } else {
                    "Köder: inaktiv"
                })),
            ),
            ("fehler", srv.koeder.fehler.clone().map(|f| json!(f))),
        ],
    );
    // B4: Hermes startete vor signal-cli. READY erst, wenn signal-cli antwortet.
    let mut ready = upstream_ready(&cfg);
    let deadline = Instant::now() + Duration::from_secs(cfg.startup_upstream_wait_s);
    while !ready && !STOP.load(Ordering::SeqCst) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_secs(1));
        ready = upstream_ready(&cfg);
    }
    log("upstream", &[("ready", Some(json!(ready)))]);
    if ready && cfg.resolve_uuids {
        let pol = policy.read().unwrap();
        RESOLVER.get().unwrap().refresh(&pol, "start");
    }
    nwg::unix::sd_notify("READY=1");

    listener.set_nonblocking(true).ok();
    loop {
        if STOP.load(Ordering::SeqCst) {
            break;
        }
        if HUP.swap(false, Ordering::SeqCst) {
            // Config neu laden; kaputt -> alte bleibt. Die Sperre des Köders
            // gehört zum Prozess: kill -HUP hebt sie nicht auf.
            match load_config(&cfg_path) {
                Ok(new) => {
                    let old = cfg.clone();
                    let later: Vec<&str> = RESTART_KEYS
                        .iter()
                        .filter(|k| new.raw[*k] != old.raw[*k])
                        .copied()
                        .collect();
                    *policy.write().unwrap() = Policy::new(Arc::new(new.clone()));
                    {
                        let mut kw: Vec<(&str, Option<Value>)> = summary(&new)
                            .into_iter()
                            .map(|(k, v)| (k, Some(v)))
                            .collect();
                        kw.push((
                            "restart_noetig",
                            if later.is_empty() {
                                Some(Value::Null)
                            } else {
                                Some(json!(later))
                            },
                        ));
                        log("reload", &kw);
                    }
                    if new.resolve_uuids {
                        let pol_ref = policy.clone();
                        std::thread::spawn(move || {
                            let pol = pol_ref.read().unwrap();
                            RESOLVER.get().unwrap().refresh(&pol, "reload");
                        });
                    }
                }
                Err(e) => {
                    log(
                        "reload_failed",
                        &[
                            (
                                "error",
                                Some(json!(e.chars().take(500).collect::<String>())),
                            ),
                            ("hinweis", Some(json!("alte Config bleibt aktiv"))),
                        ],
                    );
                }
            }
        }
        match listener.accept() {
            Ok((mut s, _)) => {
                // max_connections: bei Überlast sofort 503 und schließen.
                let mut slots = srv.slots.lock().unwrap();
                if *slots == 0 {
                    drop(slots);
                    log(
                        "overload",
                        &[("reason", Some(json!("max_connections erreicht")))],
                    );
                    let _ = s.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    continue;
                }
                *slots -= 1;
                drop(slots);
                std::thread::spawn({
                    let srv2 = srv.clone();
                    move || {
                        handle_conn(srv2.clone(), s);
                        let mut slots = srv2.slots.lock().unwrap();
                        *slots += 1;
                    }
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
    nwg::unix::sd_notify("STOPPING=1");
    srv.stopping.store(true, Ordering::SeqCst);
    log("stop", &[]);
}

fn feed_sock_present(cfg: &Cfg) -> bool {
    cfg.feed_socket.is_some()
        || std::env::var("LISTEN_FDNAMES")
            .map(|n| n.contains("feed"))
            .unwrap_or(false)
}

/// Lese-Feed-Socket selbst binden (`feed_socket`), wenn systemd keinen übergibt —
/// für den Container-Betrieb: Ein von systemd außerhalb angelegter Socket ist unter
/// SELinux (container_t) nicht erreichbar. Zugriff 0666, geprüft wird per SO_PEERCRED
/// (`feed_user`). Ein alter Socket am selben Pfad wird ersetzt, eine andere Datei nicht.
fn path_feed_socket(cfg: &Cfg) -> Option<std::os::unix::net::UnixListener> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    let p = cfg.feed_socket.as_ref()?;
    if let Ok(m) = std::fs::symlink_metadata(p) {
        if m.file_type().is_socket() {
            let _ = std::fs::remove_file(p);
        } else {
            log(
                "feed_socket",
                &[
                    ("ok", Some(json!(false))),
                    ("reason", Some(json!("pfad belegt (kein Socket)"))),
                ],
            );
            return None;
        }
    }
    match std::os::unix::net::UnixListener::bind(p) {
        Ok(l) => {
            // Betriebsvorgabe: Lese-Feed-Socket bewusst 0o666 — jeder lokale Prozess
            // darf VERBINDEN, die Berechtigung prüft der Dienst danach per
            // SO_PEERCRED gegen feed_user (s. feed_thread). Kein Schreibzugriff möglich.
            let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o666)); // NOSONAR
            log(
                "feed_socket",
                &[("ok", Some(json!(true))), ("path", Some(json!(p)))],
            );
            Some(l)
        }
        Err(e) => {
            log(
                "feed_socket",
                &[
                    ("ok", Some(json!(false))),
                    ("err", Some(json!(e.to_string()))),
                ],
            );
            None
        }
    }
}

/// Health von signal-ci (GET /api/v1/check) am eigenen Port des Upstreams.
fn upstream_ready(cfg: &Cfg) -> bool {
    let Ok(mut up) = TcpStream::connect((cfg.upstream_addr.0.as_str(), cfg.upstream_addr.1)) else {
        return false;
    };
    up.set_read_timeout(Some(Duration::from_secs(3))).ok();
    let (host, port) = &cfg.upstream_addr;
    if up
        .write_all(
            format!(
                "GET /api/v1/check HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .is_err()
    {
        return false;
    }
    matches!(
        read_head(&mut up, Instant::now() + Duration::from_secs(3)),
        Ok((200, _, _))
    )
}

/// Listen-Socket von systemd für den Lese-Feed übernehmen (Logik wie
/// sd_listen_fds: LISTEN_PID == eigene pid, fds ab 3, LISTEN_FDNAMES).
/// Nur ein lauschender AF_UNIX-Stream-Socket wird angenommen.
fn systemd_feed_socket() -> Option<std::os::unix::net::UnixListener> {
    use std::os::unix::io::FromRawFd;
    let names: Vec<String> = std::env::var("LISTEN_FDNAMES")
        .unwrap_or_default()
        .split(':')
        .map(str::to_string)
        .collect();
    let pid = std::env::var("LISTEN_PID").ok()?.parse::<u32>().ok()?;
    let n = std::env::var("LISTEN_FDS").ok()?.parse::<usize>().ok()?;
    std::env::remove_var("LISTEN_PID");
    std::env::remove_var("LISTEN_FDS");
    std::env::remove_var("LISTEN_FDNAMES");
    if pid != std::process::id() || n < 1 {
        log(
            "feed_socket",
            &[
                ("ok", Some(json!(false))),
                ("reason", Some(json!("kein passender Socket von systemd"))),
            ],
        );
        return None;
    }
    let mut pick: Option<i32> = None;
    for i in 0..n {
        let fd = 3 + i;
        let label = names.get(i).cloned().unwrap_or_default();
        if label == "feed"
            || label == "signal-rpc-filter-feed.socket"
            || (names.is_empty() && n == 1)
        {
            pick = Some(fd as i32);
        }
    }
    let Some(fd) = pick else {
        log(
            "feed_socket",
            &[
                ("ok", Some(json!(false))),
                ("reason", Some(json!("kein passender Socket von systemd"))),
            ],
        );
        return None;
    };
    unsafe {
        if libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) != 0 {
            return None;
        }
        let mut acc = 0i32;
        let mut len = std::mem::size_of::<i32>() as libc::socklen_t;
        if libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ACCEPTCONN,
            &mut acc as *mut _ as *mut libc::c_void,
            &mut len,
        ) != 0
            || acc == 0
        {
            log(
                "feed_socket",
                &[
                    ("ok", Some(json!(false))),
                    ("reason", Some(json!("kein lauschender Socket"))),
                ],
            );
            return None;
        }
        Some(std::os::unix::net::UnixListener::from_raw_fd(fd))
    }
}
