//! Gemeinsame Bausteine aller notification-gateway-Programme (Rust-Portierung).
//!
//! Die Programme dieses Crates sind 1:1-Portierungen der bisherigen Python-Dienste
//! (drop-in: selbe Config-JSON, selbe Sockets, selbe Protokolle, selbe Logs):
//!
//! * `bin/signal_broker` — schmaler Benachrichtigungsdienst vor signal-cli
//!   („Text an festen Empfänger“, Spool, Alarm-Rückfallkanal)
//! * `bin/signal_rpc_filter` — Filter vor der signal-cli-JSON-RPC-HTTP-Schnittstelle
//! * `bin/notify` — Client für den signal-broker
//! * `bin/privatius_alarm_fallback` — inhaltsfreier Alarm-Rückfallkanal per ntfy
//! * `bin/privatius_signal_setpin` — Signal-PIN (Registrierungssperre) setzen/entfernen
//! * `bin/privatius_wochenbericht` — Wochenbericht per Signal
//!
//! # Schnittstelle zu signal-cli
//!
//! signal-cli bietet hier zwei Möglichkeiten der Anbindung, beide werden
//! genutzt und im Folgenden (wie im Code) genau beschrieben:
//!
//! 1. **JSON-RPC über Unix-Socket** (`signal-cli daemon --socket <pfad>`, hier
//!    `/run/signal-cli/socket`): eine Anfrage ist EINE JSON-Zeile
//!    `{"jsonrpc":"2.0","id":<n>,"method":"…","params":{…}}`, die Antwort ist
//!    eine JSON-Zeile mit demselben `id` (`result` oder `error`). Auf offenen
//!    Verbindungen schickt signal-cli außerdem ungefragt `receive`-Notifications
//!    (eingehende Nachrichten) — Clients, die das nicht brauchen, öffnen deshalb
//!    pro Anfrage eine eigene, kurze Verbindung (so der signal-broker) oder
//!    überspringen Zeilen mit fremdem `id` (so privatius-signal-setpin).
//!    Wer diesen Socket erreicht, hat VOLLE Kontrolle über den Signal-Account
//!    (an beliebige Nummern senden, Gerätemanager, Abmelden) — deshalb darf ihn
//!    nur root erreichen, und die einzige Operation für Dienste ist der
//!    signal-broker mit seinem festen Empfänger.
//! 2. **JSON-RPC über HTTP** (`signal-cli --http 127.0.0.1:8086`):
//!    `POST /api/v1/rpc` mit genau einer JSON-RPC-Anfrage im Body
//!    (`Content-Type: application/json`), Antwort als JSON-RPC (Fehlercode und
//!    -text in `error.message`). Dazu `GET /api/v1/check` (Health) und
//!    `GET /api/v1/events` (SSE-Strom der eingehenden Nachrichten:
//!    `id:<n>`-Zeilen, `event:receive`, `data:{"account":…,"envelope":{…}}`,
//!    Leerzeile; Keepalive als `:`-Kommentar; `Last-Event-ID` liefert Verpasstes
//!    nach). signal-cli (Jackson) liest mehrere JSON-Werte hintereinander —
//!    der rpc-filter serialisiert deshalb die GEPRÜFTE Anfrage neu und leitet
//!    genau dieses eine Objekt weiter.
//!
//! Zustellung gilt erst als bestätigt, wenn signal-cli für mindestens einen
//! Empfänger `"type":"SUCCESS"` meldet (`send`-Ergebnis
//! `{"timestamp":…,"results":[{"type":"SUCCESS",…}]}`; ältere Versionen ohne
//! `results`: ein `timestamp` genügt).

pub mod koeder;
pub mod redact;
pub mod log;
pub mod strict_json;
pub mod unix;

/// Versionsnummer der Rust-Portierung (wie die Python-Dienste v1.2.0).
pub const VERSION: &str = "1.2.0";
