//! Audit-Log: eine JSON-Zeile pro Ereignis nach stdout (Journal/rsyslog).
//!
//! Wie in den Python-Diensten gilt: NIE Nachrichtentexte, Anhänge oder
//! Secret-Werte ins Log — nur Metadaten (uid, Länge, sha256-Präfix,
//! Entscheidungen). Nicht-serialisierbare Werte (einzelne Surrogate aus
//! fremden Daten) werden weggelassen statt den Log zu verhindern.

use serde_json::{json, Map, Value};
use std::io::Write;

/// Ein Ereignis protokollieren: `log("suppressed", &[("uid", 0)] )` usw.
/// `None`-Werte werden wie in Python weggelassen.
pub fn log(event: &str, kw: &[(&str, Option<Value>)]) {
    let mut rec = Map::new();
    rec.insert(
        "ts".into(),
        json!((epoch_ms() as f64 / 1000.0 * 1000.0).round() / 1000.0),
    );
    rec.insert("event".into(), Value::String(event.into()));
    let mut out = std::io::stdout().lock();
    for (k, v) in kw {
        if let Some(v) = v {
            rec.insert((*k).into(), v.clone());
        }
    }
    // runde ts auf 3 Nachkommastellen wie Python round(time.time(), 3)
    if let Some(t) = rec.get_mut("ts") {
        *t = json!(((now_f64() * 1000.0).round()) / 1000.0);
    }
    let data = Value::Object(rec).to_string();
    let _ = writeln!(out, "{}", data);
    let _ = out.flush();
}

/// Wie [`log`], aber ohne `None`-Behandlung (alle Werte gesetzt).
pub fn logv(event: &str, kw: &[(&str, Value)]) {
    log(
        event,
        &kw.iter()
            .map(|(k, v)| (*k, Some(v.clone())))
            .collect::<Vec<_>>(),
    );
}

/// Wandlungszeit in Sekunden (wie `time.time()`).
pub fn now_f64() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn epoch_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}
