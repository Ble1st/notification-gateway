//! Text-Redaktion und Bereinigung, gemeinsam für signal-broker und
//! email-gateway (bisher in `signal_broker.py` / `signal_broker.rs`).
//!
//! Jeder Text, der einen Dienst verlässt (Signal-Nachricht, E-Mail), läuft
//! durch [`sanitize`]: NFC-Normalisierung, Steuer-/Format-/Private-Use-
//! Zeichen raus (außer `\n` `\t`; Bidi-Overrides, die Text in der Anzeige
//! umdrehen können), Secret-Muster redaktiert, 3+ Leerzeilen auf 2 gekürzt,
//! auf `max_len` Zeichen gekürzt. Audit-Logs enthalten NIE den Text selbst.

use unicode_normalization::UnicodeNormalization;

/// Secret-Muster: key=value, Bearer, sk-/tskey-, private Keys, JWT,
/// GitHub-/AWS-/Stripe-Token, Zugangsdaten in URLs.
pub fn secret_patterns() -> Vec<(regex::Regex, &'static str)> {
    vec![
        (regex::Regex::new(r#"(?i)\b([\w.-]*(?:api[_-]?key|token|secret|passw(?:or)?d|passphrase|private[_-]?key)[\w.-]*)(\s*[:=]\s*)("[^"]*"|'[^']*'|\S+)"#).unwrap(),
         r"$1$2[REDACTED]"),
        (regex::Regex::new(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}").unwrap(), "$1 [REDACTED]"),
        (regex::Regex::new(r"\bsk-[A-Za-z0-9_-]{16,}").unwrap(), "[REDACTED]"),
        (regex::Regex::new(r"\btskey-[A-Za-z0-9-]{10,}").unwrap(), "[REDACTED]"),
        (regex::Regex::new(r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)").unwrap(),
         "[REDACTED PRIVATE KEY]"),
        (regex::Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.?[A-Za-z0-9_-]*").unwrap(), "[REDACTED]"),
        (regex::Regex::new(r"\bgh[pousr]_[A-Za-z0-9]{20,}").unwrap(), "[REDACTED]"),
        (regex::Regex::new(r"\bgithub_pat_[A-Za-z0-9_]{20,}").unwrap(), "[REDACTED]"),
        (regex::Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").unwrap(), "[REDACTED]"),
        (regex::Regex::new(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}").unwrap(), "[REDACTED]"),
        (regex::Regex::new(r"(?i)\b([a-z][a-z0-9+.-]{0,30}://)[^\s/@:]+:[^\s/]*@").unwrap(), "$1[REDACTED]@"),
    ]
}

/// Unicode Cf (Formatzeichen, inkl. Bidi-Overrides) und Co (Private Use) als
/// Bereichsliste (Cs kann in Rust-Strings nicht vorkommen, Cc deckt der
/// ASCII-/C1-Bereck unten ab).
const CF_RANGES: [(u32, u32); 21] = [
    (0x00AD, 0x00AD),
    (0x0600, 0x0605),
    (0x061C, 0x061C),
    (0x06DD, 0x06DD),
    (0x070F, 0x070F),
    (0x08E2, 0x08E2),
    (0x180E, 0x180E),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x2064),
    (0x2066, 0x206F),
    (0xFEFF, 0xFEFF),
    (0xFFF9, 0xFFFB),
    (0x110BD, 0x110BD),
    (0x110CD, 0x110CD),
    (0x13430, 0x13438),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0001, 0xE0001),
    (0xE0020, 0xE007F),
    (0xF0000, 0xFFFFD),
];
const CO_RANGES: [(u32, u32); 3] = [(0xE000, 0xF8FF), (0xF0000, 0xFFFFD), (0x100000, 0x10FFFD)];

fn in_ranges(c: u32, ranges: &[(u32, u32)]) -> bool {
    ranges.iter().any(|&(lo, hi)| c >= lo && c <= hi)
}

/// Text bereinigen und Secrets redaktieren (siehe Modul-Doku).
pub fn sanitize(text: &str, max_len: usize, pats: &[(regex::Regex, &'static str)]) -> String {
    let nfc: String = text.nfc().collect();
    let mut out = String::with_capacity(nfc.len());
    for ch in nfc.chars() {
        let c = ch as u32;
        if ch == '\n' || ch == '\t' {
            out.push(ch);
        } else if c < 0x20 || (0x7f..0xa0).contains(&c) {
            // Cc: Steuerzeichen inkl. DEL und C1
        } else if in_ranges(c, &CF_RANGES) || in_ranges(c, &CO_RANGES) {
            // Cf / Co
        } else {
            out.push(ch);
        }
    }
    let mut t: String = out;
    for (pat, repl) in pats {
        t = pat.replace_all(&t, *repl).into_owned();
    }
    let nl3 = regex::Regex::new(r"\n{3,}").unwrap();
    t = nl3.replace_all(&t, "\n\n").into_owned();
    t = t.trim().to_string();
    if t.chars().count() > max_len {
        let cut: String = t.chars().take(max_len - 1).collect();
        t = format!("{}…", cut.trim_end());
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redigiert_secrets() {
        let pats = secret_patterns();
        let t = sanitize("token: abc123def456\nnormal", 200, &pats);
        assert!(t.contains("[REDACTED]"), "{t}");
        assert!(t.contains("normal"));
    }

    #[test]
    fn entfernt_bidi_und_begrenzt() {
        let pats = secret_patterns();
        let t = sanitize("a\u{202E}bc", 200, &pats);
        assert_eq!(t, "abc");
        let lang = "x".repeat(50);
        assert_eq!(sanitize(&lang, 10, &pats).chars().count(), 10);
    }
}
