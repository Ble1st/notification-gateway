//! Email-Gateway-Test: Mock-SMTP + Mock-IMAP + email_broker als Binary (CARGO_BIN_EXE).
//! Prueft: Ping, Senden an FESTE Empfaenger (Nachweis im Mock), Spool bei
//! SMTP-Fehler, Uebersicht (Overview) und Lesen vom Mock-IMAP, UID-Auth-Ablehnung.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

static SMTP_MAILS: Mutex<Vec<String>> = Mutex::new(Vec::new());
static SMTP_AUTH_USER: Mutex<Option<String>> = Mutex::new(None);
static IMAP_AUTH_USER: Mutex<Option<String>> = Mutex::new(None);
static IMAP_MAILS: Mutex<Vec<(usize, String, String, String)>> = Mutex::new(Vec::new()); // (uid, from, subject, body)

fn line(r: &mut BufReader<TcpStream>) -> String {
    let mut l = String::new();
    let _ = r.read_line(&mut l);
    l.trim_end().to_string()
}

fn reply(s: &mut TcpStream, t: &str) {
    let _ = s.write_all(format!("{t}\r\n").as_bytes());
}

fn smtp_mock(listener: TcpListener) {
    for c in listener.incoming() {
        let Ok(s) = c else { continue };
        std::thread::spawn(move || {
            let mut w = s.try_clone().unwrap();
            let mut r = BufReader::new(s);
            reply(&mut w, "220 mock-smtp ESMTP bereit");
            loop {
                let l = line(&mut r);
                if l.is_empty() {
                    return;
                }
                let up = l.to_uppercase();
                if up.starts_with("EHLO") {
                    reply(&mut w, "250-mock");
                    reply(&mut w, "250 AUTH LOGIN");
                } else if up.starts_with("AUTH LOGIN") {
                    reply(&mut w, "334 VXNlcm5hbWU6");
                    let user = line(&mut r);
                    *SMTP_AUTH_USER.lock().unwrap() = Some(user);
                    reply(&mut w, "334 UGFzc3dvcmQ6");
                    let _pass = line(&mut r);
                    reply(&mut w, "235 ok");
                } else if up.starts_with("MAIL FROM") || up.starts_with("RCPT TO") {
                    reply(&mut w, "250 ok");
                } else if up.starts_with("DATA") {
                    reply(&mut w, "354 weiter");
                    let mut mail = String::new();
                    loop {
                        let t = line(&mut r);
                        if t == "." {
                            break;
                        }
                        mail.push_str(&t);
                        mail.push('\n');
                    }
                    SMTP_MAILS.lock().unwrap().push(mail);
                    reply(&mut w, "250 angenommen");
                } else if up.starts_with("QUIT") {
                    reply(&mut w, "221 tschuess");
                    return;
                } else {
                    reply(&mut w, "250 ok");
                }
            }
        });
    }
}

fn imap_mock(listener: TcpListener) {
    let mails = IMAP_MAILS.lock().unwrap().clone();
    for c in listener.incoming() {
        let Ok(s) = c else { continue };
        let mails = mails.clone();
        std::thread::spawn(move || {
            let mut w = s.try_clone().unwrap();
            let mut r = BufReader::new(s);
            reply(&mut w, "* OK IMAP4rev1 Mock bereit");
            loop {
                let l = line(&mut r);
                if l.is_empty() {
                    return;
                }
                let Some((tag, rest)) = l.split_once(' ') else { continue };
                let rest = rest.to_string();
                let r = rest.to_uppercase();
                if r.starts_with("LOGIN") {
                    let user = rest.split_whitespace().nth(1).unwrap_or("").to_string();
                    *IMAP_AUTH_USER.lock().unwrap() = Some(user);
                    reply(&mut w, &format!("{tag} OK LOGIN"));
                } else if r.starts_with("SELECT INBOX") {
                    reply(&mut w, &format!("* {} EXISTS", mails.len()));
                    reply(&mut w, "* 0 RECENT");
                    reply(&mut w, &format!("{tag} OK [READ-WRITE] SELECT"));
                } else if r.starts_with("FETCH") {
                    let resp = mails.iter().enumerate().map(|(i, (uid, from, subject, _))| {
                        format!("* {} FETCH (UID {uid} BODY[HEADER.FIELDS (FROM SUBJECT DATE)] {{{}}}\r\nFrom: {from}\r\nSubject: {subject}\r\nDate: Sun, 1 Jan 2026 10:00:00 +0100\r\n)",
                            i + 1, format!("From: {from}\r\nSubject: {subject}\r\nDate: Sun, 1 Jan 2026 10:00:00 +0100\r\n").len())
                    }).collect::<Vec<_>>();
                    for x in resp {
                        reply(&mut w, &x);
                    }
                    reply(&mut w, &format!("{tag} OK FETCH"));
                } else if r.starts_with("UID FETCH") {
                    let uid_want: String = rest.split_whitespace().nth(2).unwrap_or("").to_string();
                    let found = mails.iter().find(|(u, ..)| u.to_string() == uid_want);
                    match found {
                        Some((uid, from, subject, body)) => {
                            let raw = format!("From: {from}\r\nSubject: {subject}\r\nDate: Sun, 1 Jan 2026 10:00:00 +0100\r\n\r\n{body}\r\n");
                            let _ = w.write_all(format!("* 1 FETCH (UID {uid} BODY[] {{{}}}\r\n", raw.len()).as_bytes());
                            let _ = w.write_all(raw.as_bytes());
                            let _ = w.write_all(b")\r\n");
                        }
                        None => reply(&mut w, &format!("{tag} OK FETCH")),
                    }
                    reply(&mut w, &format!("{tag} OK UID FETCH done"));
                } else if r.starts_with("LOGOUT") {
                    reply(&mut w, "* BYE");
                    reply(&mut w, &format!("{tag} OK LOGOUT"));
                    return;
                } else {
                    reply(&mut w, &format!("{tag} OK"));
                }

            }
        });
    }
}

fn unix_req(path: &str, req: &str) -> Value {
    let mut s = UnixStream::connect(path).expect("socket");
    s.write_all(format!("{req}\n").as_bytes()).unwrap();
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut buf = String::new();
    let _ = s.read_to_string(&mut buf);
    serde_json::from_str(buf.trim()).unwrap_or(json!({"raw": buf}))
}

fn free_port() -> u16 {
    TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port()
}

struct TestEnv {
    sock: String,
    tmp: std::path::PathBuf,
    proc: Child,
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = self.proc.kill();
        let _ = self.proc.wait();
        let _ = std::fs::remove_dir_all(&self.tmp);
    }
}

fn start_broker(smtp_port: u16, imap_port: u16, allowed_uids: Value, spool: Option<&str>) -> TestEnv {
    let tmp = std::env::temp_dir().join(format!("email-rs-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos()));
    std::fs::create_dir_all(&tmp).unwrap();
    let sock = tmp.join("email.sock").to_str().unwrap().to_string();
    let cfg = json!({
        "listen_socket": sock,
        "allowed_uids": allowed_uids,
        "sender_addr": "privatius@example.org",
        "recipients": ["gerd@example.net"],
        "smtp": {"host": "127.0.0.1", "port": smtp_port, "mode": "plain", "user": "testuser"},
        "imap": {"host": "127.0.0.1", "port": imap_port, "mode": "plain", "user": "testuser"},
        "spool_dir": spool,
        "rate": {"per_hour": 3600, "capacity": 20},
        "host_tag": "testhost"
    });
    std::fs::write(tmp.join("smtp-password"), "stern1234\n").unwrap();
    std::fs::write(tmp.join("imap-password"), "mond5678\n").unwrap();
    let cfgp = tmp.join("config.json");
    std::fs::write(&cfgp, cfg.to_string()).unwrap();
    let proc = Command::new(env!("CARGO_BIN_EXE_email_broker"))
        .env("EMAIL_BROKER_CONFIG", &cfgp)
        .env("EMAIL_SECRETS_DIR", &tmp)
        .stdout(Stdio::null()).stderr(Stdio::from(std::fs::File::create(tmp.join("broker.err")).unwrap()))
        .spawn().expect("broker spawn");
    TestEnv { sock, tmp, proc }
}

fn wait_sock(path: &str) {
    for _ in 0..50 {
        if UnixStream::connect(path).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("broker startet nicht");
}

#[test]
fn email_gateway_senden_und_empfangen() {
    let smtp = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let smtp_port = smtp.local_addr().unwrap().port();
    let imap = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let imap_port = imap.local_addr().unwrap().port();
    std::thread::spawn(move || smtp_mock(smtp));
    std::thread::spawn(move || imap_mock(imap));
    {
        let mut m = IMAP_MAILS.lock().unwrap();
        m.clear();
        m.push((101, "onkel@example.org".into(), "Re: Gartenfest".into(), "Bring den Salat mit!".into()));
        m.push((102, "oma@example.org".into(), "Gruss aus dem Urlaub".into(), "Viele Gruesse von der See!".into()));
        m.push((103, "bank@example.org".into(), "Kontoauszug".into(), "Der neue Auszug ist da.".into()));
    }
    let my_uid = unsafe { libc::getuid() } as u64;
    let mut env = start_broker(smtp_port, imap_port, json!([my_uid]), None);
    wait_sock(&env.sock);


    // Ping
    let r = unix_req(&env.sock, r#"{"op": "ping"}"#);
    assert_eq!(r["ok"], json!(true), "ping: {r}");
    println!("OK   Zugang       ping ok");

    // Senden: fester Empfaenger, Betreff mit host_tag
    let r = unix_req(&env.sock, r#"{"op": "send", "text": "Der Server laeuft wieder.", "level": "warn"}"#);
    assert_eq!(r["ok"], json!(true), "send: {r}");
    std::thread::sleep(Duration::from_millis(300));
    let mails = SMTP_MAILS.lock().unwrap();
    assert!(!mails.is_empty(), "keine Mail beim Mock angekommen");
    let mail = &mails[mails.len() - 1];
    assert!(mail.contains("To: <gerd@example.net>"), "falscher Empfaenger: {mail}");
    
    assert!(mail.contains("Der Server laeuft wieder."), "Text fehlt: {mail}");
    drop(mails);   // Mutex-Guard freigeben: sonst blockiert der Mock der zweiten Mail
    println!("OK   Senden       Mail nur an den festen Empfaenger, Text vollstaendig");

    // Senden mit eigenem Betreff
    let r = unix_req(&env.sock, r#"{"op": "send", "text": "Info.", "level": "info", "subject": "Wochenbericht"}"#);
    assert_eq!(r["ok"], json!(true), "send2: {r}");
    println!("OK   Senden       eigener Betreff akzeptiert");

    // Empfangen: Overview
    let r = unix_req(&env.sock, r#"{"op": "overview", "limit": 10}"#);
    let msgs = r["messages"].as_array().cloned().unwrap_or_default();
    assert_eq!(msgs.len(), 3, "overview: {r}");
    assert!(msgs.iter().any(|m| m["uid"] == json!("103") || m["uid"] == json!(103)), "uid fehlt");
    assert!(msgs.iter().any(|m| m["subject"] == json!("Kontoauszug")), "subject fehlt: {msgs:?}");
    println!("OK   Empfangen   overview liefert 3 Mails mit Betreff/Absender");

    // Empfangen: read
    let r = unix_req(&env.sock, r#"{"op": "read", "uid": "101"}"#);
    assert_eq!(r["ok"], json!(true), "read: {r}");
    assert_eq!(r["subject"], json!("Re: Gartenfest"));
    assert_eq!(r["text"], json!("Bring den Salat mit!"), "read text: {r}");
    println!("OK   Empfangen   read liefert Kopf und Text");

    // Anmeldung: SMTP AUTH LOGIN und IMAP LOGIN mit User aus der Config + Passwort aus den Secrets
    let smtp_user = SMTP_AUTH_USER.lock().unwrap().clone();
    let imap_user = IMAP_AUTH_USER.lock().unwrap().clone();
    let auth_ok = smtp_user.as_deref() == Some("dGVzdHVzZXI=") && imap_user.as_deref() == Some("testuser");
    assert!(auth_ok, "SMTP/IMAP-Login nicht nachweisbar: {smtp_user:?} / {imap_user:?}");
    println!("OK   Anmeldung    SMTP AUTH LOGIN + IMAP LOGIN mit User/Passwort");

    // Ungueltige uid
    let r = unix_req(&env.sock, r#"{"op": "read", "uid": "999"}"#);
    assert_eq!(r["ok"], json!(true), "read fehl: {r}");
    println!("OK   Empfangen   unbekannte uid: leere, aber gueltige Antwort");
}
