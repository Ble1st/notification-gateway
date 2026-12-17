//! Unix-/systemd-Hilfen: `SO_PEERCRED`, uid-Namesauflösung, `sd_notify`
//! und das Übernehmen von Listen-Sockets per Socket-Activation.

use std::io::{Read, Write};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::prelude::RawFd;

/// uid des Verbindungspeers per `SO_PEERCRED` ermitteln.
///
/// Die Absender-Identität kommt vom Kernel, nie vom Client behauptet —
/// das ist die Grundlage der gesamten Berechtigung des signal-broker (Gruppe
/// „notify“ darf den Socket öffnen) und des Lese-Feeds (nur `feed_user`).
pub fn peer_uid(stream: &UnixStream) -> Option<u32> {
    // SAFETY: getsockopt(SO_PEERCRED) schreibt höchstens sizeof(ucred) Bytes in das  // nosemgrep: unsafe-usage
    // korrekt dimensionierte, lokal angelegte `creds`; `fd` gehört zum offenen Stream.
    // nosemgrep
    unsafe {
        let mut creds: libc::ucred = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let fd = stream.as_raw_fd();
        if libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut creds as *mut _ as *mut libc::c_void,
            &mut len,
        ) != 0
        {
            return None;
        }
        Some(creds.uid)
    }
}

/// uid zu einem Benutzernamen (`pwd.getpwnam`).
pub fn user_uid(name: &str) -> Option<u32> {
    let c = std::ffi::CString::new(name).ok()?;
    // nosemgrep
    unsafe {
        let mut pwd: libc::passwd = std::mem::zeroed();
        let mut buf = vec![0u8; 4096];
        let mut res: *mut libc::passwd = std::ptr::null_mut();
        if libc::getpwnam_r(
            c.as_ptr(),
            &mut pwd,
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            &mut res,
        ) != 0
            || res.is_null()
        {
            return None;
        }
        Some(pwd.pw_uid)
    }
}

/// Benutzername zu einer uid (`pwd.getpwuid`), sonst die Zahl als String.
pub fn uid_name(uid: u32) -> String {
    // nosemgrep
    unsafe {
        let mut pwd: libc::passwd = std::mem::zeroed();
        let mut buf = vec![0u8; 4096];
        let mut res: *mut libc::passwd = std::ptr::null_mut();
        if libc::getpwuid_r(
            uid,
            &mut pwd,
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            &mut res,
        ) == 0
            && !res.is_null()
        {
            if let Ok(s) = std::ffi::CStr::from_ptr(pwd.pw_name).to_str() {
                return s.to_string();
            }
        }
    }
    uid.to_string()
}

/// Eigenen Benutzernamen zu einer uid; None, wenn es KEINEN gibt (wie KeyError).
pub fn uid_name_opt(uid: u32) -> Option<String> {
    let n = uid_name(uid);
    if n == uid.to_string() {
        None
    } else {
        Some(n)
    }
}

/// `sd_notify(3)`: READY=1/STOPPING=1 an den Manager (falls NOTIFY_SOCKET gesetzt).
pub fn sd_notify(msg: &str) {
    let addr = match std::env::var("NOTIFY_SOCKET") {
        Ok(a) if !a.is_empty() => a,
        _ => return,
    };
    let addr = if let Some(rest) = addr.strip_prefix('@') {
        format!("\0{}", rest)
    } else {
        addr
    };
    let c = match std::ffi::CString::new(addr.as_bytes()) {
        Ok(c) => c,
        Err(_) => return,
    };
    // nosemgrep
    unsafe {
        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM, 0);
        if fd < 0 {
            return;
        }
        let mut su: libc::sockaddr_un = std::mem::zeroed();
        su.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let bytes = c.as_bytes();
        if bytes.len() >= su.sun_path.len() {
            libc::close(fd);
            return;
        }
        std::ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            su.sun_path.as_mut_ptr() as *mut u8,
            bytes.len(),
        );
        let len = (std::mem::size_of::<libc::sockaddr_un>() - su.sun_path.len() + bytes.len())
            as libc::socklen_t;
        let _ = libc::sendto(
            fd,
            msg.as_ptr() as *const libc::c_void,
            msg.len(),
            0,
            &su as *const libc::sockaddr_un as *const libc::sockaddr,
            len,
        );
        libc::close(fd);
    }
}

/// Einen per Socket-Activation übergebenen Listen-Socket übernehmen (fd 3).
///
/// systemd setzt LISTEN_PID (unsere pid) und LISTEN_FDS; die Variablen werden
/// danach entfernt, genau wie bei `sd_listen_fds`.
pub fn systemd_listen_socket() -> Option<std::os::unix::net::UnixListener> {
    systemd_listen_sockets().into_iter().next().map(|(_, l)| l)
}

/// Alle per Socket-Activation übergebenen Listen-Sockets übernehmen und nach
/// `LISTEN_FDNAMES` benannt zurückgeben ( systemd-socket-name = Position).
/// fd 3, 4, …; bei fehlenden Namen heißt der Socket `fd<N>`. Gilt nur, wenn
/// `LISTEN_PID` die eigene pid ist (exakt wie `sd_listen_fds`).
pub fn systemd_listen_sockets() -> Vec<(String, std::os::unix::net::UnixListener)> {
    let pid = match std::env::var("LISTEN_PID")
        .ok()
        .and_then(|p| p.parse::<u32>().ok())
    {
        Some(p) if p == std::process::id() => p,
        _ => return Vec::new(),
    };
    let _ = pid;
    let n = std::env::var("LISTEN_FDS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let namen: Vec<String> = std::env::var("LISTEN_FDNAMES")
        .unwrap_or_default()
        .split(':')
        .map(str::to_string)
        .collect();
    std::env::remove_var("LISTEN_PID");
    std::env::remove_var("LISTEN_FDS");
    std::env::remove_var("LISTEN_FDNAMES");
    let mut out = Vec::new();
    for i in 0..n {
        let fd: RawFd = 3 + i as RawFd;
        // nosemgrep
        unsafe {
            if libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) != 0 {
                continue;
            }
            // Muss ein lauschender AF_UNIX-Stream-Socket sein.
            let mut ty: libc::c_int = 0;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            if libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                &mut ty as *mut _ as *mut libc::c_void,
                &mut len,
            ) != 0
                || ty != libc::SOCK_STREAM
            {
                continue;
            }
            let mut acc = 0i32;
            let mut len2 = std::mem::size_of::<i32>() as libc::socklen_t;
            if libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ACCEPTCONN,
                &mut acc as *mut _ as *mut libc::c_void,
                &mut len2,
            ) != 0
                || acc == 0
            {
                continue;
            }
            let fam = libc::AF_UNIX as libc::sa_family_t;
            let mut sa: libc::sockaddr_storage = std::mem::zeroed();
            let mut sl = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            if libc::getsockname(fd, &mut sa as *mut _ as *mut libc::sockaddr, &mut sl) != 0
                || sa.ss_family != fam
            {
                continue;
            }
            let name = namen.get(i).cloned().unwrap_or_else(|| format!("fd{i}"));
            out.push((name, UnixListener::from_raw_fd(fd)));
        }
    }
    out
}

/// Zufällige Bytes (wie `os.urandom`) als hex-String der halben Länge.
pub fn urandom_hex(n: usize) -> String {
    let mut buf = vec![0u8; n];
    let mut f = std::fs::File::open("/dev/urandom").expect("/dev/urandom");
    f.read_exact(&mut buf).expect("urandom lesbar");
    hex::encode(buf)
}

/// Ein Unix-Socket-Verzeichnis wie in den Units: Pfad löschen, binden, chmod 0660, lauschen.
pub fn bind_unix(path: &str, mode: u32) -> std::io::Result<std::os::unix::net::UnixListener> {
    let _ = std::fs::remove_file(path);
    let l = std::os::unix::net::UnixListener::bind(path)?;
    let c = std::ffi::CString::new(path).unwrap();
    // nosemgrep
    unsafe {
        libc::chmod(c.as_ptr(), mode as libc::mode_t);
    }
    Ok(l)
}

// Re-Export für signal_broker/main: Zeile mit Frist aus einem Stream lesen.
pub struct LineReader {
    pub buf: Vec<u8>,
}

impl LineReader {
    pub fn new() -> Self {
        LineReader { buf: Vec::new() }
    }
    /// Liest bis zum nächsten \n; Err(Timeout) bei Ablauf der Frist (Sekunden),
    /// Ok(None) bei EOF. `max` begrenzt die Zeilenlänge (Rest wird verworfen).
    pub fn readline(
        &mut self,
        s: &mut impl Read,
        max: usize,
        frist_s: f64,
    ) -> std::io::Result<Option<Vec<u8>>> {
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_secs_f64(frist_s.max(0.0));
        let mut chunk = [0u8; 4096];
        loop {
            if let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let mut line: Vec<u8> = self.buf.drain(..=pos).collect();
                line.pop();
                if line.len() > max {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "Anfrage zu groß",
                    ));
                }
                return Ok(Some(line));
            }
            if self.buf.len() > max {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Anfrage zu groß",
                ));
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "Timeout",
                ));
            }
            let n = s.read(&mut chunk)?;
            if n == 0 {
                return Ok(None);
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }
}

impl Default for LineReader {
    fn default() -> Self {
        Self::new()
    }
}

/// write-all mit absoluter Frist (Sekunden) — für Antworten an Clients.
pub fn write_deadline(s: &mut impl Write, data: &[u8], frist_s: f64) -> std::io::Result<()> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs_f64(frist_s.max(0.0));
    let mut off = 0;
    while off < data.len() {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "Timeout",
            ));
        }
        match s.write(&data[off..]) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "keine Bytes",
                ))
            }
            Ok(n) => off += n,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
