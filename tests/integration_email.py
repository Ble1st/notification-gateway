#!/usr/bin/env python3
"""Integrationstest für den email-gateway (Rust).

Nutzt nur Loopback-Sockets: ein Mock-signal-broker (Unix-Socket, gleiche
JSON-Zeilen-Protokoll), ein Mock-SMTP (Klartext, allow_insecure) und ein
Mock-Lese-Feed (so tut der signal-rpc-filter). Getestet wird die Kette:

  beantragen -> Signal-Freigabe-Anfrage -> "JA <token>" -> SMTP-Versand
  beantragen -> "NEIN <token>" -> kein Versand
  inject (EML) -> Signal-Weitergabe + Hermes-Lese-Feed
  Empfänger-Auswahl (allowed_to), Durchreichung text/level, Ping

Aufruf: python3 tests/integration_email.py [PFAD_ZUM_BINARY]
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import getpass
from pathlib import Path

BIN = sys.argv[1] if len(sys.argv) > 1 else "target/release/email-gateway"
OK = 0
FAIL = 0


def check(name, cond, info=""):
    global OK, FAIL
    if cond:
        print(f"OK   {name}")
        OK += 1
    else:
        print(f"FAIL {name}  {info}")
        FAIL += 1


class BrokerMock:
    """signal-broker-Attrappe: eine JSON-Zeile rein, {ok:true} raus."""

    def __init__(self, path):
        self.lines = []
        self.path = path
        if Path(path).exists():
            Path(path).unlink()
        self.l = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.l.bind(path)
        self.l.listen(8)
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                c, _ = self.l.accept()
            except OSError:
                return
            threading.Thread(target=self._conn, args=(c,), daemon=True).start()

    def _conn(self, c):
        buf = b""
        while b"\n" not in buf:
            d = c.recv(65536)
            if not d:
                c.close()
                return
            buf += d
        self.lines.append(json.loads(buf.split(b"\n")[0]))
        c.sendall(b'{"ok": true, "id": "mock"}\n')
        c.close()

    def warte(self, n, frist=10.0):
        bis = time.time() + frist
        while time.time() < bis and len(self.lines) < n:
            time.sleep(0.1)

    def letzte(self):
        return self.lines[-1] if self.lines else {}


class FeedMock:
    """signal-rpc-filter-Lese-Feed-Attrappe (der Gateway ist hier Client)."""

    def __init__(self, path):
        self.path = path
        if Path(path).exists():
            Path(path).unlink()
        self.l = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.l.bind(path)
        self.l.listen(4)
        self.kunde = None
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        self.kunde, _ = self.l.accept()

    def sende(self, obj):
        bis = time.time() + 10
        while self.kunde is None and time.time() < bis:
            time.sleep(0.05)
        self.kunde.sendall((json.dumps(obj) + "\n").encode())
        time.sleep(0.3)

    def nummer(self, text):
        self.sende({"jsonrpc": "2.0", "method": "receive",
                    "params": {"envelope": {"sourceNumber": "+491701234567",
                                           "dataMessage": {"message": text}}}})


class SmtpMock:
    """Minimaler SMTP-Server (Klartext) für allow_insecure."""

    def __init__(self, port=0):
        self.s = socket.socket()
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.s.bind(("127.0.0.1", port))
        self.s.listen(4)
        self.port = self.s.getsockname()[1]
        self.mails = []
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            threading.Thread(target=self._conn, args=(c,), daemon=True).start()

    def _conn(self, c):
        f = c.makefile("rb")
        c.sendall(b"220 mock\r\n")
        while True:
            line = f.readline()
            if not line:
                break
            up = line.upper()
            if up.startswith(b"EHLO") or up.startswith(b"HELO"):
                c.sendall(b"250-mock\r\n250 AUTH PLAIN\r\n")
            elif up.startswith(b"AUTH"):
                c.sendall(b"235 ok\r\n")
            elif up.startswith(b"MAIL"):
                c.sendall(b"250 ok\r\n")
            elif up.startswith(b"RCPT"):
                c.sendall(b"250 ok\r\n")
            elif up.startswith(b"DATA"):
                c.sendall(b"354 go\r\n")
                data = b""
                while not data.endswith(b"\r\n.\r\n"):
                    data += f.readline()
                self.mails.append(data[:-3])
                c.sendall(b"250 queued\r\n")
            elif up.startswith(b"QUIT"):
                c.sendall(b"221 bye\r\n")
                break
            elif up.startswith(b"NOOP") or up.startswith(b"RSET"):
                c.sendall(b"250 ok\r\n")
            else:
                c.sendall(b"500 wat\r\n")
        c.close()


def anfrage(sock, obj, frist=10.0):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(frist)
    s.connect(sock)
    s.sendall((json.dumps(obj) + "\n").encode())
    buf = b""
    while b"\n" not in buf:
        d = s.recv(65536)
        if not d:
            break
        buf += d
    s.close()
    return json.loads(buf.split(b"\n")[0])


def main():
    tmp = Path(tempfile.mkdtemp(prefix="emailgw-test-"))
    broker_sock = str(tmp / "broker.sock")
    confirm_sock = str(tmp / "confirm.sock")
    gw_sock = str(tmp / "notify.sock")
    feed_sock = str(tmp / "feed.sock")
    state = tmp / "state"
    state.mkdir()
    smtp = SmtpMock()
    broker = BrokerMock(broker_sock)
    feed = FeedMock(confirm_sock)
    cfg = {
        "socket": gw_sock, "feed_socket": feed_sock, "feed_user": getpass.getuser(),
        "smtp_host": "127.0.0.1", "smtp_port": smtp.port, "smtp_user": "gateway@example.net",
        "smtp_from": "gateway@example.net", "allow_insecure": True,
        "imap_host": "127.0.0.1", "imap_port": 1, "imap_user": "gateway@example.net",
        "imap_mailbox": "INBOX", "poll_s": 10,
        "allowed_to": ["chef@example.net"], "allowed_from": ["chef@example.net"],
        "confirm_numbers": ["+491701234567"], "confirm_socket": confirm_sock,
        "broker_socket": broker_sock, "confirm_timeout_s": 60,
        "forward_warn_prefix": ["ALARM", "WARN"],
    }
    cfgp = tmp / "email-gateway.json"
    cfgp.write_text(json.dumps(cfg))

    # --- 1) --check-config ---
    # Test-Skript: BIN/Argumente stammen aus fester Positivliste (Default/CLI des
    # Testers), kein Shell-Aufruf, keine Fernangriffsfläche.
    r = subprocess.run([BIN, "--check-config"], env={**os.environ, "EMAIL_GATEWAY_CFG": str(cfgp)},  # nosemgrep # nosec B603
                       capture_output=True, text=True)
    check("check-config ok", r.returncode == 0, r.stderr)

    # --- 2) --inject-mail (CLI-Pfad) ---
    eml = tmp / "mail.eml"
    eml.write_text("From: chef@example.net\nSubject: ALARM Wasser\n\nDer Keller laeuft voll.\n")
    # Test-Skript: Argumente aus fester Positivliste (BIN, Testdatei im tmpdir).
    r = subprocess.run([BIN, "--inject-mail", str(eml)], env={  # nosemgrep # nosec B603
        **os.environ, "EMAIL_GATEWAY_CFG": str(cfgp), "STATE_DIRECTORY": str(state)},
        capture_output=True, text=True)
    check("inject-mail erlaubter Absender", r.returncode == 0, r.stderr)
    check("inject-mail -> Signal-Weitergabe", any("ALARM Wasser" in l.get("text", "") for l in broker.lines),
          str(broker.lines))
    broker.lines.clear()
    eml2 = tmp / "boese.eml"
    eml2.write_text("From: spam@example.net\nSubject: Gewinn\n\nSie haben gewonnen.\n")
    # Test-Skript: Argumente aus fester Positivliste (BIN, Testdatei im tmpdir).
    r = subprocess.run([BIN, "--inject-mail", str(eml2)], env={  # nosemgrep # nosec B603
        **os.environ, "EMAIL_GATEWAY_CFG": str(cfgp), "STATE_DIRECTORY": str(state)},
        capture_output=True, text=True)
    check("inject-mail unzulaessiger Absender abgewiesen", r.returncode == 3, str(r.returncode))

    # --- Daemon starten ---
    # Test-Platzhalter für den Mock-Daemon, kein echtes Secret.
    env = {**os.environ, "EMAIL_GATEWAY_CFG": str(cfgp), "STATE_DIRECTORY": str(state),
           "EMAIL_PASSWORD": "geheim"}  # nosec B105
    # Test-Skript: BIN aus fester Positivliste (Default/CLI des Testers).
    daemon = subprocess.Popen([BIN], env=env)  # nosemgrep # nosec B603
    time.sleep(1.0)

    try:
        # --- 3) ping ---
        a = anfrage(gw_sock, {"op": "ping"})
        check("ping ok", a.get("ok") is True, str(a))

        # --- 4) text/level-Durchreichung ---
        broker.lines.clear()
        anfrage(gw_sock, {"text": "Batterie schwach", "level": "info"})
        check("Durchreichung an Broker", any("Batterie schwach" == l.get("text") for l in broker.lines),
              str(broker.lines))

        # --- 5) Empfaenger-Auswahl ---
        a = anfrage(gw_sock, {"op": "mail", "to": "fremd@example.net", "subject": "x", "text": "y"})
        check("Empfaenger nicht in allowed_to abgewiesen", a.get("ok") is False, str(a))

        # --- 6) beantragen -> Freigabe-Anfrage -> JA -> SMTP ---
        broker.lines.clear()
        a = anfrage(gw_sock, {"op": "mail", "to": "chef@example.net",
                              "subject": "Monatsbericht", "text": "Zahleneckdaten im Anhang."})
        tok = a.get("token", "")
        check("Freigabe ausstehend + Token", a.get("state") == "freigabe_ausstehend" and len(tok) == 6, str(a))
        check("Freigabe-Anfrage an Signal (Broker)", any(
            l.get("level") == "warn" and tok in l.get("text", "") and "chef@example.net" in l.get("text", "")
            for l in broker.lines), str(broker.lines))
        check("Entwurf persistiert", (state / "pending" / f"{tok}.json").exists(), tok)
        broker.lines.clear()
        feed.nummer(f"JA {tok}")
        bis = time.time() + 10
        while time.time() < bis and not smtp.mails:
            time.sleep(0.1)
        check("SMTP-Versand nach JA", len(smtp.mails) == 1 and b"Monatsbericht" in smtp.mails[0],
              str(smtp.mails)[:200])
        check("Versendet-Meldung an Signal", any("versendet" in l.get("text", "") for l in broker.lines),
              str(broker.lines))
        check("Entwurf geloescht", not (state / "pending" / f"{tok}.json").exists())

        # --- 7) NEIN -> kein Versand ---
        a = anfrage(gw_sock, {"op": "mail", "to": "chef@example.net",
                              "subject": "Zweite Mail", "text": "soll nicht raus."})
        tok2 = a.get("token", "")
        check("zweite Freigabe ausstehend", a.get("state") == "freigabe_ausstehend", str(a))
        n_smtp = len(smtp.mails)
        broker.lines.clear()
        feed.nummer(f"NEIN {tok2}")
        time.sleep(1.0)
        check("kein SMTP nach NEIN", len(smtp.mails) == n_smtp)
        check("Abgelehnt-Meldung", any("abgelehnt" in l.get("text", "") for l in broker.lines), str(broker.lines))

        # --- 8) Freigabe nur von confirm_numbers ---
        a = anfrage(gw_sock, {"op": "mail", "to": "chef@example.net",
                              "subject": "Dritte", "text": "x"})
        tok3 = a.get("token", "")
        feed.sende({"jsonrpc": "2.0", "method": "receive",
                    "params": {"envelope": {"sourceNumber": "+491111111", "dataMessage": {"message": f"JA {tok3}"}}}})
        time.sleep(1.0)
        check("fremde Nummer gibt nichts frei", len(smtp.mails) == n_smtp)

        # --- 9) Hermes-Lese-Feed ---
        hc = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        hc.settimeout(10)
        hc.connect(feed_sock)
        time.sleep(1.0)
        a = anfrage(gw_sock, {"op": "inject", "path": str(eml)})
        check("inject am Notify-Socket ok", a.get("ok") is True, str(a))
        zeile = hc.recv(65536).decode()
        z = json.loads(zeile)
        check("Hermes-Feed: mail-Zeile", z.get("method") == "mail" and
              z["params"]["from"] == "chef@example.net" and "Wasser" in z["params"]["subject"], zeile)
        hc.close()

        # --- 10) kaputtes JSON ---
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(10)
        s.connect(gw_sock)
        s.sendall(b"{kein json\n")
        a = json.loads(s.recv(65536).split(b"\n")[0])
        check("kein strict-JSON abgewiesen", a.get("ok") is False, str(a))
        s.close()
    finally:
        daemon.terminate()
        daemon.wait()

    print(f"\n{OK}/{OK + FAIL} Tests ok")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
