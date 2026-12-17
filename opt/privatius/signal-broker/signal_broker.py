#!/usr/bin/python3
"""
signal-broker — schmaler Benachrichtigungsdienst vor signal-cli.

Ziel: /opt/privatius/signal-broker/signal_broker.py (root:root 0644)
Läuft als User sigbroker (Gruppe signal-rpc), per systemd-Socket-Activation.

Warum ein Broker statt direktem Zugriff auf signal-cli:
  Wer den signal-cli-JSON-RPC-Socket erreicht, kann an BELIEBIGE Nummern
  senden, Nachrichten lesen, Geräte verknüpfen, Kontakte/Gruppen ändern.
  Der Broker bietet genau EINE Operation an: Text an den fest konfigurierten
  Empfänger. Clients (Gruppe "notify") bekommen keinerlei Zugriff auf
  signal-cli selbst. Ersetzt das alte "sudo notify" (root) komplett.

Protokoll (Unix-Socket, eine JSON-Zeile rein, eine raus):
  -> {"text": "...", "level": "info"|"warn"|"alarm"}
  <- {"ok": true, "id": "<hex>"}  |  {"ok": false, "error": "..."}
  -> {"op": "ping"}
  <- {"ok": true, "signal": true|false, "queued": n}

Schutzfunktionen:
  - Empfänger nur aus der Config, nie vom Client.
  - Absender-Identität per SO_PEERCRED (uid), nicht vom Client behauptet.
  - Größenlimit Anfrage (8 KiB) und Text (max_len Zeichen, Rest gekürzt).
  - Steuerzeichen entfernt (außer \\n, \\t), Secret-Muster redaktiert.
  - Rate-Limit: Token-Bucket global + pro uid; "alarm" hat eigene Buckets
    (pro uid + großzügige globale Obergrenze), damit Info-Spam keine Alarme
    verdrängt und kein einzelner Absender die Alarme der anderen aufbraucht.
  - "alarm" von uids in downgrade_alarm_uids (Standard: 1000 = hermes) wird
    als "warn" zugestellt und im normalen Bucket gezählt.
  - Dedup: identischer Text derselben uid innerhalb dedup_seconds wird
    verworfen; Unterdrücktes wird gezählt und der nächsten Nachricht
    als "(+N unterdrückt)" angehängt — nichts verschwindet still.
  - Zustellung asynchron über eine Queue mit Retry/Backoff; Queue begrenzt.
  - Audit-Log nach stdout (Journal/rsyslog): uid, Level, Länge, sha256-
    Präfix, Ergebnis — NICHT der Nachrichtentext.

2026-11-24 (Sicherheitsreview):
  - Der alarm-Bucket war EIN Bucket für alle uids: jedes Mitglied von "notify"
    (z. B. ein kompromittierter Agent oder das Modell über sein Werkzeug
    signal_notify mit level=alarm) konnte ihn leeren, echte Alarme (Firewall,
    PIN-Sperre, Notaus) wurden dann verworfen. Jetzt: alarm-Bucket pro uid plus
    globale Obergrenze (rate.alarm_global), und alarm von downgrade_alarm_uids
    (Standard [1000]) wird als warn zugestellt. Neue Config-Schlüssel:
    "downgrade_alarm_uids": [1000], "rate": {"alarm_global": {...}}.
  - Redaktion erkennt zusätzlich JWTs, GitHub-Tokens (gh[pousr]_, github_pat_),
    AWS-Zugangsschlüssel (AKIA/ASIA), sk-/sk-ant-/sk-proj-Schlüssel und
    Zugangsdaten in URLs (scheme://user:pass@).

v1.2.0 — 2026-11-25 (Übernahme aus Vergleich, docs/13-vergleich.md Abschnitt 5):
  - Persistenter Spool für "alarm" und "warn": angenommene Nachrichten dieser
    Stufen werden (bereits redigiert) als je eine Datei im StateDirectory
    abgelegt (/var/lib/signal-broker/spool, atomar geschrieben, 0600, Größe und
    Anzahl begrenzt; ist er voll, fliegt zuerst die älteste Warnung, ein Alarm
    nie für eine Warnung). Gelöscht wird erst, wenn signal-cli die Zustellung
    bestätigt hat. Beim Start und danach periodisch (mit Backoff) wird der
    Spool erneut zugestellt; was die RAM-Warteschlange nach "retries" Versuchen
    aufgibt, bleibt im Spool liegen ("parked"). "info" bleibt nur im RAM.
    Vorher: nach 4 Fehlversuchen verloren, bei Neustart/Reboot sowieso.
  - Zweiter, inhaltsfreier Alarmkanal: ist ein Alarm seit fallback_after_s
    (Standard 600 s) nicht zugestellt und scheitert Signal weiterhin, schreibt
    der Broker /run/privatius-alarm-fallback/marker.json (nur Anzahl offener
    Alarme und Zeitpunkte, KEIN Text). privatius-alarm-fallback.path startet
    darauf privatius-alarm-fallback.service, das eine inhaltsfreie Meldung per
    ntfy-kompatiblem HTTP-POST schickt. Höchstens ein Marker je
    fallback_repeat_s (Standard 3600 s).
  - Zustellung gilt nur als bestätigt, wenn signal-cli für mindestens einen
    Empfänger "SUCCESS" meldet (bzw. ohne results-Liste einen timestamp).
  - Der Hinweis "(+N unterdrückt)" wird erst nach erfolgreicher Zustellung
    zurückgesetzt; verspätet zugestellte Nachrichten tragen den Annahmezeitpunkt.
  - Neue Config-Schlüssel: spool_dir ("auto" = $STATE_DIRECTORY/spool, null = aus),
    spool_max_files (100), spool_max_file_bytes (16384), spool_max_age_s (7 Tage),
    spool_retry_s (60), spool_retry_max_s (600), fallback_dir ("auto" =
    /run/privatius-alarm-fallback, falls RuntimeDirectory, null = aus),
    fallback_after_s (600), fallback_repeat_s (3600).
  - ping liefert zusätzlich "spooled" (Anzahl Dateien im Spool).
"""

from __future__ import annotations

import asyncio
import hashlib
import itertools
import json
import os
import pwd
import re
import signal
import socket
import stat
import struct
import sys
import time
import unicodedata
from dataclasses import dataclass, field

# 2026-11-25 (Übernahme aus Vergleich): Versionsnummer fürs Start-Log.
VERSION = "1.2.0"

CONFIG_PATH = os.environ.get("SIGNAL_BROKER_CONFIG", "/etc/privatius/signal-broker.json")

DEFAULTS = {
    "recipient": None,                       # Pflicht, E.164
    "account": None,                         # optional, falls daemon ohne -a läuft
    "signal_socket": "/run/signal-cli/socket",
    "listen_socket": None,                   # nur ohne Socket-Activation (Tests)
    "host_tag": socket.gethostname(),
    "max_request_bytes": 8192,
    "max_len": 2000,
    "dedup_seconds": 600,
    "queue_max": 50,
    "send_timeout": 30,
    "retries": 4,
    # 2026-11-24 (Sicherheitsreview): "alarm" von diesen uids wird als "warn"
    # zugestellt (und im normalen pro-uid-Bucket gezählt). 1000 = hermes: der
    # Agent bzw. das Modell soll keine Alarme auslösen und nicht den Alarmweg
    # von root und den Systemdiensten belegen können.
    "downgrade_alarm_uids": [1000],
    "rate": {
        # capacity = Burst, per_hour = Nachfüllrate
        "global": {"capacity": 10, "per_hour": 60},
        "per_uid": {"capacity": 5, "per_hour": 30},
        # 2026-11-24 (Sicherheitsreview): "alarm" gilt jetzt PRO uid (vorher ein
        # gemeinsamer Bucket, den jedes notify-Mitglied leeren konnte) ...
        "alarm": {"capacity": 5, "per_hour": 20},
        # ... plus eine großzügige globale Obergrenze über alle uids. Sie ist
        # bewusst größer als ein einzelner pro-uid-Bucket, damit ein Absender
        # allein sie nicht aufbrauchen kann.
        "alarm_global": {"capacity": 30, "per_hour": 120},
    },
    # 2026-11-25 (Übernahme aus Vergleich): persistenter Spool für alarm/warn.
    # "auto" = $STATE_DIRECTORY/spool (systemd: StateDirectory=signal-broker); ohne
    # STATE_DIRECTORY (z. B. Tests) und mit null ist der Spool aus (nur RAM wie bisher).
    "spool_dir": "auto",
    "spool_max_files": 100,                  # mehr Dateien -> älteste Warnung fliegt (nie Alarm für Warnung)
    "spool_max_file_bytes": 16384,           # je Datei; größere Texte werden gekürzt
    "spool_max_age_s": 7 * 86400,            # ältere Einträge verfallen (Log, kein Versand)
    "spool_retry_s": 60,                     # Abstand der Spool-Durchläufe, bei Fehlern verdoppelt ...
    "spool_retry_max_s": 600,                # ... bis höchstens hierhin
    # 2026-11-25 (Übernahme aus Vergleich): zweiter, inhaltsfreier Alarmkanal.
    # "auto" = /run/privatius-alarm-fallback, wenn systemd es als RuntimeDirectory setzt.
    "fallback_dir": "auto",
    "fallback_after_s": 600,                 # so lange darf ein Alarm unzugestellt sein
    "fallback_repeat_s": 3600,               # höchstens ein Marker je Stunde
}

# 2026-11-25 (Übernahme aus Vergleich): diese Stufen werden gespoolt, "info" bleibt RAM.
SPOOL_LEVELS = ("alarm", "warn")
SPOOL_PRIO = {"alarm": 0, "warn": 1}         # kleiner = wichtiger (Zustellung zuerst, Verdrängung zuletzt)
_SPOOL_NAME = re.compile(r"([0-9]{13})-(alarm|warn)-([0-9a-f]{12})\.json")
FALLBACK_RUNDIR = "privatius-alarm-fallback"
FALLBACK_MARKER = "marker.json"
NUM_KEYS = ("spool_max_files", "spool_max_file_bytes", "spool_max_age_s", "spool_retry_s",
            "spool_retry_max_s", "fallback_after_s", "fallback_repeat_s")

LEVELS = {"info": "", "warn": "⚠️ ", "alarm": "🚨 ALARM: "}

SECRET_PATTERNS = [
    # key=value / key: value mit verdächtigem Schlüsselnamen
    # Quantoren begrenzt (S8786): verhindert super-lineares Backtracking; echte
    # Schlüsselnamen sind weit kürzer als 128 Zeichen.
    (re.compile(r"(?i)\b([\w.-]{0,128}(?:api[_-]?key|token|secret|passw(?:or)?d|passphrase|private[_-]?key)[\w.-]{0,128})(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|\S+)"),
     r"\1\2[REDACTED]"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 [REDACTED]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"), "[REDACTED]"),
    (re.compile(r"\btskey-[A-Za-z0-9-]{10,}"), "[REDACTED]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.{0,16384}?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S),
     "[REDACTED PRIVATE KEY]"),
    # 2026-11-24 (Sicherheitsreview): verbreitete Secret-Formate ergänzt, die
    # bisher im Klartext durchgingen.
    # JWT: header.payload[.signatur], beide ersten Teile base64url von '{"'
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.?[A-Za-z0-9_-]*"), "[REDACTED]"),
    # GitHub: ghp_/gho_/ghu_/ghs_/ghr_ und fine-grained github_pat_
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"), "[REDACTED]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"), "[REDACTED]"),
    # AWS Access Key ID (dauerhaft AKIA, temporär ASIA)
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED]"),
    # sk-ant-…/sk-proj-… sind schon vom sk--Muster oben erfasst ([A-Za-z0-9_-]
    # schließt die Bindestriche ein); hier zusätzlich Stripe-artige sk_live_/rk_live_.
    (re.compile(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}"), "[REDACTED]"),
    # Zugangsdaten in URLs: scheme://user:pass@host -> scheme://[REDACTED]@host.
    # [^\s/]* ist gierig und endet am LETZTEN @ vor dem Pfad, damit auch ein
    # (unkodiertes) @ im Passwort nichts übrig lässt.
    (re.compile(r"(?i)\b([a-z][a-z0-9+.-]{0,30}://)[^\s/@:]+:[^\s/]*@"), r"\1[REDACTED]@"),
]


def log(event: str, **kw) -> None:
    rec = {"ts": round(time.time(), 3), "event": event, **kw}
    print(json.dumps(rec, ensure_ascii=False, separators=(",", ":")), flush=True)


def load_config(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return load_config_from_dict(json.load(f))


def load_config_from_dict(user: dict) -> dict:
    cfg = json.loads(json.dumps(DEFAULTS))
    for k, v in user.items():
        if k == "rate" and isinstance(v, dict):
            for rk, rv in v.items():
                cfg["rate"].setdefault(rk, {}).update(rv)
        else:
            cfg[k] = v
    if not isinstance(cfg["recipient"], str) or not re.fullmatch(r"\+[1-9]\d{6,14}", cfg["recipient"]):
        raise ValueError("config: recipient fehlt oder ist keine E.164-Nummer")
    if cfg["account"] is not None and not re.fullmatch(r"\+[1-9]\d{6,14}", str(cfg["account"])):
        raise ValueError("config: account ist keine E.164-Nummer")
    # 2026-11-24 (Sicherheitsreview): falsch getippte Liste soll laut scheitern,
    # nicht still jede Herabstufung abschalten.
    dg = cfg["downgrade_alarm_uids"]
    if not isinstance(dg, list) or not all(isinstance(u, int) and not isinstance(u, bool) for u in dg):
        raise ValueError("config: downgrade_alarm_uids muss eine Liste von uids (Zahlen) sein")
    # 2026-11-25 (Übernahme aus Vergleich): Spool/Fallback-Schlüssel streng prüfen —
    # ein Tippfehler soll laut scheitern, nicht still den Spool abschalten.
    for k in NUM_KEYS:
        v = cfg[k]
        if isinstance(v, bool) or not isinstance(v, (int, float)) or v <= 0:
            raise ValueError(f"config: {k} muss eine positive Zahl sein")
    if cfg["spool_max_files"] < 2 or cfg["spool_max_file_bytes"] < 1024:
        raise ValueError("config: spool_max_files >= 2 und spool_max_file_bytes >= 1024")
    for k in ("spool_dir", "fallback_dir"):
        v = cfg[k]
        if not (v is None or v == "auto" or (isinstance(v, str) and v.startswith("/"))):
            raise ValueError(f"config: {k} muss \"auto\", null oder ein absoluter Pfad sein")
    return cfg


def resolve_spool_dir(cfg: dict) -> str | None:
    """2026-11-25 (Übernahme aus Vergleich): "auto" -> $STATE_DIRECTORY/spool (von systemd)."""
    v = cfg.get("spool_dir")
    if v == "auto":
        sd = os.environ.get("STATE_DIRECTORY", "").split(":")[0]
        return os.path.join(sd, "spool") if sd.startswith("/") else None
    return v


def resolve_fallback_dir(cfg: dict) -> str | None:
    """2026-11-25 (Übernahme aus Vergleich): "auto" -> das RuntimeDirectory privatius-alarm-fallback."""
    v = cfg.get("fallback_dir")
    if v == "auto":
        for d in os.environ.get("RUNTIME_DIRECTORY", "").split(":"):
            if d.startswith("/") and os.path.basename(d.rstrip("/")) == FALLBACK_RUNDIR:
                return d
        return None
    return v


def send_confirmed(res) -> bool:
    """2026-11-25 (Übernahme aus Vergleich): Erst eine Bestätigung von signal-cli löscht eine
    Spool-Datei. signal-cli liefert {"timestamp": ..., "results": [{"type": "SUCCESS", ...}]};
    ohne einen Erfolg meldet es (JSON-RPC) einen Fehler. Ältere Versionen ohne results:
    timestamp genügt."""
    if not isinstance(res, dict):
        return False
    results = res.get("results")
    if isinstance(results, list):
        return any(isinstance(r, dict) and r.get("type") == "SUCCESS" for r in results)
    return bool(res.get("timestamp"))


def sanitize(text: str, max_len: int) -> str:
    text = unicodedata.normalize("NFC", text)
    # Steuerzeichen raus (außer \n \t), auch Bidi-Overrides (Cf), die Text
    # in der Anzeige umdrehen können.
    text = "".join(
        ch for ch in text
        if ch in "\n\t" or unicodedata.category(ch) not in ("Cc", "Cf", "Cs", "Co")
    )
    for pat, repl in SECRET_PATTERNS:
        text = pat.sub(repl, text)
    text = re.sub(r"\n{3,}", "\n\n", text).strip()
    if len(text) > max_len:
        text = text[: max_len - 1].rstrip() + "…"
    return text


@dataclass
class Bucket:
    capacity: float
    per_hour: float
    tokens: float = -1.0
    stamp: float = field(default_factory=time.monotonic)

    def __post_init__(self) -> None:
        if self.tokens < 0:
            self.tokens = self.capacity

    def _refill(self, now: float) -> None:
        self.tokens = min(self.capacity, self.tokens + (now - self.stamp) * self.per_hour / 3600.0)
        self.stamp = now

    def available(self, now: float) -> bool:
        self._refill(now)
        return self.tokens >= 1.0

    def take(self) -> None:
        self.tokens -= 1.0


class RateLimiter:
    def __init__(self, rate_cfg: dict) -> None:
        self.cfg = rate_cfg
        self.global_b = Bucket(**rate_cfg["global"])
        # 2026-11-24 (Sicherheitsreview): vorher EIN alarm-Bucket für alle uids —
        # ein einzelnes notify-Mitglied konnte ihn leeren und damit echte Alarme
        # (Firewall, PIN-Sperre, Notaus) verdrängen. Jetzt pro uid + globale
        # Obergrenze. Fehlt "alarm_global" in einer alten Config, gilt der Default.
        self.alarm_global_b = Bucket(**rate_cfg.get("alarm_global", DEFAULTS["rate"]["alarm_global"]))
        self.alarm_uid: dict[int, Bucket] = {}
        self.per_uid: dict[int, Bucket] = {}

    def allow(self, uid: int, level: str) -> bool:
        now = time.monotonic()
        if level == "alarm":
            # Alarme: eigene Buckets, unabhängig von Info-Spam. Beide müssen
            # Platz haben; abgezogen wird nur, wenn beide zustimmen.
            ab = self.alarm_uid.setdefault(uid, Bucket(**self.cfg["alarm"]))
            if ab.available(now) and self.alarm_global_b.available(now):
                ab.take()
                self.alarm_global_b.take()
                return True
            return False
        ub = self.per_uid.setdefault(uid, Bucket(**self.cfg["per_uid"]))
        if ub.available(now) and self.global_b.available(now):
            ub.take()
            self.global_b.take()
            return True
        return False


class SignalRPC:
    """Minimaler JSON-RPC-Client für signal-cli daemon --socket.

    Eine Verbindung pro Sendung: signal-cli schickt auf offenen Verbindungen
    auch receive-Notifications; kurze Verbindungen halten das sauber.
    """

    _ids = itertools.count(1)

    def __init__(self, path: str, account: str | None, timeout: float) -> None:
        self.path = path
        self.account = account
        self.timeout = timeout

    async def call(self, method: str, params: dict | None = None) -> dict:
        req_id = next(self._ids)
        params = dict(params or {})
        if self.account:
            params.setdefault("account", self.account)
        req = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
        reader, writer = await asyncio.wait_for(
            asyncio.open_unix_connection(self.path, limit=1 << 20), self.timeout)
        try:
            writer.write(json.dumps(req).encode() + b"\n")
            await writer.drain()
            deadline = time.monotonic() + self.timeout
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TimeoutError("signal-cli antwortet nicht")
                line = await asyncio.wait_for(reader.readline(), left)
                if not line:
                    raise ConnectionError("signal-cli hat die Verbindung geschlossen")
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                if msg.get("id") != req_id:
                    continue          # Notification o.ä. — ignorieren
                if "error" in msg:
                    err = msg["error"]
                    raise RuntimeError(f"signal-cli: {err.get('message', err)}")
                return msg.get("result") or {}
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


@dataclass
class Job:
    jid: str
    uid: int
    level: str
    text: str
    attempts: int = 0
    # 2026-11-25 (Übernahme aus Vergleich): Annahmezeitpunkt (Wanduhr, übersteht Neustarts),
    # Name der Spool-Datei (None = nur RAM) und wie viele "unterdrückt" render() angehängt hat.
    ts: float = 0.0
    spool: str | None = None
    noted: int = 0


class Spool:
    """2026-11-25 (Übernahme aus Vergleich): eine Datei je alarm/warn-Nachricht.

    Name <ms seit Epoche>-<level>-<id>.json, Inhalt {"v":1,"id","uid","level","text","ts"} —
    der Text ist zu diesem Zeitpunkt schon bereinigt und redigiert (sanitize). Schreiben
    atomar (O_EXCL-Tempdatei, fsync, rename, fsync des Verzeichnisses), Modus 0600, alles
    relativ zu einem Verzeichnis-fd mit O_NOFOLLOW. Index im RAM aus den Dateinamen.
    """

    def __init__(self, path: str, max_files: int, max_bytes: int, max_len: int) -> None:
        self.path, self.max_files, self.max_bytes, self.max_len = path, int(max_files), int(max_bytes), max_len
        os.makedirs(path, mode=0o700, exist_ok=True)
        st = os.lstat(path)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
            raise OSError(f"Spool {path}: kein eigenes Verzeichnis")
        if st.st_mode & 0o077:
            # Spool-Verzeichnis bewusst 0o700 (nur Owner): härter geht nicht,
            # group/other sind hier bereits ausgeschlossen.
            os.chmod(path, 0o700)  # nosemgrep
        self.dfd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        self.entries: dict[str, tuple[str, float]] = {}      # Name -> (level, ts)
        self._scan()

    def _scan(self) -> None:
        for name in os.listdir(self.dfd):
            if name.startswith(".tmp-"):                       # Rest eines abgebrochenen Schreibens
                self._unlink(name)
                continue
            m = _SPOOL_NAME.fullmatch(name)
            if not m:
                log("spool_fremd", name=name[:60])              # liegen lassen, nie zustellen
                continue
            self.entries[name] = (m.group(2), int(m.group(1)) / 1000.0)

    def _unlink(self, name: str) -> None:
        try:
            os.unlink(name, dir_fd=self.dfd)
        except FileNotFoundError:
            pass

    def _sync_dir(self) -> None:
        try:
            os.fsync(self.dfd)
        except OSError:
            pass

    def count(self, level: str | None = None) -> int:
        return sum(1 for lv, _ in self.entries.values() if level is None or lv == level)

    def alarm_ts(self) -> list[float]:
        return [ts for lv, ts in self.entries.values() if lv == "alarm"]

    def ordered(self) -> list[str]:
        """Zustellreihenfolge: Alarme vor Warnungen, jeweils die älteste zuerst."""
        return sorted(self.entries, key=lambda n: (SPOOL_PRIO[self.entries[n][0]], self.entries[n][1], n))

    def _encode(self, job: Job) -> bytes | None:
        rec = {"v": 1, "id": job.jid, "uid": job.uid, "level": job.level, "text": job.text, "ts": job.ts}
        data = json.dumps(rec, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(data) > self.max_bytes:
            # UTF-8 höchstens 4 Byte je Zeichen, \n/\t als Escape 2 Byte: so passt es sicher.
            rec["text"] = job.text[: max(64, (self.max_bytes - 512) // 4)].rstrip() + "…"
            data = json.dumps(rec, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return data if len(data) <= self.max_bytes else None

    def _victim(self, new_level: str) -> str | None:
        """Wer weichen muss, wenn der Spool voll ist: die älteste Warnung; nur wenn ein Alarm
        kommt und nur Alarme da sind, der älteste Alarm. Für eine Warnung weicht nie ein Alarm."""
        warns = [n for n, (lv, _) in self.entries.items() if lv == "warn"]
        pool = warns or ([n for n in self.entries] if new_level == "alarm" else [])
        return min(pool, key=lambda n: (self.entries[n][1], n)) if pool else None

    def add(self, job: Job) -> bool:
        data = self._encode(job)
        if data is None:
            log("spool_skip", id=job.jid, level=job.level, why="zu_gross")
            return False
        while len(self.entries) >= self.max_files:
            victim = self._victim(job.level)
            if victim is None:
                log("spool_full", id=job.jid, level=job.level, files=len(self.entries))
                return False
            lv, ts = self.entries[victim]
            self.remove(victim)
            log("spool_evicted", level=lv, age_s=int(time.time() - ts), for_id=job.jid, for_level=job.level)
        name = f"{int(job.ts * 1000):013d}-{job.level}-{job.jid}.json"
        tmp = ".tmp-" + name
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                     dir_fd=self.dfd)
        try:
            try:
                view = memoryview(data)
                while view:
                    view = view[os.write(fd, view):]
                os.fsync(fd)
            finally:
                os.close(fd)
            os.rename(tmp, name, src_dir_fd=self.dfd, dst_dir_fd=self.dfd)
        except OSError:
            self._unlink(tmp)
            raise
        self._sync_dir()
        self.entries[name] = (job.level, job.ts)
        job.spool = name
        return True

    def remove(self, name: str) -> None:
        self.entries.pop(name, None)
        self._unlink(name)
        self._sync_dir()

    def load(self, name: str) -> Job | None:
        """Datei lesen und prüfen; Kaputtes wird protokolliert und entfernt (nie zugestellt)."""
        m = _SPOOL_NAME.fullmatch(name)
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=self.dfd)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_size > self.max_bytes:
                    raise ValueError("keine reguläre Datei oder zu groß")
                raw = os.read(fd, self.max_bytes + 1)
            finally:
                os.close(fd)
            rec = json.loads(raw.decode("utf-8"))
            if not (m and isinstance(rec, dict) and rec.get("v") == 1 and rec.get("id") == m.group(3)
                    and rec.get("level") == m.group(2) and isinstance(rec.get("uid"), int)
                    and not isinstance(rec.get("uid"), bool) and isinstance(rec.get("text"), str)
                    and isinstance(rec.get("ts"), (int, float)) and not isinstance(rec.get("ts"), bool)):
                raise ValueError("ungültiger Inhalt")
            # Erneut bereinigen (idempotent): was zugestellt wird, lief immer durch sanitize().
            text = sanitize(rec["text"], self.max_len)
            if not text:
                raise ValueError("leerer Text")
        except FileNotFoundError:
            self.entries.pop(name, None)
            return None
        except (OSError, ValueError, UnicodeDecodeError, RecursionError) as e:
            log("spool_defekt", name=name[:60], error=f"{type(e).__name__}: {e}"[:120])
            self.remove(name)
            return None
        return Job(rec["id"], rec["uid"], rec["level"], text, ts=float(rec["ts"]), spool=name)


class Broker:
    def __init__(self, cfg: dict) -> None:
        self.cfg = cfg
        self.rpc = SignalRPC(cfg["signal_socket"], cfg["account"], cfg["send_timeout"])
        self.limiter = RateLimiter(cfg["rate"])
        self.queue: asyncio.Queue[Job] = asyncio.Queue(maxsize=cfg["queue_max"])
        self.recent: dict[tuple[int, str], float] = {}
        self.suppressed = 0
        self.stopping = asyncio.Event()
        # 2026-11-25 (Übernahme aus Vergleich): Spool, Fallback-Marker, Zustellzustand.
        self.spool: Spool | None = None
        spool_dir = resolve_spool_dir(cfg)
        if spool_dir:
            try:
                self.spool = Spool(spool_dir, cfg["spool_max_files"], cfg["spool_max_file_bytes"], cfg["max_len"])
            except OSError as e:
                # Lieber ohne Spool weiter zustellen als gar nicht: laut protokollieren.
                log("spool_error", path=spool_dir, error=f"{type(e).__name__}: {e}"[:200])
        self.fallback_dir = resolve_fallback_dir(cfg)
        self.inflight: set[str] = set()        # Spool-Dateien, die gerade ein Sender bearbeitet
        self.spool_wake = asyncio.Event()
        self.signal_ok: bool | None = None     # Ergebnis des letzten Zustellversuchs
        self.started = time.monotonic()
        self.fb_last: float | None = None      # monotonic des letzten Markers

    # --- Client-Seite ---------------------------------------------------------

    @staticmethod
    def peer_uid(writer: asyncio.StreamWriter) -> int:
        sock = writer.get_extra_info("socket")
        creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", creds)
        return uid

    @staticmethod
    def uid_name(uid: int) -> str:
        try:
            return pwd.getpwuid(uid).pw_name
        except KeyError:
            return str(uid)

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        uid = -1
        try:
            uid = self.peer_uid(writer)
            try:
                line = await asyncio.wait_for(reader.readline(), 5)
            except ValueError:   # Zeile länger als das Stream-Limit
                raise ClientError("Anfrage zu groß")
            if len(line) > self.cfg["max_request_bytes"]:
                raise ClientError("Anfrage zu groß")
            try:
                req = json.loads(line)
            except ValueError:
                raise ClientError("kein gültiges JSON")
            if not isinstance(req, dict):
                raise ClientError("JSON-Objekt erwartet")
            resp = await self.dispatch(uid, req)
        except ClientError as e:
            resp = {"ok": False, "error": str(e)}
            log("reject", uid=uid, user=self.uid_name(uid) if uid >= 0 else None, reason=str(e))
        except (asyncio.TimeoutError, ConnectionError):
            resp = None
        except Exception as e:  # nie den Broker wegen eines Clients abstürzen lassen
            resp = {"ok": False, "error": "interner Fehler"}
            log("error", uid=uid, error=repr(e))
        if resp is not None:
            try:
                writer.write(json.dumps(resp, ensure_ascii=False).encode() + b"\n")
                await writer.drain()
            except Exception:
                pass
        writer.close()

    async def dispatch(self, uid: int, req: dict) -> dict:
        if req.get("op") == "ping":
            ok = True
            try:
                await self.rpc.call("version")
            except Exception:
                ok = False
            # 2026-11-25 (Übernahme aus Vergleich): zusätzlich die Anzahl im Spool.
            return {"ok": True, "signal": ok, "queued": self.queue.qsize(),
                    "spooled": self.spool.count() if self.spool else 0}

        text, level = req.get("text"), req.get("level", "info")
        if level not in LEVELS:
            raise ClientError("level muss info, warn oder alarm sein")
        requested = level
        # 2026-11-24 (Sicherheitsreview): alarm von downgrade_alarm_uids (Standard
        # hermes) wird zu warn — zählt damit im normalen pro-uid-Bucket und kann
        # die Alarm-Buckets von root und den Systemdiensten nicht belegen.
        if level == "alarm" and uid in self.cfg.get("downgrade_alarm_uids", []):
            level = "warn"
        if not isinstance(text, str) or not text.strip():
            raise ClientError("text fehlt")
        clean = sanitize(text, self.cfg["max_len"])
        if not clean:
            raise ClientError("text ist nach Bereinigung leer")

        digest = hashlib.sha256(clean.encode()).hexdigest()
        user = self.uid_name(uid)
        now = time.monotonic()
        self._expire_recent(now)
        key = (uid, digest)
        if key in self.recent:
            self.suppressed += 1
            log("suppressed", uid=uid, user=user, level=level, why="duplicate", sha=digest[:12])
            return {"ok": False, "error": "Duplikat, unterdrückt", "suppressed": True}
        if not self.limiter.allow(uid, level):
            self.suppressed += 1
            log("suppressed", uid=uid, user=user, level=level, why="rate", sha=digest[:12])
            return {"ok": False, "error": "Rate-Limit, unterdrückt", "suppressed": True}

        jid = os.urandom(6).hex()
        job = Job(jid, uid, level, clean, ts=time.time())
        # 2026-11-25 (Übernahme aus Vergleich): alarm/warn zuerst in den Spool (Text ist hier
        # schon redigiert). Schlägt das fehl (Platte voll, Spool voll mit Alarmen), geht die
        # Nachricht wie bisher nur über die RAM-Warteschlange.
        spooled = False
        if self.spool is not None and level in SPOOL_LEVELS:
            try:
                spooled = self.spool.add(job)
            except OSError as e:
                log("spool_error", id=jid, error=f"{type(e).__name__}: {e}"[:200])
        queued = True
        try:
            self.queue.put_nowait(job)
        except asyncio.QueueFull:
            queued = False
            if not spooled:
                self.suppressed += 1
                log("suppressed", uid=uid, user=user, level=level, why="queue_full", sha=digest[:12])
                return {"ok": False, "error": "Warteschlange voll", "suppressed": True}
            self.spool_wake.set()           # nur im Spool: der Spool-Durchlauf stellt zu
        self.recent[key] = now
        extra = {"requested": requested} if requested != level else {}
        if spooled:
            extra["spooled"] = True
        if not queued:
            extra["queued"] = False
        log("accepted", id=jid, uid=uid, user=user, level=level, len=len(clean), sha=digest[:12], **extra)
        resp = {"ok": True, "id": jid}
        if requested != level:
            resp["level"] = level      # 2026-11-24 (Sicherheitsreview): Client sieht die Herabstufung
        return resp

    def _expire_recent(self, now: float) -> None:
        ttl = self.cfg["dedup_seconds"]
        for k in [k for k, t in self.recent.items() if now - t > ttl]:
            del self.recent[k]

    # --- Zustellung ---------------------------------------------------------

    def render(self, job: Job) -> str:
        head = f"[{self.cfg['host_tag']}] {LEVELS[job.level]}"
        src = self.uid_name(job.uid)
        body = job.text
        # 2026-11-25 (Übernahme aus Vergleich): der Zähler wird erst nach bestätigter
        # Zustellung zurückgesetzt (_delivered), vorher ging er mit einem Fehlversuch verloren.
        job.noted = self.suppressed
        if job.noted:
            body += f"\n(+{job.noted} unterdrückt)"
        # Verspätet Zugestelltes (Spool nach Ausfall/Neustart) trägt den Annahmezeitpunkt.
        if job.ts and time.time() - job.ts > 120:
            body += "\n(verspätet zugestellt, angenommen " + time.strftime("%d.%m. %H:%M", time.localtime(job.ts)) + ")"
        return f"{head}{body}\n— {src}"

    async def _send_once(self, job: Job) -> tuple[bool, str | None, object]:
        """Ein Zustellversuch. -> (bestätigt, Fehler, timestamp von signal-cli)."""
        try:
            res = await self.rpc.call("send", {
                "recipient": [self.cfg["recipient"]],
                "message": self.render(job),
            })
        except Exception as e:
            self.signal_ok = False
            return False, str(e)[:200], None
        if not send_confirmed(res):
            self.signal_ok = False
            return False, "signal-cli hat die Zustellung nicht bestätigt", None
        self.signal_ok = True
        return True, None, res.get("timestamp")

    def _delivered(self, job: Job) -> None:
        self.suppressed = max(0, self.suppressed - job.noted)
        job.noted = 0
        if job.spool and self.spool is not None:
            try:
                self.spool.remove(job.spool)
            except OSError as e:
                log("spool_error", id=job.jid, error=f"{type(e).__name__}: {e}"[:200])

    async def sender(self) -> None:
        while not self.stopping.is_set():
            job = await self.queue.get()
            try:
                await self._deliver_with_retries(job)
            finally:
                self.queue.task_done()

    async def _deliver_with_retries(self, job: Job) -> None:
        name = job.spool
        if name:
            self.inflight.add(name)
        try:
            while True:
                if job.spool and (self.spool is None or job.spool not in self.spool.entries):
                    # Inzwischen aus dem Spool verdrängt: weiter wie eine reine RAM-Nachricht.
                    job.spool = None
                job.attempts += 1
                ok, err, ts = await self._send_once(job)
                if ok:
                    log("sent", id=job.jid, attempts=job.attempts, ts_signal=ts)
                    self._delivered(job)
                    return
                if job.attempts >= self.cfg["retries"]:
                    if job.spool and self.spool is not None and job.spool in self.spool.entries:
                        # 2026-11-25 (Übernahme aus Vergleich): nicht verwerfen — bleibt im Spool.
                        log("parked", id=job.jid, level=job.level, attempts=job.attempts, error=err)
                    else:
                        log("failed", id=job.jid, attempts=job.attempts, error=err)
                    return
                delay = min(60, 2 ** job.attempts)
                log("retry", id=job.jid, attempts=job.attempts, delay=delay, error=err)
                await asyncio.sleep(delay)
        finally:
            if name:
                self.inflight.discard(name)

    # --- Spool und zweiter Alarmkanal (2026-11-25, Übernahme aus Vergleich) --------

    async def spool_round(self) -> bool:
        """Ein Durchlauf über den Spool: Alarme zuerst, älteste zuerst, je ein Versuch.
        -> False beim ersten Fehlschlag (Signal gestört: Backoff), sonst True."""
        sp = self.spool
        if sp is None:
            return True
        for name in sp.ordered():
            if self.stopping.is_set():
                return True
            if name in self.inflight or name not in sp.entries:
                continue
            level, ts = sp.entries[name]
            age = time.time() - ts
            if age > self.cfg["spool_max_age_s"]:
                sp.remove(name)
                log("spool_expired", level=level, age_s=int(age))
                continue
            job = sp.load(name)
            if job is None:
                continue
            self.inflight.add(name)
            try:
                job.attempts = 1
                ok, err, sig_ts = await self._send_once(job)
            finally:
                self.inflight.discard(name)
            if not ok:
                log("spool_retry_failed", id=job.jid, level=level, age_s=int(age), error=err,
                    open_alarms=sp.count("alarm"), spooled=sp.count())
                return False
            log("sent", id=job.jid, from_spool=True, age_s=int(age), ts_signal=sig_ts)
            self._delivered(job)
        return True

    def check_fallback(self) -> None:
        """Marker für den zweiten Alarmkanal schreiben, wenn ein Alarm seit fallback_after_s
        nicht zugestellt ist und der letzte Versuch gescheitert ist. Inhalt: nur Anzahl und
        Zeitpunkte, nie Text. Höchstens einmal je fallback_repeat_s."""
        if self.spool is None or not self.fallback_dir:
            return
        alarms = self.spool.alarm_ts()
        if not alarms:
            if self.fb_last is not None:
                log("fallback_cleared")
                self.fb_last = None
            return
        now, mono = time.time(), time.monotonic()
        oldest = min(alarms)
        if now - oldest < self.cfg["fallback_after_s"] or self.signal_ok is not False:
            return
        # Kurz nach dem Start (Boot: signal-cli fährt noch hoch) nicht sofort auslösen.
        if mono - self.started < min(self.cfg["fallback_after_s"], 120):
            return
        if self.fb_last is not None and mono - self.fb_last < self.cfg["fallback_repeat_s"]:
            return
        rec = {"v": 1, "open": len(alarms), "since": round(oldest, 3), "ts": round(now, 3)}
        try:
            self._write_marker(json.dumps(rec, separators=(",", ":")).encode("ascii"))
        except OSError as e:
            log("fallback_error", error=f"{type(e).__name__}: {e}"[:200])
            return
        self.fb_last = mono
        log("fallback_marker", open_alarms=len(alarms), since_s=int(now - oldest))

    def _write_marker(self, data: bytes) -> None:
        dfd = os.open(self.fallback_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            tmp = f".tmp-{os.urandom(4).hex()}"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                         dir_fd=dfd)
            try:
                try:
                    os.write(fd, data)
                    # Lesbar für den DynamicUser von privatius-alarm-fallback; Inhalt ist inhaltsfrei.
                    os.fchmod(fd, 0o644)  # NOSONAR
                    os.fsync(fd)
                finally:
                    os.close(fd)
                os.rename(tmp, FALLBACK_MARKER, src_dir_fd=dfd, dst_dir_fd=dfd)
            except OSError:
                try:
                    os.unlink(tmp, dir_fd=dfd)
                except OSError:
                    pass
                raise
        finally:
            os.close(dfd)

    async def spool_worker(self) -> None:
        """Spool beim Start (nach 1 s) und dann alle spool_retry_s zustellen; bei Fehlern
        verdoppelt sich der Abstand bis spool_retry_max_s. Alle <=30 s Fallback prüfen."""
        base, cap = float(self.cfg["spool_retry_s"]), float(self.cfg["spool_retry_max_s"])
        delay = base
        next_round = time.monotonic() + min(1.0, base)
        while not self.stopping.is_set():
            if self.spool_wake.is_set():
                self.spool_wake.clear()
                next_round = min(next_round, time.monotonic() + min(1.0, base))
            if time.monotonic() >= next_round:
                try:
                    ok = await self.spool_round()
                except Exception as e:      # der Worker darf nie sterben
                    log("error", where="spool_round", error=repr(e)[:200])
                    ok = False
                delay = base if ok else min(cap, delay * 2)
                next_round = time.monotonic() + delay
            try:
                self.check_fallback()
            except Exception as e:
                log("error", where="check_fallback", error=repr(e)[:200])
            wait = max(0.05, min(30.0, next_round - time.monotonic()))
            try:
                await asyncio.wait_for(self.spool_wake.wait(), wait)
            except asyncio.TimeoutError:
                pass


class ClientError(Exception):
    pass


def sd_notify(msg: str) -> None:
    addr = os.environ.get("NOTIFY_SOCKET")
    if not addr:
        return
    if addr.startswith("@"):
        addr = "\0" + addr[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
        s.connect(addr)
        s.sendall(msg.encode())


def listen_socket(cfg: dict) -> socket.socket:
    # systemd Socket-Activation (LISTEN_FDS) bevorzugt.
    if os.environ.get("LISTEN_PID") == str(os.getpid()) and int(os.environ.get("LISTEN_FDS", "0")) >= 1:
        s = socket.socket(fileno=3)
        s.setblocking(False)
        return s
    path = cfg["listen_socket"]
    if not path:
        raise RuntimeError("kein Socket von systemd und kein listen_socket konfiguriert")
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(path)
    # Betriebsvorgabe: Unix-Socket bewusst 0o660 (root + Gruppe notify) — die
    # Berechtigung steckt in der Gruppe, nicht in den Dateirechten.
    os.chmod(path, 0o660)  # nosemgrep  # nosec B103
    s.listen(16)
    s.setblocking(False)
    return s


async def main() -> int:
    cfg = load_config(CONFIG_PATH)
    broker = Broker(cfg)
    sock = listen_socket(cfg)
    server = await asyncio.start_unix_server(
        broker.handle, sock=sock, limit=cfg["max_request_bytes"] + 1)
    sender = asyncio.create_task(broker.sender())
    # 2026-11-25 (Übernahme aus Vergleich): Spool zustellen + zweiten Alarmkanal prüfen.
    spooler = asyncio.create_task(broker.spool_worker())

    loop = asyncio.get_running_loop()

    def stop() -> None:
        broker.stopping.set()
        broker.spool_wake.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop)

    sp = broker.spool
    log("start", version=VERSION, recipient_tail=cfg["recipient"][-4:], signal_socket=cfg["signal_socket"],
        spool=sp.path if sp else None, spooled=sp.count() if sp else 0,
        spooled_alarms=sp.count("alarm") if sp else 0, fallback=bool(broker.fallback_dir))
    if sp is None:
        log("spool_off", hinweis="ohne Spool: alarm/warn nur im RAM, kein zweiter Alarmkanal "
                                 "(StateDirectory=signal-broker fehlt?)")
    sd_notify("READY=1")
    await broker.stopping.wait()
    sd_notify("STOPPING=1")
    server.close()
    spooler.cancel()
    # Bereits angenommene Nachrichten noch bis zu 20 s zustellen (alarm/warn bleiben sonst im Spool).
    try:
        await asyncio.wait_for(broker.queue.join(), 20)
    except asyncio.TimeoutError:
        log("stop_with_pending", pending=broker.queue.qsize())
    sender.cancel()
    log("stop", spooled=sp.count() if sp else 0)
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
