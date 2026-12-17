#!/usr/bin/python3
"""
signal-rpc-filter — Filter vor der JSON-RPC-HTTP-Schnittstelle von signal-cli.

Ziel: /opt/privatius/signal-rpc-filter/signal_rpc_filter.py (root:root 0644)
Läuft als User sigfilter (einzige Zusatzgruppe: notify), Unit signal-rpc-filter.service.
Config: /etc/privatius/signal-rpc-filter.json (root:sigfilter 0640), Vorlage: signal-rpc-filter.json.example.

Warum:
  signal-cli --http ist die volle Kontrolle über den Signal-Account: an beliebige
  Nummern senden, ein fremdes Gerät verknüpfen (addDevice), den Account abmelden
  (unregister), die Nummer wechseln, Profil/PIN ändern, Kontakte blockieren und jede
  Datei als Anhang verschicken, die uid signal lesen kann. Bisher hielt nur das
  Hermes-Plugin privatius-guard das Modell davon ab — gegen Code-Ausführung als
  uid 1000 hilft das nicht. Dieser Filter ist die Grenze auf Betriebssystem-Ebene:
  signal-cli lauscht auf 127.0.0.1:8086 (per nft nur root + sigfilter), Hermes spricht
  weiter mit 127.0.0.1:8085 und erreicht dort nur noch diesen Filter.

Durchgelassen:
  GET  /api/v1/events   SSE-Strom, ungepuffert und langlebig, Query bleibt erhalten
  GET  /api/v1/check    Health-Check
  POST /api/v1/rpc      genau eine JSON-RPC-Anfrage, nach Prüfung
  sonst 404 (bekannter Pfad mit falscher Methode: 405)

Prüfung von /api/v1/rpc:
  - Rahmen: Content-Length Pflicht (chunked wird abgelehnt), Obergrenze max_body_bytes,
    Host-Header wie bei signal-cli, strenges UTF-8, keine doppelten JSON-Schlüssel, keine
    Batches, nur die Felder jsonrpc/method/params/id. Weitergeleitet wird die NEU
    serialisierte Anfrage: signal-cli (Jackson, liest mehrere JSON-Werte hintereinander)
    bekommt genau das eine Objekt, das hier geprüft wurde — kein Parser-Unterschied
    (doppelte Schlüssel, Folgedaten, Kodierung) als Umweg.
  - hard_deny: immer abgelehnt, auch im audit-Modus, Alarm über den signal-broker
    (pro Methode höchstens einmal je alarm_dedup_s). Die eingebaute Liste HARD_DENY ist
    nicht abschaltbar; "hard_deny" in der Config ERGÄNZT sie nur.
  - allow: bekannte Methoden. Unbekannte: mode "enforce" -> abgelehnt,
    mode "audit" -> durchgelassen und als "unbekannt" protokolliert (mit den
    Parameternamen), damit der Besitzer lernen kann, was der Hermes-Adapter braucht.
  - Empfänger (immer, auch im audit-Modus): send, sendTyping, sendReceipt, sendReaction,
    remoteDelete nur an allowed_recipients (E.164 oder ACI-UUID) bzw. allowed_groups;
    username, noteToSelf und Story-Ziele sind gesperrt; ein account-Parameter muss der
    konfigurierte Account sein. Nur bekannte Parameter (Schreibweisen wie signal-cli:
    groupId, group-id, groupIds ... werden alle erkannt und geprüft).
  - ACI-UUID: der Hermes-Adapter löst die Nummer per listContacts in die UUID auf und
    sendet dann an die UUID. Steht nur die Nummer in allowed_recipients, fragt der Filter
    selbst signal-cli (listContacts) nach dem Paar Nummer<->UUID (resolve_uuids, höchstens
    einmal je resolve_min_interval_s). Das Paar kommt aus dem Empfänger-Speicher von
    signal-cli (Server-/Geräte-Daten), nie aus der Anfrage. Umgekehrt genauso.
  - Anhänge (immer): nur data:-URIs (privatius-signal-attach bettet Dateien so ein).
    Pfade, file:- und http-URLs, sticker, quoteAttachment -> abgelehnt. previewImage
    ebenfalls nur als data:-URI. Größe (dekodiert) und Anzahl begrenzt.
    Wichtig: signal-cli liest einen Wert als DATEI, sobald DataURI.of() scheitert (auch
    bei kaputtem base64 oder ungültigem %-Escape in einem Parameter). Die Prüfung hier
    ist deshalb strenger als signal-cli: was durchgeht, ist dort sicher ein data:-URI.
  - Durchgelassene Methoden ohne eigene Regeln (unbekannt im audit-Modus, zusätzlich
    freigegebene): Empfänger- und Pfad-Felder werden rekursiv nach denselben Regeln geprüft.
  Ablehnung: HTTP 200 mit JSON-RPC-Fehler -32001 und deutschem Text (so meldet auch
  signal-cli Fehler). Formfehler (Größe, chunked, Content-Type) mit passendem HTTP-Status
  und ebenfalls -32001; signal-cli nicht erreichbar: 502/-32002; überlastet: 503/-32003.
  Antworten von signal-cli gehen unverändert und gestreamt zurück.

Robustheit: Header-Frist (Slowloris), Frist für den Body, Timeouts für RPC und Check
(SSE ohne Lese-Timeout Richtung signal-cli, aber Client-Abbruch schließt sofort auch die
Verbindung zu signal-cli), begrenzte Verbindungen/Threads, begrenzte Body-Bytes gleichzeitig.
Jede Antwort mit "Connection: close" (keine Keep-Alive-Verbindung, kein Request-Smuggling).

Audit: eine JSON-Zeile pro Anfrage nach stdout (Journal) — Methode, Entscheidung
(ok/deny/unbekannt), Grund, Anzahl Empfänger und maskiert (+49…001), Anzahl/Bytes der
Anhänge. NIE Nachrichtentext oder Anhangsinhalt.

v1.1.0 — 2026-11-25 (Übernahme aus Vergleich, docs/13-vergleich.md Abschnitt 5):
  - Eingehend nur der Besitzer (incoming_only_allowed, Standard true): der SSE-Strom zu Hermes
    wird ereignisweise geprüft (Format signal-cli: "id:<start>-<n>", "event:receive",
    "data:{"account":…,"envelope":{…}}", Leerzeile; Keepalive ":"). Ereignisse mit Umschlag
    gehen nur durch, wenn der Absender (sourceNumber, sourceUuid oder source, auch die per
    resolve_uuids aufgelösten UUIDs) in allowed_recipients steht oder die Gruppe des Umschlags
    in allowed_groups. Keepalives, Kommentare und Ereignisse ohne Umschlag (z. B. nur
    "exception") gehen unverändert durch. Unlesbares (kein UTF-8/JSON, mehrere data-Zeilen,
    > 2 MiB) wird verworfen. Weitergereicht werden die Originalbytes. Verworfenes zählt das
    Audit ("sse_drop", Grund und maskierter Absender, nie Inhalte).
  - Nur-Lese-Feed für privatius-reboot: Unix-Socket von systemd (signal-rpc-filter-feed.socket,
    /run/signal-rpc-filter-feed/feed.sock root:rebootd 0660, per Sockets=/sd_listen_fds; der
    TCP-Listener auf 8085 bleibt wie er ist). Der Filter hält dafür eine eigene SSE-Verbindung
    zu signal-cli (nur solange ein Client verbunden ist, mit Last-Event-ID: signal-cli liefert
    Verpasstes nach), prüft SO_PEERCRED (nur die uid von feed_user, Standard "rebootd") und
    schreibt nur Umschläge, deren Absender in allowed_recipients steht (keine Gruppenfreigabe),
    als JSON-Zeile {"jsonrpc":"2.0","method":"receive","params":{"envelope":…,"account":…}} —
    genau das Format, das privatius-reboot bisher vom Socket von signal-cli las. Der Feed nimmt
    nichts an: ein Client, der Daten schreibt, wird getrennt; es gibt keinen Weg vom Feed zu
    signal-cli. rebootd braucht damit die Gruppe signal-rpc (Vollzugriff) nicht mehr.
  - Neue Config-Schlüssel: incoming_only_allowed (true), feed_user ("rebootd").

v1.2.0 (2026-11-25, fix-b8): Köder-Erkennung (Honeytokens, fix-b8-Design "Köder-Zugangsdaten").
  - Köder-Baustein unverändert eingebettet (Koeder("signal-rpc-filter"), Werte per systemd
    ImportCredential=privatius-koeder). Fehlt das Credential: Köder inaktiv, einmal "Köder: inaktiv"
    im Log (Ereignis koeder, nach "start"). Die Sperre gehört zum Prozess: kill -HUP hebt sie nicht auf.
  - Geprüft wird jede JSON-RPC-Anfrage von Hermes (alle Methoden) VOR Parser, Policy, Resolver und
    Weiterleitung: der rohe Body (Nachrichtentext, Anhänge als data:-URI — die Base64-Formen des Köders
    decken jede Lage im Anhang ab —, Reaktionen, Zitate, Vorschauen, unbekannte Parameter). Enthält der
    Body JSON-Escapes, hinter denen sich druckbares ASCII verstecken kann (\\u0041, \\/), wird zusätzlich
    das geparste Objekt neu serialisiert (ensure_ascii, wie es weitergeleitet würde) geprüft — sonst
    nicht (ein Durchlauf, keine zweite Dekodierung). Bei /api/v1/events Query und Last-Event-ID.
    Eingehende Nachrichten (SSE, Feed) werden nicht geprüft.
  - Treffer "scharf": Anfrage abgelehnt (HTTP 200, JSON-RPC -32001 "interner Fehler", kein Hinweis auf
    den Köder), Anforderung an root über /run/privatius-koeder (-> NOTAUS), Alarm über den signal-broker
    (Stufe alarm, ohne Dedup), Log "koeder" nur mit dienst/wo/stufe — nie der Wert oder der Inhalt.
    Danach wird JEDE RPC-Anfrage von Hermes abgelehnt (bis Neustart). Weiter laufen: der Empfang
    (SSE /api/v1/events zu Hermes), /api/v1/check und der Besitzer-Feed für privatius-reboot — darüber
    hebt der Besitzer den NOTAUS auf (/an, /reboot).
  - Treffer "test": nur diese Anfrage abgelehnt, Meldung Stufe info, keine Sperre. Fehler in der
    Prüfung: Anfrage abgelehnt (fail closed).
  - Alarmer.alarm(): optional ohne Dedup und ohne Präfix "signal-rpc-filter: " (Köder-Meldungen tragen
    den Dienstnamen selbst); bisherige Aufrufe unverändert.

Config (JSON-Objekt; Schlüssel mit "_" am Anfang sind Kommentare, alles andere Unbekannte
ist ein Fehler):
  Pflicht:  listen ("127.0.0.1:8085"), upstream ("127.0.0.1:8086"), account (+E.164),
            allowed_recipients (Liste, nicht leer), allowed_groups (Liste), mode (audit|enforce)
  Optional: siehe DEFAULTS (allow, hard_deny, resolve_uuids, Größen, Fristen, notify_socket ...)

Aufruf:
  signal_rpc_filter.py                       Dienst
  signal_rpc_filter.py check-config [PFAD]   Config prüfen, Exit 0 = ok (ExecStartPre)
  kill -HUP                                  Config neu laden; kaputt -> alte bleibt

UUID des Besitzers von Hand nachsehen (root; nur nötig mit "resolve_uuids": false):
  curl -s http://127.0.0.1:8086/api/v1/rpc -H 'Content-Type: application/json' -d \
   '{"jsonrpc":"2.0","id":1,"method":"listContacts","params":{"allRecipients":true}}'
"""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import itertools
import json
import math
import os
import queue
import re
import selectors
import pwd
import signal
import socket
import socketserver
import struct
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CONFIG_PATH = os.environ.get("SIGNAL_RPC_FILTER_CONFIG", "/etc/privatius/signal-rpc-filter.json")
MIB = 1024 * 1024
# 2026-11-25 (Übernahme aus Vergleich): Versionsnummer fürs Start-Log.
# 2026-11-25 (fix-b8): 1.2.0 — Köder-Erkennung
VERSION = "1.2.0"

# Immer gesperrt (auch audit), mit Alarm. Nicht abschaltbar — die Config kann nur ergänzen.
# Liste aus dem Sicherheitsreview, ergänzt um startChangeNumber/finishChangeNumber
# (Nummernwechsel = Account-Übernahme), updateDevice, link, terminateGroup, sendStory
# (Story an alle Kontakte) und startCall/acceptCall (Anruf = Audiokanal; acceptCall nimmt
# einen Anruf beliebiger Absender an und hat keinen Empfänger-Parameter, den man prüfen könnte).
HARD_DENY = (
    "addDevice", "removeDevice", "listDevices", "updateDevice", "startLink", "finishLink", "link",
    "register", "verify", "unregister", "deleteLocalAccountData", "startChangeNumber", "finishChangeNumber",
    "updateAccount", "updateConfiguration", "setPin", "removePin", "updateProfile",
    "block", "unblock", "updateContact", "removeContact", "trust",
    "updateGroup", "joinGroup", "quitGroup", "terminateGroup",
    "sendSyncRequest", "sendContacts", "uploadStickerPack", "addStickerPack", "submitRateLimitChallenge",
    "sendPaymentNotification", "sendMessageRequestResponse", "sendStory", "startCall", "acceptCall",
)
DEFAULT_ALLOW = (
    "send", "sendTyping", "sendReceipt", "sendReaction", "remoteDelete", "getAttachment",
    "listGroups", "listContacts", "getUserStatus", "version", "listIdentities",
)

DEFAULTS = {
    "listen": "127.0.0.1:8085",
    "upstream": "127.0.0.1:8086",
    "account": None,                       # Pflicht, E.164 (SIGNAL_ACCOUNT)
    "mode": "enforce",                     # enforce | audit
    "allowed_recipients": [],              # Pflicht, E.164 und/oder ACI-UUID
    "allowed_groups": [],                  # Gruppen-IDs (base64) wie signal-cli sie zeigt
    "allow": list(DEFAULT_ALLOW),          # ersetzt die Standardliste; darf nichts aus hard_deny enthalten
    "hard_deny": [],                       # ZUSÄTZLICH zu HARD_DENY
    "resolve_uuids": True,                 # Nummer<->ACI-UUID bei signal-cli nachschlagen
    "resolve_min_interval_s": 60,
    "max_body_bytes": 36 * MIB,            # 25 MiB Anhang als base64 + JSON
    "max_attachment_bytes": 25 * MIB,      # Summe aller Anhänge (dekodiert) je Anfrage
    "max_attachments": 32,
    "max_inflight_body_bytes": 40 * MIB,   # gleichzeitig gelesene Bodies (MemoryMax=256M)
    "max_connections": 32,
    "max_sse_streams": 4,
    "header_timeout_s": 10,
    "body_timeout_s": 60,
    "client_io_timeout_s": 30,
    "upstream_connect_timeout_s": 5,
    "upstream_read_timeout_s": 180,        # send mit vielen Anhängen braucht lange
    "check_timeout_s": 10,
    "startup_upstream_wait_s": 60,         # READY erst, wenn signal-cli antwortet (max.)
    "notify_socket": "/run/signal-broker/notify.sock",
    "alarm_dedup_s": 3600,
    "alarm_on_policy_deny": True,          # Warnung bei Empfänger-/Anhang-Ablehnung
    # 2026-11-25 (Übernahme aus Vergleich): eingehende Ereignisse zu Hermes nur vom Besitzer
    # (allowed_recipients) bzw. aus allowed_groups; false = SSE unverändert wie bisher.
    "incoming_only_allowed": True,
    # 2026-11-25 (Übernahme aus Vergleich): nur dieser Benutzer darf den Lese-Feed öffnen.
    "feed_user": "rebootd",
}
# Diese Werte wirken erst nach einem Neustart (Socket, Semaphoren).
RESTART_KEYS = ("listen", "max_connections", "max_sse_streams", "max_inflight_body_bytes")
INT_LIMITS = {
    "max_body_bytes": (1024, 128 * MIB), "max_attachment_bytes": (0, 100 * MIB), "max_attachments": (0, 100),
    "max_inflight_body_bytes": (1024, 192 * MIB), "max_connections": (2, 256), "max_sse_streams": (1, 16),
    "header_timeout_s": (1, 120), "body_timeout_s": (1, 600), "client_io_timeout_s": (1, 600),
    "upstream_connect_timeout_s": (1, 60), "upstream_read_timeout_s": (1, 3600), "check_timeout_s": (1, 120),
    "startup_upstream_wait_s": (0, 600), "alarm_dedup_s": (0, 86400), "resolve_min_interval_s": (5, 3600),
}
BOOL_KEYS = ("resolve_uuids", "alarm_on_policy_deny", "incoming_only_allowed")
MAX_HEADER_BYTES = 16384          # Request-Zeile + alle Header zusammen
# SSE: Schreib-Frist zum Client. Der Hermes-Adapter liest den Strom seriell (wartet pro Ereignis
# auf dessen Bearbeitung); signal-cli selbst würde unbegrenzt warten. Großzügig, aber endlich.
SSE_WRITE_TIMEOUT_S = 600
RESOLVE_MAX_BYTES = 16 * MIB      # Antwort von listContacts
# 2026-11-25 (Übernahme aus Vergleich): SSE-Ereignisse prüfen und Lese-Feed.
SSE_MAX_EVENT_BYTES = 2 * MIB     # größeres Ereignis -> verworfen (signal-cli: wenige KiB)
FEED_MAX_CLIENTS = 4
FEED_CLIENT_MAX_BUF = 4 * MIB     # liest ein Client nicht, wird er getrennt
FEED_UP_IDLE_S = 120              # signal-cli schickt alle 15 s ":" — sonst neu verbinden
FEED_BACKOFF_MAX_S = 30
FEED_FD_NAMES = ("feed", "signal-rpc-filter-feed.socket")
# Felder, an denen Hermes ein Objekt ohne "envelope" selbst als Umschlag liest
# (adapter: envelope.get("envelope", envelope)).
ENVELOPE_KEYS = ("source", "sourceNumber", "sourceUuid", "dataMessage", "editMessage", "syncMessage",
                 "storyMessage", "typingMessage", "receiptMessage", "callMessage")

ROUTES = {"/api/v1/events": "GET", "/api/v1/check": "GET", "/api/v1/rpc": "POST"}

# --- Parameter-Regeln ----------------------------------------------------------
# Schlüssel werden kanonisch verglichen: klein, ohne "-"/"_", Plural-s entfernt.
# signal-cli (JsonRpcNamespace) liest z.B. "group-id", "groupId", "group-ids" und
# "groupIds" — alle werden hier zu "groupid", geprüft wird jede Schreibweise.
# Erlaubte Parameter je Methode (Stand signal-cli SendCommand & Co.); alles andere
# (sticker, quoteAttachment, endSession, messageFromStdin ...) -> abgelehnt.
PARAMS = {
    "send": {"account", "recipient", "groupid", "username", "notetoself", "notifyself", "message", "attachment",
             "attachmentdimension", "attachmentblurhash", "voicenote", "viewonce", "mention", "textstyle",
             "quotetimestamp", "quoteauthor", "quotemessage", "quotemention", "quotetextstyle", "previewurl",
             "previewtitle", "previewdescription", "previewimage", "storytimestamp", "storyauthor",
             "edittimestamp", "timestamp", "nourgent"},
    "sendTyping": {"account", "recipient", "groupid", "stop"},
    "sendReceipt": {"account", "recipient", "targettimestamp", "type"},
    "sendReaction": {"account", "recipient", "groupid", "username", "notetoself", "notifyself", "emoji",
                     "targetauthor", "targettimestamp", "remove", "story"},
    "remoteDelete": {"account", "recipient", "groupid", "username", "notetoself", "targettimestamp"},
}
READ_ONLY = {"getAttachment", "listGroups", "listContacts", "getUserStatus", "version", "listIdentities"}
STORY_KEYS = {"story", "storytimestamp", "storyauthor"}
PATH_HINTS = ("attach", "image", "avatar", "file", "path", "sticker", "dir")
KNOWN_KEYS = set().union(*PARAMS.values()) | {"number", "id", "name", "detailed", "allrecipient", "blocked"}

_E164 = re.compile(r"\+[1-9][0-9]{6,14}")
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_GROUP = re.compile(r"[A-Za-z0-9+/=_-]{16,128}")
_METHOD = re.compile(r"[A-Za-z][A-Za-z0-9]{0,63}")
_ATT_ID = re.compile(r"[A-Za-z0-9_+=-][A-Za-z0-9_.+=-]{0,254}")
_PORT = re.compile(r"[1-9][0-9]{0,4}")
# data:<typ>/<subtyp>[;k=v]*;base64,<daten> — enger als signal-cli (DataURI.java). Dort:
# Werte werden mit URLDecoder dekodiert (ungültiges %-Escape -> Ausnahme -> DATEI-Pfad!),
# "." passt nicht auf Zeilenenden, base64 mit Base64.getDecoder() (streng). Deshalb hier:
# "data:" und ";base64" klein, Werte ohne ; , Steuerzeichen/Zeilenenden, % nur als %XX.
# (B105 false positive: Regex-Zeichenklasse für data:-URI-Token, kein Passwort.)
_TOKEN = r"[A-Za-z0-9!#$&^_.+-]{1,127}"  # nosec B105
_PVAL = r"(?:[^;,%\x00-\x1f\x7f\x85  ]|%[0-9A-Fa-f]{2}){1,255}"
_DATA_HDR = re.compile(rf"data:{_TOKEN}/{_TOKEN}(?:;[A-Za-z0-9!#$&^_.+-]{{1,64}}={_PVAL})*;base64")
_B64 = re.compile(r"[A-Za-z0-9+/]+={0,2}")
_QUERY = re.compile(r"[A-Za-z0-9%+=&._~:-]{0,512}")
_EVENT_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")
_NONASCII = re.compile(rb"[\x80-\xff]+")
_DIGITS = re.compile(r"[0-9]{1,15}")
_SSE_EOL = re.compile(rb"\r\n|\r|\n")
_USER = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}")


# --- Köder-Zugangsdaten (2026-11-25) -------------------------------------------------------------------
# REFERENZ-BAUSTEIN: wird in jeden erkennenden Dienst (llmproxy, web-gateway, signal-rpc-filter, sbx-gateway)
# unverändert eingebettet (nur stdlib: base64, json, os, time). Anpassen pro Dienst nur: wie gemeldet
# (notify/Log) und was blockiert wird.
#
# Die Köder-Werte erzeugt fix-b8 auf dem Server (nie im Repo) in /etc/credstore/privatius-koeder (root 0600);
# der Dienst bekommt sie per "ImportCredential=privatius-koeder" in $CREDENTIALS_DIRECTORY. Dieselben Werte
# liegen als scheinbar echte Zugangsdaten in Dateien unter /home/hermes (z. B. ~/.aws/credentials), die kein
# Dienst je benutzt. Taucht einer im Datenverkehr auf, hat jemand diese Dateien gelesen: Hermes ist
# vermutlich kompromittiert (Shell, Code-Ausführung) — praktisch ohne Fehlalarm.
#
# Format der Datei: {"version": 1, "tokens": ["...", ...], "test_token": "..."}
#   tokens      scharf: Treffer -> Anfrage sperren, Dienst sperrt sich bis zum Neustart, Alarm,
#               Anforderung an root (Spool /run/privatius-koeder) -> NOTAUS
#   test_token  nur für den Funktionstest von fix-b8: Anfrage sperren + Info-Meldung, keine Sperre, kein NOTAUS
#
# Erkannt werden: der Wert selbst, klein geschrieben, als Hex (klein/groß) und als Base64 (Standard und
# URL-sicher, an allen drei Ausrichtungen — Base64 eines längeren Textes enthält den Wert sonst je nach
# Position anders). Nicht erkannt: Zerstückeln, eigene Verschlüsselung — der Köder ist ein Stolperdraht,
# keine vollständige DLP.
# REFERENZ-BAUSTEIN: Die vier Imports gehören zum Baustein (selbstenthalten, damit er
# unverändert in jeden Dienst kopiert werden kann) — F811 ist hier beabsichtigt.
import base64
import json  # noqa: F811
import os
import time  # noqa: F811

KOEDER_CRED = "privatius-koeder"
KOEDER_SPOOL = "/run/privatius-koeder"
KOEDER_MIN_LEN = 16


def koeder_varianten(tok: str) -> list:
    """Alle Schreibweisen eines Köderwerts, nach denen gesucht wird (ohne Duplikate, längste zuerst)."""
    out = {tok, tok.lower()}
    b = tok.encode("ascii")
    out.add(b.hex())
    out.add(b.hex().upper())
    for k in range(3):
        part = b[k:]
        part = part[: len(part) // 3 * 3]
        if len(part) >= 12:
            enc = base64.b64encode(part).decode("ascii")
            out.add(enc)
            out.add(enc.replace("+", "-").replace("/", "_"))
    return sorted((v for v in out if len(v) >= KOEDER_MIN_LEN), key=len, reverse=True)


def _gueltig(t) -> bool:
    return isinstance(t, str) and len(t) >= KOEDER_MIN_LEN and t.isascii() and t.isprintable() and " " not in t


class Koeder:
    """Köder-Erkennung eines Dienstes. pruefe(...) -> "scharf" | "test" | None."""

    def __init__(self, dienst: str, path: str | None = None):
        self.dienst = dienst
        self.gesperrt = False          # nach einem scharfen Treffer: Dienst sperrt sich bis zum Neustart
        self.fehler = None             # Ladefehler (für Log/Metrik), nie der Inhalt
        self._scharf, self._test = [], []
        p = path or os.path.join(os.environ.get("CREDENTIALS_DIRECTORY") or "/nonexistent", KOEDER_CRED)
        try:
            with open(p, encoding="utf-8") as f:
                d = json.load(f)
        except FileNotFoundError:
            return
        except (OSError, ValueError, UnicodeError) as e:
            self.fehler = type(e).__name__
            return
        if not isinstance(d, dict):
            self.fehler = "Format"
            return
        for t in d.get("tokens") or []:
            if _gueltig(t):
                self._scharf.extend(koeder_varianten(t))
        if _gueltig(d.get("test_token")):
            self._test = koeder_varianten(d["test_token"])

    @property
    def aktiv(self) -> bool:
        return bool(self._scharf or self._test)

    def pruefe(self, *texte):
        """Sucht in Texten/Bytes. Bytes werden als latin-1 gelesen (ASCII-Werte bleiben gleich)."""
        if not self.aktiv:
            return None
        for t in texte:
            if not t:
                continue
            if isinstance(t, (bytes, bytearray, memoryview)):
                t = bytes(t).decode("latin-1")
            elif not isinstance(t, str):
                t = str(t)
            for v in self._scharf:
                if v in t:
                    return "scharf"
            for v in self._test:
                if v in t:
                    return "test"
        return None

    def anfordern(self, wo: str) -> bool:
        """Anforderung an root (privatius-koeder.path -> privatius-notaus --koeder -> NOTAUS).
        Datei <dienst>.<ms> im Spool; der Inhalt ist nur ein Ort-Stichwort, nie der Köderwert.
        wo: feste Konstante des Aufrufers ("url", "body", "nachricht", ...) — nie Text aus der Anfrage."""
        try:
            name = f"{self.dienst}.{int(time.time() * 1000)}"
            fd = os.open(os.path.join(KOEDER_SPOOL, name),
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
            with os.fdopen(fd, "w") as f:
                f.write("koeder " + "".join(c for c in str(wo).lower() if "a" <= c <= "z" or c == "-")[:16] + "\n")
            return True
        except OSError:
            return False
# --- Ende Köder-Baustein ---------------------------------------------------------------------------------


# 2026-11-25 (fix-b8): Anbindung des Köder-Bausteins an den Filter.
KOEDER_FEHLER = "interner Fehler"        # Antwort bei Treffer/Sperre: kein Hinweis auf den Köder
# JSON-Escapes, die druckbares ASCII ergeben ( -\u007f, \/): nur dann ein zweiter Durchlauf über das
# geparste Objekt. Python (json.dumps) schreibt Nicht-ASCII als ä usw. — das löst ihn nicht aus.
_KOEDER_ESC = re.compile(rb"\\(?:/|u00[2-7][0-9A-Fa-f])")


def koeder_stufe(k: Koeder, texte) -> str | None:
    """2026-11-25 (fix-b8): wie Koeder.pruefe(*texte), aber ein scharfer Treffer in einem späteren Text hat
    Vorrang vor einem Test-Treffer in einem früheren."""
    stufe = None
    for t in texte:
        s = k.pruefe(t)
        if s == "scharf":
            return s
        if s is not None and stufe is None:
            stufe = s
    if stufe not in (None, "test"):
        raise ValueError("unbekannte Köder-Stufe")
    return stufe


def koeder_alarmtext(dienst: str, wo: str, angefordert: bool) -> str:
    """2026-11-25 (fix-b8): Alarmtext laut fix-b8-Design. Ging die Anforderung an root nicht durch (Spool
    nicht beschreibbar), steht das statt "NOTAUS angefordert" im Text — dann muss der Besitzer handeln."""
    notaus = "NOTAUS angefordert" if angefordert else "NOTAUS-Anforderung FEHLGESCHLAGEN (bitte selbst NOTAUS auslösen)"
    return (f"KÖDER-ALARM: {dienst} hat Köder-Zugangsdaten in {wo} gesehen — Hermes vermutlich kompromittiert. "
            f"{notaus}, {dienst} gesperrt bis Neustart.")


# --- Logging / Alarm -----------------------------------------------------------

_log_lock = threading.Lock()


def log(event: str, **kw) -> None:
    rec = {"ts": round(time.time(), 3), "event": event, **{k: v for k, v in kw.items() if v is not None}}
    try:
        data = json.dumps(rec, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except (ValueError, UnicodeError):          # z.B. einzelne Surrogate aus fremden Daten
        data = json.dumps(rec, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    with _log_lock:
        try:
            sys.stdout.buffer.write(data + b"\n")
            sys.stdout.buffer.flush()
        except (OSError, ValueError, AttributeError):
            pass


def mask(value: str) -> str:
    """Empfänger fürs Log: +49…001, UUID a1b2…e9f, sonst Hash-Präfix."""
    if _E164.fullmatch(value):
        return value[:3] + "…" + value[-3:]
    if _UUID.fullmatch(value):
        return value[:4] + "…" + value[-3:]
    return "#" + hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()[:8]


def mask_group(value: str) -> str:
    return value[:6] + "…" if _GROUP.fullmatch(value) else mask(value)


def notify_broker(sock_path: str, text: str, level: str) -> tuple[bool, str | None]:
    """Eine JSON-Zeile an den signal-broker (Protokoll wie /usr/local/bin/notify)."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(10)
            s.connect(sock_path)
            s.sendall(json.dumps({"text": text, "level": level}, ensure_ascii=False).encode() + b"\n")
            buf = b""
            while not buf.endswith(b"\n") and len(buf) < 4096:
                chunk = s.recv(1024)
                if not chunk:
                    break
                buf += chunk
        resp = json.loads(buf or b"{}")
        if not isinstance(resp, dict):
            return False, "ungültige Antwort"
        return bool(resp.get("ok")), (None if resp.get("ok") else str(resp.get("error"))[:120])
    except (OSError, ValueError) as e:
        return False, f"{type(e).__name__}: {e}"[:120]


class Alarmer(threading.Thread):
    """Alarme asynchron über den Broker; dedupliziert pro Schlüssel, Queue begrenzt."""

    def __init__(self, server: "FilterServer") -> None:
        super().__init__(name="alarm", daemon=True)
        self.server = server
        self.q: queue.Queue = queue.Queue(maxsize=50)
        self.last: dict[str, float] = {}
        self.lock = threading.Lock()

    def alarm(self, key: str, text: str, level: str, dedup: bool = True, prefix: bool = True) -> None:
        """2026-11-25 (fix-b8): dedup=False/prefix=False für die Köder-Meldungen (jede wird gesendet, ihr
        Text nennt den Dienst schon; bei voller Queue wird bis zu 5 s gewartet statt verworfen)."""
        if dedup:
            now = time.monotonic()
            dedup_s = self.server.policy.c["alarm_dedup_s"]
            with self.lock:
                if now - self.last.get(key, -1e12) < dedup_s:
                    log("alarm_suppressed", key=key)
                    return
                self.last[key] = now
                if len(self.last) > 1000:
                    self.last = {k: t for k, t in self.last.items() if now - t < dedup_s}
        item = (key, ("signal-rpc-filter: " + text) if prefix else text, level)
        try:
            if dedup:
                self.q.put_nowait(item)
            else:
                self.q.put(item, timeout=5)
        except queue.Full:
            log("alarm_dropped", key=key)

    def run(self) -> None:
        while True:
            key, text, level = self.q.get()
            ok, err = notify_broker(self.server.policy.c["notify_socket"], text, level)
            log("alarm", key=key, level=level, ok=ok, error=err)


# --- Config --------------------------------------------------------------------

def _no_dupes(pairs: list) -> dict:
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"doppelter JSON-Schlüssel: {k[:40]!r}")
        out[k] = v
    return out


def _no_constant(name: str):
    raise ValueError(f"{name} ist kein gültiges JSON")


def canon_recipient(value: str) -> str:
    """UUIDs klein (Java UUID.fromString ist unabhängig von Groß/klein); sonst exakt.
    Bewusst KEINE weitere Normalisierung: weitergeleitet wird der Originalstring, und nur
    eindeutige Formen (E.164, UUID mit Strichen) können je mit der Freigabe übereinstimmen."""
    return value.lower() if _UUID.fullmatch(value) else value


def _is_loopback_v4(host) -> bool:
    try:
        a = ipaddress.ip_address(host)
    except (ValueError, TypeError):
        return False
    return isinstance(a, ipaddress.IPv4Address) and a.is_loopback


def parse_addr(value, key: str, errs: list[str]) -> tuple[str, int] | None:
    """'127.0.0.1:8085' -> ('127.0.0.1', 8085); nur IPv4-Loopback."""
    if isinstance(value, str):
        host, sep, port = value.rpartition(":")
        if sep and _is_loopback_v4(host) and _PORT.fullmatch(port) and int(port) <= 65535:
            return host, int(port)
    errs.append(f"{key} muss 'IPv4-Loopback:Port' sein, z.B. \"127.0.0.1:8085\"")
    return None


def validate_config(user: dict) -> dict:
    if not isinstance(user, dict):
        raise ValueError("Config muss ein JSON-Objekt sein")
    errs: list[str] = []
    cfg = json.loads(json.dumps(DEFAULTS))
    for k, v in user.items():
        if k.startswith("_"):              # Kommentare wie "_hinweis_..."
            continue
        if k not in DEFAULTS:
            errs.append(f"unbekannter Schlüssel {k[:40]!r} (Tippfehler?)")
            continue
        cfg[k] = v

    if not isinstance(cfg["account"], str) or not _E164.fullmatch(cfg["account"]):
        errs.append("account fehlt oder ist keine E.164-Nummer")
    if cfg["mode"] not in ("enforce", "audit"):
        errs.append("mode muss 'enforce' oder 'audit' sein")
    listen = parse_addr(cfg["listen"], "listen", errs)
    upstream = parse_addr(cfg["upstream"], "upstream", errs)
    for key, (lo, hi) in INT_LIMITS.items():
        v = cfg[key]
        if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
            errs.append(f"{key} muss eine ganze Zahl zwischen {lo} und {hi} sein")
    for key in BOOL_KEYS:
        if not isinstance(cfg[key], bool):
            errs.append(f"{key} muss true oder false sein")
    if not isinstance(cfg["notify_socket"], str) or not cfg["notify_socket"].startswith("/"):
        errs.append("notify_socket muss ein absoluter Pfad sein")
    # 2026-11-25 (Übernahme aus Vergleich): Benutzer, der den Lese-Feed öffnen darf.
    if not isinstance(cfg["feed_user"], str) or not _USER.fullmatch(cfg["feed_user"]):
        errs.append("feed_user muss ein Benutzername sein (z. B. \"rebootd\")")
    for key in ("allowed_recipients", "allowed_groups", "allow", "hard_deny"):
        v = cfg[key]
        if not isinstance(v, list) or not all(isinstance(x, str) and x for x in v):
            errs.append(f"{key} muss eine Liste nicht-leerer Strings sein")
            cfg[key] = []
    if errs:
        raise ValueError("; ".join(errs))

    if listen[1] == upstream[1]:
        errs.append("listen und upstream haben denselben Port (Filter würde sich selbst aufrufen "
                    "oder läge auf dem Port von signal-cli)")
    if not cfg["allowed_recipients"]:
        errs.append("allowed_recipients ist leer")
    for r in cfg["allowed_recipients"]:
        if not (_E164.fullmatch(r) or _UUID.fullmatch(r)):
            errs.append(f"allowed_recipients: {mask(r)} ist weder E.164-Nummer noch UUID")
    for g in cfg["allowed_groups"]:
        if not _GROUP.fullmatch(g):
            errs.append(f"allowed_groups: {mask(g)} sieht nicht wie eine Gruppen-ID aus")
    for m in cfg["allow"] + cfg["hard_deny"]:
        if not _METHOD.fullmatch(m):
            errs.append(f"ungültiger Methodenname {m[:40]!r}")
    deny_lc = {m.lower() for m in HARD_DENY} | {m.lower() for m in cfg["hard_deny"]}
    both = sorted(m for m in cfg["allow"] if m.lower() in deny_lc)
    if both:
        errs.append(f"in allow, aber gesperrt (hard_deny): {', '.join(both)}")
    if cfg["max_inflight_body_bytes"] < cfg["max_body_bytes"]:
        errs.append("max_inflight_body_bytes muss >= max_body_bytes sein")
    if cfg["max_body_bytes"] < cfg["max_attachment_bytes"] * 4 // 3:
        errs.append("max_body_bytes ist kleiner als max_attachment_bytes als base64 (x4/3)")
    if errs:
        raise ValueError("; ".join(errs))
    cfg["listen_addr"], cfg["upstream_addr"] = listen, upstream
    return cfg


def load_config(path: str) -> dict:
    real = os.path.realpath(path)
    if os.path.dirname(real) != "/etc/privatius":
        raise ValueError(f"Config muss direkt in /etc/privatius liegen: {path}")
    with open(real, "rb") as f:
        raw = f.read(1 * MIB + 1)
    if len(raw) > MIB:
        raise ValueError("Config größer als 1 MiB")
    try:
        user = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dupes, parse_constant=_no_constant)
    except (UnicodeDecodeError, ValueError, RecursionError) as e:
        raise ValueError(f"kein gültiges JSON: {e}") from None
    return validate_config(user)


# --- Policy --------------------------------------------------------------------

class Deny(Exception):
    """Abgelehnte Anfrage. kind steuert den Alarm: hard -> alarm, recipient/attachment/policy
    -> warn (wenn alarm_on_policy_deny), info -> keiner."""

    def __init__(self, reason: str, kind: str = "info", detail: str | None = None) -> None:
        super().__init__(reason)
        self.reason, self.kind, self.detail = reason, kind, detail


def canon(key: str) -> str:
    c = key.replace("-", "").replace("_", "").lower()
    if c not in KNOWN_KEYS and c.endswith("s") and c[:-1] in KNOWN_KEYS:
        c = c[:-1]
    return c


def as_str_list(value, what: str) -> list[str]:
    """signal-cli nimmt String oder Liste; alles andere wird hier abgelehnt."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(x, str) for x in value):
        return value
    raise Deny(f"Parameter {what} hat einen ungültigen Typ", kind="policy")


def _requested(value) -> bool:
    """noteToSelf/story: alles außer false/null gilt als gesetzt (vorsichtig)."""
    return value is not None and value is not False


def data_uri_size(s, what: str) -> int:
    """Dekodierte Größe eines data:-URI; alles andere (Pfad, file:, http, kaputt) -> Deny."""
    if not isinstance(s, str) or not s.startswith("data:"):
        raise Deny(f"{what}: nur data:-URIs erlaubt (keine Pfade oder URLs)", kind="attachment")
    comma = s.find(",", 0, 1600)
    if comma < 0 or not _DATA_HDR.fullmatch(s, 0, comma):
        raise Deny(f"{what}: ungültiger data:-URI (MIME-Typ und base64 Pflicht)", kind="attachment")
    n = len(s) - comma - 1
    if n == 0 or n % 4 or not _B64.fullmatch(s, comma + 1):
        raise Deny(f"{what}: ungültige base64-Daten", kind="attachment")
    pad = 2 if s.endswith("==") else 1 if s.endswith("=") else 0
    return n // 4 * 3 - pad


def _flat(params: dict) -> None:
    """Parameter der bekannten Methoden sind argparse-Argumente: Skalar oder Liste von Skalaren.
    Verschachteltes (Objekte, Listen in Listen) hat dort nichts zu suchen."""
    for k, v in params.items():
        for x in (v if isinstance(v, list) else [v]):
            if isinstance(x, (dict, list)):
                raise Deny(f"Parameter {k[:40]!r} hat einen ungültigen Typ", kind="policy")


def _strings(obj, depth: int):
    if depth > 8:
        raise Deny("Parameter zu tief verschachtelt", kind="policy")
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, list):
        for x in obj:
            yield from _strings(x, depth + 1)
    elif isinstance(obj, dict):
        for x in obj.values():
            yield from _strings(x, depth + 1)


def new_stats() -> dict:
    return {"rcpt": [], "groups": 0, "resolved": 0, "att": 0, "att_bytes": 0}


class Policy:
    def __init__(self, cfg: dict, resolver: "Resolver | None" = None) -> None:
        self.c = cfg
        self.mode = cfg["mode"]
        self.account = cfg["account"]
        self.listen, self.upstream = cfg["listen_addr"], cfg["upstream_addr"]
        self.recipients = frozenset(canon_recipient(r) for r in cfg["allowed_recipients"])
        self.groups = frozenset(cfg["allowed_groups"])
        self.allow = frozenset(cfg["allow"])
        self.allow_lc = frozenset(m.lower() for m in self.allow)
        self.hard_deny_lc = frozenset(m.lower() for m in HARD_DENY) | {m.lower() for m in cfg["hard_deny"]}
        self.resolver = resolver if cfg["resolve_uuids"] else None

    def evaluate(self, method, params: dict, st: dict) -> tuple[str, str | None]:
        """-> (Entscheidung, Grund) oder Deny. st sammelt Zähler fürs Audit."""
        if not isinstance(method, str) or not _METHOD.fullmatch(method):
            raise Deny("ungültiger Methodenname", kind="info")
        ml = method.lower()
        if ml in self.hard_deny_lc:
            raise Deny(f"Methode {method} ist gesperrt", kind="hard")
        self._check_account(params)
        if method in self.allow:
            if method in PARAMS or method in READ_ONLY:
                _flat(params)
            if method in PARAMS:
                self._check_policed(method, params, st)
            elif method in READ_ONLY:
                self._check_read_only(method, params)
            else:
                self._walk(params, st, 0)
            return "ok", None
        if ml in self.allow_lc:
            raise Deny("Methodenname in abweichender Schreibweise", kind="info")
        if self.mode == "audit":
            self._walk(params, st, 0)
            return "unbekannt", "unbekannte Methode, audit: durchgelassen"
        raise Deny("unbekannte Methode (enforce)", kind="info")

    def _check_account(self, params: dict) -> None:
        for k, v in params.items():
            if canon(k) == "account" and v is not None and v != self.account:
                raise Deny("falscher account-Parameter", kind="policy")

    def recipient_ok(self, cr: str, st: dict) -> bool:
        if cr in self.recipients:
            return True
        if self.resolver is not None and self.resolver.allows(self, cr):
            st["resolved"] += 1
            return True
        return False

    # Empfänger-Felder, gemeinsam für die geprüften Methoden und den rekursiven Weg.
    def _target(self, c: str, v, st: dict) -> int:
        if c in ("recipient", "number"):
            n = 0
            for r in as_str_list(v, c):
                cr = canon_recipient(r)
                st["rcpt"].append(mask(cr))
                if not self.recipient_ok(cr, st):
                    raise Deny("Empfänger nicht freigegeben", kind="recipient", detail=mask(cr))
                n += 1
            return n
        if c == "groupid":
            gs = as_str_list(v, c)
            st["groups"] += len(gs)
            for g in gs:
                if g not in self.groups:
                    raise Deny("Gruppe nicht freigegeben", kind="recipient", detail=mask_group(g))
            return len(gs)
        if c == "username":
            if as_str_list(v, c):
                raise Deny("Benutzername als Empfänger ist gesperrt", kind="recipient")
            return 0
        if c == "notetoself":
            if _requested(v):
                raise Deny("noteToSelf ist gesperrt", kind="recipient")
            return 0
        if c in STORY_KEYS:
            if _requested(v):
                raise Deny("Story-Ziele sind gesperrt", kind="recipient")
            return 0
        return 0

    def _check_policed(self, method: str, params: dict, st: dict) -> None:
        allowed = PARAMS[method]
        targets = 0
        n_att, att_bytes = 0, 0
        for k, v in params.items():
            c = canon(k)
            if c not in allowed:
                raise Deny(f"Parameter {k[:40]!r} ist für {method} nicht erlaubt", kind="policy")
            if v is None:
                continue
            targets += self._target(c, v, st)
            if c == "attachment":
                for a in as_str_list(v, c):
                    att_bytes += data_uri_size(a, "Anhang")
                    n_att += 1
                    st["att"], st["att_bytes"] = n_att, att_bytes
            elif c == "previewimage":
                for a in as_str_list(v, c):
                    att_bytes += data_uri_size(a, "previewImage")
                    st["att_bytes"] = att_bytes
        if targets == 0:
            raise Deny("kein erlaubter Empfänger angegeben", kind="policy")
        if n_att > self.c["max_attachments"]:
            raise Deny(f"zu viele Anhänge (max. {self.c['max_attachments']})", kind="attachment")
        if att_bytes > self.c["max_attachment_bytes"]:
            raise Deny(f"Anhänge zu groß (max. {self.c['max_attachment_bytes']} Bytes)", kind="attachment")

    def _check_read_only(self, method: str, params: dict) -> None:
        if method == "getAttachment":
            # Die ID wird bei signal-cli zum Dateinamen im Anhang-Ordner: kein "/", kein "..".
            for k, v in params.items():
                if canon(k) == "id" and v is not None:
                    if not isinstance(v, str) or not _ATT_ID.fullmatch(v) or ".." in v:
                        raise Deny("getAttachment: ungültige Anhang-ID", kind="policy")

    def _walk(self, obj, st: dict, depth: int) -> None:
        """Für Methoden ohne eigene Regeln: Empfänger- und Pfadfelder überall prüfen."""
        if depth > 8:
            raise Deny("Parameter zu tief verschachtelt", kind="policy")
        if isinstance(obj, dict):
            for k, v in obj.items():
                if v is None:
                    continue
                c = canon(k)
                self._target(c, v, st)
                if any(h in c for h in PATH_HINTS):
                    for s in _strings(v, 0):
                        st["att_bytes"] += data_uri_size(s, f"Parameter {k[:40]!r}")
                        st["att"] += 1
                self._walk(v, st, depth + 1)
        elif isinstance(obj, list):
            for x in obj:
                self._walk(x, st, depth + 1)

    # --- eingehend (2026-11-25, Übernahme aus Vergleich) ---

    def envelope_allowed(self, env: dict, use_groups: bool) -> tuple[bool, str, str | None]:
        """Absender (sourceNumber/sourceUuid/source) freigegeben — direkt oder über die von
        signal-cli aufgelöste UUID — oder (use_groups) alle Gruppen des Umschlags freigegeben.
        -> (durchlassen, Grund, maskierter Absender fürs Audit)."""
        ids = []
        for k in ("sourceNumber", "sourceUuid", "source"):
            v = env.get(k)
            if v is None or v == "":
                continue
            if not isinstance(v, str):
                return False, "absender_ungueltig", None
            ids.append(canon_recipient(v))
        src = mask(ids[0]) if ids else None
        if any(i in self.recipients for i in ids):
            return True, "absender", src
        dummy = new_stats()
        if any(self.recipient_ok(i, dummy) for i in ids):    # Resolver (höchstens 1x je Intervall)
            return True, "absender_aufgeloest", src
        if use_groups:
            groups = envelope_groups(env)
            if groups and all(g in self.groups for g in groups):
                return True, "gruppe", src
        return False, ("fremder_absender" if ids else "ohne_absender"), src

    def incoming_event(self, lines: list[bytes]) -> tuple[bool, str, str | None]:
        """Ein SSE-Ereignis zu Hermes: durchlassen? (Keepalives laufen nicht hierüber.)"""
        kind, obj = classify_event(lines)
        if kind == "keine_daten":
            return True, kind, None
        if kind != "ok":
            return False, kind, None
        if "envelope" in obj:
            env = obj["envelope"]
            if not isinstance(env, dict):
                return False, "umschlag_ungueltig", None
        elif any(k in obj for k in ENVELOPE_KEYS):
            env = obj                         # so liest der Hermes-Adapter ein Objekt ohne "envelope"
        else:
            return True, "kein_umschlag", None
        return self.envelope_allowed(env, use_groups=True)

    def feed_line(self, lines: list[bytes]) -> tuple[bytes | None, str, str | None]:
        """Ein SSE-Ereignis für den Lese-Feed: nur Umschläge des Besitzers (keine Gruppenfreigabe),
        im Format der JSON-RPC-Notification von signal-cli. -> (Zeile oder None, Grund, Absender)."""
        kind, obj = classify_event(lines)
        if kind != "ok":
            return None, kind, None
        env = obj.get("envelope")
        if not isinstance(env, dict):
            return None, "kein_umschlag", None
        ok, why, src = self.envelope_allowed(env, use_groups=False)
        if not ok:
            return None, why, src
        account = obj.get("account")
        params = {"envelope": env, "account": account if isinstance(account, str) else self.account}
        try:
            line = json.dumps({"jsonrpc": "2.0", "method": "receive", "params": params},
                              ensure_ascii=True, separators=(",", ":"), allow_nan=False)
        except (ValueError, RecursionError):
            return None, "nicht_serialisierbar", src
        return line.encode("ascii") + b"\n", why, src


# --- SSE-Ereignisse (2026-11-25, Übernahme aus Vergleich) ------------------------

def classify_event(lines: list[bytes]) -> tuple[str, dict | None]:
    """data-Zeilen eines Ereignisses wie der Hermes-Adapter erkennen (Zeile gestrippt, beginnt
    mit "data:") und streng parsen. -> ("ok", Objekt) | ("keine_daten", None) | (Grund, None).
    Strenger als Hermes: kein UTF-8, mehrere data-Zeilen, kein JSON-Objekt -> verwerfen."""
    datas = []
    for line in lines:
        try:
            text = line.decode("utf-8")
        except UnicodeDecodeError:
            return "kein_utf8", None
        t = text.strip()
        if t.startswith("data:"):
            datas.append(t[5:].strip())
    if not datas or (len(datas) == 1 and not datas[0]):
        return "keine_daten", None
    if len(datas) > 1:
        return "mehrere_data", None
    try:
        obj = parse_json(datas[0])
    except (ValueError, RecursionError):
        return "kein_json", None
    if not isinstance(obj, dict):
        return "kein_objekt", None
    return "ok", obj


def envelope_groups(env: dict) -> list:
    """Gruppen-IDs eines Umschlags (dataMessage/editMessage/syncMessage.sentMessage: groupInfo.groupId,
    typingMessage/storyMessage: groupId). Nicht-Strings werden zu None (nie freigegeben)."""
    found = []

    def data_msg(dm) -> None:
        if isinstance(dm, dict):
            for k in ("groupInfo", "groupV2"):
                g = dm.get(k)
                if g is not None:
                    found.append(g.get("groupId") if isinstance(g, dict) else None)

    data_msg(env.get("dataMessage"))
    em = env.get("editMessage")
    if isinstance(em, dict):
        data_msg(em.get("dataMessage"))
    sm = env.get("syncMessage")
    if isinstance(sm, dict):
        data_msg(sm.get("sentMessage"))
    for k in ("typingMessage", "storyMessage"):
        m = env.get(k)
        if isinstance(m, dict) and m.get("groupId") is not None:
            found.append(m.get("groupId"))
    return [g if isinstance(g, str) else None for g in found]


def event_id(lines: list[bytes]) -> str | None:
    """Feld "id" eines Ereignisses (für Last-Event-ID beim Neuverbinden des Feeds)."""
    eid = None
    for line in lines:
        name, sep, value = line.partition(b":")
        if name == b"id" and sep:
            v = value[1:] if value.startswith(b" ") else value
            try:
                t = v.decode("ascii")
            except UnicodeDecodeError:
                continue
            if _EVENT_ID.fullmatch(t):
                eid = t
    return eid


class SseSplitter:
    """Zerlegt den (dechunkten) SSE-Strom in Ereignisse, ohne Bytes zu verändern.
    feed() -> Liste von (Art, Rohbytes, Zeilen):
      "event"    vollständiges Ereignis bis einschließlich Leerzeile; Zeilen ohne Zeilenende
      "comment"  Kommentarzeile (":" — Keepalive von signal-cli) zwischen Ereignissen: sofort weiter
      "blank"    Leerzeile ohne Felder davor
      "oversize" Ereignis > max_event: wird bis zur nächsten Leerzeile verworfen (Rohbytes leer)
    Zeilenenden wie in der SSE-Spezifikation: CRLF, LF oder CR. Speicher: höchstens max_event."""

    def __init__(self, max_event: int = SSE_MAX_EVENT_BYTES) -> None:
        self.buf = bytearray()
        self.pos = 0                 # bis hier in Zeilen zerlegt; buf[0:pos] = laufendes Ereignis
        self.lines: list[bytes] = []
        self.max = max_event
        self.skipping = False        # laufendes Ereignis zu groß: bis zur Leerzeile verwerfen
        self.in_line = False         # beim Verwerfen mitten in einer Zeile abgeschnitten

    def _take(self) -> bytes:
        raw = bytes(self.buf[:self.pos])
        del self.buf[:self.pos]
        self.pos = 0
        return raw

    def feed(self, data: bytes) -> list:
        self.buf += data
        out = []
        while True:
            m = _SSE_EOL.search(self.buf, self.pos)
            # Ein CR am Pufferende kann der Anfang von CRLF sein: auf mehr Daten warten.
            if m is None or (m.end() == len(self.buf) and self.buf[m.start():m.end()] == b"\r"):
                break
            line = bytes(self.buf[self.pos:m.start()])
            self.pos = m.end()
            if self.in_line:                       # Rest einer abgeschnittenen Zeile
                self.in_line = False
                self._take()
                continue
            if self.skipping:
                if not line:
                    self.skipping = False
                self._take()
                continue
            if not line:
                raw = self._take()
                if len(raw) > self.max:            # vollständig, aber zu groß (kam im letzten Stück an)
                    out.append(("oversize", b"", None))
                else:
                    out.append(("event", raw, self.lines) if self.lines else ("blank", raw, None))
                self.lines = []
                continue
            if not self.lines and line.startswith(b":"):
                out.append(("comment", self._take(), None))
                continue
            self.lines.append(line)
        if len(self.buf) > self.max:
            if not self.skipping:
                self.skipping = True
                self.lines = []
                out.append(("oversize", b"", None))
            self._take()                           # schon zerlegte Zeilen weg
            if len(self.buf) > self.max:           # eine einzige riesige Zeile ohne Ende
                self.buf = bytearray(b"\r" if self.buf.endswith(b"\r") else b"")
                self.in_line = True
        return out


class DropLog:
    """Verworfene Ereignisse zählen; ins Journal sofort beim ersten Mal je Grund, sonst höchstens
    einmal pro Minute (Fremde können sonst das Journal fluten). Nie Inhalte, Absender maskiert."""

    def __init__(self, event: str, **ctx) -> None:
        self.event, self.ctx = event, ctx
        self.counts: dict[str, int] = {}
        self.last = 0.0
        self.seen: set[str] = set()

    def drop(self, why: str, src: str | None) -> None:
        self.counts[why] = self.counts.get(why, 0) + 1
        now = time.monotonic()
        if why not in self.seen or now - self.last >= 60:
            self.seen.add(why)
            self.last = now
            log(self.event, **self.ctx, reason=why, src=src, dropped=self.total(), reasons=dict(self.counts))

    def total(self) -> int:
        return sum(self.counts.values())


class IncomingGate:
    """SSE-Strom zu Hermes ereignisweise filtern (incoming_only_allowed). Die Config wird je
    Ereignis neu gelesen (server.policy), ein Reload wirkt also sofort."""

    def __init__(self, server: "FilterServer", rid: str) -> None:
        self.server = server
        self.split = SseSplitter()
        self.drops = DropLog("sse_drop", req=rid)
        self.kept = 0

    def feed(self, data: bytes) -> bytes:
        out = []
        for kind, raw, lines in self.split.feed(data):
            if kind == "oversize":
                self.drops.drop("zu_gross", None)
                continue
            if kind == "event":
                ok, why, src = self.server.policy.incoming_event(lines)
                if not ok:
                    self.drops.drop(why, src)
                    continue
                self.kept += 1
            out.append(raw)
        return b"".join(out)


# --- UUID-Auflösung ------------------------------------------------------------

def fetch_contact_pairs(pol: Policy) -> tuple[int, set[tuple[str, str]]]:
    """listContacts bei signal-cli -> (Anzahl Einträge, {(Nummer, uuid)}), nur Paare, deren
    Nummer oder UUID freigegeben ist. Gleiche Anfrage wie der Hermes-Adapter."""
    host, port = pol.upstream
    body = json.dumps({"jsonrpc": "2.0", "id": "signal-rpc-filter-resolve", "method": "listContacts",
                       "params": {"account": pol.account, "allRecipients": True}}).encode("ascii")
    # Upstream ist signal-cli auf Loopback (Default 127.0.0.1:8086) — signal-cli
    # bietet kein TLS, ein HTTPS-Upgrade ist hier nicht möglich (bewusst HTTP).
    conn = http.client.HTTPConnection(host, port, timeout=pol.c["check_timeout_s"])  # NOSONAR
    try:
        conn.request("POST", "/api/v1/rpc", body=body,
                     headers={"Content-Type": "application/json", "Connection": "close"})
        resp = conn.getresponse()
        raw = resp.read(RESOLVE_MAX_BYTES + 1)
        status = resp.status
    finally:
        conn.close()
    if status != 200:
        raise ValueError(f"HTTP {status}")
    if len(raw) > RESOLVE_MAX_BYTES:
        raise ValueError("Antwort zu groß")
    data = json.loads(raw)
    result = data.get("result") if isinstance(data, dict) else None
    if not isinstance(result, list):
        raise ValueError("Antwort ohne result-Liste")
    pairs: set[tuple[str, str]] = set()
    for c in result:
        if not isinstance(c, dict):
            continue
        num = c.get("number")
        sid = c.get("uuid") or c.get("serviceId")
        prof = c.get("profile")
        if not sid and isinstance(prof, dict):
            sid = prof.get("serviceId") or prof.get("uuid")
        if not (isinstance(num, str) and _E164.fullmatch(num) and isinstance(sid, str) and _UUID.fullmatch(sid)):
            continue
        sid = sid.lower()
        if num in pol.recipients or sid in pol.recipients:
            pairs.add((num, sid))
    return len(result), pairs


class Resolver:
    """Nummer<->ACI-UUID der freigegebenen Empfänger, Quelle ist signal-cli selbst.
    Nachschlagen höchstens einmal je resolve_min_interval_s (kein Verstärker für Hermes)."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.pairs: frozenset[tuple[str, str]] = frozenset()
        self.last: float | None = None

    def known(self, pol: Policy, cr: str) -> bool:
        for num, uid in self.pairs:
            if (cr == uid and num in pol.recipients) or (cr == num and uid in pol.recipients):
                return True
        return False

    def allows(self, pol: Policy, cr: str) -> bool:
        if not (_UUID.fullmatch(cr) or _E164.fullmatch(cr)):
            return False
        if self.known(pol, cr):
            return True
        with self.lock:
            if self.known(pol, cr):
                return True
            if self.last is not None and time.monotonic() - self.last < pol.c["resolve_min_interval_s"]:
                return False
            self._refresh_locked(pol, "unbekannter Empfänger")
        return self.known(pol, cr)

    def refresh(self, pol: Policy, why: str) -> None:
        with self.lock:
            self._refresh_locked(pol, why)

    def _refresh_locked(self, pol: Policy, why: str) -> None:
        self.last = time.monotonic()
        try:
            total, pairs = fetch_contact_pairs(pol)
        except (OSError, ValueError, RecursionError, http.client.HTTPException) as e:
            log("resolve", ok=False, why=why, error=f"{type(e).__name__}: {e}"[:160])
            return
        self.pairs = frozenset(pairs)
        log("resolve", ok=True, why=why, contacts=total, pairs=len(pairs),
            uuids=sorted(mask(u) for _, u in pairs)[:5] or None)


# --- Infrastruktur: Body, Fristen, Budget, Dechunker ----------------------------

def body_to_text(holder: list) -> str:
    """Strenges UTF-8 -> reiner ASCII-Text. Nicht-ASCII wird als \\uXXXX geschrieben, damit
    der String 1 Byte/Zeichen bleibt (ein Emoji im Begleittext machte aus 36 MB Body sonst
    einen 144-MB-String; MemoryMax ist 256M). Der Body kommt in einer Liste, damit der
    Aufrufer keine Referenz behält und der Speicher sofort frei wird."""
    body = holder.pop()
    if body.startswith(b"\xef\xbb\xbf"):
        raise ValueError("BOM nicht erlaubt")
    if not body.isascii():
        src = body

        def esc(m: re.Match) -> bytes:
            i, k = m.start(), 0
            while i - k > 0 and src[i - k - 1] == 0x5C:      # Backslashes davor zählen
                k += 1
            if k % 2:
                raise ValueError("ungültige Escape-Sequenz vor Nicht-ASCII-Zeichen")
            return json.dumps(m.group().decode("utf-8"))[1:-1].encode("ascii")

        body = _NONASCII.sub(esc, src)
        del src
    return body.decode("ascii")


def _finite_float(s: str) -> float:
    f = float(s)
    if not math.isfinite(f):
        raise ValueError("Zahl außerhalb des Wertebereichs")
    return f


def parse_json(text: str):
    return json.loads(text, object_pairs_hook=_no_dupes, parse_constant=_no_constant, parse_float=_finite_float)


class _Once:
    """Budget-Freigabe genau einmal, egal auf welchem Weg."""

    def __init__(self, fn) -> None:
        self.fn = fn

    def __call__(self) -> None:
        fn, self.fn = self.fn, None
        if fn:
            fn()


class Reaper(threading.Thread):
    """Harte Fristen pro Verbindung (Header, Body): bei Ablauf shutdown() des Sockets.
    Ein Socket-Timeout allein reicht nicht — ein Client mit 1 Byte/s hielte ihn ewig."""

    def __init__(self) -> None:
        super().__init__(name="reaper", daemon=True)
        self.lock = threading.Lock()
        self.items: dict = {}

    def arm(self, key, seconds: float, sock: socket.socket, phase: str) -> None:
        with self.lock:
            self.items[key] = (time.monotonic() + seconds, sock, phase)

    def disarm(self, key) -> None:
        with self.lock:
            self.items.pop(key, None)

    def run(self) -> None:
        while True:
            time.sleep(0.25)
            now = time.monotonic()
            with self.lock:
                due = [(k, s, p) for k, (t, s, p) in self.items.items() if t <= now]
                for k, _, _ in due:
                    del self.items[k]
            for _, sock, phase in due:
                try:
                    sock.shutdown(socket.SHUT_RDWR)       # geschlossener Socket -> OSError, harmlos
                except OSError:
                    pass
                log("timeout", phase=phase)


class Budget:
    """Obergrenze für gleichzeitig im Speicher gehaltene Request-Bodies."""

    def __init__(self, limit: int) -> None:
        self.limit, self.used = limit, 0
        self.cv = threading.Condition()

    def acquire(self, n: int, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        with self.cv:
            while self.used + n > self.limit:
                left = deadline - time.monotonic()
                if left <= 0:
                    return False
                self.cv.wait(left)
            self.used += n
            return True

    def release(self, n: int) -> None:
        with self.cv:
            self.used = max(0, self.used - n)
            self.cv.notify_all()


class ChunkedDecoder:
    """Minimaler Dechunker (RFC 9112 7.1) für den SSE-Strom von signal-cli."""

    def __init__(self) -> None:
        self.buf = b""
        self.left = 0
        self.state = "size"
        self.done = False

    def feed(self, data: bytes) -> bytes:
        self.buf += data
        out = []
        while not self.done:
            if self.state == "size":
                i = self.buf.find(b"\r\n")
                if i < 0:
                    if len(self.buf) > 1024:
                        raise ValueError("chunk-size-Zeile zu lang")
                    break
                size = self.buf[:i].split(b";", 1)[0].strip()
                self.buf = self.buf[i + 2:]
                if not re.fullmatch(rb"[0-9A-Fa-f]{1,8}", size):
                    raise ValueError("ungültige chunk-size")
                self.left = int(size, 16)
                self.state = "data" if self.left else "trailer"
            elif self.state == "data":
                if not self.buf:
                    break
                take = self.buf[:self.left]
                out.append(take)
                self.buf = self.buf[len(take):]
                self.left -= len(take)
                if self.left:
                    break
                self.state = "crlf"
            elif self.state == "crlf":
                if len(self.buf) < 2:
                    break
                if self.buf[:2] != b"\r\n":
                    raise ValueError("CRLF nach Chunk fehlt")
                self.buf = self.buf[2:]
                self.state = "size"
            else:                                   # trailer
                i = self.buf.find(b"\r\n")
                if i < 0:
                    if len(self.buf) > 8192:
                        raise ValueError("Trailer zu lang")
                    break
                line, self.buf = self.buf[:i], self.buf[i + 2:]
                if not line:
                    self.done = True
        return b"".join(out)


class LengthDecoder:
    def __init__(self, n: int) -> None:
        self.left, self.done = n, n == 0

    def feed(self, data: bytes) -> bytes:
        data = data[:self.left]
        self.left -= len(data)
        self.done = self.left == 0
        return data


class CloseDecoder:
    done = False

    def feed(self, data: bytes) -> bytes:
        return data


class _HeaderLimit:
    """Ersetzt rfile während Request-Zeile/Header: höchstens MAX_HEADER_BYTES insgesamt.
    Merkt außerdem, ob der Header mitten in einer Zeile endete (Client weg oder Frist
    abgelaufen) — http.server würde den Rest sonst als vollständige Anfrage behandeln."""

    def __init__(self, fp, limit: int, owner: "Handler") -> None:
        self.fp, self.left, self.owner = fp, limit, owner

    def readline(self, size: int = -1) -> bytes:
        if self.left <= 0:
            self.owner.hdr_overflow = True
            return b""
        n = self.left if size is None or size < 0 else min(size, self.left)
        line = self.fp.readline(n)
        self.left -= len(line)
        if not line.endswith(b"\n"):
            if len(line) < n:
                self.owner.hdr_eof = True             # EOF: Verbindung zu oder Header-Frist abgelaufen
            elif self.left <= 0:
                self.owner.hdr_overflow = True
        return line


def read_head(sock: socket.socket, deadline: float) -> tuple[int, dict, bytes]:
    """Status + Header einer Upstream-Antwort lesen (roher Socket, für SSE)."""
    buf = b""
    while b"\r\n\r\n" not in buf:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("signal-cli: keine Antwort-Header")
        sock.settimeout(left)
        chunk = sock.recv(65536)
        if not chunk:
            raise ConnectionError("signal-cli hat die Verbindung geschlossen")
        buf += chunk
        if len(buf) > 65536:
            raise ValueError("Antwort-Header zu groß")
    head, rest = buf.split(b"\r\n\r\n", 1)
    lines = head.decode("latin-1").split("\r\n")
    m = re.fullmatch(r"HTTP/1\.[01] ([0-9]{3})(?: .*)?", lines[0])
    if not m:
        raise ValueError("ungültige Statuszeile")
    headers: dict[str, list[str]] = {}
    for line in lines[1:]:
        k, sep, v = line.partition(":")
        if not sep:
            raise ValueError("ungültige Headerzeile")
        headers.setdefault(k.strip().lower(), []).append(v.strip())
    return int(m.group(1)), headers, rest


# --- HTTP ----------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "signal-rpc-filter"
    sys_version = ""
    disable_nagle_algorithm = True                    # SSE-Ereignisse sofort, ohne Nagle
    server: "FilterServer"

    # Grundzustand, falls ein Fehler schon vor parse_request beantwortet wird.
    command = None
    request_version = "HTTP/1.0"
    requestline = ""
    close_connection = True

    def setup(self) -> None:
        self.pol: Policy = self.server.policy          # eine Config pro Verbindung
        self.rid = format(next(self.server.ids), "x")
        self.timeout = self.pol.c["client_io_timeout_s"]
        super().setup()
        self.hdr_overflow = False
        self.hdr_eof = False
        self._rfile = self.rfile
        self.rfile = _HeaderLimit(self._rfile, MAX_HEADER_BYTES, self)
        self.server.reaper.arm(self, self.pol.c["header_timeout_s"], self.connection, "header")

    def parse_request(self) -> bool:
        try:
            if self.hdr_overflow:
                self.send_error(431, "Request-Header zu groß")
                return False
            if self.hdr_eof:                          # Anfragezeile unvollständig
                self.close_connection = True
                return False
            if not super().parse_request():
                return False                          # Antwort hat http.server schon gesendet
            if self.hdr_overflow:
                self.send_error(431, "Request-Header zu groß")
                return False
            if self.hdr_eof:                          # Header unvollständig: nicht bearbeiten
                self.close_connection = True
                log("http_deny", req=self.rid, reason="Header unvollständig")
                return False
            if self.request_version == "HTTP/0.9":
                self.close_connection = True
                return False
            return True
        finally:
            self.rfile = self._rfile
            self.server.reaper.disarm(self)

    def finish(self) -> None:
        self.server.reaper.disarm(self)
        if hasattr(self, "_rfile"):
            self.rfile = self._rfile                  # falls parse_request nie lief
        try:
            super().finish()
        except OSError:
            pass

    def log_request(self, code="-", size="-") -> None:
        pass                                          # eigenes Audit statt Access-Log

    # Parameternamen bewusst anders als in der Basisklasse (`format`), um das
    # Builtin nicht zu shadown — Signatur bleibt kompatibel.
    def log_message(self, fmt: str, *args) -> None:  # pylint: disable=W0221
        log("http_error", req=self.rid, msg=(fmt % args)[:200])

    # Alle Methoden landen im selben Verteiler; unbekannte Methoden -> 501 (http.server).
    def do_GET(self): self._dispatch()
    def do_POST(self): self._dispatch()
    def do_HEAD(self): self._dispatch()
    def do_PUT(self): self._dispatch()
    def do_DELETE(self): self._dispatch()
    def do_PATCH(self): self._dispatch()
    def do_OPTIONS(self): self._dispatch()

    # --- Hilfen ---

    def _send(self, status: int, body: bytes = b"", ctype: str = "application/json",
              extra: dict | None = None) -> None:
        self.send_response(status)
        if body:
            self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Connection", "close")
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)

    def _rpc_error(self, status: int, code: int, message: str, rpc_id=None) -> None:
        body = {"jsonrpc": "2.0", "error": {"code": code, "message": "signal-rpc-filter: " + message}, "id": rpc_id}
        self._send(status, json.dumps(body, ensure_ascii=False).encode("utf-8"))

    def _drain(self, limit: int, seconds: float = 2.0) -> None:
        """Nach einer frühen Ablehnung den Rest-Body verwerfen, damit der Client die
        Antwort liest statt einen Reset zu bekommen."""
        try:
            self.connection.shutdown(socket.SHUT_WR)
            deadline, got = time.monotonic() + seconds, 0
            while got < limit:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                self.connection.settimeout(left)
                chunk = self.connection.recv(65536)
                if not chunk:
                    break
                got += len(chunk)
        except OSError:
            pass

    def _host_ok(self) -> bool:
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1:
            return False
        port = str(self.server.server_address[1])
        h = hosts[0].strip().lower()
        names = {"localhost", "127.0.0.1", self.server.server_address[0]}
        return h in names or any(h == f"{n}:{port}" for n in names)

    def _dispatch(self) -> None:
        self.close_connection = True
        path, _, query = self.path.partition("?")
        want = ROUTES.get(path)
        if want is None or "#" in self.path or (query and path != "/api/v1/events"):
            log("http_deny", req=self.rid, method=str(self.command)[:16], path=path[:120], status=404)
            self._send(404)
            return
        if self.command != want:
            log("http_deny", req=self.rid, method=str(self.command)[:16], path=path, status=405)
            self._send(405, extra={"Allow": want})
            return
        if not self._host_ok():
            log("http_deny", req=self.rid, method=self.command, path=path, status=421, reason="Host-Header")
            self._send(421)
            return
        if path == "/api/v1/rpc":
            self._rpc()
        elif path == "/api/v1/events":
            self._events(query)
        else:
            self._check()

    # --- /api/v1/check ---

    def _check(self) -> None:
        c, t0 = self.pol.c, time.monotonic()
        conn = http.client.HTTPConnection(*self.pol.upstream, timeout=c["check_timeout_s"])  # NOSONAR
        try:
            conn.request("GET", "/api/v1/check", headers={"Connection": "close"})
            resp = conn.getresponse()
            body = resp.read(65536)
            status, ctype = resp.status, resp.getheader("Content-Type") or "text/plain"
        except (OSError, http.client.HTTPException) as e:
            log("check", req=self.rid, status=502, error=type(e).__name__)
            self._rpc_error(502, -32002, "signal-cli nicht erreichbar")
            return
        finally:
            conn.close()
        log("check", req=self.rid, status=status, ms=int((time.monotonic() - t0) * 1000))
        self._send(status, body, ctype)

    # --- Köder (2026-11-25, fix-b8) ---

    def _koeder_stufe(self, wo: str, texte) -> str | None:
        """2026-11-25 (fix-b8): Köder-Prüfung. texte: Funktion, die die zu prüfenden Texte liefert (läuft
        innerhalb der Fehlerbehandlung). -> None (kein Treffer, Köder inaktiv) | "scharf" | "test" |
        "fehler" (Prüfung gescheitert -> der Aufrufer lehnt ab: fail closed). Treffer werden hier gemeldet
        (FilterServer.koeder_treffer); ablehnen und antworten muss der Aufrufer."""
        k = self.server.koeder
        if not k.aktiv:
            return None
        try:
            stufe = koeder_stufe(k, texte())
        except Exception as e:
            log("koeder_fehler", req=self.rid, dienst=k.dienst, wo=wo, error=type(e).__name__)
            return "fehler"
        if stufe is not None:
            self.server.koeder_treffer(stufe, wo, self.rid)
        return stufe

    def _koeder_rpc(self, rec: dict, texte) -> bool:
        """2026-11-25 (fix-b8): Köder-Prüfung einer RPC-Anfrage (wo "nachricht": alles, was Hermes über Signal
        schicken will). True = abgelehnt, Antwort "interner Fehler" ist gesendet."""
        stufe = self._koeder_stufe("nachricht", texte)
        if stufe is None:
            return False
        log("rpc", **{x: v for x, v in rec.items() if not x.startswith("_")}, decision="deny", reason=f"koeder ({stufe})")
        self._rpc_error(200, -32001, KOEDER_FEHLER)
        return True

    # --- /api/v1/rpc ---

    def _rpc(self) -> None:
        c, t0 = self.pol.c, time.monotonic()
        rec: dict = {"req": self.rid}

        def deny_http(status: int, code: int, reason: str, drain: int) -> None:
            log("rpc", **rec, decision="deny", reason=reason, status=status)
            self._rpc_error(status, code, reason)
            self._drain(drain)

        # 2026-11-25 (fix-b8): nach einem scharfen Köder-Treffer wird jede RPC-Anfrage von Hermes abgelehnt
        # (bis Neustart), ohne den Body zu lesen. Empfang (/api/v1/events), /api/v1/check und der
        # Besitzer-Feed für privatius-reboot laufen weiter: darüber hebt der Besitzer den NOTAUS auf.
        if self.server.koeder.gesperrt:
            log("rpc", **rec, decision="deny", reason="gesperrt (koeder)")
            self._rpc_error(200, -32001, KOEDER_FEHLER)
            self._drain(2 * c["max_body_bytes"])
            return
        if self.headers.get_all("Transfer-Encoding"):
            deny_http(411, -32001, "Transfer-Encoding nicht erlaubt, Content-Length erforderlich",
                      2 * c["max_body_bytes"])
            return
        cls = self.headers.get_all("Content-Length") or []
        if len(cls) != 1 or not _DIGITS.fullmatch(cls[0].strip()):
            deny_http(411 if not cls else 400, -32001, "genau ein gültiger Content-Length erforderlich",
                      2 * c["max_body_bytes"])
            return
        n = int(cls[0].strip())
        rec["bytes"] = n
        if n > c["max_body_bytes"]:
            deny_http(413, -32001, f"Anfrage größer als {c['max_body_bytes']} Bytes", n)
            return
        if not (self.headers.get("Content-Type") or "").lower().startswith("application/json"):
            deny_http(415, -32001, "Content-Type application/json erforderlich", n)
            return
        if not self.server.budget.acquire(n, 30):
            deny_http(503, -32003, "überlastet (zu viele große Anfragen gleichzeitig)", n)
            return
        release = _Once(lambda: self.server.budget.release(n))
        try:
            # Speicher: höchstens zwei Kopien gleichzeitig (Body/Text, Text/Objekt, Objekt/JSON,
            # JSON/Bytes) — daher die Listen als Übergabe und die del-Anweisungen.
            self.server.reaper.arm(self, c["body_timeout_s"], self.connection, "body")
            try:
                holder = [self.rfile.read(n)]
            except OSError:
                holder = [b""]
            self.server.reaper.disarm(self)
            if len(holder[0]) != n:
                log("rpc", **rec, decision="abbruch", reason="Body unvollständig (Client weg oder Frist)")
                return
            # 2026-11-25 (fix-b8): Köder im ROHEN Body (alle Methoden; Nachrichtentext, Anhänge als data:-URI —
            # die Base64-Formen decken jede Lage ab —, Reaktionen ...), vor Parser, Policy, Resolver und
            # Weiterleitung. Speicher: kurz eine latin-1-Kopie neben dem Body (wie sonst Body/Text).
            # esc: nur bei JSON-Escapes, die druckbares ASCII ergeben, ein zweiter Durchlauf (s. u.).
            esc = self.server.koeder.aktiv and _KOEDER_ESC.search(holder[0]) is not None
            if self._koeder_rpc(rec, lambda: (holder[0],)):
                return
            try:
                text = body_to_text(holder)
                obj = parse_json(text)
                del text
            except (ValueError, RecursionError) as e:
                log("rpc", **rec, decision="deny", reason="kein gültiges JSON", detail=str(e)[:80])
                self._rpc_error(200, -32001, "kein gültiges JSON (UTF-8, keine doppelten Schlüssel)")
                return
            # 2026-11-25 (fix-b8): "AKIA…" oder "a\/b" im Body: das Objekt so prüfen, wie es weitergeleitet
            # würde (neu serialisiert, ensure_ascii — bleibt 1 Byte/Zeichen). Auch bei später abgelehnten
            # Anfragen (z. B. fremder Empfänger): der Köder ist ein Stolperdraht.
            # (F821 false positive: die Lambda wird in _koeder_stufe synchron aufgerufen,
            #  bevor `del obj` unten die Bindung löst — Laufzeit ist sauber.)
            if esc and self._koeder_rpc(rec, lambda: (json.dumps(obj, ensure_ascii=True, separators=(",", ":"),  # noqa: F821
                                                                 allow_nan=False),)):
                return
            js = self._decide(obj, rec)
            del obj
            if js is None:
                return
            out = [js.encode("ascii")]
            del js
            self._forward(out, rec, t0, release)
        finally:
            release()

    def _decide(self, obj, rec: dict) -> str | None:
        """Prüft die Anfrage. -> neu serialisiertes JSON oder None (Antwort schon gesendet)."""
        if isinstance(obj, list):
            log("rpc", **rec, decision="deny", reason="Batch-Anfrage", batch=len(obj))
            self._rpc_error(200, -32001, "Batch-Anfragen sind nicht erlaubt")
            return None
        if not isinstance(obj, dict):
            log("rpc", **rec, decision="deny", reason="kein JSON-Objekt")
            self._rpc_error(200, -32001, "JSON-RPC-Objekt erwartet")
            return None
        rpc_id = obj.get("id")
        if not (rpc_id is None or (isinstance(rpc_id, int) and not isinstance(rpc_id, bool))
                or (isinstance(rpc_id, str) and len(rpc_id) <= 256)):
            log("rpc", **rec, decision="deny", reason="ungültige id")
            self._rpc_error(200, -32001, "ungültige id")
            return None
        extra = sorted(k[:40] for k in obj if k not in ("jsonrpc", "method", "params", "id"))
        params = obj.get("params")
        if extra or obj.get("jsonrpc") != "2.0" or not (params is None or isinstance(params, dict)):
            log("rpc", **rec, decision="deny", reason="ungültige JSON-RPC-Anfrage", extra=extra or None)
            self._rpc_error(200, -32001, "ungültige JSON-RPC-Anfrage (jsonrpc 2.0, params als Objekt)", rpc_id)
            return None
        method = obj.get("method")
        rec["method"] = method if isinstance(method, str) and _METHOD.fullmatch(method) else "<ungültig>"
        st = new_stats()
        try:
            decision, reason = self.pol.evaluate(method, params or {}, st)
        except Deny as d:
            self._audit_rpc(rec, st, "deny", d.reason, keys=self._keys(params), detail=d.detail)
            self._alarm(d, rec["method"])
            self._rpc_error(200, -32001, d.reason, rpc_id)
            return None
        try:
            js = json.dumps(obj, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
        except (ValueError, RecursionError):
            log("rpc", **rec, decision="deny", reason="nicht serialisierbar")
            self._rpc_error(200, -32001, "ungültige JSON-RPC-Anfrage", rpc_id)
            return None
        rec["_decision"], rec["_reason"], rec["_st"] = decision, reason, st
        rec["_keys"] = self._keys(params) if decision == "unbekannt" else None
        return js

    @staticmethod
    def _keys(params) -> list[str] | None:
        # Parameternamen (nie Werte) bei Ablehnung und "unbekannt": daran lernt der Besitzer,
        # was der Adapter wirklich schickt.
        return sorted({canon(k)[:40] for k in params})[:30] if isinstance(params, dict) and params else None

    def _audit_rpc(self, rec: dict, st: dict, decision: str, reason, keys=None, **kw) -> None:
        log("rpc", **{k: v for k, v in rec.items() if not k.startswith("_")}, decision=decision, reason=reason,
            rcpt=len(st["rcpt"]), rcpt_masked=st["rcpt"][:10] or None, groups=st["groups"] or None,
            resolved=st["resolved"] or None, att=st["att"], att_bytes=st["att_bytes"], keys=keys, **kw)

    def _alarm(self, d: Deny, method: str) -> None:
        mode = self.pol.mode
        if d.kind == "hard":
            self.server.alarms.alarm(
                f"hard:{method.lower()}",
                f"gesperrte Signal-Methode '{method}' abgewiesen (Modus {mode}). Das darf Hermes nie — "
                f"möglicher Angriff auf den Signal-Account. Prüfen: journalctl -u signal-rpc-filter -u hermes-gateway",
                "alarm")
        elif d.kind in ("recipient", "attachment", "policy") and self.pol.c["alarm_on_policy_deny"]:
            self.server.alarms.alarm(
                f"{d.kind}:{method}",
                f"{method} von Hermes abgewiesen: {d.reason}" + (f" ({d.detail})" if d.detail else "")
                + ". Falls legitim: Config /etc/privatius/signal-rpc-filter.json prüfen.",
                "warn")

    def _forward(self, holder: list, rec: dict, t0: float, release) -> None:
        c = self.pol.c
        st, decision = rec.pop("_st"), rec.pop("_decision")
        reason, keys = rec.pop("_reason"), rec.pop("_keys")
        conn = http.client.HTTPConnection(*self.pol.upstream, timeout=c["upstream_connect_timeout_s"])  # NOSONAR
        status, total, peek = 502, 0, b""
        try:
            try:
                out = holder.pop()
                conn.connect()
                conn.sock.settimeout(c["upstream_read_timeout_s"])
                conn.putrequest("POST", "/api/v1/rpc", skip_accept_encoding=True)
                conn.putheader("Content-Type", "application/json")
                conn.putheader("Content-Length", str(len(out)))
                conn.putheader("Connection", "close")
                conn.endheaders(out)
                del out
                release()                              # Body ist raus, Speicher frei
                resp = conn.getresponse()
            except (OSError, http.client.HTTPException) as e:
                release()
                self._audit_rpc(rec, st, decision, reason, keys, status=502, error=type(e).__name__,
                                ms=int((time.monotonic() - t0) * 1000))
                self._rpc_error(502, -32002, "signal-cli nicht erreichbar")
                return
            status = resp.status
            err = None
            try:
                self.send_response(status)
                ctype, clen = resp.getheader("Content-Type"), resp.getheader("Content-Length")
                if ctype:
                    self.send_header("Content-Type", ctype)
                if clen is not None and _DIGITS.fullmatch(clen.strip()):
                    self.send_header("Content-Length", clen.strip())
                self.send_header("Connection", "close")
                self.end_headers()
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    if total < 65536:
                        peek += chunk[:65536 - total]
                    total += len(chunk)
                    self.wfile.write(chunk)
            except (OSError, http.client.HTTPException) as e:
                err = type(e).__name__
            up_err = None                              # nur der Fehlercode, nie die Antwort
            if total <= 65536 and peek:
                try:
                    j = json.loads(peek)
                    if isinstance(j, dict) and isinstance(j.get("error"), dict):
                        code = j["error"].get("code")
                        up_err = code if isinstance(code, int) else None
                except (ValueError, RecursionError):
                    pass
            self._audit_rpc(rec, st, decision, reason, keys, status=status, resp_bytes=total,
                            up_error=up_err, error=err, ms=int((time.monotonic() - t0) * 1000))
        finally:
            conn.close()

    # --- /api/v1/events ---

    def _events(self, query: str) -> None:
        c, t0 = self.pol.c, time.monotonic()
        rec = {"req": self.rid}
        if not _QUERY.fullmatch(query):
            log("events", **rec, decision="deny", reason="ungültiger Query-String", status=400)
            self._send(400)
            return
        # 2026-11-25 (fix-b8): Query und Last-Event-ID gehen an signal-cli — Köder darin = Stolperdraht wie
        # beim RPC. Der Empfang selbst bleibt auch nach einer Sperre offen (Besitzer-Nachrichten).
        stufe = self._koeder_stufe("events", lambda: (query, urllib.parse.unquote(query),
                                                      self.headers.get("Last-Event-ID") or ""))
        if stufe is not None:
            log("events", **rec, decision="deny", reason=f"koeder ({stufe})", status=500)
            self._rpc_error(500, -32001, KOEDER_FEHLER)
            return
        # Wie signal-cli (Util.getQueryMap): "+" im Wert ist ein Plus, kein Leerzeichen.
        try:
            q = urllib.parse.parse_qs(query.replace("+", "%2B"), keep_blank_values=True)
        except ValueError:
            q = {"": [""]}
        accounts = q.get("account", [])
        if any(a != self.pol.account for a in accounts):
            log("events", **rec, decision="deny", reason="falscher account-Parameter",
                account=[mask(a) for a in accounts][:3], status=403)
            self._rpc_error(403, -32001, "falscher account-Parameter")
            return
        if not self.server.sse_slots.acquire(blocking=False):
            log("events", **rec, decision="deny", reason="zu viele SSE-Ströme", status=503)
            self._send(503)
            return
        up = None
        host, port = self.pol.upstream
        try:
            try:
                up = socket.create_connection((host, port), timeout=c["upstream_connect_timeout_s"])
                req = [f"GET /api/v1/events{'?' + query if query else ''} HTTP/1.1",
                       f"Host: {host}:{port}", "Accept: text/event-stream", "Connection: close"]
                last_id = self.headers.get("Last-Event-ID")
                if last_id and _EVENT_ID.fullmatch(last_id.strip()):
                    req.append(f"Last-Event-ID: {last_id.strip()}")
                up.sendall(("\r\n".join(req) + "\r\n\r\n").encode("ascii"))
                status, headers, rest = read_head(up, time.monotonic() + c["check_timeout_s"])
            except (OSError, ValueError) as e:
                log("events", **rec, decision="ok", status=502, error=type(e).__name__)
                self._rpc_error(502, -32002, "signal-cli nicht erreichbar")
                return
            te = ",".join(headers.get("transfer-encoding", [])).lower()
            cl = (headers.get("content-length") or [None])[0]
            if "chunked" in te:
                dec = ChunkedDecoder()
            elif cl is not None and _DIGITS.fullmatch(cl):
                dec = LengthDecoder(int(cl))
            else:
                dec = CloseDecoder()
            ctype = (headers.get("content-type") or ["text/event-stream"])[0]
            if status != 200:
                body = self._read_small(up, dec, rest, c["check_timeout_s"])
                log("events", **rec, decision="ok", status=status, upstream="kein Strom")
                self._send(status, body, ctype)
                return
            # 2026-11-25 (Übernahme aus Vergleich): eingehend nur Besitzer/freigegebene Gruppen.
            gate = IncomingGate(self.server, self.rid) if self.server.policy.c["incoming_only_allowed"] else None
            log("events", **rec, decision="ok", phase="offen", query_keys=sorted(q)[:5] or None,
                filter=gate is not None)
            # Antwort ohne Länge, Ende = Verbindungsende (HTTP/1.1 erlaubt das bei Connection: close).
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()
            sent, why = self._pump(up, dec, rest, gate)
            log("events", **rec, phase="ende", why=why, bytes=sent, s=int(time.monotonic() - t0),
                kept=gate.kept if gate else None, dropped=gate.drops.total() if gate else None,
                reasons=(gate.drops.counts or None) if gate else None)
        finally:
            self.server.sse_slots.release()
            if up is not None:
                try:
                    up.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                up.close()

    def _read_small(self, up: socket.socket, dec, rest: bytes, seconds: float) -> bytes:
        out, deadline = dec.feed(rest), time.monotonic() + seconds
        try:
            while not dec.done and len(out) < 65536:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                up.settimeout(left)
                chunk = up.recv(65536)
                if not chunk:
                    break
                out += dec.feed(chunk)
        except (OSError, ValueError):
            pass
        return out[:65536]

    def _pump(self, up: socket.socket, dec, rest: bytes, gate: "IncomingGate | None" = None) -> tuple[int, str]:
        """SSE weiterreichen: jedes empfangene Stück sofort (also spätestens jede Zeile), kein
        Lese-Timeout Richtung signal-cli; schließt der Client, endet die Schleife und die
        Upstream-Verbindung wird zugemacht. Schreiben zum Client: SSE_WRITE_TIMEOUT_S
        (ein Client, der gar nicht mehr liest, hält den Strom nicht ewig).
        2026-11-25 (Übernahme aus Vergleich): mit gate ereignisweise (vollständige Ereignisse,
        Keepalives sofort); ohne gate wie bisher Stück für Stück."""
        cli = self.connection
        cli.settimeout(SSE_WRITE_TIMEOUT_S)
        sent, junk = 0, 0
        try:
            first = dec.feed(rest)
            if gate is not None:
                first = gate.feed(first)
            if first:
                cli.sendall(first)
                sent += len(first)
        except (OSError, ValueError) as e:
            return sent, type(e).__name__
        if dec.done:
            return sent, "upstream_ende"
        up.settimeout(30)
        with selectors.DefaultSelector() as sel:
            sel.register(up, selectors.EVENT_READ, "up")
            sel.register(cli, selectors.EVENT_READ, "cli")
            while True:
                if self.server.stopping.is_set():
                    return sent, "dienst_stoppt"
                for key, _ in sel.select(timeout=5.0):
                    if key.data == "cli":
                        try:
                            data = cli.recv(4096)
                        except (BlockingIOError, InterruptedError, socket.timeout):
                            continue
                        except OSError:
                            return sent, "client_fehler"
                        if not data:
                            return sent, "client_weg"
                        junk += len(data)
                        if junk > 65536:
                            return sent, "client_sendet_daten"
                        continue
                    try:
                        data = up.recv(65536)
                    except (BlockingIOError, InterruptedError, socket.timeout):
                        continue
                    except OSError:
                        return sent, "upstream_fehler"
                    if not data:
                        return sent, "upstream_geschlossen"
                    try:
                        out = dec.feed(data)
                    except ValueError:
                        return sent, "upstream_protokollfehler"
                    if gate is not None:
                        out = gate.feed(out)
                    if out:
                        try:
                            cli.sendall(out)
                        except OSError:
                            return sent, "client_weg"
                        sent += len(out)
                    if dec.done:
                        return sent, "upstream_ende"


class Feed(threading.Thread):
    """2026-11-25 (Übernahme aus Vergleich): Nur-Lese-Feed für privatius-reboot.

    Ein Thread, ein Selector: Listen-Socket von systemd, eigene SSE-Verbindung zu signal-cli
    (nur solange mindestens ein Client verbunden ist; beim Neuverbinden mit Last-Event-ID, dann
    liefert signal-cli Verpasstes nach), Clients nur mit der uid von feed_user (SO_PEERCRED),
    höchstens FEED_MAX_CLIENTS. Ausgabe je Umschlag des Besitzers eine JSON-Zeile wie die
    receive-Notification von signal-cli. Clients dürfen nichts schreiben (sonst getrennt) —
    vom Feed führt kein Weg zu signal-cli."""

    def __init__(self, server: "FilterServer", lsock: socket.socket) -> None:
        super().__init__(name="feed", daemon=True)
        self.server, self.lsock = server, lsock
        self.sel = selectors.DefaultSelector()
        self.clients: dict[socket.socket, bytearray] = {}
        self.up: socket.socket | None = None
        self.dec = None
        self.split: SseSplitter | None = None
        self.last_id: str | None = None
        self.next_up = 0.0
        self.backoff = 1.0
        self.up_since = 0.0
        self.up_seen = 0.0
        self.sent = 0
        self.drops = DropLog("feed_drop")

    def run(self) -> None:
        self.lsock.setblocking(False)
        self.sel.register(self.lsock, selectors.EVENT_READ, "listen")
        log("feed", phase="bereit", user=self.server.policy.c["feed_user"])
        while not self.server.stopping.is_set():
            try:
                self._step()
            except Exception as e:                    # der Feed darf den Filter nie mitreißen
                log("feed_error", error=f"{type(e).__name__}: {e}"[:200])
                self._close_up("fehler")
                time.sleep(1.0)
        self._close_up("dienst_stoppt")
        for conn in list(self.clients):
            self._drop_client(conn, "dienst_stoppt")

    def _step(self) -> None:
        now = time.monotonic()
        if self.clients and self.up is None and now >= self.next_up:
            self._connect()
        elif not self.clients and self.up is not None:
            self._close_up("keine_clients", reconnect=False)
        if self.up is not None and time.monotonic() - self.up_seen > FEED_UP_IDLE_S:
            self._close_up("upstream_still")
        for key, mask in self.sel.select(timeout=1.0):
            if key.data == "listen":
                self._accept()
            elif key.data == "up":
                self._read_up()
            else:
                self._client_io(key.fileobj, mask)

    # --- Clients ---

    def _accept(self) -> None:
        try:
            conn, _ = self.lsock.accept()
        except (BlockingIOError, InterruptedError):
            return
        except OSError as e:
            log("feed_error", error=f"accept: {type(e).__name__}")
            time.sleep(0.2)
            return
        try:
            creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            _pid, uid, _gid = struct.unpack("3i", creds)
        except OSError:
            conn.close()
            return
        user = self.server.policy.c["feed_user"]
        try:
            want = pwd.getpwnam(user).pw_uid
        except KeyError:
            want = None
        if want is None or uid != want:
            log("feed_deny", uid=uid, reason="falscher Benutzer" if want is not None else f"{user} unbekannt")
            conn.close()
            return
        if len(self.clients) >= FEED_MAX_CLIENTS:
            log("feed_deny", uid=uid, reason="zu viele Verbindungen")
            conn.close()
            return
        conn.setblocking(False)
        self.clients[conn] = bytearray()
        self.sel.register(conn, selectors.EVENT_READ, "client")
        log("feed_client", phase="verbunden", uid=uid, clients=len(self.clients))

    def _drop_client(self, conn: socket.socket, why: str) -> None:
        if self.clients.pop(conn, None) is None:
            return
        try:
            self.sel.unregister(conn)
        except (KeyError, ValueError):
            pass
        conn.close()
        log("feed_client", phase="getrennt", why=why, clients=len(self.clients))

    def _client_io(self, conn: socket.socket, mask: int) -> None:
        if mask & selectors.EVENT_READ:
            try:
                data = conn.recv(4096)
            except (BlockingIOError, InterruptedError):
                data = None
            except OSError:
                data = b""
            if data == b"":
                self._drop_client(conn, "client_weg")
                return
            if data:
                # Nur lesen: wer schreibt, fliegt (nichts davon wird je ausgewertet oder weitergegeben).
                log("feed_deny", reason="Client schreibt in den Lese-Feed", bytes=len(data))
                self._drop_client(conn, "client_schreibt")
                return
        if mask & selectors.EVENT_WRITE:
            self._flush(conn)

    def _flush(self, conn: socket.socket) -> None:
        buf = self.clients.get(conn)
        if buf is None:
            return
        try:
            n = conn.send(buf)
            del buf[:n]
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            self._drop_client(conn, "schreibfehler")
            return
        self.sel.modify(conn, selectors.EVENT_READ | (selectors.EVENT_WRITE if buf else 0), "client")

    def _broadcast(self, line: bytes) -> None:
        for conn, buf in list(self.clients.items()):
            if len(buf) + len(line) > FEED_CLIENT_MAX_BUF:
                self._drop_client(conn, "client_liest_nicht")
                continue
            buf += line
            self._flush(conn)

    # --- signal-cli ---

    def _connect(self) -> None:
        pol = self.server.policy
        host, port = pol.upstream
        req = [f"GET /api/v1/events?account={urllib.parse.quote(pol.account, safe='')} HTTP/1.1",
               f"Host: {host}:{port}", "Accept: text/event-stream", "Connection: close"]
        if self.last_id:
            req.append(f"Last-Event-ID: {self.last_id}")
        up = None
        try:
            up = socket.create_connection((host, port), timeout=pol.c["upstream_connect_timeout_s"])
            up.sendall(("\r\n".join(req) + "\r\n\r\n").encode("ascii"))
            status, headers, rest = read_head(up, time.monotonic() + pol.c["check_timeout_s"])
            if status != 200:
                raise ValueError(f"HTTP {status}")
        except (OSError, ValueError) as e:
            if up is not None:
                up.close()
            self.next_up = time.monotonic() + self.backoff
            log("feed_upstream", ok=False, error=f"{type(e).__name__}: {e}"[:120], retry_s=self.backoff)
            self.backoff = min(FEED_BACKOFF_MAX_S, self.backoff * 2)
            return
        te = ",".join(headers.get("transfer-encoding", [])).lower()
        cl = (headers.get("content-length") or [None])[0]
        if "chunked" in te:
            self.dec = ChunkedDecoder()
        elif cl is not None and _DIGITS.fullmatch(cl):
            self.dec = LengthDecoder(int(cl))
        else:
            self.dec = CloseDecoder()
        self.split = SseSplitter()
        self.up = up
        up.setblocking(False)
        self.sel.register(up, selectors.EVENT_READ, "up")
        self.up_since = self.up_seen = time.monotonic()
        log("feed_upstream", ok=True, nachholen=bool(self.last_id))
        if rest:
            self._up_bytes(rest)

    def _close_up(self, why: str, reconnect: bool = True) -> None:
        up, self.up = self.up, None
        if up is None:
            return
        try:
            self.sel.unregister(up)
        except (KeyError, ValueError):
            pass
        try:
            up.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        up.close()
        self.dec = self.split = None
        lived = time.monotonic() - self.up_since
        # Lief die Verbindung kurz, wächst der Abstand (kein Verbindungs-Sturm gegen signal-cli).
        self.backoff = 1.0 if lived >= 30 else min(FEED_BACKOFF_MAX_S, self.backoff * 2)
        self.next_up = time.monotonic() + (self.backoff if reconnect else 0)
        log("feed_upstream", phase="getrennt", why=why, s=int(lived), sent=self.sent, dropped=self.drops.total())

    def _read_up(self) -> None:
        if self.up is None:
            return
        try:
            data = self.up.recv(65536)
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            self._close_up("upstream_fehler")
            return
        if not data:
            self._close_up("upstream_geschlossen")
            return
        self.up_seen = time.monotonic()
        self._up_bytes(data)

    def _up_bytes(self, data: bytes) -> None:
        try:
            out = self.dec.feed(data)
        except ValueError:
            self._close_up("upstream_protokollfehler")
            return
        for kind, raw, lines in self.split.feed(out):
            if kind == "oversize":
                self.drops.drop("zu_gross", None)
                continue
            if kind != "event":
                continue
            eid = event_id(lines)
            if eid:
                self.last_id = eid
            line, why, src = self.server.policy.feed_line(lines)
            if line is None:
                if why != "kein_umschlag":
                    self.drops.drop(why, src)
                continue
            self.sent += 1
            self._broadcast(line)
        if self.dec is not None and self.dec.done:
            self._close_up("upstream_ende")


def systemd_listen_socket(names: tuple[str, ...]) -> socket.socket | None:
    """2026-11-25 (Übernahme aus Vergleich): Listen-Socket von systemd übernehmen (Logik wie
    sd_listen_fds: LISTEN_PID == eigene pid, fds ab 3, LISTEN_FDNAMES). Die Variablen werden
    danach entfernt. Nur ein AF_UNIX-Stream-Socket im Listen-Zustand wird angenommen."""
    env = os.environ
    try:
        pid, n = int(env.get("LISTEN_PID", "0")), int(env.get("LISTEN_FDS", "0"))
    except ValueError:
        pid, n = 0, 0
    fdnames = env.get("LISTEN_FDNAMES", "")
    for k in ("LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"):
        env.pop(k, None)
    if pid != os.getpid() or n < 1:
        return None
    labels = fdnames.split(":") if fdnames else []
    pick = None
    for i in range(n):
        fd = 3 + i
        try:
            os.set_inheritable(fd, False)
        except OSError:
            continue
        label = labels[i] if i < len(labels) else ""
        if label in names or (not labels and n == 1):
            pick = fd
    if pick is None:
        log("feed_socket", ok=False, reason="kein passender Socket von systemd", names=labels[:4] or None)
        return None
    try:
        s = socket.socket(fileno=pick)
        if s.family != socket.AF_UNIX or s.type != socket.SOCK_STREAM \
                or not s.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN):
            s.close()
            raise OSError("kein lauschender AF_UNIX-Stream-Socket")
    except OSError as e:
        log("feed_socket", ok=False, reason=str(e)[:120])
        return None
    return s


class FilterServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, policy: Policy, resolver: Resolver) -> None:
        c = policy.c
        self.policy = policy
        self.resolver = resolver
        self.slots = threading.BoundedSemaphore(c["max_connections"])
        self.sse_slots = threading.BoundedSemaphore(c["max_sse_streams"])
        self.budget = Budget(c["max_inflight_body_bytes"])
        self.stopping = threading.Event()
        self.ids = itertools.count(1)
        self.reaper = Reaper()
        self.alarms = Alarmer(self)
        # 2026-11-25 (fix-b8): Köder-Erkennung ($CREDENTIALS_DIRECTORY/privatius-koeder; fehlt sie: inaktiv).
        # Am Server, nicht an der Policy: ein Reload (HUP) ersetzt die Policy, die Sperre bleibt.
        self.koeder = Koeder("signal-rpc-filter")
        self.koeder_lock = threading.Lock()
        super().__init__(policy.listen, Handler)
        self.reaper.start()
        self.alarms.start()

    def koeder_treffer(self, stufe: str, wo: str, rid: str | None = None) -> None:
        """2026-11-25 (fix-b8): Köder-Treffer verarbeiten. scharf: Filter sperrt alle RPC-Anfragen von Hermes
        bis zum Neustart, Anforderung an root (Spool -> NOTAUS), Alarm (Stufe alarm). test: nur Meldung
        (Stufe info). Log "koeder" nur mit dienst/wo/stufe. Thread-sicher: nur der erste scharfe Treffer
        fordert an und alarmiert (gleichzeitige Anfragen werden nur abgelehnt)."""
        k = self.koeder
        if stufe == "scharf":
            with self.koeder_lock:
                erst = not k.gesperrt
                k.gesperrt = True
            ok = k.anfordern(wo) if erst else None
            log("koeder", req=rid, dienst=k.dienst, wo=wo, stufe=stufe, notaus_angefordert=ok,
                schon_gesperrt=None if erst else True)
            if erst:
                self.alarms.alarm("koeder", koeder_alarmtext(k.dienst, wo, ok), "alarm", dedup=False, prefix=False)
        else:
            log("koeder", req=rid, dienst=k.dienst, wo=wo, stufe=stufe)
            self.alarms.alarm("koeder-test", f"Köder-Test: {k.dienst} erkennt Köder ({wo}) — keine Sperre", "info",
                              dedup=False, prefix=False)

    def server_bind(self) -> None:
        # Ohne socket.getfqdn() aus HTTPServer.server_bind: kein DNS beim Start.
        # Bewusst plain HTTP: Upstream ist signal-cli auf Loopback (bietet kein TLS),
        # verify_request() akzeptiert nur Loopback v4.
        socketserver.TCPServer.server_bind(self)  # NOSONAR
        self.server_name, self.server_port = self.server_address[:2]

    def verify_request(self, request, client_address) -> bool:
        if _is_loopback_v4(client_address[0]):
            return True
        log("http_deny", reason="nicht Loopback", peer=str(client_address[0])[:40])
        return False

    def process_request(self, request, client_address) -> None:
        if not self.slots.acquire(blocking=False):
            log("overload", reason="max_connections erreicht")
            try:
                request.settimeout(1)
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address) -> None:
        e = sys.exc_info()[1]
        log("error", error=f"{type(e).__name__}: {e}"[:300])


# --- Start ---------------------------------------------------------------------

def sd_notify(msg: str) -> None:
    addr = os.environ.get("NOTIFY_SOCKET")
    if not addr:
        return
    if addr.startswith("@"):
        addr = "\0" + addr[1:]
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.connect(addr)
            s.sendall(msg.encode())
    except OSError as e:
        log("sd_notify_error", error=str(e)[:120])


def upstream_ready(pol: Policy) -> bool:
    # Bereitschaftstest gegen den lokalen signal-cli auf Loopback (kein TLS möglich).
    conn = http.client.HTTPConnection(*pol.upstream, timeout=3)  # NOSONAR
    try:
        conn.request("GET", "/api/v1/check", headers={"Connection": "close"})
        return conn.getresponse().status == 200
    except (OSError, http.client.HTTPException):
        return False
    finally:
        conn.close()


def summary(cfg: dict) -> dict:
    return {"mode": cfg["mode"], "listen": cfg["listen"], "upstream": cfg["upstream"],
            "account": mask(cfg["account"]), "recipients": len(cfg["allowed_recipients"]),
            "recipient_uuids": sum(1 for r in cfg["allowed_recipients"] if _UUID.fullmatch(r)),
            "groups": len(cfg["allowed_groups"]), "allow": len(cfg["allow"]),
            "hard_deny": len({m.lower() for m in HARD_DENY} | {m.lower() for m in cfg["hard_deny"]}),
            "resolve_uuids": cfg["resolve_uuids"],
            # 2026-11-25 (Übernahme aus Vergleich)
            "incoming_only_allowed": cfg["incoming_only_allowed"], "feed_user": cfg["feed_user"]}


def check_config(path: str) -> int:
    try:
        cfg = load_config(path)
    except (OSError, ValueError) as e:
        print(f"signal-rpc-filter check-config: FEHLER in {path}: {e}", file=sys.stderr)
        return 1
    s = summary(cfg)
    print(f"signal-rpc-filter: Config OK ({path})")
    print(f"  Modus {s['mode']}, {s['listen']} -> {s['upstream']}, Account {s['account']}")
    print(f"  Empfänger {s['recipients']} (davon UUID {s['recipient_uuids']}), Gruppen {s['groups']}, "
          f"allow {s['allow']}, hard_deny {s['hard_deny']}")
    if not s["recipient_uuids"]:
        if cfg["resolve_uuids"]:
            print("  Hinweis: keine UUID in allowed_recipients — die ACI-UUIDs der Nummern schlägt der Filter "
                  "bei signal-cli nach (resolve_uuids).")
        else:
            print("  WARNUNG: keine UUID in allowed_recipients und resolve_uuids aus — der Hermes-Adapter sendet "
                  "nach listContacts an die ACI-UUID; solche Antworten werden abgelehnt.")
    if cfg["account"] in cfg["allowed_recipients"]:
        print("  Hinweis: der eigene Account steht in allowed_recipients (Nachricht an sich selbst).")
    if cfg["mode"] == "audit":
        print("  Hinweis: Modus audit — unbekannte Methoden werden durchgelassen und protokolliert.")
    # 2026-11-25 (Übernahme aus Vergleich)
    if s["incoming_only_allowed"]:
        print(f"  Eingehend: nur allowed_recipients/allowed_groups erreichen Hermes; Lese-Feed für {s['feed_user']}.")
        if not s["recipient_uuids"] and not cfg["resolve_uuids"]:
            print("  WARNUNG: Absender mit verborgener Nummer (nur UUID) werden ohne resolve_uuids verworfen.")
    else:
        print("  Hinweis: incoming_only_allowed aus — Hermes sieht Nachrichten JEDES Absenders.")
    return 0


def run(path: str) -> int:
    try:
        cfg = load_config(path)
    except (OSError, ValueError) as e:
        log("config_error", path=path, error=str(e)[:500])
        return 1
    resolver = Resolver()
    policy = Policy(cfg, resolver)
    # 2026-11-25 (Übernahme aus Vergleich): Lese-Feed-Socket von systemd (falls übergeben).
    feed_sock = systemd_listen_socket(FEED_FD_NAMES)
    try:
        server = FilterServer(policy, resolver)
    except OSError as e:
        log("bind_error", listen=cfg["listen"], error=str(e)[:200], hinweis="läuft signal-cli noch auf diesem Port?")
        return 1

    stop = threading.Event()

    def on_term(signum, frame) -> None:
        stop.set()

    def on_hup(signum, frame) -> None:
        try:
            new = load_config(path)
        except (OSError, ValueError) as e:
            log("reload_failed", error=str(e)[:500], hinweis="alte Config bleibt aktiv")
            return
        old = server.policy.c
        later = [k for k in RESTART_KEYS if new[k] != old[k]]
        server.policy = Policy(new, server.resolver)
        log("reload", **summary(new), restart_noetig=later or None)
        if new["resolve_uuids"]:
            threading.Thread(target=server.resolver.refresh, args=(server.policy, "reload"),
                             name="resolve", daemon=True).start()

    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)
    signal.signal(signal.SIGHUP, on_hup)

    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.5}, name="serve", daemon=True).start()
    feed = Feed(server, feed_sock) if feed_sock is not None else None
    if feed is not None:
        feed.start()
    log("start", version=VERSION, feed=feed is not None, **summary(cfg))
    # 2026-11-25 (fix-b8): Köder-Zustand einmal ins Log (inaktiv = Credential fehlt oder unbrauchbar)
    log("koeder", dienst=server.koeder.dienst, msg="Köder: aktiv" if server.koeder.aktiv else "Köder: inaktiv",
        fehler=server.koeder.fehler)

    # B4: Hermes startete vor signal-cli. READY erst, wenn signal-cli antwortet (max. N s).
    deadline = time.monotonic() + cfg["startup_upstream_wait_s"]
    ready = upstream_ready(policy)
    while not ready and not stop.is_set() and time.monotonic() < deadline:
        stop.wait(1.0)
        ready = upstream_ready(policy)
    log("upstream", ready=ready)
    if ready and server.policy.c["resolve_uuids"]:
        server.resolver.refresh(server.policy, "start")
    sd_notify("READY=1")

    while not stop.wait(1.0):
        pass
    sd_notify("STOPPING=1")
    server.stopping.set()
    server.shutdown()
    server.server_close()
    if feed is not None:
        feed.join(3)
    log("stop")
    return 0


def main(argv: list[str]) -> int:
    args = argv[1:]
    if args and args[0] == "check-config":
        if len(args) > 2:
            print("Aufruf: signal_rpc_filter.py check-config [PFAD]", file=sys.stderr)
            return 2
        return check_config(args[1] if len(args) == 2 else CONFIG_PATH)
    if args and args != ["run"]:
        print("Aufruf: signal_rpc_filter.py [run | check-config [PFAD]]", file=sys.stderr)
        return 2
    return run(CONFIG_PATH)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
