# notification-gateway

Der Nachrichten-/Signal-Kanal der privatius-hermes-Installation auf `privatius-aicore`:
signal-broker („Text an festen Empfänger"), der RPC-Filter vor signal-cli, der
notify-Client und der inhaltsfreie Alarm-Rückfallkanal.

Übernommen aus `Ble1st/privatius-hermes` (Stand 2026-11-24):

- `opt/privatius/signal-broker/` — `signal_broker.py` (uid sigbroker, „nur Text an
  festen Empfänger", Spool, Alarm-Quarantäne) + `alarm-fallback.json.example`
- `opt/privatius/signal-rpc-filter/` — `signal_rpc_filter.py` (Filter vor der
  signal-cli JSON-RPC) + `signal-rpc-filter.json.example`
- `sbin/privatius-wochenbericht` — Wochenbericht per Signal (+ `systemd/privatius-wochenbericht.service`, `systemd/timers/`)
- `sbin/privatius-signal-setpin` — Signal-PIN setzen
- `sbin/notify` — Client für signal-broker (Ziel: `/usr/local/bin/notify`)
- `sbin/privatius-alarm-fallback` — zweiter, inhaltsfreier Alarmkanal per ntfy
- `systemd/` — Units: `signal-broker`, `signal-rpc-filter`, `signal-cli-daemon`,
  `privatius-alarm-fallback` (+ `.path`), Sockets, Drop-ins
- `systemd/sysusers/privatius-sigfilter.conf`, `systemd/tmpfiles/privatius-signal-attachments.conf`

Keine Secrets: Empfängernummern und Tokens liegen nur auf dem Server
(systemd-creds bzw. `/etc/privatius/`), hier nur als Pfad oder `.example`.
Hintergrund: `privatius-hermes/docs/03-dienste.md`, `docs/14-notfallplan.md`.


## Stand auf privatius-aicore (2026-12-14): `container-stack/`

Die Deploy-Dateien des laufenden Betriebs liegen unter **`container-stack/`** (Zielpfade wie auf dem Server,
Liste in `container-stack/INHALT.md`): Quadlets für `signal-cli`, `signal-rpc-filter`, `signal-broker` und
`email-gateway` (`home/hermes/.config/containers/systemd/`) sowie ihre Konfigurationen
(`srv/hermes-stack/*.json`, Nummern/Adressen als Platzhalter).

Hinweise aus dem Betrieb:
- Der signal-broker kürzt Nachrichten auf `max_len` 2000 Zeichen und unterdrückt Wiederholungen (600 s). Alle
  Meldungen mit Freigabe-Codes (Server-Aktionen, Pentest, Skills, Python-Pakete, GroupAlarm) stellen den Code
  deshalb an den Anfang.
- Root-Dienste melden über Spool-Ordner an `privatius-health`, das an den Broker weitergibt (bei Ausfall Mail) —
  siehe [privatius-tui](https://github.com/Ble1st/privatius-tui).

## Rust-Portierung (dieses Repository)

Alle Funktionen sind als Rust-Portierung unter `src/` vorhanden (drop-in zu
den Python-Originalen: gleiche Konfiguration, Sockets, Protokolle und Logs):

- `src/bin/signal_broker.rs` ← `opt/privatius/signal-broker/signal_broker.py`
- `src/bin/signal_rpc_filter.rs` ← `opt/privatius/signal-rpc-filter/signal_rpc_filter.py`
- `src/bin/notify.rs` ← `sbin/notify`
- `src/bin/privatius_alarm_fallback.rs`, `src/bin/privatius_signal_setpin.rs`,
  `src/bin/privatius_wochenbericht.rs` ← gleichnamige `sbin/`-Skripte
- Bibliothek `nwg` (`src/lib.rs`): gemeinsame Bausteine — JSON-Zeilen-Log
  (`nwg::log`), strenger JSON-Parser ohne Duplikat-Schluessel
  (`nwg::strict_json`), Geheimnis-Redaktion (`nwg::redact`), Koeder/
  Honeytokens (`nwg::koeder`), Unix-Hilfen wie `SO_PEERCRED`, LineReader und
  systemd-Socket-Activation (`nwg::unix`).

Bauen und testen:

    cargo build --release
    cargo test --lib
    cargo doc --open        # Rustdoc: Schnittstelle zu signal-cli, Broker-Protokoll, Email-Kanal

Die Rustdocs sind fuehrend: `src/lib.rs` dokumentiert die komplette
signal-cli-Schnittstelle (JSON-RPC zeilenweise ueber den Unix-Socket,
JSON-RPC ueber HTTP `/api/v1/rpc`, SSE-Ereignisstrom `/api/v1/events` und
die Bestaetigungssemantik `send_confirmed` = Antwort mit `"type":"SUCCESS"`).

## Email-Kanal (email-gateway, neu)

`src/bin/email_gateway.rs` — zweiter Nachrichtenkanal: E-Mail senden und
empfangen mit **Signal-Freigabe** und Lese-Schnittstelle fuer Hermes:

1. **Senden nur nach Signal-Freigabe.** Hermes/Programme beantragen am
   Notify-Socket `/run/email-gateway/notify.sock`
   (`{"op":"mail","to":...,"subject":...,"text":...}`), der Gateway prueft
   `allowed_to`, legt den Entwurf mit 6-Zeichen-Token ab und stellt ueber den
   signal-broker die Freigabe-Anfrage ans Handy. Der Besitzer antwortet per
   Signal (`/jaemail <token>` / `/neinemail <token>`); die Antwort kommt ueber den
   Lese-Feed des signal-rpc-filter zurueck. Erst `/jaemail` fuehrt zum SMTP-Versand
   (lettre, STARTTLS/rustls), `/neinemail` oder Timeout verwerfen.
2. **Empfangen (IMAP, UID-Tracking) und Weitergabe:** Mails erlaubter
   Absender (`allowed_from`) werden an den signal-broker weitergegeben (Betreff
   „ALARM/WARN“ → level warn) — E-Mail aufs Handy via Signal. Anhaenge werden
   verworfen (nur Anzahl im Log).
3. **Hermes kann lesen:** derselbe Inhalt erscheint als JSON-Zeile auf dem
   Feed-Socket `/run/email-gateway/feed.sock`
   (`{"jsonrpc":"2.0","method":"mail","params":{"from","subject","text","ts"}}`,
   read-only, `SO_PEERCRED` auf `feed_user`, wie der rebootd-Feed).
4. **Wiederholung:** `{"op":"inject","path":...}` bzw. `--inject-mail DATEI`
   verarbeitet eine gespeicherte EML wie eine empfangene Mail (IMAP-Ausfall,
   Tests).

5. **Posteingang abfragen (v1.3.0):** `{"op":"posteingang","anzahl":5}` am Notify-Socket liefert
   die letzten erlaubten Mails (geschwaerzt, hoechstens 20, `<state>/posteingang.json`). Lesen darf
   nur die uid aus `inbox_uid` (`SO_PEERCRED`); ohne Eintrag niemand. Fehlt bei `op: mail` das
   Feld `to`, gilt der einzige Eintrag aus `allowed_to`.

6. **Hinweis bei verworfenen Mails (v1.3.1):** Kommt eine Mail von einem fremden Absender, meldet der
   Gateway Absender und die ersten 100 Zeichen (geschwaerzt, einzeilig) per Signal, hoechstens 5 pro
   Stunde. Hermes-Feed und Posteingang bekommen davon nichts.

Konfiguration: `opt/privatius/email-gateway/email-gateway.json.example`
(Ziel `/etc/privatius/email-gateway.json`), Passwort als systemd-Credential
`email-password` (nie im Repo). Units: `systemd/email-gateway.service` und
`systemd/sockets/email-gateway-{notify,feed}.socket`.

## Integrationstests

- `tests/integration_llm.py` — kombinierter Test mit dem llm-gateway: startet
  Mock-signal-cli (JSON-RPC), signal-broker, Mock-LLM-Upstream und llmproxy als
  echte Prozesse und prueft die Alarmkette End-to-End:

      python3 tests/integration_llm.py      # Exit 0 = ok
      # LLMPROXY=Pfad zu llmproxy.py (Default: ../llm-gateway/opt/privatius/llmproxy/llmproxy.py)

  Geprueft: Broker-Ping, Zustellung nur an den festen Empfaenger, direkter
  notify-Text, llmproxy-Alarm bei Auth-Fehler und Guardrail-Block (Injection)
  ueber Broker bis signal-cli, unbeeintraechtigter llmproxy-Normalbetrieb.
  `SIGNAL_BROKER_CMD` zeigt auf die Rust-Binary (Default `target/release/signal-broker`).

- `tests/smoke_rpc_filter.py` — 15 Pruefungen gegen die Rust-Binary des
  RPC-Filters mit Mock-signal-cli (HTTP/SSE):

      python3 tests/smoke_rpc_filter.py [PFAD_ZUM_BINARY]

- `tests/integration_email.py` — Email-Kette mit Mock-Broker, Mock-SMTP und
  Mock-Filter-Feed: Freigabe-Loop (JA/NEIN/Timeout-Pfade), Empfaenger-Auswahl,
  Weitergabe empfangener Mails an Signal, Hermes-Lese-Feed, inject:

      python3 tests/integration_email.py [PFAD_ZUM_BINARY]

## Rootless-Container (Podman-Quadlet, aktueller Betrieb auf privatius-aicore)

Seit 2026-11-30 laufen alle Dienste als Quadlets im gemeinsamen Pod `hermes-gateway`
(Pod-Definition im llm-gateway-Repo unter `deploy/quadlet/hermes-gateway.pod`), User `hermes`,
Daten unter `/srv/hermes-stack`:

- `deploy/quadlet/signal-cli.container` — Image `localhost/signal-cli:0.14`
- `deploy/quadlet/signal-rpc-filter.container`, `signal-broker.container`,
  `email-gateway.container` — ein gemeinsames Image `localhost/notification-gateway-rust`
  (email-gateway `1.3.1`, die beiden anderen noch `1.2.2`),
  Binary per `--entrypoint` gewaehlt; `ReadOnly`, `DropCapability=all`, `no-new-privileges`
- Ablage: `~hermes/.config/containers/systemd/`, dann `systemctl --user daemon-reload`

Images bauen:

    podman build -f Containerfile.rust -t localhost/notification-gateway-rust:1.3.1 .
    # signal-cli 0.14.10 (Java 25) ohne Netz im Build: Tarball vorher als signal-cli.tar.gz ablegen
    curl -fsSLo signal-cli.tar.gz https://github.com/AsamK/signal-cli/releases/download/v0.14.10/signal-cli-0.14.10.tar.gz
    podman build -f Containerfile.signal-cli.fq -t localhost/signal-cli:0.14 .

**Freigabe-Feed im Container (v1.2.1):** `signal-rpc-filter` bekommt den Lese-Feed auf dem Host
per systemd-Socket-Aktivierung. Im Container geht das nicht: Ein von systemd ausserhalb angelegter
Socket ist fuer `container_t` unter SELinux nicht erreichbar. Deshalb gibt es die Option
`"feed_socket": "/run/sockets/rpc-filter-feed.sock"`. Der Filter bindet den Socket dann selbst
(0666, Zugriff weiter nur fuer `feed_user` per SO_PEERCRED, hier `sigbroker`). Im email-gateway
`confirm_socket` auf denselben Pfad setzen. Ohne diesen Feed bleiben E-Mail-Freigaben (`/jaemail` / `/neinemail`)
ohne Wirkung.

Fremde Prozesse koennen ueber `notify.sock` (signal-broker) Nachrichten an den festen
Empfaenger schicken — u. a. nutzt der root-Dienst `privatius-seal` (privatius-hermes) das,
um Einmal-Codes fuer `/weiter` (NOTAUS aufheben) zuzustellen, ohne dass Hermes sie sieht.

## Rootless-Container (Compose, signal-cli inklusive)

- `Containerfile.signal-cli` — Image `localhost/signal-cli:0.14.2` (JRE 21,
  signal-cli von GitHub-Releases, Version als Build-Arg gepinnt)
- `Containerfile.gateway` — Image `localhost/notification-gateway:1.0`
  (broker, rpc-filter, notify-Client)
- `deploy/compose.yaml` — signal-cli, signal-rpc-filter und signal-broker im
  gemeinsamen Compose-Netz: 127.0.0.1:8086 (signal-cli HTTP) bleibt nur im
  Compose-Netz erreichbar, Hermes erreicht nur den Filter auf 8085.
  Alle Prozesse laufen als interner uid 1000 mit identischem Rootless-Mapping,
  damit bleiben die Loopback-Kette und die SO_PEERCRED-Auth des Brokers
  ohne Code-Änderung gültig.
- Secrets liegen als `deploy/.env` neben der Compose-Datei (nie im Repo, siehe
  `.gitignore` und `deploy/.env.example`): `SIGNAL_ACCOUNT`, `SIGNAL_CLI_VERSION`.
  Empfänger stehen in `deploy/signal-broker.json` (Server-only, ebenfalls ignoriert).
- Socket-Verzeichnis `deploy/run/sockets` wird per Volume geteilt (auch mit dem
  llm-gateway-Container für `notify.sock`).
- `privatius-alarm-fallback` bleibt ein Host-Oneshot (Path-Unit beobachtet das
  Marker-Verzeichnis `deploy/run/privatius-alarm-fallback`, das der Broker per
  Volume beschreibt) — er braucht als einziger eigene Netz-Freigabe zum ntfy-Server.
- Egress ohne Proxy/Squid: Host-nft-Allowlist pro uid des Compose-Users;
  signal-cli braucht nur die Signal-Server, der Rest der Dienste keine Egress.

### Geraet einrichten (QR, ohne Registrierung)

signal-cli laeuft als **Linked Device** des bestehenden Signal-Accounts — keine
Registrierung per SMS, keine Nummern-Umschaltung am Telefon:

    podman compose build          # einmalig
    deploy/link-device.sh         # QR erzeugen (qrencode) und mit der App scannen
    podman compose up -d          # danach starten

`link-device.sh` ruft `signal-cli link` in einem Wegwerf-Container mit dem
State-Volume (`deploy/state/signal-cli`) auf, zeigt die `tsdevice:/`-URI als QR
und legt danach die Geraetedaten im Volume ab. In der Signal-App:
Einstellungen → Geraeteverknuepfungen → Geraet hinzufuegen. Nach dem Start
erhaelt der Daemon den Account per `-a $SIGNAL_ACCOUNT` aus der `.env`.
Das verknuepfte Geraet nach Bedarf in der App wieder entfernen — Ablaufung
(links die alte Session) uebernimmt der Server.


Der aeltere Einzel-Broker `email_broker` wurde durch den Email-Kanal
`email-gateway` (siehe oben) ersetzt.
