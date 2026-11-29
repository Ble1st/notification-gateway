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

## Integrationstests

- `tests/integration_llm.py` — kombinierter Test mit dem llm-gateway: startet
  Mock-signal-cli (JSON-RPC), signal-broker, Mock-LLM-Upstream und llmproxy als
  echte Prozesse und prueft die Alarmkette End-to-End:

      python3 tests/integration_llm.py      # Exit 0 = ok
      # LLMPROXY=Pfad zu llmproxy.py (Default: ../llm-gateway/opt/privatius/llmproxy/llmproxy.py)

  Geprueft: Broker-Ping, Zustellung nur an den festen Empfaenger, direkter
  notify-Text, llmproxy-Alarm bei Auth-Fehler und Guardrail-Block (Injection)
  ueber Broker bis signal-cli, unbeeintraechtigter llmproxy-Normalbetrieb.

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


## Email-Gateway (Rust, Senden + read-only Empfangen)

`src/main.rs` = `email_broker` 1.0 — nach dem signal-broker-Muster:

- **Senden**: `{"op":"send","text":"...","level":"info|warn|alarm","subject":"..."}` —
  Empfänger stehen NUR in der Config (`recipients`), nie in der Anfrage.
  SMTP-Relay mit STARTTLS/TLS (rustls, Mozilla-Roots), AUTH LOGIN, Dot-Stuffing,
  Spool + Retry (7 Tage), Token-Bucket-Rate-Limit.
- **Empfangen** (nur lesend): `{"op":"overview","limit":N}` und `{"op":"read","uid":N}` —
  IMAP mit `BODY.PEEK` (kein \Seen, kein STORE/EXPUNGE), Anhänge werden nicht ausgeliefert.
- **Auth**: SO_PEERCRED-uid gegen `allowed_uids` (Default: nur Hermes, uid 1000).
- **Secrets**: `EMAIL_SECRETS_DIR` mit `smtp-password` / `imap-password`.
- **Audit** (stderr): inhaltsfrei — nur uid, Level, Länge, Fehlerart.

Tests: `cargo test --release --test email` — Mock-SMTP + Mock-IMAP, prueft
Ping, feste Empfaenger (Nachweis im Mock), Spool-Bestätigung, overview, read
(6 Checks, alles Rust, kein Python).

Deploy: `Containerfile.email` + Compose-Service `email-broker` (Secrets aus
`deploy/.env`, Egress ohne Squid: Host-nft-Allowlist — der Broker braucht nur
SMTP:587 und IMAPS:993 des eigenen Providers).
