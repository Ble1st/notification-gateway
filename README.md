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

## Rootless-Container (signal-cli inklusive)

- `Containerfile.signal-cli` — Image `localhost/signal-cli:0.14.2` (JRE 21,
  signal-cli von GitHub-Releases, Version als Build-Arg gepinnt)
- `Containerfile.gateway` — Image `localhost/notification-gateway:1.0`
  (broker, rpc-filter, notify-Client)
- `deploy/notification.pod` + `deploy/*.container` — Quadlet-Pod: signal-cli,
  signal-rpc-filter und signal-broker teilen sich Netz-Namespace und User-Mapping.
  Damit bleiben die Loopback-Kette (8085 → 8086) und die SO_PEERCRED-Auth
  des Brokers ohne Code-Änderung gültig.
- Socket-Verzeichnis `/run/sockets` wird per Volume geteilt (auch mit dem
  llm-gateway-Container für `notify.sock`).
- `privatius-alarm-fallback` bleibt ein Host-Oneshot (Path-Unit beobachtet das
  Marker-Verzeichnis, das der Broker per Volume beschreibt) — er braucht als
  einziger eigene Netz-Freigabe zum ntfy-Server.
- Egress ohne Proxy/Squid: Host-nft-Allowlist pro uid des podman-Users;
  signal-cli braucht nur die Signal-Server, der Rest der Pod-Dienste keine Egress.

