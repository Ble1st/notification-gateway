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
