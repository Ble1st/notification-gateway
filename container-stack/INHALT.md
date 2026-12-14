# Inhalt von `container-stack/` (aktueller Stand, Container-Betrieb)

Deploy-Dateien im Container-Betrieb: Quadlets für signal-cli, signal-rpc-filter, signal-broker, email-gateway und Konfig-Beispiele.

Pfade entsprechen dem Ziel auf dem Server (`container-stack/usr/local/sbin/x` -> `/usr/local/sbin/x`,
`home/hermes/...` = Home des rootless-Nutzers hermes). Private Angaben sind durch Platzhalter in
spitzen Klammern ersetzt (`<BESITZER_NUMMER>`, `<SERVER_IP>`, …); Nutzer `besitzer` = uid 1000.
Automatisch erzeugt von `tools/oeffentlich-abgleich.py` im privaten Repo.

| Datei | Zweck (aus dem Dateikopf) |
|---|---|
| `home/hermes/.config/containers/systemd/email-gateway.container` | email-gateway (Rust) - Email-Kanal mit Signal-Freigabe |
| `home/hermes/.config/containers/systemd/signal-broker.container` | signal-broker (Rust) - Nachrichten an festen Empfaenger |
| `home/hermes/.config/containers/systemd/signal-cli.container` | signal-cli Daemon (Signal-Gateway-Konto) |
| `home/hermes/.config/containers/systemd/signal-rpc-filter.container` | signal-rpc-filter (Rust) - Filter vor signal-cli HTTP |
| `srv/hermes-stack/email-gateway.json` | socket": "/run/sockets/email-notify.sock", |
| `srv/hermes-stack/signal-broker.json` | recipient": "<BESITZER_NUMMER>", |
| `srv/hermes-stack/signal-rpc-filter.json` | listen": "127.0.0.1:8085", |
