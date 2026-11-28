#!/bin/sh
# Bestehendes Signal-Geraet per QR verknuepfen (Linked Device, keine Registrierung).
# Aufruf: deploy/link-device.sh
# Voraussetzung: Compose-Stack gebaut (deploy/compose.yaml), auf dem Host: qrencode
# (optional, sonst wird nur die URI ausgegeben).
#
# Ablauf:
#   1. signal-cli link erzeugt eine tsdevice:/-URI im State-Volume (deploy/state/signal-cli)
#   2. URI als QR im Terminal anzeigen
#   3. Signal-App auf dem Telefon: Einstellungen -> Geraeteverknuepfungen -> Geraet hinzufuegen
#   4. QR scannen, die Geraetedaten landen im Volume — danach signal-cli starten
set -eu
cd "$(dirname "$0")"
NAME="${1:-privatius-notification}"

echo "Erzeuge Verknuepfungs-URI (signal-cli link) ..."
URI="$(podman compose run --rm --no-deps signal-cli \
    /bin/sh -c 'java -jar /opt/signal-cli.jar --config /var/lib/signal-cli link --name "$1"' \
    sh "$NAME" 2>&1 | grep -o 'tsdevice:/?[^\"]*' | head -1)"

if [ -z "$URI" ]; then
    echo "FEHLER: keine tsdevice:-URI erhalten." >&2
    exit 1
fi

if command -v qrencode >/dev/null 2>&1; then
    echo "QR scannen mit der Signal-App (Einstellungen -> Geraeteverknuepfungen):"
    qrencode -t UTF8 "$URI"
else
    echo "qrencode fehlt — URI stattdessen in einen QR-Generator (lokal!) stecken:"
    echo "$URI"
fi
echo "Danach starten:  podman compose up -d"
