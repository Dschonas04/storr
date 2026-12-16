# Storr

[English](README.md) · Deutsch

Kleiner S3-kompatibler Objektspeicher in Rust (tokio + hyper), statisch gebaut, Image 2,4 MB.
Gedacht als Ersatz für MinIO im Homelab: Nexora legt dort Anhänge ab, `mc` und `rclone` funktionieren ebenfalls.

## Was Storr kann

- Signature V4 (Authorization-Kopf und vorsignierte Adressen), auch gestückelt signierte Uploads (`aws-chunked`)
- Eimer anlegen, prüfen, auflisten, löschen; `?location`
- Objekte schreiben, lesen (mit `Range` und Bedingungen), Kopf, löschen, kopieren, Mehrfachlöschen
- ListObjects V1 und V2 mit Präfix, Trenner und Blättern
- Multipart-Uploads (anlegen, Teile, abschließen, abbrechen, auflisten); liegengebliebene werden nach 7 Tagen entfernt
- Zugänge mit Beschränkung auf bestimmte Eimer und optional nur Lesen

Bewusst nicht: Versionierung, Richtlinien, Replikation, serverseitige Verschlüsselung, Signature V2, Weboberfläche.
TLS übernimmt der vorgeschaltete Proxy (Caddy).

## Installation

Container (linux/amd64 und linux/arm64), gleich auf GitHub und Docker Hub:

```bash
docker pull ghcr.io/dschonas04/storr:latest   # oder dschohnas/storr:latest
```

| Tag | Inhalt |
|---|---|
| `latest`, `rust`, `2.1`, `2.1.0` | Rust-Fassung (aktuell) |
| `go`, `1.0`, `1.0.1` | Go-Fassung, Zweig `go`, gleiches Ablageformat |

Einzelprogramm ohne Container: unter [Releases](https://github.com/Dschonas04/storr/releases) für Linux (statisch, x86_64/arm64),
macOS (Intel/Apple) und Windows, Prüfsummen in `SHA256SUMS`.

```bash
tar xzf storr-2.1.0-x86_64-unknown-linux-musl.tar.gz
STORR_ZUGRIFF=admin STORR_GEHEIMNIS=$(openssl rand -hex 20) STORR_DATEN=./daten \
  ./storr-2.1.0-x86_64-unknown-linux-musl/storr
```

Beide Fassungen lesen denselben Datenordner, ein Wechsel ist nur ein Tausch des Programms.

## Betrieb

| Variable | Bedeutung | Vorgabe |
|---|---|---|
| `STORR_ZUGRIFF` / `STORR_GEHEIMNIS` | Hauptzugang, darf alles | |
| `STORR_SCHLUESSEL` | JSON-Datei mit weiteren Zugängen | |
| `STORR_DATEN` | Datenordner | `/daten` |
| `STORR_ADRESSE` | Lauschadresse | `:9000` |
| `STORR_REGION` | gemeldete Region | `us-east-1` |
| `STORR_MAX_GROESSE` | größtes Objekt in Bytes | 5 GiB |
| `STORR_METRIKEN_TOKEN` | Bearer-Token für `/storr/metriken`; leer = ohne Anmeldung | |

```json
[{"zugriff": "nexora-schau", "geheimnis": "…", "eimer": ["nexora-schau"], "nur_lesen": false}]
```

Ablage: `eimer/<name>/<ab>/<sha256(schlüssel)>` plus `.json` mit den Metadaten. Der Schlüssel landet nie im Dateinamen,
damit kann kein Schlüssel den Datenordner verlassen. Den Index hält Storr im Speicher und liest ihn beim Start ein.

Gesundheit: `GET /storr/gesund` (ohne Anmeldung), im Container `storr --gesund`.

Kennzahlen für Prometheus: `GET /storr/metriken` (seit 2.1.0). Anfragen, Bearbeitungszeit und übertragene Bytes je Methode
und Statusklasse, dazu Objekte und Bytes je Eimer. Mit `STORR_METRIKEN_TOKEN` nur mit `Authorization: Bearer <token>`.

```yaml
- job_name: storr
  scheme: https
  metrics_path: /storr/metriken
  authorization: { credentials_file: /etc/prometheus/storr-token }
  static_configs: [{ targets: ["192.168.1.10:9000"] }]
```

```bash
docker build -t storr .
docker run -d -p 127.0.0.1:9000:9000 -e STORR_ZUGRIFF=admin -e STORR_GEHEIMNIS=$(openssl rand -hex 20) -v storr:/daten storr
```

## Tests

```bash
cargo test                                   # Signatur (AWS-Testvektoren), Stücke, Speicher, Bereiche
STORR_TEST_ADRESSE=127.0.0.1:19000 go test ./kompat/...   # gegen laufenden Storr mit minio-go
```

`kompat/` prüft Storr von außen mit dem minio-go-Klienten, direkt und hinter einem TLS-Proxy.

## Lizenz

MIT
