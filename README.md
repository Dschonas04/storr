# Storr

Kleiner S3-kompatibler Objektspeicher in Go, ohne Abhängigkeiten außer der Standardbibliothek.
Gedacht als Ersatz für MinIO im Homelab: Nexora legt dort Anhänge ab, `mc` und `rclone` funktionieren ebenfalls.

> Dies ist die Go-Fassung (1.x, Zweig `go`). Aktuell ist die Rust-Fassung auf `main` (2.x); beide nutzen dasselbe Ablageformat.

## Installation

```bash
docker pull ghcr.io/dschonas04/storr:go   # oder dschohnas/storr:go
```

Einzelprogramme für Linux, macOS und Windows (amd64, arm64) unter [Releases](https://github.com/Dschonas04/storr/releases) (v1.x).

## Was Storr kann

- Signature V4 (Authorization-Kopf und vorsignierte Adressen), auch gestückelt signierte Uploads (`aws-chunked`)
- Eimer anlegen, prüfen, auflisten, löschen; `?location`
- Objekte schreiben, lesen (mit `Range` und Bedingungen), Kopf, löschen, kopieren, Mehrfachlöschen
- ListObjects V1 und V2 mit Präfix, Trenner und Blättern
- Multipart-Uploads (anlegen, Teile, abschließen, abbrechen, auflisten); liegengebliebene werden nach 7 Tagen entfernt
- Zugänge mit Beschränkung auf bestimmte Eimer und optional nur Lesen

Bewusst nicht: Versionierung, Richtlinien, Replikation, serverseitige Verschlüsselung, Signature V2, Weboberfläche.
TLS übernimmt der vorgeschaltete Proxy (Caddy).

## Betrieb

| Variable | Bedeutung | Vorgabe |
|---|---|---|
| `STORR_ZUGRIFF` / `STORR_GEHEIMNIS` | Hauptzugang, darf alles | |
| `STORR_SCHLUESSEL` | JSON-Datei mit weiteren Zugängen | |
| `STORR_DATEN` | Datenordner | `/daten` |
| `STORR_ADRESSE` | Lauschadresse | `:9000` |
| `STORR_REGION` | gemeldete Region | `us-east-1` |
| `STORR_MAX_GROESSE` | größtes Objekt in Bytes | 5 GiB |

```json
[{"zugriff": "nexora-schau", "geheimnis": "…", "eimer": ["nexora-schau"], "nur_lesen": false}]
```

Ablage: `eimer/<name>/<ab>/<sha256(schlüssel)>` plus `.json` mit den Metadaten. Der Schlüssel landet nie im Dateinamen,
damit kann kein Schlüssel den Datenordner verlassen. Den Index hält Storr im Speicher und liest ihn beim Start ein.

Gesundheit: `GET /storr/gesund` (ohne Anmeldung), im Container `storr -gesund`.

## Tests

```bash
go test .                                   # Signatur (AWS-Testvektoren), Stücke, Speicher
STORR_TEST_ADRESSE=127.0.0.1:19000 go test ./kompat/...   # gegen laufenden Storr mit minio-go
```
