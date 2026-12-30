# Changelog

## [2.1.3] - 2026-12-30

- Abhängigkeiten aktualisiert.

## [2.1.2] - 2026-12-21

- HMAC-SHA256, Vergleich in konstanter Zeit und Zufall kommen aus dem Rust-Baukasten (Crate `baukasten`, rust-v0.1.1). Verhalten unverändert.
- Abhängigkeiten aktualisiert: chrono 0.4.46, tokio 1.54.2.

## [2.1.1] - 2026-12-10

- Abhängigkeiten aktualisiert: sha2 0.11, hmac 0.13, md-5 0.11, base64 0.23, getrandom 0.4.
- Geprüft mit minio-go gegen den laufenden Dienst.

## [2.1.0] - 2026-12-01

- Kennzahlen für Prometheus unter `/storr/metriken`, optional mit `STORR_METRIKEN_TOKEN` geschützt.
- Baut jetzt auch für Windows (SIGTERM nur unter Unix).
- Einzelprogramme für Linux, macOS und Windows am Release, Container auf ghcr.io und Docker Hub.
- Ausführliche Kommentare im Quelltext.

## [2.0.0] - 2026-12-01

- Neuschreiben in Rust (tokio + hyper), gleiches Ablageformat wie 1.x, Image 2,4 MB.

## [1.0.1] - 2026-12-01

- Go-Fassung, heute auf dem Zweig `go`.
