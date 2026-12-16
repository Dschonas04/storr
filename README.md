# Storr

English · [Deutsch](README.de.md)

[![Release](https://img.shields.io/github/v/release/Dschonas04/storr?style=flat-square)](https://github.com/Dschonas04/storr/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)
[![Image](https://img.shields.io/badge/ghcr.io-dschonas04%2Fstorr-2496ED?style=flat-square&logo=docker&logoColor=white)](https://github.com/Dschonas04/storr/pkgs/container/storr)

A small S3-compatible object store in Rust (tokio + hyper), statically linked, 2.4 MB image.
Built as a MinIO replacement for a homelab: Nexora stores its attachments there, and `mc` and
`rclone` work as well.

## What Storr does

- Signature V4 (Authorization header and presigned URLs), including chunked signed uploads (`aws-chunked`)
- Create, check, list and delete buckets; `?location`
- Put, get (with `Range` and conditions), head, delete, copy and multi-delete objects
- ListObjects V1 and V2 with prefix, delimiter and pagination
- Multipart uploads (create, parts, complete, abort, list); abandoned ones are removed after 7 days
- Access keys limited to certain buckets and optionally read-only

Left out on purpose: versioning, policies, replication, server-side encryption, Signature V2,
web interface. TLS is done by a reverse proxy in front (e.g. Caddy).

## Installation

Container (linux/amd64 and linux/arm64), the same on GitHub and Docker Hub:

```bash
docker pull ghcr.io/dschonas04/storr:latest   # or dschohnas/storr:latest
```

| Tag | Content |
|---|---|
| `latest`, `rust`, `2.1`, `2.1.0` | Rust version (current) |
| `go`, `1.0`, `1.0.1` | Go version, branch `go`, same storage format |

Single binary without a container: see [Releases](https://github.com/Dschonas04/storr/releases)
for Linux (static, x86_64/arm64), macOS (Intel/Apple) and Windows, checksums in `SHA256SUMS`.

```bash
tar xzf storr-2.1.0-x86_64-unknown-linux-musl.tar.gz
STORR_ZUGRIFF=admin STORR_GEHEIMNIS=$(openssl rand -hex 20) STORR_DATEN=./daten \
  ./storr-2.1.0-x86_64-unknown-linux-musl/storr
```

Both versions read the same data folder, switching is just swapping the binary.

## Running

| Variable | Meaning | Default |
|---|---|---|
| `STORR_ZUGRIFF` / `STORR_GEHEIMNIS` | Main access key and secret, may do everything | |
| `STORR_SCHLUESSEL` | JSON file with more access keys | |
| `STORR_DATEN` | Data folder | `/daten` |
| `STORR_ADRESSE` | Listen address | `:9000` |
| `STORR_REGION` | Reported region | `us-east-1` |
| `STORR_MAX_GROESSE` | Largest object in bytes | 5 GiB |
| `STORR_METRIKEN_TOKEN` | Bearer token for `/storr/metriken`; empty = no auth | |

```json
[{"zugriff": "reader", "geheimnis": "…", "eimer": ["backups"], "nur_lesen": true}]
```

(`zugriff` = access key, `geheimnis` = secret, `eimer` = buckets, `nur_lesen` = read-only.)

Storage layout: `eimer/<name>/<ab>/<sha256(key)>` plus a `.json` with the metadata. The object
key never ends up in a file name, so no key can escape the data folder. Storr keeps the index
in memory and reads it on start.

Health: `GET /storr/gesund` (no auth), inside the container `storr --gesund`.

Prometheus metrics: `GET /storr/metriken` (since 2.1.0). Requests, latency and transferred
bytes per method and status class, plus objects and bytes per bucket. With
`STORR_METRIKEN_TOKEN` only with `Authorization: Bearer <token>`.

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
cargo test                                   # signature (AWS test vectors), chunks, storage, ranges
STORR_TEST_ADRESSE=127.0.0.1:19000 go test ./kompat/...   # against a running Storr with minio-go
```

`kompat/` tests Storr from the outside with the minio-go client, directly and behind a TLS proxy.

## License

MIT
