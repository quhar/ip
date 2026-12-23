# ip

Stateless HTTP service for public IP inspection, reverse DNS (`PTR`), GeoIP Country/ASN lookup (keyless DB-IP Lite MMDBs), and IANA-bootstrapped RDAP WHOIS queries.

## Endpoints

All endpoints return human-readable plain text (`key: value` or single value) by default, and return formatted JSON when `?format=json`, `?json`, or `Accept: application/json` is supplied:

| Endpoint | Description |
| :--- | :--- |
| `GET /` | Caller's IP address (`X-Forwarded-For` / `X-Real-IP` / `RemoteAddr`) |
| `GET /details` / `GET /details/{ip}` | IP family, scope, HTTP/TLS version (`X-Client-Proto` / `X-Client-TLS`), `PTR`, ASN/prefix, country, and `User-Agent` |
| `GET /country` / `GET /country/{ip}` | ISO country code (and country name in JSON) |
| `GET /asn` / `GET /asn/{ip}` | Autonomous System Number and organization (plus BGP prefix in JSON) |
| `GET /ptr` / `GET /ptr/{ip}` | Reverse DNS `PTR` hostname (10-minute bounded in-memory cache) |
| `GET /whois` / `GET /whois/{ip}` (`GET /rdap/{ip}`) | Authoritative RIR RDAP lookup (ARIN, RIPE NCC, APNIC, LACNIC, AFRINIC; 6-hour prefix-aware cache) |
| `GET /healthz` | Liveness probe (`ok`) |

## Flags & Environment Variables

| Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `-port` | `PORT` | `5432` | TCP port to listen on |
| `-country-db` | `COUNTRY_DB` | `/data/country.mmdb` | Path to Country MMDB database |
| `-asn-db` | `ASN_DB` | `/data/asn.mmdb` | Path to ASN MMDB database |
| `-rdap-ipv4` | `RDAP_IPV4_BOOTSTRAP` | `/data/rdap-ipv4.json` | Path to IANA RDAP IPv4 bootstrap JSON |
| `-rdap-ipv6` | `RDAP_IPV6_BOOTSTRAP` | `/data/rdap-ipv6.json` | Path to IANA RDAP IPv6 bootstrap JSON |

## Docker

The multi-stage [Dockerfile](Dockerfile) runs `go vet` and `go test -race ./...`, compiles a static binary, fetches the current keyless DB-IP Lite Country/ASN MMDB files and IANA RDAP bootstrap files, and packages everything into a non-root (`65532:65532`), `--read-only`-compatible `FROM scratch` image published at `ghcr.io/quhar/ip:latest`:

```bash
docker run --rm --read-only -p 127.0.0.1:5432:5432 ghcr.io/quhar/ip:latest
```

## Development, CI/CD & Updates

```bash
go vet ./...
go test -race -v ./...
```

- **`.github/workflows/ci.yml`**: Builds the container image, runs end-to-end `--read-only` smoke tests, and pushes `ghcr.io/quhar/ip:latest` using `GITHUB_TOKEN` on pushes to `main`/`master`, tags (`v*`), and every Monday at 03:00 UTC (`--pull --no-cache` to refresh Go, CA certificates, DB-IP MMDBs, and IANA RDAP bootstrap data).
- **`.github/dependabot.yml` / `renovate.json`**: Tracks weekly Go module, Docker base image, and GitHub Actions updates.
