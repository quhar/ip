FROM golang:latest AS builder

WORKDIR /build

COPY go.mod go.sum ./
RUN go mod download

COPY *.go ./
RUN go vet ./... && go test -v -race ./...
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/ip .

# Fetch keyless DB-IP Lite MMDB databases (current month, falling back to previous month)
# and IANA RDAP bootstrap files so they are baked into the image and refreshed on every build.
RUN mkdir -p /out/data && \
    Y=$(date -u +%Y) && M=$(date -u +%m) && M_NUM=${M#0} && \
    CUR_YM="${Y}-${M}" && \
    if [ "$M" = "01" ]; then \
      PREV_YM="$((Y - 1))-12"; \
    else \
      PREV_YM=$(printf "%s-%02d" "$Y" "$((M_NUM - 1))"); \
    fi && \
    fetch_dbip() { \
      name=$1; dest=$2; \
      for ym in "$CUR_YM" "$PREV_YM"; do \
        url="https://download.db-ip.com/free/${name}-${ym}.mmdb.gz"; \
        echo "Fetching ${url}..."; \
        if curl -fsSL "$url" | gunzip -c > "$dest" && [ -s "$dest" ]; then \
          return 0; \
        fi; \
      done; \
      echo "Failed to fetch ${name}" >&2; \
      return 1; \
    } && \
    fetch_dbip dbip-country-lite /out/data/country.mmdb && \
    fetch_dbip dbip-asn-lite /out/data/asn.mmdb && \
    curl -fsSL https://data.iana.org/rdap/ipv4.json -o /out/data/rdap-ipv4.json && \
    curl -fsSL https://data.iana.org/rdap/ipv6.json -o /out/data/rdap-ipv6.json

FROM scratch

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /out/data /data
COPY --from=builder /out/ip /usr/local/bin/ip

USER 65532:65532
EXPOSE 5432

ENTRYPOINT ["/usr/local/bin/ip"]
