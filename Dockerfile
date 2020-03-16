FROM golang:alpine AS builder

ENV GO111MODULE=on \
	CGO_ENABLED=0 \
	GOOS=linux \
	GOARCH=amd64
			
WORKDIR /build

COPY . .
RUN go mod download
RUN go build -o ip .

FROM scratch
COPY --from=builder /build/ip /go/bin/ip
EXPOSE 5432
ENTRYPOINT ["/go/bin/ip"]
			
