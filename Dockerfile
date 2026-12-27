FROM docker.io/library/golang:1.27.5-trixie AS builder

WORKDIR /app

COPY go.mod go.sum* ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /minimal-fxa-server .
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /fxa-user ./cmd/fxa-user

FROM docker.io/library/alpine:3.25.1

LABEL org.opencontainers.image.source=https://github.com/ahyattdev/minimal-fxa-server

COPY --from=builder /minimal-fxa-server /usr/local/bin/minimal-fxa-server
COPY --from=builder /fxa-user /usr/local/bin/fxa-user

EXPOSE 80

ENTRYPOINT ["/usr/local/bin/minimal-fxa-server"]
