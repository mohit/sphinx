# Compile sphinxd with Go 1.25.14. CurvePreferences stays unset and
# GODEBUG is unset, so crypto/tls offers X25519MLKEM768 and still offers
# X25519, P-256, P-384, and P-521. The reverse proxy and the DynamoDB
# client both use that process default.
FROM golang:1.25.14 AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -mod=mod -trimpath -o /out/sphinxd .

# Debian trixie replaces buildpack-deps:xenial-curl. ca-certificates is
# the trust store for those Go TLS clients.
FROM debian:trixie-slim

RUN apt-get update \
	&& apt-get install -y --no-install-recommends ca-certificates \
	&& rm -rf /var/lib/apt/lists/*

RUN mkdir -p /etc/sphinx
WORKDIR /
COPY --from=build /out/sphinxd /usr/bin/sphinxd
COPY kvconfig.yml /kvconfig.yml

CMD ["sphinxd", "--config", "/etc/sphinx/sphinx.yaml"]
