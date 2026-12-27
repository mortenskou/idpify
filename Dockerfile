# The build stage runs on the build machine's platform and cross-compiles for
# the target, so a multi-platform build needs no emulation.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
ARG TARGETOS TARGETARCH VERSION=dev
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w -X main.version=$VERSION" -o /idpify .

FROM scratch
ARG VERSION=dev
LABEL org.opencontainers.image.source="https://github.com/mortenskou/idpify" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.description="Test identity provider (OIDC + SAML). Not for production."
COPY --from=build /idpify /idpify
COPY LICENSE /LICENSE
# The default -config is config.json in the working directory, so a file
# mounted at /idp/config.json is read without arguments, and IDPIFY_CONFIG
# works without a mount (passing -config as well would be refused).
WORKDIR /idp
EXPOSE 8080
ENTRYPOINT ["/idpify"]
