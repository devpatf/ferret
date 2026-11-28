# Multi-stage release build: web UI → Go binary → distroless runtime.
#   docker build -f deploy/Dockerfile --build-arg VERSION=v1.0.0 -t ferret .
ARG GO_VERSION=1.27
ARG NODE_VERSION=22

FROM node:${NODE_VERSION}-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
COPY internal/webui/dist /src/internal/webui/dist
RUN npm run build

FROM golang:${GO_VERSION}-alpine AS build
ARG VERSION=dev
ARG COMMIT=
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/internal/webui/dist/app internal/webui/dist/app
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X github.com/devpatf/ferret/internal/buildinfo.Version=${VERSION} -X github.com/devpatf/ferret/internal/buildinfo.Commit=${COMMIT}" \
      -o /out/ferret ./cmd/ferret

FROM busybox:1.37 AS datadir
RUN mkdir -p /var/lib/ferret && chown 65532:65532 /var/lib/ferret && chmod 700 /var/lib/ferret

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=datadir --chown=65532:65532 /var/lib/ferret /var/lib/ferret
COPY --from=build /out/ferret /usr/bin/ferret
USER nonroot:nonroot
VOLUME ["/var/lib/ferret"]
EXPOSE 2222 8080
ENTRYPOINT ["/usr/bin/ferret"]
CMD ["server", "--config", "/etc/ferret/ferret.yaml"]
