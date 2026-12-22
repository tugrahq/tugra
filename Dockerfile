# The panel is built once, for every target platform: its files do not depend on
# the CPU. The lock file pins every package and install scripts do not run.
FROM --platform=$BUILDPLATFORM mirror.gcr.io/library/node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS panel
WORKDIR /src/web
COPY web/package.json web/package-lock.json web/.npmrc ./
RUN npm ci --ignore-scripts
COPY web/index.html web/tsconfig.json web/vite.config.ts ./
COPY web/src ./src
# The build writes to ../internal/panel/dist.
RUN npm run build

FROM --platform=$BUILDPLATFORM mirror.gcr.io/library/golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
ARG TARGETOS TARGETARCH
ARG VERSION=dev
ARG COMMIT=
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY --from=panel /src/internal/panel/dist ./internal/panel/dist
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w -X github.com/tugrahq/tugra/internal/version.Version=${VERSION} -X github.com/tugrahq/tugra/internal/version.Commit=${COMMIT}" -o /tugra ./cmd/tugra

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
LABEL org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /tugra /tugra
COPY LICENSE NOTICE THIRD_PARTY_LICENSES.md /licenses/
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/tugra"]
