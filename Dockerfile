FROM --platform=$BUILDPLATFORM mirror.gcr.io/library/golang:1.27.5-alpine AS build
ARG TARGETOS TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w -X github.com/tugrahq/tugra/internal/version.Version=${VERSION}" -o /tugra ./cmd/tugra

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /tugra /tugra
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/tugra"]
