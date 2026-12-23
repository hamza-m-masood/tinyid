FROM golang:1.26-alpine AS build

ENV GOTOOLCHAIN=auto
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ cmd/
COPY internal/ internal/

ARG VERSION=dev
ARG COMMIT=none
ARG BUILD_DATE=unknown

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildDate=${BUILD_DATE}" \
    -o /out/goidc ./cmd/goidc

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=build /out/goidc /goidc

USER 65532:65532
EXPOSE 8080

ENTRYPOINT ["/goidc"]
CMD ["-config", "/etc/goidc/config.yaml"]
