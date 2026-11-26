FROM golang:1.26-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52 AS build
WORKDIR /src
COPY go.mod ./
COPY cmd/ cmd/
COPY internal/ internal/
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off
RUN go build -trimpath -buildvcs=false -ldflags="-s -w" -o /out/queue ./cmd/queue && \
    go build -trimpath -buildvcs=false -ldflags="-s -w" -o /out/rotate ./internal/auth/cmd/rotate

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
LABEL org.opencontainers.image.source="https://github.com/JaydipGabani/dependabot-queue"
COPY --from=build /out/queue /queue
COPY --from=build /out/rotate /rotate
USER 65532:65532
ENTRYPOINT ["/queue"]
