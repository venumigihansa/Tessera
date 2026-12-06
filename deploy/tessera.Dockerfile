FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/tessera ./tessera/cmd/tessera

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/tessera /tessera
EXPOSE 8080
USER nonroot:nonroot
HEALTHCHECK --interval=5s --timeout=3s --start-period=5s --retries=5 CMD ["/tessera", "healthcheck"]
ENTRYPOINT ["/tessera"]
