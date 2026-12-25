FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/agent ./agent && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/agent /agent
# Holds the agent's identity (ID + private key); Compose mounts a volume here.
COPY --from=build --chown=nonroot:nonroot /out/data /data
ENV AGENT_STATE_FILE=/data/agent-identity.json
EXPOSE 3000
USER nonroot:nonroot
HEALTHCHECK --interval=5s --timeout=3s --start-period=10s --retries=10 CMD ["/agent", "healthcheck"]
ENTRYPOINT ["/agent"]
