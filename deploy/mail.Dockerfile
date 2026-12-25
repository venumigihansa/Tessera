FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/mail ./mcp-servers/mail

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/mail /mail
# Default policy; Compose mounts ./policies over it so edits apply live.
COPY --from=build /src/policies /policies
ENV MAIL_POLICY_DIR=/policies
EXPOSE 9001
USER nonroot:nonroot
HEALTHCHECK --interval=5s --timeout=3s --start-period=5s --retries=5 CMD ["/mail", "healthcheck"]
ENTRYPOINT ["/mail"]
