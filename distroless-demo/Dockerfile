FROM docker.io/library/golang:1.23-alpine AS builder
WORKDIR /src
COPY main.go .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o /demo-app main.go

FROM registry.access.redhat.com/ubi9/ubi-micro:latest
# Strip shells to enforce a true distroless-style minimal RHEL UBI userland
RUN rm -f /bin/sh /usr/bin/bash /usr/bin/sh
COPY --from=builder /demo-app /demo-app
USER 65532:65532
ENTRYPOINT ["/demo-app"]
