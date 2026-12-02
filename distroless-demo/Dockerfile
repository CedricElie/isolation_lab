FROM docker.io/library/golang:1.23-alpine AS builder
WORKDIR /src
COPY main.go .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o /demo-app main.go

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /demo-app /demo-app
ENTRYPOINT ["/demo-app"]
