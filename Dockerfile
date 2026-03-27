FROM golang:1.24 AS build

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /out/logmerge ./cmd/logmerge

FROM alpine:3.21

WORKDIR /app

RUN adduser -D -H -u 10001 appuser

COPY --from=build /out/logmerge /app/logmerge
COPY --from=build /src/web /app/web

USER appuser

EXPOSE 8080

ENTRYPOINT ["/app/logmerge"]
