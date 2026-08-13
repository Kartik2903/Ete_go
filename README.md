# Ete_go — Log Aggregator

A modular, concurrent log processing tool written in Go. Features a parallel pipeline for reading multiple log files, filtering entries, and visualizing results through a CLI or a real-time Web Dashboard. Includes Docker support, comprehensive tests, and detailed architecture documentation.

## Features

- **Concurrent Pipeline** — Reads multiple log files in parallel using Goroutines and the Fan-In pattern
- **Time Ordering** — Buffers and sorts log entries by timestamp for a unified chronological view
- **Flexible Filtering** — Filter logs by level (INFO, WARN, ERROR) or keywords
- **Web Dashboard** — Interactive real-time dashboard with SSE live updates and secure authentication
- **CLI Interface** — Command-line tool with statistics and export capabilities (JSON/Text)
- **Docker Support** — Multi-stage Dockerfile for lightweight Alpine-based deployment
- **Modular Design** — Clean separation of concerns across modules (Source, Parser, Filter, Ordering, Output)
- **Security** — Bcrypt password hashing, session management, CSRF protection, rate-limited login

## Prerequisites

- Go 1.18+
- Docker (optional, for containerized deployment)

## Quick Start

```bash
git clone https://github.com/Kartik2903/Ete_go.git
cd Ete_go
go mod download
```

### CLI Mode

```bash
go run ./cmd/logmerge --file logs/app.log --file logs/server.log --level WARN --stats
```

**Flags:**
- `--file` — Log file path (repeatable)
- `--level` — Minimum level: `INFO`, `WARN`, `ERROR`
- `--match` — Keyword filter
- `--stats` — Show aggregated statistics
- `--output` — Save to text file
- `--json` — Export as JSON
- `--config` — Load config from JSON file

### Web Dashboard

```bash
go run ./cmd/logmerge --file logs/app.log --file logs/server.log --web --port 8080 --password "secret" --viewer-password "viewer-secret"
```

Access at `http://localhost:8080`. Two built-in users: `admin` (full access) and `viewer` (read-only).

### Docker

```bash
docker build -t logaggregator .
docker run --rm -p 8080:8080 -v "$PWD/logs:/logs:ro" logaggregator \
  --file /logs/app.log --file /logs/server.log --web --port 8080 --password "secret"
```

## Testing

```bash
go test ./... -v
```

## Project Structure

```
cmd/logmerge/    — Entry point and CLI logic
internal/
├── auth/        — Bcrypt auth and session management
├── config/      — Configuration and JSON exports
├── fanin/       — Fan-in merge pattern
├── filter/      — Log filtering logic
├── models/      — Data structures (LogEvent, Storage)
├── ordering/    — Time-based sorting
├── output/      — Terminal coloring and file writing
├── parser/      — Log line parsing
├── pointers/    — Utility helpers
└── source/      — Concurrent multi-file reading
web/             — HTTP server, static assets, tests
ARCHITECTURE.md  — Detailed system design with Mermaid diagrams
```

## Author

**Kartik Dewnani**

