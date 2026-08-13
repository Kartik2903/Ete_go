# Ete_go — Log Aggregator

A modular, concurrent log processing tool written in Go. Reads multiple log files in parallel using a goroutine-per-file fan-in pipeline, merges entries chronologically, filters by level/keyword/regex, and outputs to a color-coded CLI or a real-time web dashboard with role-based authentication, SSE live streaming, and admin analytics.

## Features

### Concurrent Log Pipeline
- **Goroutine-per-file reading** — Each log file gets its own goroutine, lines are streamed through channels
- **Fan-In merge pattern** — Multiple channels merged into a single stream using `sync.WaitGroup`; alternate implementation uses explicit `select` multiplexing
- **Time-ordered buffering** — 1-second flush window sorts events chronologically across all sources before display
- **Thread-safe storage** — `sync.RWMutex`-protected maps track per-source events, level counts, and source metadata

### Pluggable Filter System
- **Interface-based architecture** — Any type implementing `Match(LogEvent) bool` acts as a filter
- **LevelFilter** — Minimum severity threshold (INFO, WARN, ERROR)
- **KeywordFilter** — Case-insensitive substring matching on log messages
- **RegexFilter** — Compiled regex pattern matching with error handling
- **CompositeFilter** — Chains multiple filters with AND logic (all must pass)

### Log Parser
- **Structured parsing** — Raw lines split into timestamp, level, source, and message fields
- **Flexible timestamp formats** — Supports `2006-01-02 15:04:05` and RFC3339 with fallback
- **Custom LogLevel type** — `iota`-based enum with comparison helpers (`Enabled`, `IsError`, `IsWarningOrHigher`)

### CLI Output
- **ANSI color-coded display** — Red for ERROR, yellow for WARN, cyan for INFO, gray for metadata
- **Per-source labeling** — Each log line shows which file it came from
- **Aggregated statistics** — Event counts by level, per-source breakdown with error counts
- **File export** — Save filtered logs to plain text (`--output`) or pretty-printed JSON (`--json`)
- **JSON config loading** — Load file paths, filters, and options from a JSON config file (`--config`)

### Web Dashboard
- **Pure `net/http`** — No external web framework, uses standard library HTTP server and `http.ServeMux`
- **Dark-themed UI** — Custom CSS with gradient backgrounds, glassmorphism header, Inter + JetBrains Mono fonts
- **REST API** — `GET /api/logs?level=WARN&match=keyword` for filtered log retrieval, `GET /api/stats` for aggregated statistics
- **SSE Live Streaming** — `GET /api/stream` pushes new log events to connected clients in real-time via Server-Sent Events
- **File Watching** — `fsnotify`-based watcher detects new lines appended to monitored log files, parses them, and broadcasts to SSE subscribers
- **Graceful Shutdown** — `context.Context`-driven server lifecycle with 5-second shutdown timeout

### Role-Based Authentication
- **Dual roles** — `admin` (full dashboard + analytics access) and `viewer` (read-only dashboard)
- **User signup** — New users register as viewers with username/password validation (min 8 chars, confirmation match)
- **Bcrypt password hashing** — Cost factor 12 (~250ms per hash), automatic salt generation
- **Timing-attack safe** — Dummy bcrypt comparison on unknown usernames prevents user enumeration
- **JWT-shaped session tokens** — Created via `crypto/rand`, stored server-side with configurable TTL and sliding expiration
- **CSRF protection** — Double-submit cookie pattern on login and signup forms
- **Login rate limiting** — Per-IP tracking with configurable failure window (5 attempts/minute default), blocks further attempts after threshold
- **Structured logging** — `slog`-based logging for all auth events (login success/failure, signup, rate limiting)

### Admin Analytics
- **`GET /api/admin/analytics`** — Admin-only endpoint computing:
  - Total events, error rate percentage
  - Average message length with standard deviation
  - Events-per-minute average, peak, and timeline histogram
  - Median inter-arrival time between events
  - Source entropy (Shannon entropy across log sources)
  - Level distribution with share percentages
  - Top sources ranked by event count
- **`GET /api/admin/summary`** — Lists all registered users with roles, watched files, and session TTL
- **`GET /api/me`** — Returns current authenticated user's username and role

### Docker Support
- **Multi-stage build** — Go 1.24 builder → Alpine 3.21 runtime
- **Minimal image** — Static binary with `CGO_ENABLED=0`, non-root `appuser`
- **Includes web assets** — Static dashboard files copied into container

### Testing
- **Comprehensive web server tests** — CSRF validation, rate limiting, role-based access control, signup flow, analytics computation
- **Table-driven unit tests** — Filter, parser, and auth modules with struct-based test cases
- **`httptest`-based integration** — Full HTTP request/response testing without starting a real server

## Tech Stack

- **Language**: Go 1.24+
- **Web**: `net/http` (standard library, no framework)
- **Auth**: `golang.org/x/crypto/bcrypt`
- **File Watching**: `github.com/fsnotify/fsnotify`
- **Logging**: `log/slog` (structured logging)
- **Concurrency**: Goroutines, channels, `sync.WaitGroup`, `sync.RWMutex`
- **Serialization**: `encoding/json` with struct tags
- **Containerization**: Docker (multi-stage Alpine build)

## Getting Started

```bash
git clone https://github.com/Kartik2903/Ete_go.git
cd Ete_go
go mod download
go build -o logmerge ./cmd/logmerge
```

### CLI Mode

```bash
./logmerge --file logs/app.log --file logs/server.log --level WARN --stats
./logmerge --file logs/app.log --match "database" --json output.json
./logmerge --config config.json
```

### Web Dashboard

```bash
./logmerge --file logs/app.log --file logs/server.log --web --port 8080 --password "secret" --viewer-password "viewer-secret"
# Open http://localhost:8080
# Login as admin (full access) or viewer (read-only)
```

### Docker

```bash
docker build -t logaggregator .
docker run --rm -p 8080:8080 -v "$PWD/logs:/logs:ro" logaggregator \
  --file /logs/app.log --file /logs/server.log --web --port 8080 --password "secret"
```

### Run Tests

```bash
go test ./... -v
```

## API Endpoints

| Method | Route | Auth | Description |
|--------|-------|------|-------------|
| GET/POST | `/login` | Public | Login page and authentication |
| POST | `/signup` | Public | Register new viewer account |
| GET | `/logout` | Any | Destroy session and redirect |
| GET | `/api/logs` | Any | Filtered log events (supports `?level=` and `?match=` params) |
| GET | `/api/stats` | Any | Aggregated level counts and source list |
| GET | `/api/analytics` | Any | Computed analytics (error rate, timeline, entropy) |
| GET | `/api/stream` | Any | SSE live event stream |
| GET | `/api/me` | Any | Current user info (username + role) |
| GET | `/api/admin/summary` | Admin | User list, watched files, session config |
| GET | `/api/admin/analytics` | Admin | Full analytics dashboard data |

## Project Structure

```
cmd/logmerge/        — CLI entry point, flag parsing, pipeline orchestration
internal/
├── auth/            — Bcrypt UserStore with roles, SessionManager with TTL, timing-safe auth
├── config/          — JSON config loading/saving, event JSON export
├── fanin/           — Fan-in channel merge (WaitGroup + select implementations)
├── filter/          — Filter interface, LevelFilter, KeywordFilter, RegexFilter, CompositeFilter
├── models/          — LogEvent struct, LogLevel enum, thread-safe LogStorage, SourceInfo metadata
├── ordering/        — TimeOrderBuffer with configurable flush window, SortEvents utility
├── output/          — ANSI color printing, file export, JSON export
├── parser/          — Parser interface, SimpleParser with timestamp fallback
├── pointers/        — Utility helpers
└── source/          — Concurrent multi-file reader (goroutine-per-file, channel-based)
web/
├── server.go        — HTTP server, SSE streaming, CSRF, rate limiting, role middleware, analytics
├── server_test.go   — Comprehensive web integration tests
└── static/          — Dashboard HTML, login page
Dockerfile           — Multi-stage Alpine build
ARCHITECTURE.md      — System design with Mermaid diagrams
```

## Author

**Kartik Dewnani**

