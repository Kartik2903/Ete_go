# Log Aggregator

A modular, concurrent log processing tool written in Go. This application features a parallel pipeline for reading multiple log files, filtering entries, and visualizing results through a CLI or a real-time Web Dashboard.

## Features

- **Concurrent Pipeline**: Reads multiple log files in parallel using Goroutines and the Fan-In pattern.
- **Time Ordering**: Buffers and sorts log entries by timestamp for a unified chronological view.
- **Flexible Filtering**: Filter logs by level (INFO, WARN, ERROR) or keywords.
- **Web Dashboard**: Interactive real-time dashboard with SSE live updates and secure authentication.
- **CLI Interface**: Robust command-line tool with statistics and export capabilities (JSON/Text).
- **Modular Design**: Clean separation of concerns across modules (Source, Parser, Filter, Ordering, Output).

## Prerequisites

- **Go**: 1.18 or higher.
- **Dependencies**: Uses `golang.org/x/crypto/bcrypt` for secure authentication and `fsnotify` for live file watching.

## Installation

1. Clone the repository:
   ```bash
   git clone <repository-url>
   cd LogAggregator
   ```

2. Download dependencies:
   ```bash
   go mod download
   ```

3. Build the application:
   ```bash
   go build -o logmerge ./cmd/logmerge
   ```

## Usage

All commands below assume you are in the project root:

```bash
cd /path/to/LogAggregator
```

### CLI Mode

Process log files and display them in the terminal:

```bash
go run ./cmd/logmerge --file logs/app.log --file logs/server.log --level WARN --stats
```

Or, if you already built the binary:

```bash
./logmerge --file logs/app.log --file logs/server.log --level WARN --stats
```

**Common Flags:**
- `--file`: Path to a log file (can be used multiple times).
- `--level`: Minimum log level to display (`INFO`, `WARN`, `ERROR`).
- `--match`: Keyword filter to show only logs containing specific text.
- `--stats`: Show aggregated statistics after processing.
- `--output`: Save filtered logs to a text file.
- `--json`: Export filtered logs as JSON.
- `--config`: Load configuration from a JSON file.
- `--viewer-password`: Optional password for the built-in read-only dashboard user.

### Web Mode

Launch the interactive web dashboard:

```bash
go run ./cmd/logmerge --file logs/app.log --file logs/server.log --web --port 8080 --password "secret" --viewer-password "viewer-secret"
```

Or, with the built binary:

```bash
./logmerge --file logs/app.log --file logs/server.log --web --port 8080 --password "secret" --viewer-password "viewer-secret"
```

Access the dashboard at `http://localhost:8080`.

Built-in web users when authentication is enabled:
- `admin`: full dashboard access
- `viewer`: read-only dashboard access when `--viewer-password` is provided

The web session uses a 30-minute sliding expiration, `/login` is rate limited, and the login form is CSRF-protected.
Admin-only API routes are separated from the read-only dashboard APIs.

### Docker

Build the container:

```bash
docker build -t logaggregator .
```

Run the dashboard:

```bash
docker run --rm -p 8080:8080 -v "$PWD/logs:/logs:ro" logaggregator \
  --file /logs/app.log --file /logs/server.log --web --port 8080 --password "secret"
```

If you get `docker: command not found`, Docker is not installed or is not available on your `PATH`. In that case, run the project directly with Go:

```bash
go mod download
go run ./cmd/logmerge --file logs/app.log --file logs/server.log --web --port 8080 --password "secret"
```

Note: the container command is `docker`, not `docket`.

## Testing

Run the comprehensive test suite (30+ tests):

```bash
go test ./... -v
```

## Project Structure

- `cmd/logmerge`: Application entry point and CLI logic.
- `internal/auth`: Secure Bcrypt authentication and session management.
- `internal/config`: Configuration loading and JSON exports.
- `internal/filter`: Log filtering logic and interfaces.
- `internal/models`: Data structures for log events and storage.
- `internal/ordering`: Time-based sorting and buffering.
- `internal/output`: Terminal coloring and file writing.
- `internal/parser`: Log parsing logic.
- `internal/source`: Concurrent multi-file reading logic.
- `web/`: Web server implementation and static assets.
