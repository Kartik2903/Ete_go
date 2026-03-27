package web

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"

	"logmerge/internal/auth"
	"logmerge/internal/filter"
	"logmerge/internal/models"
	"logmerge/internal/parser"
	"logmerge/internal/source"
)

type APIResponse struct {
	Total  int               `json:"total"`
	Events []models.LogEvent `json:"events"`
	Stats  *StatsResponse    `json:"stats,omitempty"`
}

type StatsResponse struct {
	TotalEvents int            `json:"total_events"`
	LevelCounts map[string]int `json:"level_counts"`
	Sources     []string       `json:"sources"`
}

type StreamEvent struct {
	Type  string          `json:"type"`
	Event models.LogEvent `json:"event"`
	Stats *StatsResponse  `json:"stats,omitempty"`
}

type CurrentUserResponse struct {
	Username string    `json:"username"`
	Role     auth.Role `json:"role"`
}

type AdminSummaryResponse struct {
	Users         map[string]auth.Role `json:"users"`
	WatchedFiles  []string             `json:"watched_files"`
	SessionTTLMin int                  `json:"session_ttl_minutes"`
}

type AnalyticsBucket struct {
	Label string `json:"label"`
	Count int    `json:"count"`
}

type AnalyticsKV struct {
	Name  string  `json:"name"`
	Count int     `json:"count"`
	Share float64 `json:"share"`
}

type AdminAnalyticsResponse struct {
	TotalEvents             int               `json:"total_events"`
	ErrorRate               float64           `json:"error_rate"`
	AverageMessageLength    float64           `json:"average_message_length"`
	MessageLengthStdDev     float64           `json:"message_length_std_dev"`
	AverageEventsPerMinute  float64           `json:"average_events_per_minute"`
	PeakEventsPerMinute     int               `json:"peak_events_per_minute"`
	MedianInterArrivalSec   float64           `json:"median_inter_arrival_seconds"`
	SourceEntropy           float64           `json:"source_entropy"`
	LevelDistribution       []AnalyticsKV     `json:"level_distribution"`
	TopSources              []AnalyticsKV     `json:"top_sources"`
	EventsPerMinuteTimeline []AnalyticsBucket `json:"events_per_minute_timeline"`
}

type LoginPageData struct {
	CSRFToken   string
	LoginError  string
	SignupError string
	RateLimited bool
	Mode        string
}

type loginAttempt struct {
	at time.Time
}

type loginRateLimiter struct {
	window   time.Duration
	maxFails int
	now      func() time.Time
	mu       sync.Mutex
	attempts map[string][]loginAttempt
}

type Server struct {
	files          []string
	storage        *models.LogStorage
	users          *auth.UserStore
	sessions       *auth.SessionManager
	password       string
	viewerPassword string
	staticDir      string
	logger         *slog.Logger
	loginTmpl      *template.Template
	limiter        *loginRateLimiter

	mu     sync.RWMutex
	events []models.LogEvent

	subMu       sync.RWMutex
	subscribers map[int]chan StreamEvent
	nextSubID   int

	offsetMu sync.Mutex
	offsets  map[string]int64
}

func NewServer(files []string, password string, viewerPassword string, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}

	s := &Server{
		files:          files,
		storage:        models.NewLogStorage(),
		users:          auth.NewUserStore(),
		sessions:       auth.NewSessionManager(),
		password:       password,
		viewerPassword: viewerPassword,
		staticDir:      resolveStaticDir(),
		logger:         logger,
		loginTmpl:      mustParseLoginTemplate(),
		limiter:        newLoginRateLimiter(5, time.Minute),
		events:         make([]models.LogEvent, 0),
		subscribers:    make(map[int]chan StreamEvent),
		offsets:        make(map[string]int64, len(files)),
	}

	if password != "" {
		if err := s.users.RegisterUserWithRole("admin", password, auth.RoleAdmin); err != nil {
			s.logger.Warn("failed to register admin user", "error", err)
		}
	}
	if viewerPassword != "" {
		if err := s.users.RegisterUserWithRole("viewer", viewerPassword, auth.RoleViewer); err != nil {
			s.logger.Warn("failed to register viewer user", "error", err)
		}
	}

	return s
}

func (s *Server) Start(ctx context.Context, port int) error {
	if err := s.loadLogs(); err != nil {
		return err
	}

	mux := s.routes()

	addr := fmt.Sprintf(":%d", port)
	server := &http.Server{
		Addr:    addr,
		Handler: mux,
	}

	watchErrs := make(chan error, 1)
	go func() {
		if err := s.watchFiles(ctx); err != nil && !errors.Is(err, context.Canceled) {
			watchErrs <- err
		}
		close(watchErrs)
	}()

	go func() {
		<-ctx.Done()

		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		if err := server.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.logger.Error("graceful shutdown failed", "error", err)
		}
	}()

	if s.password != "" {
		attrs := []any{"addr", "http://localhost" + addr, "auth", "enabled", "username", "admin"}
		if s.viewerPassword != "" {
			attrs = append(attrs, "viewer_username", "viewer")
		}
		s.logger.Info("dashboard starting", attrs...)
	} else {
		s.logger.Info("dashboard starting", "addr", "http://localhost"+addr, "auth", "disabled")
	}

	err := server.ListenAndServe()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}

	if watchErr := <-watchErrs; watchErr != nil {
		return watchErr
	}

	s.logger.Info("dashboard stopped")
	return nil
}

func (s *Server) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", s.handleLogin)
	mux.HandleFunc("/signup", s.handleSignup)
	mux.HandleFunc("/logout", s.handleLogout)
	mux.HandleFunc("/api/logs", s.requireAuth(s.handleLogs))
	mux.HandleFunc("/api/stats", s.requireAuth(s.handleStats))
	mux.HandleFunc("/api/analytics", s.requireAuth(s.handleAnalytics))
	mux.HandleFunc("/api/stream", s.requireAuth(s.handleStream))
	mux.HandleFunc("/api/me", s.requireAuth(s.handleCurrentUser))
	mux.HandleFunc("/api/admin/summary", s.requireRole(auth.RoleAdmin, s.handleAdminSummary))
	mux.HandleFunc("/api/admin/analytics", s.requireRole(auth.RoleAdmin, s.handleAdminAnalytics))

	fs := http.FileServer(http.Dir(s.staticDir))
	mux.HandleFunc("/", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		fs.ServeHTTP(w, r)
	}))

	return mux
}

func (s *Server) loadLogs() error {
	mergedLines, fileErrs := source.ReadMultipleConcurrent(s.files)
	p := parser.SimpleParser{}

	for line := range mergedLines {
		parts := strings.SplitN(line, "|", 2)
		if len(parts) != 2 {
			continue
		}

		event, err := p.ParseLogLine(parts[1], parts[0])
		if err != nil {
			continue
		}

		s.addEvent(event)
	}

	for err := range fileErrs {
		if err != nil {
			s.logger.Warn("source read error", "error", err)
		}
	}

	for _, path := range s.files {
		info, err := os.Stat(path)
		if err != nil {
			s.logger.Warn("failed to stat watched file", "path", path, "error", err)
			continue
		}
		s.offsets[path] = info.Size()
	}

	return nil
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.password == "" {
			r.Header.Set("X-Authenticated-User", "admin")
			r.Header.Set("X-Authenticated-Role", string(auth.RoleAdmin))
			next(w, r)
			return
		}

		cookie, err := r.Cookie("session_token")
		if err != nil || cookie.Value == "" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}

		username, valid := s.sessions.ValidateSession(cookie.Value)
		if !valid {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}

		role, ok := s.users.RoleForUser(username)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}

		r.Header.Set("X-Authenticated-User", username)
		r.Header.Set("X-Authenticated-Role", string(role))
		next(w, r)
	}
}

func (s *Server) requireRole(role auth.Role, next http.HandlerFunc) http.HandlerFunc {
	return s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if auth.Role(r.Header.Get("X-Authenticated-Role")) != role {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		s.renderLogin(w, r)
		return
	}

	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}

	if !s.validateCSRF(r) {
		http.Error(w, "Invalid CSRF token", http.StatusForbidden)
		return
	}

	username := r.FormValue("username")
	password := r.FormValue("password")
	clientKey := clientIdentity(r)

	if !s.limiter.Allow(clientKey) {
		s.logger.Warn("login rate limited", "remote_addr", r.RemoteAddr)
		http.Redirect(w, r, "/login?error=rate_limited", http.StatusFound)
		return
	}

	if !s.users.Authenticate(username, password) {
		s.limiter.RecordFailure(clientKey)
		s.logger.Warn("login failed", "username", username, "remote_addr", r.RemoteAddr)
		http.Redirect(w, r, "/login?error=1", http.StatusFound)
		return
	}
	s.limiter.Reset(clientKey)

	token, err := s.sessions.CreateSession(username)
	if err != nil {
		http.Error(w, "Session error", http.StatusInternalServerError)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "session_token",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(s.sessions.SessionTTL().Seconds()),
	})

	s.logger.Info("login succeeded", "username", username, "remote_addr", r.RemoteAddr)
	http.Redirect(w, r, "/", http.StatusFound)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("session_token")
	if err == nil {
		s.sessions.DestroySession(cookie.Value)
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "session_token",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})

	http.Redirect(w, r, "/login", http.StatusFound)
}

func (s *Server) handleSignup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/login?mode=signup", http.StatusFound)
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}

	if !s.validateCSRF(r) {
		http.Error(w, "Invalid CSRF token", http.StatusForbidden)
		return
	}

	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	confirm := r.FormValue("confirm_password")

	if err := validateSignup(username, password, confirm); err != nil {
		http.Redirect(w, r, "/login?mode=signup&signup_error="+urlQueryEscape(err.Error()), http.StatusFound)
		return
	}

	if err := s.users.RegisterUser(username, password); err != nil {
		http.Redirect(w, r, "/login?mode=signup&signup_error="+urlQueryEscape(err.Error()), http.StatusFound)
		return
	}

	s.logger.Info("signup succeeded", "username", username, "remote_addr", r.RemoteAddr)
	http.Redirect(w, r, "/login?signup_success=1", http.StatusFound)
}

func (s *Server) renderLogin(w http.ResponseWriter, r *http.Request) {
	errorCode := r.URL.Query().Get("error")
	token, err := generateCSRFToken()
	if err != nil {
		http.Error(w, "Failed to prepare login page", http.StatusInternalServerError)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "csrf_token",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   600,
	})

	data := LoginPageData{
		CSRFToken:   token,
		LoginError:  "",
		SignupError: r.URL.Query().Get("signup_error"),
		RateLimited: errorCode == "rate_limited",
		Mode:        r.URL.Query().Get("mode"),
	}
	if data.Mode != "signup" {
		data.Mode = "login"
	}
	if errorCode == "1" {
		data.LoginError = "Invalid username or password. Please try again."
	}
	if errorCode == "rate_limited" {
		data.LoginError = "Too many login attempts. Wait a minute and try again."
	}
	if r.URL.Query().Get("signup_success") == "1" {
		data.Mode = "login"
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.loginTmpl.Execute(w, data); err != nil {
		s.logger.Error("failed to render login page", "error", err)
	}
}

func (s *Server) validateCSRF(r *http.Request) bool {
	formToken := r.FormValue("csrf_token")
	cookie, err := r.Cookie("csrf_token")
	if err != nil || cookie.Value == "" || formToken == "" {
		return false
	}
	return cookie.Value == formToken
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	level := r.URL.Query().Get("level")
	match := r.URL.Query().Get("match")

	result := s.filteredEvents(level, match)

	resp := APIResponse{
		Total:  len(result),
		Events: result,
	}

	if err := json.NewEncoder(w).Encode(resp); err != nil {
		s.logger.Warn("failed to encode logs response", "error", err)
	}
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	resp := APIResponse{
		Total: s.storage.TotalEvents(),
		Stats: s.currentStats(),
	}

	if err := json.NewEncoder(w).Encode(resp); err != nil {
		s.logger.Warn("failed to encode stats response", "error", err)
	}
}

func (s *Server) handleAnalytics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	if err := json.NewEncoder(w).Encode(s.computeAdminAnalytics()); err != nil {
		s.logger.Warn("failed to encode analytics response", "error", err)
	}
}

func (s *Server) handleCurrentUser(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	username := r.Header.Get("X-Authenticated-User")
	role := auth.Role(r.Header.Get("X-Authenticated-Role"))

	if err := json.NewEncoder(w).Encode(CurrentUserResponse{
		Username: username,
		Role:     role,
	}); err != nil {
		s.logger.Warn("failed to encode current user response", "error", err)
	}
}

func (s *Server) handleAdminSummary(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	if err := json.NewEncoder(w).Encode(AdminSummaryResponse{
		Users:         s.users.ListUsers(),
		WatchedFiles:  append([]string(nil), s.files...),
		SessionTTLMin: int(s.sessions.SessionTTL().Minutes()),
	}); err != nil {
		s.logger.Warn("failed to encode admin summary", "error", err)
	}
}

func (s *Server) handleAdminAnalytics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	if err := json.NewEncoder(w).Encode(s.computeAdminAnalytics()); err != nil {
		s.logger.Warn("failed to encode admin analytics", "error", err)
	}
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	subscription, remove := s.subscribe()
	defer remove()

	if err := writeSSE(w, "ready", map[string]string{"status": "connected"}); err != nil {
		return
	}
	flusher.Flush()

	keepAlive := time.NewTicker(20 * time.Second)
	defer keepAlive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case payload := <-subscription:
			if err := writeSSE(w, payload.Type, payload); err != nil {
				return
			}
			flusher.Flush()
		case <-keepAlive.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func writeSSE(w io.Writer, event string, payload any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	if _, err := fmt.Fprintf(w, "event: %s\n", event); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "data: %s\n\n", data); err != nil {
		return err
	}
	return nil
}

func (s *Server) filteredEvents(level, match string) []models.LogEvent {
	var filters []filter.Filter

	if level != "" {
		minLevel := models.ParseLogLevel(level)
		if minLevel != models.UNKNOWN {
			filters = append(filters, filter.LevelFilter{MinLevel: minLevel})
		}
	}

	if match != "" {
		filters = append(filters, filter.KeywordFilter{Keyword: match})
	}

	events := s.snapshotEvents()
	if len(filters) == 0 {
		return events
	}

	activeFilter := filter.ChainFilters(filters...)
	return filter.ApplyFilter(events, activeFilter)
}

func (s *Server) currentStats() *StatsResponse {
	return &StatsResponse{
		TotalEvents: s.storage.TotalEvents(),
		LevelCounts: s.storage.GetLevelStatistics(),
		Sources:     s.storage.GetAllSources(),
	}
}

func (s *Server) computeAdminAnalytics() AdminAnalyticsResponse {
	events := s.snapshotEvents()
	total := len(events)
	if total == 0 {
		return AdminAnalyticsResponse{
			LevelDistribution:       []AnalyticsKV{},
			TopSources:              []AnalyticsKV{},
			EventsPerMinuteTimeline: []AnalyticsBucket{},
		}
	}

	levelCounts := map[string]int{
		"INFO":  0,
		"WARN":  0,
		"ERROR": 0,
	}
	sourceCounts := make(map[string]int)
	messageLengths := make([]float64, 0, total)
	interArrival := make([]float64, 0, max(total-1, 0))
	minuteCounts := make(map[time.Time]int)

	var totalLength float64
	for i, event := range events {
		levelName := strings.ToUpper(event.Level.String())
		levelCounts[levelName]++
		sourceCounts[event.Source]++

		length := float64(len(event.Message))
		messageLengths = append(messageLengths, length)
		totalLength += length

		minute := event.Timestamp.UTC().Truncate(time.Minute)
		minuteCounts[minute]++

		if i > 0 {
			interArrival = append(interArrival, event.Timestamp.Sub(events[i-1].Timestamp).Seconds())
		}
	}

	avgLength := totalLength / float64(total)
	stdDev := stdDev(messageLengths, avgLength)
	errorRate := float64(levelCounts["ERROR"]) / float64(total)
	avgEventsPerMinute, peakEventsPerMinute, timeline := minuteTimeline(minuteCounts)

	levelDistribution := make([]AnalyticsKV, 0, len(levelCounts))
	for _, name := range []string{"INFO", "WARN", "ERROR"} {
		count := levelCounts[name]
		levelDistribution = append(levelDistribution, AnalyticsKV{
			Name:  name,
			Count: count,
			Share: share(count, total),
		})
	}

	topSources := make([]AnalyticsKV, 0, len(sourceCounts))
	for name, count := range sourceCounts {
		topSources = append(topSources, AnalyticsKV{
			Name:  name,
			Count: count,
			Share: share(count, total),
		})
	}
	sort.Slice(topSources, func(i, j int) bool {
		if topSources[i].Count == topSources[j].Count {
			return topSources[i].Name < topSources[j].Name
		}
		return topSources[i].Count > topSources[j].Count
	})
	if len(topSources) > 5 {
		topSources = topSources[:5]
	}

	return AdminAnalyticsResponse{
		TotalEvents:             total,
		ErrorRate:               errorRate,
		AverageMessageLength:    avgLength,
		MessageLengthStdDev:     stdDev,
		AverageEventsPerMinute:  avgEventsPerMinute,
		PeakEventsPerMinute:     peakEventsPerMinute,
		MedianInterArrivalSec:   median(interArrival),
		SourceEntropy:           entropy(sourceCounts, total),
		LevelDistribution:       levelDistribution,
		TopSources:              topSources,
		EventsPerMinuteTimeline: timeline,
	}
}

func (s *Server) snapshotEvents() []models.LogEvent {
	s.mu.RLock()
	defer s.mu.RUnlock()

	events := make([]models.LogEvent, len(s.events))
	copy(events, s.events)
	return events
}

func (s *Server) addEvent(event models.LogEvent) {
	s.storage.AddEvent(event)

	s.mu.Lock()
	index := sort.Search(len(s.events), func(i int) bool {
		return !s.events[i].Timestamp.Before(event.Timestamp)
	})
	s.events = append(s.events, models.LogEvent{})
	copy(s.events[index+1:], s.events[index:])
	s.events[index] = event
	s.mu.Unlock()

	s.broadcast(StreamEvent{
		Type:  "log",
		Event: event,
		Stats: s.currentStats(),
	})
}

func (s *Server) subscribe() (<-chan StreamEvent, func()) {
	s.subMu.Lock()
	defer s.subMu.Unlock()

	id := s.nextSubID
	s.nextSubID++

	ch := make(chan StreamEvent, 16)
	s.subscribers[id] = ch

	return ch, func() {
		s.subMu.Lock()
		defer s.subMu.Unlock()

		delete(s.subscribers, id)
		close(ch)
	}
}

func (s *Server) broadcast(event StreamEvent) {
	s.subMu.RLock()
	defer s.subMu.RUnlock()

	for id, ch := range s.subscribers {
		select {
		case ch <- event:
		default:
			s.logger.Warn("dropping slow subscriber update", "subscriber_id", id)
		}
	}
}

func (s *Server) watchFiles(ctx context.Context) error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("create watcher: %w", err)
	}
	defer watcher.Close()

	watchedDirs := make(map[string]struct{})
	for _, path := range s.files {
		dir := filepath.Dir(path)
		if _, seen := watchedDirs[dir]; seen {
			continue
		}
		if err := watcher.Add(dir); err != nil {
			return fmt.Errorf("watch %s: %w", dir, err)
		}
		watchedDirs[dir] = struct{}{}
	}

	targets := make(map[string]struct{}, len(s.files))
	for _, path := range s.files {
		targets[filepath.Clean(path)] = struct{}{}
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-watcher.Errors:
			if err != nil {
				s.logger.Warn("file watcher error", "error", err)
			}
		case evt, ok := <-watcher.Events:
			if !ok {
				return nil
			}
			if evt.Op&(fsnotify.Write|fsnotify.Create) == 0 {
				continue
			}

			path := filepath.Clean(evt.Name)
			if _, watch := targets[path]; !watch {
				continue
			}

			if err := s.readNewLines(path); err != nil {
				s.logger.Warn("failed to ingest updated log file", "path", path, "error", err)
			}
		}
	}
}

func (s *Server) readNewLines(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()

	s.offsetMu.Lock()
	offset := s.offsets[path]
	s.offsetMu.Unlock()

	info, err := file.Stat()
	if err != nil {
		return err
	}
	if info.Size() < offset {
		offset = 0
	}

	if _, err := file.Seek(offset, io.SeekStart); err != nil {
		return err
	}

	reader := bufio.NewReader(file)
	p := parser.SimpleParser{}
	var consumed int64

	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			consumed += int64(len(line))
			line = strings.TrimRight(line, "\r\n")
			if line != "" {
				event, parseErr := p.ParseLogLine(line, path)
				if parseErr == nil {
					s.addEvent(event)
				}
			}
		}

		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
	}

	s.offsetMu.Lock()
	s.offsets[path] = offset + consumed
	s.offsetMu.Unlock()

	return nil
}

func generateCSRFToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", buf), nil
}

func mustParseLoginTemplate() *template.Template {
	for _, path := range []string{"web/static/login.html", "static/login.html"} {
		if tmpl, err := template.ParseFiles(path); err == nil {
			return tmpl
		}
	}
	panic("failed to locate login template")
}

func resolveStaticDir() string {
	for _, path := range []string{"web/static", "static"} {
		if info, err := os.Stat(path); err == nil && info.IsDir() {
			return path
		}
	}
	return "web/static"
}

func clientIdentity(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func newLoginRateLimiter(maxFails int, window time.Duration) *loginRateLimiter {
	return &loginRateLimiter{
		window:   window,
		maxFails: maxFails,
		now:      time.Now,
		attempts: make(map[string][]loginAttempt),
	}
}

func (l *loginRateLimiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.pruneLocked(key)
	return len(l.attempts[key]) < l.maxFails
}

func (l *loginRateLimiter) RecordFailure(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.pruneLocked(key)
	l.attempts[key] = append(l.attempts[key], loginAttempt{at: l.now()})
}

func (l *loginRateLimiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	delete(l.attempts, key)
}

func (l *loginRateLimiter) pruneLocked(key string) {
	now := l.now()
	cutoff := now.Add(-l.window)
	attempts := l.attempts[key]
	kept := attempts[:0]

	for _, attempt := range attempts {
		if attempt.at.After(cutoff) {
			kept = append(kept, attempt)
		}
	}

	if len(kept) == 0 {
		delete(l.attempts, key)
		return
	}

	l.attempts[key] = kept
}

func validateSignup(username, password, confirm string) error {
	if len(username) < 3 {
		return fmt.Errorf("username must be at least 3 characters")
	}
	for _, ch := range username {
		if (ch < 'a' || ch > 'z') && (ch < 'A' || ch > 'Z') && (ch < '0' || ch > '9') && ch != '_' && ch != '-' {
			return fmt.Errorf("username can only contain letters, numbers, hyphens, or underscores")
		}
	}
	if len(password) < 8 {
		return fmt.Errorf("password must be at least 8 characters")
	}
	if password != confirm {
		return fmt.Errorf("password confirmation does not match")
	}
	return nil
}

func urlQueryEscape(value string) string {
	replacer := strings.NewReplacer(
		"%", "%25",
		" ", "%20",
		`"`, "%22",
		"#", "%23",
		"&", "%26",
		"+", "%2B",
		"=", "%3D",
		"?", "%3F",
	)
	return replacer.Replace(value)
}

func share(count, total int) float64 {
	if total == 0 {
		return 0
	}
	return float64(count) / float64(total)
}

func stdDev(values []float64, mean float64) float64 {
	if len(values) == 0 {
		return 0
	}
	var sum float64
	for _, value := range values {
		diff := value - mean
		sum += diff * diff
	}
	return math.Sqrt(sum / float64(len(values)))
}

func median(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}

	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	middle := len(sorted) / 2
	if len(sorted)%2 == 1 {
		return sorted[middle]
	}
	return (sorted[middle-1] + sorted[middle]) / 2
}

func entropy(counts map[string]int, total int) float64 {
	if total == 0 {
		return 0
	}

	var result float64
	for _, count := range counts {
		if count == 0 {
			continue
		}
		p := float64(count) / float64(total)
		result -= p * math.Log2(p)
	}
	return result
}

func minuteTimeline(minuteCounts map[time.Time]int) (float64, int, []AnalyticsBucket) {
	if len(minuteCounts) == 0 {
		return 0, 0, []AnalyticsBucket{}
	}

	keys := make([]time.Time, 0, len(minuteCounts))
	var sum float64
	peak := 0
	for minute, count := range minuteCounts {
		keys = append(keys, minute)
		sum += float64(count)
		if count > peak {
			peak = count
		}
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].Before(keys[j]) })

	start := keys[0]
	end := keys[len(keys)-1]
	minutesSpan := int(end.Sub(start)/time.Minute) + 1
	if minutesSpan < 1 {
		minutesSpan = 1
	}

	timeline := make([]AnalyticsBucket, 0, minutesSpan)
	current := start
	for !current.After(end) {
		timeline = append(timeline, AnalyticsBucket{
			Label: current.Format("15:04"),
			Count: minuteCounts[current],
		})
		current = current.Add(time.Minute)
	}

	return sum / float64(minutesSpan), peak, timeline
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
