package web

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func newTestWebServer(t *testing.T) *Server {
	t.Helper()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server := NewServer([]string{"../logs/app.log"}, "secret", "viewer-secret", logger)
	server.limiter = newLoginRateLimiter(2, time.Minute)
	return server
}

func TestLoginPageSetsCSRFCookie(t *testing.T) {
	server := newTestWebServer(t)

	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	rec := httptest.NewRecorder()

	server.handleLogin(rec, req)
	resp := rec.Result()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	cookie := findCookie(resp.Cookies(), "csrf_token")
	if cookie == nil || cookie.Value == "" {
		t.Fatal("expected csrf_token cookie to be set")
	}

	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), `name="csrf_token" value="`) {
		t.Fatal("expected csrf token field in login page")
	}
}

func TestLoginRejectsInvalidCSRF(t *testing.T) {
	server := newTestWebServer(t)

	form := url.Values{
		"username":   {"admin"},
		"password":   {"secret"},
		"csrf_token": {"bad-token"},
	}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "csrf_token", Value: "different-token"})
	rec := httptest.NewRecorder()

	server.handleLogin(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
}

func TestLoginSuccessSetsSessionCookieAndCurrentUser(t *testing.T) {
	server := newTestWebServer(t)
	mux := server.routes()

	csrfCookie, csrfToken := fetchCSRFCredentials(t, mux)
	sessionCookie := loginAs(t, mux, csrfCookie, csrfToken, "admin", "secret")

	req := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	req.AddCookie(sessionCookie)
	rec := httptest.NewRecorder()

	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"username":"admin"`) {
		t.Fatalf("expected admin user payload, got %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"role":"admin"`) {
		t.Fatalf("expected admin role payload, got %s", rec.Body.String())
	}
}

func TestLogoutClearsSessionAndRedirects(t *testing.T) {
	server := newTestWebServer(t)
	mux := server.routes()

	csrfCookie, csrfToken := fetchCSRFCredentials(t, mux)
	sessionCookie := loginAs(t, mux, csrfCookie, csrfToken, "admin", "secret")

	logoutReq := httptest.NewRequest(http.MethodGet, "/logout", nil)
	logoutReq.AddCookie(sessionCookie)
	logoutRec := httptest.NewRecorder()
	mux.ServeHTTP(logoutRec, logoutReq)

	if logoutRec.Code != http.StatusFound {
		t.Fatalf("expected logout redirect, got %d", logoutRec.Code)
	}
	if location := logoutRec.Header().Get("Location"); location != "/login" {
		t.Fatalf("expected redirect to /login, got %q", location)
	}
	cleared := findCookie(logoutRec.Result().Cookies(), "session_token")
	if cleared == nil || cleared.MaxAge != -1 {
		t.Fatal("expected cleared session cookie")
	}

	protectedReq := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	protectedReq.AddCookie(sessionCookie)
	protectedRec := httptest.NewRecorder()
	mux.ServeHTTP(protectedRec, protectedReq)

	if protectedRec.Code != http.StatusFound {
		t.Fatalf("expected redirected request after logout, got %d", protectedRec.Code)
	}
}

func TestLoginRateLimitBlocksRepeatedFailures(t *testing.T) {
	server := newTestWebServer(t)
	mux := server.routes()

	for range 2 {
		csrfCookie, csrfToken := fetchCSRFCredentials(t, mux)
		attemptLogin(t, mux, csrfCookie, csrfToken, "admin", "wrong")
	}

	csrfCookie, csrfToken := fetchCSRFCredentials(t, mux)
	resp := attemptLogin(t, mux, csrfCookie, csrfToken, "admin", "wrong")

	if resp.Code != http.StatusFound {
		t.Fatalf("expected redirect after rate limit, got %d", resp.Code)
	}
	if location := resp.Header().Get("Location"); location != "/login?error=rate_limited" {
		t.Fatalf("expected rate limit redirect, got %q", location)
	}
}

func TestAdminSummaryRequiresAdminRole(t *testing.T) {
	server := newTestWebServer(t)
	mux := server.routes()

	viewerCSRFCookie, viewerCSRFToken := fetchCSRFCredentials(t, mux)
	viewerSession := loginAs(t, mux, viewerCSRFCookie, viewerCSRFToken, "viewer", "viewer-secret")

	viewerReq := httptest.NewRequest(http.MethodGet, "/api/admin/summary", nil)
	viewerReq.AddCookie(viewerSession)
	viewerRec := httptest.NewRecorder()
	mux.ServeHTTP(viewerRec, viewerReq)

	if viewerRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer, got %d", viewerRec.Code)
	}

	adminCSRFCookie, adminCSRFToken := fetchCSRFCredentials(t, mux)
	adminSession := loginAs(t, mux, adminCSRFCookie, adminCSRFToken, "admin", "secret")

	adminReq := httptest.NewRequest(http.MethodGet, "/api/admin/summary", nil)
	adminReq.AddCookie(adminSession)
	adminRec := httptest.NewRecorder()
	mux.ServeHTTP(adminRec, adminReq)

	if adminRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for admin, got %d", adminRec.Code)
	}
	if !strings.Contains(adminRec.Body.String(), `"admin":"admin"`) {
		t.Fatalf("expected admin summary to include admin user, got %s", adminRec.Body.String())
	}
	if !strings.Contains(adminRec.Body.String(), `"viewer":"viewer"`) {
		t.Fatalf("expected admin summary to include viewer user, got %s", adminRec.Body.String())
	}
}

func TestSignupRegistersViewerAndAllowsLogin(t *testing.T) {
	server := newTestWebServer(t)
	mux := server.routes()

	csrfCookie, csrfToken := fetchCSRFCredentials(t, mux)
	form := url.Values{
		"username":         {"new_viewer"},
		"password":         {"viewer-pass-1"},
		"confirm_password": {"viewer-pass-1"},
		"csrf_token":       {csrfToken},
	}
	req := httptest.NewRequest(http.MethodPost, "/signup", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(csrfCookie)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("expected signup redirect, got %d", rec.Code)
	}
	if location := rec.Header().Get("Location"); location != "/login?signup_success=1" {
		t.Fatalf("expected signup success redirect, got %q", location)
	}

	loginCSRFCookie, loginCSRFToken := fetchCSRFCredentials(t, mux)
	sessionCookie := loginAs(t, mux, loginCSRFCookie, loginCSRFToken, "new_viewer", "viewer-pass-1")

	meReq := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	meReq.AddCookie(sessionCookie)
	meRec := httptest.NewRecorder()
	mux.ServeHTTP(meRec, meReq)

	if meRec.Code != http.StatusOK {
		t.Fatalf("expected 200 after signup login, got %d", meRec.Code)
	}
	if !strings.Contains(meRec.Body.String(), `"role":"viewer"`) {
		t.Fatalf("expected viewer role after signup, got %s", meRec.Body.String())
	}
}

func TestAdminAnalyticsRequiresAdminRoleAndReturnsComputedMetrics(t *testing.T) {
	server := newTestWebServer(t)
	if err := server.loadLogs(); err != nil {
		t.Fatalf("loadLogs failed: %v", err)
	}
	mux := server.routes()

	viewerCSRFCookie, viewerCSRFToken := fetchCSRFCredentials(t, mux)
	viewerSession := loginAs(t, mux, viewerCSRFCookie, viewerCSRFToken, "viewer", "viewer-secret")

	viewerReq := httptest.NewRequest(http.MethodGet, "/api/admin/analytics", nil)
	viewerReq.AddCookie(viewerSession)
	viewerRec := httptest.NewRecorder()
	mux.ServeHTTP(viewerRec, viewerReq)

	if viewerRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer, got %d", viewerRec.Code)
	}

	adminCSRFCookie, adminCSRFToken := fetchCSRFCredentials(t, mux)
	adminSession := loginAs(t, mux, adminCSRFCookie, adminCSRFToken, "admin", "secret")

	adminReq := httptest.NewRequest(http.MethodGet, "/api/admin/analytics", nil)
	adminReq.AddCookie(adminSession)
	adminRec := httptest.NewRecorder()
	mux.ServeHTTP(adminRec, adminReq)

	if adminRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for admin, got %d", adminRec.Code)
	}

	var payload AdminAnalyticsResponse
	if err := json.Unmarshal(adminRec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode analytics payload: %v", err)
	}
	if payload.TotalEvents == 0 {
		t.Fatal("expected analytics payload to include events")
	}
	if len(payload.EventsPerMinuteTimeline) == 0 {
		t.Fatal("expected analytics timeline data")
	}
}

func TestAnalyticsAvailableToAuthenticatedViewer(t *testing.T) {
	server := newTestWebServer(t)
	if err := server.loadLogs(); err != nil {
		t.Fatalf("loadLogs failed: %v", err)
	}
	mux := server.routes()

	viewerCSRFCookie, viewerCSRFToken := fetchCSRFCredentials(t, mux)
	viewerSession := loginAs(t, mux, viewerCSRFCookie, viewerCSRFToken, "viewer", "viewer-secret")

	req := httptest.NewRequest(http.MethodGet, "/api/analytics", nil)
	req.AddCookie(viewerSession)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for authenticated viewer, got %d", rec.Code)
	}

	var payload AdminAnalyticsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode analytics payload: %v", err)
	}
	if payload.TotalEvents == 0 {
		t.Fatal("expected analytics payload to include events")
	}
}

func fetchCSRFCredentials(t *testing.T, mux http.Handler) (*http.Cookie, string) {
	t.Helper()

	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	resp := rec.Result()
	cookie := findCookie(resp.Cookies(), "csrf_token")
	if cookie == nil {
		t.Fatal("expected csrf cookie")
	}

	body, _ := io.ReadAll(resp.Body)
	token := extractCSRFToken(t, string(body))
	return cookie, token
}

func loginAs(t *testing.T, mux http.Handler, csrfCookie *http.Cookie, csrfToken, username, password string) *http.Cookie {
	t.Helper()

	resp := attemptLogin(t, mux, csrfCookie, csrfToken, username, password)
	if resp.Code != http.StatusFound {
		t.Fatalf("expected successful login redirect, got %d", resp.Code)
	}
	if location := resp.Header().Get("Location"); location != "/" {
		t.Fatalf("expected redirect to /, got %q", location)
	}

	sessionCookie := findCookie(resp.Result().Cookies(), "session_token")
	if sessionCookie == nil || sessionCookie.Value == "" {
		t.Fatal("expected session cookie")
	}
	if strings.Count(sessionCookie.Value, ".") != 2 {
		t.Fatalf("expected JWT-shaped session cookie, got %q", sessionCookie.Value)
	}

	return sessionCookie
}

func attemptLogin(t *testing.T, mux http.Handler, csrfCookie *http.Cookie, csrfToken, username, password string) *httptest.ResponseRecorder {
	t.Helper()

	form := url.Values{
		"username":   {username},
		"password":   {password},
		"csrf_token": {csrfToken},
	}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "192.0.2.10:1234"
	req.AddCookie(csrfCookie)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func extractCSRFToken(t *testing.T, body string) string {
	t.Helper()

	re := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
	matches := re.FindStringSubmatch(body)
	if len(matches) != 2 {
		t.Fatalf("failed to extract csrf token from %s", body)
	}
	return matches[1]
}

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, cookie := range cookies {
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}
