package auth

// Unit tests for the bcrypt authentication module.
// LAB 8: Table-driven tests, testing security-critical code.

import (
	"testing"
	"time"
)

// Test user registration and authentication with bcrypt.
func TestRegisterAndAuthenticate(t *testing.T) {
	store := NewUserStore()

	// Register a user — password gets bcrypt-hashed internally
	err := store.RegisterUserWithRole("admin", "securePassword123", RoleAdmin)
	if err != nil {
		t.Fatalf("RegisterUser failed: %v", err)
	}

	// LAB 8: Table-driven tests for authentication
	tests := []struct {
		name     string
		username string
		password string
		want     bool
	}{
		{"correct credentials", "admin", "securePassword123", true},
		{"wrong password", "admin", "wrongPassword", false},
		{"non-existent user", "unknown", "securePassword123", false},
		{"empty password", "admin", "", false},
		{"case-sensitive password", "admin", "SecurePassword123", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := store.Authenticate(tt.username, tt.password)
			if got != tt.want {
				t.Errorf("Authenticate(%q, %q) = %v, want %v",
					tt.username, tt.password, got, tt.want)
			}
		})
	}
}

// Test that duplicate registration is rejected.
func TestDuplicateRegistration(t *testing.T) {
	store := NewUserStore()

	err := store.RegisterUserWithRole("admin", "password1", RoleAdmin)
	if err != nil {
		t.Fatalf("first registration failed: %v", err)
	}

	err = store.RegisterUser("admin", "password2")
	if err == nil {
		t.Error("expected error for duplicate registration, got nil")
	}
}

// Test that bcrypt produces different hashes for the same password.
// (This proves that bcrypt uses random salts.)
func TestBcryptUniqueSalts(t *testing.T) {
	store := NewUserStore()

	_ = store.RegisterUserWithRole("user1", "samePassword", RoleViewer)
	_ = store.RegisterUserWithRole("user2", "samePassword", RoleViewer)

	store.mu.RLock()
	hash1 := store.users["user1"].PasswordHash
	hash2 := store.users["user2"].PasswordHash
	store.mu.RUnlock()

	if hash1 == hash2 {
		t.Error("bcrypt should produce different hashes for same password (different salts)")
	}

	// Both should still authenticate correctly
	if !store.Authenticate("user1", "samePassword") {
		t.Error("user1 should authenticate")
	}
	if !store.Authenticate("user2", "samePassword") {
		t.Error("user2 should authenticate")
	}
}

func TestRoleLookup(t *testing.T) {
	store := NewUserStore()
	if err := store.RegisterUserWithRole("viewer", "viewerPass", RoleViewer); err != nil {
		t.Fatalf("RegisterUserWithRole failed: %v", err)
	}

	role, ok := store.RoleForUser("viewer")
	if !ok {
		t.Fatal("expected viewer role to exist")
	}
	if role != RoleViewer {
		t.Fatalf("expected role %q, got %q", RoleViewer, role)
	}
}

// Test session management
func TestSessionManagement(t *testing.T) {
	sm := NewSessionManagerWithTTL(30 * time.Minute)

	// Create session
	token, err := sm.CreateSession("admin")
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}

	if token == "" {
		t.Fatal("session token should not be empty")
	}

	// Validate session
	username, valid := sm.ValidateSession(token)
	if !valid {
		t.Error("session should be valid")
	}
	if username != "admin" {
		t.Errorf("expected username 'admin', got %q", username)
	}

	// Invalid token
	_, valid = sm.ValidateSession("bogus-token")
	if valid {
		t.Error("bogus token should not be valid")
	}

	// Destroy session (logout)
	sm.DestroySession(token)
	_, valid = sm.ValidateSession(token)
	if valid {
		t.Error("session should be invalid after destruction")
	}
}

func TestSessionExpiry(t *testing.T) {
	sm := NewSessionManagerWithTTL(2 * time.Minute)
	now := time.Date(2026, 3, 27, 10, 0, 0, 0, time.UTC)
	sm.now = func() time.Time { return now }

	token, err := sm.CreateSession("admin")
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}

	now = now.Add(90 * time.Second)
	if username, valid := sm.ValidateSession(token); !valid || username != "admin" {
		t.Fatalf("session should still be valid, got valid=%v username=%q", valid, username)
	}

	now = now.Add(3 * time.Minute)
	if _, valid := sm.ValidateSession(token); valid {
		t.Fatal("session should expire after ttl")
	}
}
