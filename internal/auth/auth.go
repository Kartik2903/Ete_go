package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// Default bcrypt cost factor.
// Higher cost = slower hashing = harder to brute-force.
// Cost 12 takes ~250ms per hash on modern hardware — good balance.
const DefaultCost = 12

// ============================================================
// UserStore manages user credentials with bcrypt-hashed passwords.
// In a real application, this would be backed by a database.
// Here we use an in-memory map for demonstration.
// ============================================================
type UserStore struct {
	users map[string]User // LAB 4: Map usage
	mu    sync.RWMutex    // LAB 9: Mutex for concurrent safety
}

type Role string

const (
	RoleAdmin  Role = "admin"
	RoleViewer Role = "viewer"
)

type User struct {
	PasswordHash string
	Role         Role
}

// NewUserStore creates a new empty user store.
func NewUserStore() *UserStore {
	return &UserStore{
		users: make(map[string]User),
	}
}

// ============================================================
// RegisterUser hashes the plaintext password with bcrypt and stores it.
//
// BCRYPT FLOW:
//
//	plaintext "mypassword"
//	  → bcrypt.GenerateFromPassword()
//	    → adds random salt + hashes with cost factor
//	      → "$2a$12$LJ3m4ys..." (60-char hash string)
//
// The hash includes: algorithm version, cost, salt, and hash — all in one string.
// ============================================================
func (us *UserStore) RegisterUser(username, plainPassword string) error {
	return us.RegisterUserWithRole(username, plainPassword, RoleViewer)
}

func (us *UserStore) RegisterUserWithRole(username, plainPassword string, role Role) error {
	us.mu.Lock()
	defer us.mu.Unlock()

	// Check if user already exists
	if _, exists := us.users[username]; exists {
		return fmt.Errorf("user %q already exists", username)
	}

	// BCRYPT: Hash the plaintext password.
	// GenerateFromPassword(password, cost) → hashed bytes
	// The salt is generated automatically — no need to manage it ourselves.
	hashedBytes, err := bcrypt.GenerateFromPassword(
		[]byte(plainPassword), // plaintext password as bytes
		DefaultCost,           // cost factor (2^12 iterations)
	)
	if err != nil {
		return fmt.Errorf("failed to hash password: %w", err)
	}

	// Store the hash — never store the plaintext password!
	us.users[username] = User{
		PasswordHash: string(hashedBytes),
		Role:         role,
	}
	return nil
}

// ============================================================
// Authenticate verifies a plaintext password against the stored bcrypt hash.
//
// BCRYPT COMPARISON:
//
//	bcrypt.CompareHashAndPassword(storedHash, attemptedPassword)
//	  → extracts the salt from the stored hash
//	  → hashes the attempted password with the same salt and cost
//	  → compares the two hashes in constant time (prevents timing attacks)
//	  → returns nil if they match, error if they don't
//
// ============================================================
func (us *UserStore) Authenticate(username, plainPassword string) bool {
	us.mu.RLock()
	defer us.mu.RUnlock()

	user, exists := us.users[username]
	if !exists {
		// User not found — still run bcrypt to prevent timing attacks
		// (an attacker can't tell if the username was wrong vs password)
		bcrypt.CompareHashAndPassword(
			[]byte("$2a$12$dummyhashtopreventtimingattacks000000000000000000"),
			[]byte(plainPassword),
		)
		return false
	}

	// BCRYPT: Compare the stored hash with the attempted password.
	// Returns nil on success, error on mismatch.
	err := bcrypt.CompareHashAndPassword(
		[]byte(user.PasswordHash), // the stored bcrypt hash
		[]byte(plainPassword),     // the attempted plaintext password
	)

	return err == nil // true = password matches, false = wrong password
}

func (us *UserStore) RoleForUser(username string) (Role, bool) {
	us.mu.RLock()
	defer us.mu.RUnlock()

	user, exists := us.users[username]
	if !exists {
		return "", false
	}
	return user.Role, true
}

func (us *UserStore) ListUsers() map[string]Role {
	us.mu.RLock()
	defer us.mu.RUnlock()

	users := make(map[string]Role, len(us.users))
	for username, user := range us.users {
		users[username] = user.Role
	}
	return users
}

// ============================================================
// Session Management — simple token-based sessions.
// After successful login, a random session token is generated.
// The token is stored server-side and sent to the client as a cookie.
// ============================================================

const DefaultSessionTTL = 30 * time.Minute

type Session struct {
	Username  string
	ExpiresAt time.Time
}

type SessionManager struct {
	secret      []byte
	ttl         time.Duration
	now         func() time.Time
	mu          sync.RWMutex
	revokedJTIs map[string]time.Time
}

type tokenClaims struct {
	Subject string `json:"sub"`
	ID      string `json:"jti"`
	Issued  int64  `json:"iat"`
	Expiry  int64  `json:"exp"`
}

// NewSessionManager creates a new session manager.
func NewSessionManager() *SessionManager {
	return NewSessionManagerWithTTL(DefaultSessionTTL)
}

func NewSessionManagerWithTTL(ttl time.Duration) *SessionManager {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		panic(fmt.Sprintf("failed to initialize jwt secret: %v", err))
	}

	return &SessionManager{
		secret:      secret,
		ttl:         ttl,
		now:         time.Now,
		revokedJTIs: make(map[string]time.Time),
	}
}

// CreateSession generates a signed JWT and associates it with a username.
func (sm *SessionManager) CreateSession(username string) (string, error) {
	tokenID, err := randomHex(16)
	if err != nil {
		return "", fmt.Errorf("failed to generate token id: %w", err)
	}

	claims := tokenClaims{
		Subject: username,
		ID:      tokenID,
		Issued:  sm.now().Unix(),
		Expiry:  sm.now().Add(sm.ttl).Unix(),
	}

	return sm.signClaims(claims)
}

// ValidateSession checks if a JWT is valid and returns the username.
func (sm *SessionManager) ValidateSession(token string) (string, bool) {
	claims, err := sm.parseAndVerify(token)
	if err != nil {
		return "", false
	}
	if sm.now().Unix() >= claims.Expiry {
		sm.revokeID(claims.ID, time.Unix(claims.Expiry, 0))
		return "", false
	}
	if sm.isRevoked(claims.ID) {
		return "", false
	}
	return claims.Subject, true
}

func (sm *SessionManager) SessionTTL() time.Duration {
	sm.mu.RLock()
	defer sm.mu.RUnlock()

	return sm.ttl
}

// DestroySession removes a session (logout).
func (sm *SessionManager) DestroySession(token string) {
	claims, err := sm.parseAndVerify(token)
	if err != nil {
		return
	}
	sm.revokeID(claims.ID, time.Unix(claims.Expiry, 0))
}

func (sm *SessionManager) signClaims(claims tokenClaims) (string, error) {
	header := `{"alg":"HS256","typ":"JWT"}`

	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}

	encodedHeader := base64.RawURLEncoding.EncodeToString([]byte(header))
	encodedPayload := base64.RawURLEncoding.EncodeToString(payloadBytes)
	unsignedToken := encodedHeader + "." + encodedPayload

	signature := sm.sign(unsignedToken)
	return unsignedToken + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func (sm *SessionManager) parseAndVerify(token string) (tokenClaims, error) {
	var claims tokenClaims

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return claims, fmt.Errorf("invalid token format")
	}

	unsignedToken := parts[0] + "." + parts[1]
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return claims, fmt.Errorf("invalid token signature encoding: %w", err)
	}
	if !hmac.Equal(signature, sm.sign(unsignedToken)) {
		return claims, fmt.Errorf("invalid token signature")
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return claims, fmt.Errorf("invalid token payload encoding: %w", err)
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return claims, fmt.Errorf("invalid token payload: %w", err)
	}
	if claims.Subject == "" || claims.ID == "" || claims.Expiry == 0 {
		return claims, fmt.Errorf("invalid token claims")
	}

	return claims, nil
}

func (sm *SessionManager) sign(input string) []byte {
	mac := hmac.New(sha256.New, sm.secret)
	mac.Write([]byte(input))
	return mac.Sum(nil)
}

func (sm *SessionManager) revokeID(id string, expiresAt time.Time) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	sm.pruneRevokedLocked()
	sm.revokedJTIs[id] = expiresAt
}

func (sm *SessionManager) isRevoked(id string) bool {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	sm.pruneRevokedLocked()
	_, exists := sm.revokedJTIs[id]
	return exists
}

func (sm *SessionManager) pruneRevokedLocked() {
	now := sm.now()
	for id, expiresAt := range sm.revokedJTIs {
		if !expiresAt.After(now) {
			delete(sm.revokedJTIs, id)
		}
	}
}

func randomHex(size int) (string, error) {
	tokenBytes := make([]byte, size)
	if _, err := rand.Read(tokenBytes); err != nil {
		return "", err
	}
	return hex.EncodeToString(tokenBytes), nil
}
