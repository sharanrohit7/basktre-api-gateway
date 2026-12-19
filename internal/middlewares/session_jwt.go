package middlewares

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	brconfig "github.com/basktre/api-gateway/pkg/config"
	"github.com/basktre/api-gateway/pkg/logger"
)

const (
	sessionJWTSecretEnv       = "SESSION_JWT_SECRET"
	sessionJWTSecretConfig    = "auth.session.jwt_secret"
	sessionJWTTTLHoursEnv     = "SESSION_JWT_TTL_HOURS"
	sessionJWTTTLHoursConfig  = "auth.session.ttl_hours"
	sessionJWTMaxTTLConfig    = "auth.session.max_ttl_hours"
	sessionJWTSkewConfig      = "auth.session.clock_skew_seconds"
	sessionJWTMaxBytesConfig  = "auth.session.max_token_bytes"
	sessionJWTIssuerConfig    = "auth.session.issuer"
	sessionJWTAudienceConfig  = "auth.session.audience"

	defaultSessionJWTTTLHours    = 24
	defaultMaxSessionJWTTTLHours = 720
	defaultSessionJWTIssuer      = "basktre-api-gateway"
	defaultSessionJWTAudience    = "basktre-dashboard"
	defaultSessionJWTSkewSeconds = 30
	maxSessionJWTSkewSeconds     = 300
	defaultSessionJWTMaxLen      = 4096

	sessionJWTAlg     = "HS256"
	sessionJWTTyp     = "JWT"
	minJWTSecretBytes = 32
)

// sessionJWTNow is overridden in tests to verify time-based claims deterministically.
var sessionJWTNow = time.Now

// SessionClaims represents the payload of an HS256 gateway session JWT.
type SessionClaims struct {
	Issuer    string `json:"iss"`
	Audience  string `json:"aud"`
	UserID    int64  `json:"uid"`
	Email     string `json:"email"`
	Name      string `json:"name,omitempty"`
	IssuedAt  int64  `json:"iat"`
	NotBefore int64  `json:"nbf"`
	ExpiresAt int64  `json:"exp"`
}

type sessionJWTHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ,omitempty"`
}

// SessionJWTConfigured reports whether the gateway has a valid HS256 signing secret.
func SessionJWTConfigured() bool {
	return len(resolveSessionJWTSecret()) >= minJWTSecretBytes
}

// MintSessionJWT signs a new HS256 session JWT for an authenticated user.
func MintSessionJWT(userID int64, email, name string) (string, time.Time, error) {
	secret := resolveSessionJWTSecret()
	if len(secret) < minJWTSecretBytes {
		return "", time.Time{}, fmt.Errorf("session JWT secret is not configured or shorter than %d bytes", minJWTSecretBytes)
	}
	if userID <= 0 {
		return "", time.Time{}, errors.New("invalid user ID for session token")
	}
	if strings.TrimSpace(email) == "" {
		return "", time.Time{}, errors.New("email is required for session token")
	}

	issuedAt := sessionJWTNow().UTC().Unix()
	expiresAt := time.Unix(issuedAt, 0).UTC().Add(resolveSessionJWTTTL())

	headerBytes, err := json.Marshal(sessionJWTHeader{
		Alg: sessionJWTAlg,
		Typ: sessionJWTTyp,
	})
	if err != nil {
		return "", time.Time{}, err
	}

	claimsBytes, err := json.Marshal(SessionClaims{
		Issuer:    resolveSessionJWTIssuer(),
		Audience:  resolveSessionJWTAudience(),
		UserID:    userID,
		Email:     email,
		Name:      name,
		IssuedAt:  issuedAt,
		NotBefore: issuedAt,
		ExpiresAt: expiresAt.Unix(),
	})
	if err != nil {
		return "", time.Time{}, err
	}

	signingInput := base64.RawURLEncoding.EncodeToString(headerBytes) + "." +
		base64.RawURLEncoding.EncodeToString(claimsBytes)
	sig := signHS256(signingInput, secret)
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), expiresAt, nil
}

// VerifySessionJWT validates an HS256 session JWT's structure, signature, and claims.
func VerifySessionJWT(token string) (SessionClaims, bool) {
	secret := resolveSessionJWTSecret()
	if len(secret) < minJWTSecretBytes {
		return SessionClaims{}, false
	}
	if token == "" || len(token) > resolveSessionJWTMaxLen() {
		return SessionClaims{}, false
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return SessionClaims{}, false
	}
	headerBytes, ok := decodeBase64URLSegment(parts[0])
	if !ok {
		return SessionClaims{}, false
	}
	claimsBytes, ok := decodeBase64URLSegment(parts[1])
	if !ok {
		return SessionClaims{}, false
	}
	gotSig, ok := decodeBase64URLSegment(parts[2])
	if !ok {
		return SessionClaims{}, false
	}

	wantSig := signHS256(parts[0]+"."+parts[1], secret)
	if !hmac.Equal(gotSig, wantSig) {
		return SessionClaims{}, false
	}

	var header sessionJWTHeader
	if !decodeJSONStrict(headerBytes, &header, true) {
		return SessionClaims{}, false
	}
	if header.Alg != sessionJWTAlg || (header.Typ != "" && header.Typ != sessionJWTTyp) {
		return SessionClaims{}, false
	}

	var claims SessionClaims
	if !decodeJSONStrict(claimsBytes, &claims, false) {
		return SessionClaims{}, false
	}
	if !validSessionClaims(claims, sessionJWTNow().UTC().Unix()) {
		return SessionClaims{}, false
	}
	return claims, true
}

func validSessionClaims(claims SessionClaims, nowUnix int64) bool {
	if claims.Issuer != resolveSessionJWTIssuer() || claims.Audience != resolveSessionJWTAudience() {
		return false
	}
	if claims.UserID <= 0 {
		return false
	}
	if strings.TrimSpace(claims.Email) == "" {
		return false
	}
	skewSec := resolveSessionJWTSkewSeconds()
	if claims.IssuedAt <= 0 || claims.IssuedAt > nowUnix+skewSec {
		return false
	}
	if claims.NotBefore <= 0 || claims.NotBefore > nowUnix+skewSec {
		return false
	}
	// Never apply clock skew grace to exp: expired tokens fail immediately.
	if claims.ExpiresAt <= nowUnix {
		return false
	}
	if claims.ExpiresAt <= claims.IssuedAt || claims.ExpiresAt < claims.NotBefore {
		return false
	}
	return true
}

func signHS256(signingInput string, secret []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(signingInput))
	return mac.Sum(nil)
}

func decodeBase64URLSegment(segment string) ([]byte, bool) {
	if segment == "" || strings.ContainsAny(segment, "=+/\r\n \t") {
		return nil, false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(segment)
	if err != nil {
		return nil, false
	}
	return decoded, true
}

func decodeJSONStrict(raw []byte, dst any, disallowUnknown bool) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if disallowUnknown {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(dst); err != nil {
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return false
	}
	return true
}

func resolveSessionJWTSecret() []byte {
	secret := SelectConfiguredValue(os.Getenv(sessionJWTSecretEnv), brconfig.GetString(sessionJWTSecretConfig))
	if secret == "" {
		return nil
	}
	return []byte(secret)
}

func resolveSessionJWTTTL() time.Duration {
	const maxDurationHours = math.MaxInt64 / int64(time.Hour)
	maxHours := resolveMaxSessionJWTTTLHours(maxDurationHours)
	if env := strings.TrimSpace(os.Getenv(sessionJWTTTLHoursEnv)); env != "" {
		hours, err := strconv.Atoi(env)
		switch {
		case err != nil || hours <= 0 || int64(hours) > maxDurationHours:
			logger.Warnf("[session_jwt] invalid %s=%q; falling back to config/default", sessionJWTTTLHoursEnv, env)
		case hours > maxHours:
			logger.Warnf("[session_jwt] %s=%d exceeds max %d hours; capping at %d hours", sessionJWTTTLHoursEnv, hours, maxHours, maxHours)
			return time.Duration(maxHours) * time.Hour
		default:
			return time.Duration(hours) * time.Hour
		}
	}
	hours := brconfig.GetPositiveIntDefault(sessionJWTTTLHoursConfig, defaultSessionJWTTTLHours)
	if int64(hours) > maxDurationHours {
		logger.Warnf("[session_jwt] invalid %s=%d; falling back to default %d hours", sessionJWTTTLHoursConfig, hours, defaultSessionJWTTTLHours)
		hours = defaultSessionJWTTTLHours
	} else if hours > maxHours {
		logger.Warnf("[session_jwt] %s=%d exceeds max %d hours; capping at %d hours", sessionJWTTTLHoursConfig, hours, maxHours, maxHours)
		hours = maxHours
	}
	return time.Duration(hours) * time.Hour
}

func resolveMaxSessionJWTTTLHours(maxDurationHours int64) int {
	maxHours := brconfig.GetPositiveIntDefault(sessionJWTMaxTTLConfig, defaultMaxSessionJWTTTLHours)
	if int64(maxHours) > maxDurationHours {
		return defaultMaxSessionJWTTTLHours
	}
	return maxHours
}

func resolveSessionJWTSkewSeconds() int64 {
	raw := brconfig.GetIntDefault(sessionJWTSkewConfig, defaultSessionJWTSkewSeconds)
	if raw < 0 {
		return 0
	}
	if raw > maxSessionJWTSkewSeconds {
		return maxSessionJWTSkewSeconds
	}
	return int64(raw)
}

func resolveSessionJWTMaxLen() int {
	return brconfig.GetPositiveIntDefault(sessionJWTMaxBytesConfig, defaultSessionJWTMaxLen)
}

func resolveSessionJWTIssuer() string {
	return SelectConfiguredValue(brconfig.GetString(sessionJWTIssuerConfig), defaultSessionJWTIssuer)
}

func resolveSessionJWTAudience() string {
	return SelectConfiguredValue(brconfig.GetString(sessionJWTAudienceConfig), defaultSessionJWTAudience)
}
