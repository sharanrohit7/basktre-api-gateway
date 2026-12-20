package middlewares

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const testJWTSecret = "0123456789abcdef0123456789abcdef" // 32 bytes

func withFixedSessionClock(t *testing.T, ts time.Time) {
	t.Helper()
	prev := sessionJWTNow
	sessionJWTNow = func() time.Time { return ts }
	t.Cleanup(func() { sessionJWTNow = prev })
}

func signTestJWT(t *testing.T, secret string, header, claims any) string {
	t.Helper()
	h, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	c, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func TestMintAndVerifySessionJWT(t *testing.T) {
	fixedNow := time.Date(2026, 12, 19, 10, 0, 0, 500_000_000, time.UTC)
	withFixedSessionClock(t, fixedNow)
	t.Setenv(sessionJWTSecretEnv, testJWTSecret)
	t.Setenv(sessionJWTTTLHoursEnv, "24")

	if !SessionJWTConfigured() {
		t.Fatal("expected SessionJWTConfigured() = true for 32-byte secret")
	}

	token, expiresAt, err := MintSessionJWT(42, "user@example.com", "Test User")
	if err != nil {
		t.Fatalf("MintSessionJWT failed: %v", err)
	}
	wantExp := time.Unix(fixedNow.Unix(), 0).UTC().Add(24 * time.Hour)
	if !expiresAt.Equal(wantExp) {
		t.Fatalf("expiresAt = %v, want %v", expiresAt, wantExp)
	}

	claims, ok := VerifySessionJWT(token)
	if !ok {
		t.Fatal("expected freshly minted token to verify")
	}
	if claims.UserID != 42 || claims.Email != "user@example.com" || claims.Name != "Test User" {
		t.Fatalf("unexpected identity claims: %+v", claims)
	}
	if claims.Issuer != defaultSessionJWTIssuer || claims.Audience != defaultSessionJWTAudience {
		t.Fatalf("unexpected iss/aud claims: %+v", claims)
	}
	if claims.IssuedAt != fixedNow.Unix() || claims.NotBefore != fixedNow.Unix() || claims.ExpiresAt != wantExp.Unix() {
		t.Fatalf("unexpected time claims: %+v", claims)
	}
}

func TestSessionJWTSecretLengthEnforcement(t *testing.T) {
	t.Setenv(sessionJWTSecretEnv, strings.Repeat("a", minJWTSecretBytes-1))
	if SessionJWTConfigured() {
		t.Fatal("expected 31-byte secret to be rejected")
	}
	if _, _, err := MintSessionJWT(1, "user@example.com", ""); err == nil {
		t.Fatal("expected MintSessionJWT to fail with 31-byte secret")
	}

	shortSecret := strings.Repeat("a", minJWTSecretBytes-1)
	nowUnix := time.Now().UTC().Unix()
	token := signTestJWT(t, shortSecret,
		map[string]string{"alg": "HS256", "typ": "JWT"},
		SessionClaims{
			Issuer:    defaultSessionJWTIssuer,
			Audience:  defaultSessionJWTAudience,
			UserID:    1,
			Email:     "user@example.com",
			IssuedAt:  nowUnix,
			NotBefore: nowUnix,
			ExpiresAt: nowUnix + 3600,
		},
	)
	if _, ok := VerifySessionJWT(token); ok {
		t.Fatal("expected VerifySessionJWT to reject token when configured secret < 32 bytes")
	}
}

func TestMintSessionJWTRejectsInvalidUserID(t *testing.T) {
	t.Setenv(sessionJWTSecretEnv, testJWTSecret)
	for _, id := range []int64{0, -5} {
		if _, _, err := MintSessionJWT(id, "user@example.com", ""); err == nil {
			t.Fatalf("expected error for userID=%d", id)
		}
	}
	for _, email := range []string{"", "   ", "\t\n"} {
		if _, _, err := MintSessionJWT(1, email, ""); err == nil {
			t.Fatalf("expected error for email=%q", email)
		}
	}
}

func TestVerifySessionJWTRejectsInvalidTokensAndClaims(t *testing.T) {
	fixedNow := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	withFixedSessionClock(t, fixedNow)
	t.Setenv(sessionJWTSecretEnv, testJWTSecret)
	nowUnix := fixedNow.Unix()

	baseClaims := func() SessionClaims {
		return SessionClaims{
			Issuer:    defaultSessionJWTIssuer,
			Audience:  defaultSessionJWTAudience,
			UserID:    7,
			Email:     "user@example.com",
			IssuedAt:  nowUnix,
			NotBefore: nowUnix,
			ExpiresAt: nowUnix + 60,
		}
	}

	validNoTyp := signTestJWT(t, testJWTSecret, map[string]string{"alg": "HS256"}, baseClaims())
	if _, ok := VerifySessionJWT(validNoTyp); !ok {
		t.Fatal("expected HS256 token with omitted typ to be accepted")
	}

	nbfWithinSkew := baseClaims()
	nbfWithinSkew.NotBefore = nowUnix + 30
	if _, ok := VerifySessionJWT(signTestJWT(t, testJWTSecret, map[string]string{"alg": "HS256", "typ": "JWT"}, nbfWithinSkew)); !ok {
		t.Fatal("expected nbf within 30s skew to be accepted")
	}

	iatWithinSkew := baseClaims()
	iatWithinSkew.IssuedAt = nowUnix + 30
	if _, ok := VerifySessionJWT(signTestJWT(t, testJWTSecret, map[string]string{"alg": "HS256", "typ": "JWT"}, iatWithinSkew)); !ok {
		t.Fatal("expected iat within 30s skew to be accepted")
	}

	expiredAtNow := baseClaims()
	expiredAtNow.ExpiresAt = nowUnix
	nbfBeyondSkew := baseClaims()
	nbfBeyondSkew.NotBefore = nowUnix + 31
	iatBeyondSkew := baseClaims()
	iatBeyondSkew.IssuedAt = nowUnix + 31
	wrongIss := baseClaims()
	wrongIss.Issuer = "other-issuer"
	wrongAud := baseClaims()
	wrongAud.Audience = "other-audience"
	zeroUID := baseClaims()
	zeroUID.UserID = 0
	negUID := baseClaims()
	negUID.UserID = -1
	missingIAT := baseClaims()
	missingIAT.IssuedAt = 0
	missingNBF := baseClaims()
	missingNBF.NotBefore = 0
	emptyEmail := baseClaims()
	emptyEmail.Email = ""
	whitespaceEmail := baseClaims()
	whitespaceEmail.Email = "   \t "
	expEqualIAT := baseClaims()
	expEqualIAT.IssuedAt = nowUnix + 20
	expEqualIAT.ExpiresAt = nowUnix + 20
	expBeforeIAT := baseClaims()
	expBeforeIAT.IssuedAt = nowUnix + 25
	expBeforeIAT.ExpiresAt = nowUnix + 20
	expBeforeNBF := baseClaims()
	expBeforeNBF.NotBefore = nowUnix + 25
	expBeforeNBF.ExpiresAt = nowUnix + 20

	validToken := signTestJWT(t, testJWTSecret, map[string]string{"alg": "HS256", "typ": "JWT"}, baseClaims())
	paddedToken := validToken + "="

	tests := []struct {
		name  string
		token string
	}{
		{"empty", ""},
		{"two segments", "a.b"},
		{"four segments", "a.b.c.d"},
		{"padded signature", paddedToken},
		{"newline in segment", validToken + "\n"},
		{"wrong secret", signTestJWT(t, "wrong-secret-0123456789abcdef012", map[string]string{"alg": "HS256", "typ": "JWT"}, baseClaims())},
		{"alg none", signTestJWT(t, testJWTSecret, map[string]string{"alg": "none", "typ": "JWT"}, baseClaims())},
		{"alg HS512", signTestJWT(t, testJWTSecret, map[string]string{"alg": "HS512", "typ": "JWT"}, baseClaims())},
		{"unexpected typ", signTestJWT(t, testJWTSecret, map[string]string{"alg": "HS256", "typ": "JWS"}, baseClaims())},
		{"unknown header field", signTestJWT(t, testJWTSecret, map[string]any{"alg": "HS256", "typ": "JWT", "crit": []string{"exp"}}, baseClaims())},
		{"exp equal now (no skew)", signTestJWT(t, testJWTSecret, map[string]string{"alg": "HS256", "typ": "JWT"}, expiredAtNow)},
		{"nbf beyond skew", signTestJWT(t, testJWTSecret, map[string]string{"alg": "HS256", "typ": "JWT"}, nbfBeyondSkew)},
		{"iat beyond skew", signTestJWT(t, testJWTSecret, map[string]string{"alg": "HS256", "typ": "JWT"}, iatBeyondSkew)},
		{"wrong issuer", signTestJWT(t, testJWTSecret, map[string]string{"alg": "HS256", "typ": "JWT"}, wrongIss)},
		{"wrong audience", signTestJWT(t, testJWTSecret, map[string]string{"alg": "HS256", "typ": "JWT"}, wrongAud)},
		{"zero uid", signTestJWT(t, testJWTSecret, map[string]string{"alg": "HS256", "typ": "JWT"}, zeroUID)},
		{"negative uid", signTestJWT(t, testJWTSecret, map[string]string{"alg": "HS256", "typ": "JWT"}, negUID)},
		{"missing iat", signTestJWT(t, testJWTSecret, map[string]string{"alg": "HS256", "typ": "JWT"}, missingIAT)},
		{"missing nbf", signTestJWT(t, testJWTSecret, map[string]string{"alg": "HS256", "typ": "JWT"}, missingNBF)},
		{"empty email", signTestJWT(t, testJWTSecret, map[string]string{"alg": "HS256", "typ": "JWT"}, emptyEmail)},
		{"whitespace email", signTestJWT(t, testJWTSecret, map[string]string{"alg": "HS256", "typ": "JWT"}, whitespaceEmail)},
		{"exp equal iat", signTestJWT(t, testJWTSecret, map[string]string{"alg": "HS256", "typ": "JWT"}, expEqualIAT)},
		{"exp before iat", signTestJWT(t, testJWTSecret, map[string]string{"alg": "HS256", "typ": "JWT"}, expBeforeIAT)},
		{"exp before nbf", signTestJWT(t, testJWTSecret, map[string]string{"alg": "HS256", "typ": "JWT"}, expBeforeNBF)},
		{"tampered payload", func() string {
			parts := strings.Split(validToken, ".")
			tampered := baseClaims()
			tampered.UserID = 999
			raw, _ := json.Marshal(tampered)
			return parts[0] + "." + base64.RawURLEncoding.EncodeToString(raw) + "." + parts[2]
		}()},
		{"oversized token", strings.Repeat("a", defaultSessionJWTMaxLen+1)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, ok := VerifySessionJWT(tc.token); ok {
				t.Fatalf("expected token to be rejected")
			}
		})
	}
}

func TestResolveSessionJWTTTLFallbackAndBounds(t *testing.T) {
	t.Setenv(sessionJWTTTLHoursEnv, "48")
	if got := resolveSessionJWTTTL(); got != 48*time.Hour {
		t.Fatalf("TTL = %v, want 48h", got)
	}
	for _, overCap := range []string{"721", "2000"} {
		t.Setenv(sessionJWTTTLHoursEnv, overCap)
		if got := resolveSessionJWTTTL(); got != defaultMaxSessionJWTTTLHours*time.Hour {
			t.Fatalf("TTL for %q = %v, want cap %dh", overCap, got, defaultMaxSessionJWTTTLHours)
		}
	}
	for _, invalid := range []string{"0", "-5", "abc", "999999999999"} {
		t.Setenv(sessionJWTTTLHoursEnv, invalid)
		if got := resolveSessionJWTTTL(); got != defaultSessionJWTTTLHours*time.Hour {
			t.Fatalf("TTL for %q = %v, want default %dh", invalid, got, defaultSessionJWTTTLHours)
		}
	}
}
