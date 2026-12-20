package middlewares

import (
	"os"
	"strings"

	brconfig "github.com/basktre/api-gateway/pkg/config"
	brerr "github.com/basktre/api-gateway/pkg/errors"
	"github.com/gin-gonic/gin"
	"google.golang.org/api/idtoken"
)

const (
	headerAuthorization     = "Authorization"
	bearerPrefix            = "Bearer "
	googleClientIDEnv       = "GOOGLE_CLIENT_ID"
	googleClientIDConfig    = "google.clientID"
	newGoogleClientIDConfig = "auth.google.client_id"
	googleAuthEnabledConfig = "auth.google.enabled"
)

// GoogleAuthEnabled reports whether Google ID-token authentication is enabled.
// Defaults to true so existing deployments without the flag keep working.
func GoogleAuthEnabled() bool {
	return brconfig.GetBoolDefault(googleAuthEnabledConfig, true)
}

type googleIdentity struct {
	email string
	sub   string
	name  string
}

// validateGoogleIDToken is overridden in tests to avoid live Google cert fetches.
var validateGoogleIDToken = idtoken.Validate

func GoogleAuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !GoogleAuthEnabled() {
			MarkExpectedServiceUnavailable(c)
			brerr.RespondError(c, brerr.New(brerr.ErrServiceUnavailable, "google authentication is disabled"))
			c.Abort()
			return
		}

		token, ok := extractBearerToken(c)
		if !ok {
			brerr.RespondError(c, brerr.New(brerr.ErrUnauthorized, "missing or invalid bearer token"))
			c.Abort()
			return
		}

		identity, appErr := authenticateGoogleToken(c, token)
		if appErr.Code != "" {
			brerr.RespondError(c, appErr)
			c.Abort()
			return
		}

		setGoogleIdentity(c, identity)
		c.Next()
	}
}

func extractBearerToken(c *gin.Context) (string, bool) {
	auth := c.GetHeader(headerAuthorization)
	if !strings.HasPrefix(auth, bearerPrefix) {
		return "", false
	}
	token := strings.TrimSpace(strings.TrimPrefix(auth, bearerPrefix))
	if token == "" {
		return "", false
	}
	return token, true
}

func authenticateGoogleToken(c *gin.Context, token string) (googleIdentity, brerr.AppError) {
	clientID := resolveGoogleClientID()
	if clientID == "" {
		return googleIdentity{}, brerr.New(brerr.ErrInternalServer, "gateway is not configured with GOOGLE_CLIENT_ID")
	}

	payload, err := validateGoogleIDToken(c.Request.Context(), token, clientID)
	if err != nil {
		return googleIdentity{}, brerr.New(brerr.ErrUnauthorized, "invalid or expired google token")
	}

	return identityFromGooglePayload(payload)
}

func setGoogleIdentity(c *gin.Context, identity googleIdentity) {
	delete(c.Keys, ContextForwardUserID)
	c.Set(ContextForwardUserEmail, identity.email)
	c.Set(ContextForwardUserSub, identity.sub)
	c.Set(ContextForwardUserName, identity.name)
}

func identityFromGooglePayload(payload *idtoken.Payload) (googleIdentity, brerr.AppError) {
	if payload == nil {
		return googleIdentity{}, brerr.New(brerr.ErrUnauthorized, "invalid Google token payload")
	}
	if payload.Issuer != "accounts.google.com" && payload.Issuer != "https://accounts.google.com" {
		return googleIdentity{}, brerr.New(brerr.ErrUnauthorized, "invalid token issuer")
	}

	email, _ := payload.Claims["email"].(string)
	emailVerified, _ := payload.Claims["email_verified"].(bool)
	sub := payload.Subject
	if sub == "" {
		sub, _ = payload.Claims["sub"].(string)
	}
	name, _ := payload.Claims["name"].(string)
	if sub == "" {
		return googleIdentity{}, brerr.New(brerr.ErrUnauthorized, "invalid token subject")
	}
	if email == "" || !emailVerified {
		return googleIdentity{}, brerr.New(brerr.ErrUnauthorized, "google account email is missing or unverified")
	}

	return googleIdentity{email: email, sub: sub, name: name}, brerr.AppError{}
}

func resolveGoogleClientID() string {
	configValue := SelectConfiguredValue(
		brconfig.GetStringTrimmed(newGoogleClientIDConfig),
		brconfig.GetStringTrimmed(googleClientIDConfig),
	)
	return selectGoogleClientID(os.Getenv(googleClientIDEnv), configValue)
}

func selectGoogleClientID(envValue, configValue string) string {
	return SelectConfiguredValue(envValue, configValue)
}

// SelectConfiguredValue returns the trimmed environment value if non-empty,
// otherwise the trimmed configuration fallback.
func SelectConfiguredValue(envValue, configValue string) string {
	if value := strings.TrimSpace(envValue); value != "" {
		return value
	}
	return strings.TrimSpace(configValue)
}
