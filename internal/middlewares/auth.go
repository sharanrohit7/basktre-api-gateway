package middlewares

import (
	"strconv"

	brerr "github.com/basktre/api-gateway/pkg/errors"
	"github.com/gin-gonic/gin"
)

const (
	ContextForwardUserID    = "forward_user_id"
	ContextForwardUserEmail = "forward_user_email"
	ContextForwardUserSub   = "forward_user_sub"
	ContextForwardUserName  = "forward_user_name"
)

// AuthMiddleware accepts either a gateway-issued HS256 session JWT (forwarding
// user ID) or a Google ID token (forwarding Google subject).
func AuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		token, ok := extractBearerToken(c)
		if !ok {
			brerr.RespondError(c, brerr.New(brerr.ErrUnauthorized, "missing or invalid bearer token"))
			c.Abort()
			return
		}

		if claims, valid := VerifySessionJWT(token); valid {
			setSessionIdentity(c, claims)
			c.Next()
			return
		}

		if resolveGoogleClientID() == "" {
			if SessionJWTConfigured() {
				brerr.RespondError(c, brerr.New(brerr.ErrUnauthorized, "invalid or expired bearer token"))
			} else {
				brerr.RespondError(c, brerr.New(brerr.ErrInternalServer, "gateway authentication is not configured"))
			}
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

func setSessionIdentity(c *gin.Context, claims SessionClaims) {
	delete(c.Keys, ContextForwardUserSub)
	c.Set(ContextForwardUserID, strconv.FormatInt(claims.UserID, 10))
	c.Set(ContextForwardUserEmail, claims.Email)
	c.Set(ContextForwardUserName, claims.Name)
}
