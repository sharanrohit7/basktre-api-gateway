package proxy

import (
	"errors"
	"io"
	"net/http"
	"os"
	"strings"

	brconfig "github.com/basktre/api-gateway/pkg/config"
	brerr "github.com/basktre/api-gateway/pkg/errors"
	"github.com/basktre/api-gateway/pkg/requestid"
	"github.com/gin-gonic/gin"
)

const (
	gatewaySecretEnv    = "GATEWAY_INTERNAL_SECRET"
	gatewaySecretConfig = "server.security.gateway_internal_secret"
	gatewaySecretHeader = "X-Basktre-Gateway-Secret"
)

type Forwarder struct {
	client *http.Client
}

func NewForwarder() *Forwarder {
	return &Forwarder{client: &http.Client{}}
}

func (f *Forwarder) Handler() gin.HandlerFunc {
	return f.handler(false)
}

// GatewayAuthHandler forwards only identities verified by GoogleAuthMiddleware
// and authenticates the gateway itself to the router.
func (f *Forwarder) GatewayAuthHandler() gin.HandlerFunc {
	return f.handler(true)
}

func (f *Forwarder) WorkspaceCreateHandler() gin.HandlerFunc {
	return f.handler(true)
}

// GoogleLoginHandler forwards only identities verified by GoogleAuthMiddleware
// and authenticates the gateway itself to the router.
func (f *Forwarder) GoogleLoginHandler() gin.HandlerFunc {
	return f.handler(true)
}

// BYOKHandler authenticates the gateway to the router for sensitive credential operations.
func (f *Forwarder) BYOKHandler() gin.HandlerFunc {
	return f.handler(true)
}

// CompatibilityHandler forwards OpenAI / Anthropic SDK requests to the router's
// compatibility layer. The downstream router reads the API key from either the
// native "api-key" header or the standard "Authorization: Bearer <key>" header,
// so Authorization must NOT be stripped here.
func (f *Forwarder) CompatibilityHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		baseURL := strings.TrimSuffix(brconfig.GetString("DOWNSTREAM_BASE_URL"), "/")
		if baseURL == "" {
			baseURL = strings.TrimSuffix(brconfig.GetString("downstream.baseURL"), "/")
		}
		if baseURL == "" {
			brerr.RespondError(c, brerr.New(brerr.ErrInternalServer, "missing DOWNSTREAM_BASE_URL"))
			return
		}

		targetURL := baseURL + c.Request.URL.Path
		if raw := c.Request.URL.RawQuery; raw != "" {
			targetURL += "?" + raw
		}

		req, err := http.NewRequestWithContext(c.Request.Context(), c.Request.Method, targetURL, c.Request.Body)
		if err != nil {
			brerr.RespondError(c, brerr.Wrap(brerr.ErrInternalServer, "failed to build downstream request", err))
			return
		}

		req.Header = c.Request.Header.Clone()
		// Strip spoofable internal headers but preserve Authorization so the
		// router's compatibility layer can extract the Bearer API key.
		stripUntrustedCompatibilityHeaders(req.Header)
		req.Header.Set(requestid.HeaderXRequestID, requestid.GetRequestID(c.Request.Context()))

		resp, err := f.client.Do(req)
		if err != nil {
			brerr.RespondError(c, brerr.Wrap(brerr.ErrExternalAPI, "downstream request failed", err))
			return
		}
		defer resp.Body.Close()

		for k, values := range resp.Header {
			if isDownstreamCORSHeader(k) {
				continue
			}
			for _, v := range values {
				c.Writer.Header().Add(k, v)
			}
		}
		c.Status(resp.StatusCode)
		_, _ = io.Copy(c.Writer, resp.Body)
	}
}

// stripUntrustedCompatibilityHeaders removes headers that clients must not
// control on the compatibility (/v1) routes. Unlike the native routes,
// Authorization is kept so the router's Bearer-token extraction works.
func stripUntrustedCompatibilityHeaders(headers http.Header) {
	for _, header := range []string{
		gatewaySecretHeader,
		"X-User-Email",
		"X-User-Sub",
		"X-User-Name",
	} {
		headers.Del(header)
	}
}

func (f *Forwarder) handler(authenticateGateway bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		baseURL := strings.TrimSuffix(brconfig.GetString("DOWNSTREAM_BASE_URL"), "/")
		if baseURL == "" {
			baseURL = strings.TrimSuffix(brconfig.GetString("downstream.baseURL"), "/")
		}
		if baseURL == "" {
			brerr.RespondError(c, brerr.New(brerr.ErrInternalServer, "missing DOWNSTREAM_BASE_URL"))
			return
		}

		targetURL := baseURL + c.Request.URL.Path
		if raw := c.Request.URL.RawQuery; raw != "" {
			targetURL += "?" + raw
		}

		req, err := http.NewRequestWithContext(c.Request.Context(), c.Request.Method, targetURL, c.Request.Body)
		if err != nil {
			brerr.RespondError(c, brerr.Wrap(brerr.ErrInternalServer, "failed to build downstream request", err))
			return
		}

		req.Header = c.Request.Header.Clone()
		stripUntrustedGatewayHeaders(req.Header)
		if authenticateGateway {
			if err := attachGatewayAuthentication(req); err != nil {
				brerr.RespondError(c, brerr.Wrap(brerr.ErrInternalServer, "gateway authentication is not configured", err))
				return
			}
		}
		req.Header.Set(requestid.HeaderXRequestID, requestid.GetRequestID(c.Request.Context()))

		setVerifiedHeader(c, req.Header, "forward_user_email", "X-User-Email")
		setVerifiedHeader(c, req.Header, "forward_user_sub", "X-User-Sub")
		setVerifiedHeader(c, req.Header, "forward_user_name", "X-User-Name")

		resp, err := f.client.Do(req)
		if err != nil {
			brerr.RespondError(c, brerr.Wrap(brerr.ErrExternalAPI, "downstream request failed", err))
			return
		}
		defer resp.Body.Close()

		for k, values := range resp.Header {
			if isDownstreamCORSHeader(k) {
				continue
			}
			for _, v := range values {
				c.Writer.Header().Add(k, v)
			}
		}
		c.Status(resp.StatusCode)
		_, _ = io.Copy(c.Writer, resp.Body)
	}
}

func stripUntrustedGatewayHeaders(headers http.Header) {
	for _, header := range []string{
		"Authorization",
		gatewaySecretHeader,
		"X-User-Email",
		"X-User-Sub",
		"X-User-Name",
	} {
		headers.Del(header)
	}
}

func setVerifiedHeader(c *gin.Context, headers http.Header, contextKey, headerName string) {
	if v, ok := c.Get(contextKey); ok {
		if s, ok := v.(string); ok {
			headers.Set(headerName, s)
		}
	}
}

func isDownstreamCORSHeader(name string) bool {
	return strings.HasPrefix(strings.ToLower(name), "access-control-")
}

func attachGatewayAuthentication(req *http.Request) error {
	secret := configuredGatewaySecret()
	if secret == "" {
		return errors.New("gateway internal secret is empty")
	}
	req.Header.Set(gatewaySecretHeader, secret)
	return nil
}

func configuredGatewaySecret() string {
	return selectGatewaySecret(os.Getenv(gatewaySecretEnv), brconfig.GetString(gatewaySecretConfig))
}

func selectGatewaySecret(environmentValue, configValue string) string {
	if secret := strings.TrimSpace(environmentValue); secret != "" {
		return secret
	}
	return strings.TrimSpace(configValue)
}
