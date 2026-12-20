package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/basktre/api-gateway/internal/middlewares"
	brconfig "github.com/basktre/api-gateway/pkg/config"
	brerr "github.com/basktre/api-gateway/pkg/errors"
	"github.com/basktre/api-gateway/pkg/logger"
	"github.com/basktre/api-gateway/pkg/requestid"
	"github.com/gin-gonic/gin"
)

const (
	gatewaySecretEnv    = "GATEWAY_INTERNAL_SECRET"
	gatewaySecretConfig = "server.security.gateway_internal_secret"
	gatewaySecretHeader = "X-Basktre-Gateway-Secret"

	headerAuthorization    = "Authorization"
	headerUserID           = "X-User-Id"
	headerUserEmail        = "X-User-Email"
	headerUserSub          = "X-User-Sub"
	headerUserName         = "X-User-Name"
	headerContentLength    = "Content-Length"
	headerTransferEncoding = "Transfer-Encoding"
	headerAcceptEncoding   = "Accept-Encoding"
	headerContentType      = "Content-Type"

	defaultMaxIdleConns        = 200
	defaultMaxIdleConnsPerHost = 100
	defaultIdleConnTimeoutSec  = 90

	defaultMaxAuthBodyBytes       = 4096
	defaultMaxVerifyResponseBytes = 65536
	emailOTPMaxBodyConfig         = "auth.email_otp.max_body_bytes"
	emailOTPMaxVerifyRespConfig   = "auth.email_otp.max_verify_response_bytes"
	githubMaxBodyConfig           = "auth.github.max_body_bytes"
	githubMaxVerifyRespConfig     = "auth.github.max_verify_response_bytes"
	githubLoginTargetPath         = "/api/v1/auth/github/login"
	activeUserStatus              = "active"
	tokenTypeBearer        = "Bearer"
	jsonContentType        = "application/json; charset=utf-8"

	jsonKeySuccess   = "success"
	jsonKeyData      = "data"
	jsonKeyUser      = "user"
	jsonKeyID        = "id"
	jsonKeyStatus    = "status"
	jsonKeyEmail     = "email"
	jsonKeyName      = "name"
	jsonKeyToken     = "token"
	jsonKeyTokenType = "token_type"
	jsonKeyExpiresAt = "expires_at"
)

var untrustedIdentityHeaders = []string{
	gatewaySecretHeader,
	headerUserID,
	headerUserEmail,
	headerUserSub,
	headerUserName,
}

type Forwarder struct {
	client *http.Client
}

func NewForwarder() *Forwarder {
	return &Forwarder{client: &http.Client{Transport: newDownstreamTransport()}}
}

func newDownstreamTransport() *http.Transport {
	maxIdle := brconfig.GetPositiveIntDefault("downstream.max_idle_conns", defaultMaxIdleConns)
	maxIdlePerHost := brconfig.GetPositiveIntDefault("downstream.max_idle_conns_per_host", defaultMaxIdleConnsPerHost)
	if maxIdle < maxIdlePerHost {
		maxIdle = maxIdlePerHost
	}
	idleTimeoutSec := brconfig.GetPositiveIntDefault("downstream.idle_conn_timeout_seconds", defaultIdleConnTimeoutSec)

	var transport *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
		transport = base.Clone()
	} else {
		transport = &http.Transport{}
	}
	transport.MaxIdleConns = maxIdle
	transport.MaxIdleConnsPerHost = maxIdlePerHost
	transport.IdleConnTimeout = time.Duration(idleTimeoutSec) * time.Second
	return transport
}

func (f *Forwarder) Handler() gin.HandlerFunc {
	return f.handler(false, false, 0)
}

// GatewayAuthHandler forwards only identities verified by auth middleware
// and authenticates the gateway itself to the router.
func (f *Forwarder) GatewayAuthHandler() gin.HandlerFunc {
	return f.handler(true, true, 0)
}

func emailOTPMaxBodyBytes() int64 {
	return int64(brconfig.GetPositiveIntDefault(emailOTPMaxBodyConfig, defaultMaxAuthBodyBytes))
}

func emailOTPMaxVerifyResponseBytes() int64 {
	return int64(brconfig.GetPositiveIntDefault(emailOTPMaxVerifyRespConfig, defaultMaxVerifyResponseBytes))
}

func githubMaxBodyBytes() int64 {
	return int64(brconfig.GetPositiveIntDefault(githubMaxBodyConfig, defaultMaxAuthBodyBytes))
}

func githubMaxVerifyResponseBytes() int64 {
	return int64(brconfig.GetPositiveIntDefault(githubMaxVerifyRespConfig, defaultMaxVerifyResponseBytes))
}

// GatewaySecretOnlyHandler authenticates the gateway to the router without
// forwarding any user identity headers and caps the request body to
// auth.email_otp.max_body_bytes.
func (f *Forwarder) GatewaySecretOnlyHandler() gin.HandlerFunc {
	return f.handler(true, false, emailOTPMaxBodyBytes())
}

// CompatibilityHandler forwards OpenAI / Anthropic SDK requests to the router's
// compatibility layer. The downstream router reads the API key from either the
// native "api-key" header or the standard "Authorization: Bearer <key>" header,
// so Authorization must NOT be stripped here.
func (f *Forwarder) CompatibilityHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		body := &trackedBody{ReadCloser: c.Request.Body}
		req, appErr := buildDownstreamRequest(c, body.forward(), true, false)
		if appErr.Code != "" {
			brerr.RespondError(c, appErr)
			return
		}

		resp, err := f.client.Do(req)
		if err != nil {
			respondForwardError(c, body, err)
			return
		}
		defer resp.Body.Close()

		writeDownstreamResponse(c, resp)
	}
}

// SessionTokenExchangeOptions configures a gateway-secret-authenticated auth
// exchange route that mints an HS256 session JWT on 200 responses for active users.
type SessionTokenExchangeOptions struct {
	Enabled             func() bool
	Configured          func() bool
	Mint                func(userID int64, email, name string) (string, time.Time, error)
	MaxBodyBytes        func() int64
	MaxResponseBytes    func() int64
	TargetPath          string
	DisabledMessage     string
	UnconfiguredMessage string
}

// SessionTokenExchangeHandler forwards an auth exchange request using gateway
// secret authentication only (stripping Authorization and X-User-* headers),
// then mints a session JWT on 200 responses for active users. Fails closed with
// 503 before calling the router when disabled or when JWT signing is unconfigured.
func (f *Forwarder) SessionTokenExchangeHandler(opts SessionTokenExchangeOptions) gin.HandlerFunc {
	return func(c *gin.Context) {
		if opts.Enabled != nil && !opts.Enabled() {
			msg := opts.DisabledMessage
			if msg == "" {
				msg = "authentication is disabled"
			}
			middlewares.MarkExpectedServiceUnavailable(c)
			brerr.RespondError(c, brerr.New(brerr.ErrServiceUnavailable, msg))
			return
		}
		if opts.Configured == nil || opts.Mint == nil || !opts.Configured() {
			msg := opts.UnconfiguredMessage
			if msg == "" {
				msg = "authentication is not configured"
			}
			brerr.RespondError(c, brerr.New(brerr.ErrServiceUnavailable, msg))
			return
		}

		maxBodyBytes := int64(defaultMaxAuthBodyBytes)
		if opts.MaxBodyBytes != nil {
			if v := opts.MaxBodyBytes(); v > 0 {
				maxBodyBytes = v
			}
		}
		maxRespBytes := int64(defaultMaxVerifyResponseBytes)
		if opts.MaxResponseBytes != nil {
			if v := opts.MaxResponseBytes(); v > 0 {
				maxRespBytes = v
			}
		}

		reqBody, appErr := readCappedRequestBody(c, maxBodyBytes)
		if appErr.Code != "" {
			brerr.RespondError(c, appErr)
			return
		}

		var bodyReader io.Reader = http.NoBody
		if len(reqBody) > 0 {
			bodyReader = bytes.NewReader(reqBody)
		}
		req, appErr := buildDownstreamRequestWithPath(c, opts.TargetPath, bodyReader, false, true)
		if appErr.Code != "" {
			brerr.RespondError(c, appErr)
			return
		}
		req.Header.Del(headerContentLength)
		req.Header.Del(headerTransferEncoding)
		// Let Go's transport negotiate/decompress encoding so resp.Body is raw JSON.
		req.Header.Del(headerAcceptEncoding)

		resp, err := f.client.Do(req)
		if err != nil {
			brerr.RespondError(c, brerr.Wrap(brerr.ErrExternalAPI, "downstream request failed", err))
			return
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			writeDownstreamResponse(c, resp)
			return
		}

		writeSessionTokenExchangeResponse(c, resp, maxRespBytes, opts.Mint)
	}
}

// EmailOTPVerifyHandler forwards email OTP verification to the router using
// gateway secret authentication only, then mints a session JWT on 200 responses
// for active users. Fails closed with 503 before calling the router when JWT
// signing is unconfigured so OTPs are never consumed without issuing a token.
func (f *Forwarder) EmailOTPVerifyHandler(
	configured func() bool,
	mint func(userID int64, email, name string) (string, time.Time, error),
) gin.HandlerFunc {
	return f.SessionTokenExchangeHandler(SessionTokenExchangeOptions{
		Configured:          configured,
		Mint:                mint,
		MaxBodyBytes:        emailOTPMaxBodyBytes,
		MaxResponseBytes:    emailOTPMaxVerifyResponseBytes,
		UnconfiguredMessage: "email authentication is not configured",
	})
}

// GitHubExchangeHandler forwards POST /api/v1/auth/github/exchange to the
// router's POST /api/v1/auth/github/login using gateway secret authentication
// only, then mints a session JWT on 200 responses for active users. Fails
// closed with 503 before calling the router when GitHub auth is disabled or
// JWT signing is unconfigured.
func (f *Forwarder) GitHubExchangeHandler(
	enabled func() bool,
	configured func() bool,
	mint func(userID int64, email, name string) (string, time.Time, error),
) gin.HandlerFunc {
	if enabled == nil {
		enabled = func() bool { return false }
	}
	return f.SessionTokenExchangeHandler(SessionTokenExchangeOptions{
		Enabled:             enabled,
		Configured:          configured,
		Mint:                mint,
		MaxBodyBytes:        githubMaxBodyBytes,
		MaxResponseBytes:    githubMaxVerifyResponseBytes,
		TargetPath:          githubLoginTargetPath,
		DisabledMessage:     "github authentication is disabled",
		UnconfiguredMessage: "github authentication is not configured",
	})
}

func (f *Forwarder) handler(authenticateGateway, forwardIdentity bool, maxBodyBytes int64) gin.HandlerFunc {
	return func(c *gin.Context) {
		var body *trackedBody
		var bodyReader io.Reader
		if maxBodyBytes > 0 {
			reqBody, appErr := readCappedRequestBody(c, maxBodyBytes)
			if appErr.Code != "" {
				brerr.RespondError(c, appErr)
				return
			}
			bodyReader = http.NoBody
			if len(reqBody) > 0 {
				bodyReader = bytes.NewReader(reqBody)
			}
		} else {
			body = &trackedBody{ReadCloser: c.Request.Body}
			bodyReader = body.forward()
		}

		req, appErr := buildDownstreamRequest(c, bodyReader, false, authenticateGateway)
		if appErr.Code != "" {
			brerr.RespondError(c, appErr)
			return
		}
		if maxBodyBytes > 0 {
			req.Header.Del(headerContentLength)
			req.Header.Del(headerTransferEncoding)
		}

		if authenticateGateway && forwardIdentity {
			setVerifiedHeader(c, req.Header, middlewares.ContextForwardUserID, headerUserID)
			setVerifiedHeader(c, req.Header, middlewares.ContextForwardUserEmail, headerUserEmail)
			setVerifiedHeader(c, req.Header, middlewares.ContextForwardUserSub, headerUserSub)
			setVerifiedHeader(c, req.Header, middlewares.ContextForwardUserName, headerUserName)
		}

		resp, err := f.client.Do(req)
		if err != nil {
			if body != nil {
				respondForwardError(c, body, err)
			} else {
				brerr.RespondError(c, brerr.Wrap(brerr.ErrExternalAPI, "downstream request failed", err))
			}
			return
		}
		defer resp.Body.Close()

		writeDownstreamResponse(c, resp)
	}
}

func buildDownstreamRequest(c *gin.Context, body io.Reader, preserveAuth, authenticateGateway bool) (*http.Request, brerr.AppError) {
	return buildDownstreamRequestWithPath(c, "", body, preserveAuth, authenticateGateway)
}

func buildDownstreamRequestWithPath(c *gin.Context, targetPath string, body io.Reader, preserveAuth, authenticateGateway bool) (*http.Request, brerr.AppError) {
	baseURL := downstreamBaseURL()
	if baseURL == "" {
		return nil, brerr.New(brerr.ErrInternalServer, "missing DOWNSTREAM_BASE_URL")
	}

	var targetURL string
	if targetPath != "" {
		if strings.ContainsAny(targetPath, "?#") || strings.IndexFunc(targetPath, unicode.IsSpace) >= 0 {
			return nil, brerr.New(brerr.ErrInternalServer, "invalid downstream target path")
		}
		path := targetPath
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		targetURL = baseURL + path
	} else {
		targetURL = baseURL + c.Request.URL.Path
		if raw := c.Request.URL.RawQuery; raw != "" {
			targetURL += "?" + raw
		}
	}

	req, err := http.NewRequestWithContext(c.Request.Context(), c.Request.Method, targetURL, body)
	if err != nil {
		return nil, brerr.Wrap(brerr.ErrInternalServer, "failed to build downstream request", err)
	}

	req.Header = c.Request.Header.Clone()
	if preserveAuth {
		stripUntrustedCompatibilityHeaders(req.Header)
	} else {
		stripUntrustedGatewayHeaders(req.Header)
	}
	if authenticateGateway {
		if err := attachGatewayAuthentication(req); err != nil {
			return nil, brerr.Wrap(brerr.ErrInternalServer, "gateway authentication is not configured", err)
		}
	}
	req.Header.Set(gatewayInstanceHeader, instanceID)
	req.Header.Set(requestid.HeaderXRequestID, requestid.GetRequestID(c.Request.Context()))
	return req, brerr.AppError{}
}

func readCappedRequestBody(c *gin.Context, maxBytes int64) ([]byte, brerr.AppError) {
	if c.Request.ContentLength > maxBytes {
		return nil, brerr.RequestTooLarge()
	}
	if c.Request.Body == nil || c.Request.Body == http.NoBody {
		return nil, brerr.AppError{}
	}
	data, err := io.ReadAll(http.MaxBytesReader(c.Writer, c.Request.Body, maxBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return nil, brerr.RequestTooLarge()
		}
		return nil, brerr.Wrap(brerr.ErrInternalServer, "failed to read request body", err)
	}
	return data, brerr.AppError{}
}

type verifiedAuthResponse struct {
	payload map[string]any
	data    map[string]any
	userID  int64
	email   string
	name    string
}

func writeSessionTokenExchangeResponse(
	c *gin.Context,
	resp *http.Response,
	maxRespBytes int64,
	mint func(userID int64, email, name string) (string, time.Time, error),
) {
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRespBytes+1))
	if err != nil {
		logger.Warnf("[proxy] failed reading downstream auth exchange response: %v", err)
		brerr.RespondError(c, brerr.New(brerr.ErrExternalAPI, "invalid downstream auth response"))
		return
	}
	if int64(len(raw)) > maxRespBytes {
		logger.Warnf("[proxy] downstream auth exchange response exceeded %d bytes", maxRespBytes)
		brerr.RespondError(c, brerr.New(brerr.ErrExternalAPI, "invalid downstream auth response"))
		return
	}

	parsed, err := parseVerifiedAuthResponse(raw)
	if err != nil {
		logger.Warnf("[proxy] rejected downstream auth exchange response: %v", err)
		brerr.RespondError(c, brerr.New(brerr.ErrExternalAPI, "invalid downstream auth response"))
		return
	}

	token, expiresAt, err := mint(parsed.userID, parsed.email, parsed.name)
	if err != nil {
		brerr.RespondError(c, brerr.Wrap(brerr.ErrInternalServer, "failed to mint session token", err))
		return
	}

	parsed.data[jsonKeyToken] = token
	parsed.data[jsonKeyTokenType] = tokenTypeBearer
	parsed.data[jsonKeyExpiresAt] = expiresAt.UTC().Format(time.RFC3339)

	encoded, err := json.Marshal(parsed.payload)
	if err != nil {
		brerr.RespondError(c, brerr.Wrap(brerr.ErrInternalServer, "failed to encode auth response", err))
		return
	}

	copyResponseHeaders(c.Writer.Header(), resp.Header, isReencodedResponseHeader)
	c.Data(http.StatusOK, jsonContentType, encoded)
}

func parseVerifiedAuthResponse(raw []byte) (verifiedAuthResponse, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	var payload map[string]any
	if err := dec.Decode(&payload); err != nil {
		return verifiedAuthResponse{}, errors.New("response body is not valid JSON")
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return verifiedAuthResponse{}, errors.New("trailing content after JSON object")
	}

	success, ok := payload[jsonKeySuccess].(bool)
	if !ok || !success {
		return verifiedAuthResponse{}, errors.New("missing or false success field")
	}
	data, ok := payload[jsonKeyData].(map[string]any)
	if !ok {
		return verifiedAuthResponse{}, errors.New("missing or invalid data object")
	}
	user, ok := data[jsonKeyUser].(map[string]any)
	if !ok {
		return verifiedAuthResponse{}, errors.New("missing or invalid user object")
	}

	idNum, ok := user[jsonKeyID].(json.Number)
	if !ok {
		return verifiedAuthResponse{}, errors.New("missing or non-numeric user.id")
	}
	userID, err := idNum.Int64()
	if err != nil || userID <= 0 {
		return verifiedAuthResponse{}, errors.New("invalid or non-positive user.id")
	}

	status, ok := user[jsonKeyStatus].(string)
	if !ok || status != activeUserStatus {
		return verifiedAuthResponse{}, errors.New("user.status is not active")
	}
	email, ok := user[jsonKeyEmail].(string)
	if !ok || strings.TrimSpace(email) == "" {
		return verifiedAuthResponse{}, errors.New("missing or blank user.email")
	}

	var name string
	if rawName, exists := user[jsonKeyName]; exists && rawName != nil {
		s, ok := rawName.(string)
		if !ok {
			return verifiedAuthResponse{}, errors.New("non-string user.name")
		}
		name = s
	}

	return verifiedAuthResponse{
		payload: payload,
		data:    data,
		userID:  userID,
		email:   email,
		name:    name,
	}, nil
}

// downstreamBaseURL is the router's address without a trailing slash, or "".
func downstreamBaseURL() string {
	baseURL := strings.TrimSuffix(brconfig.GetString("DOWNSTREAM_BASE_URL"), "/")
	if baseURL == "" {
		baseURL = strings.TrimSuffix(brconfig.GetString("downstream.baseURL"), "/")
	}
	return baseURL
}

// trackedBody remembers that the client's body went over the size limit. The
// transport does not promise to return the body's own read error.
type trackedBody struct {
	io.ReadCloser
	tooLarge atomic.Bool
}

// forward returns the body to send. No body stays no body, which the
// transport must be able to recognise.
func (b *trackedBody) forward() io.Reader {
	if b.ReadCloser == nil || b.ReadCloser == http.NoBody {
		return http.NoBody
	}
	return b
}

func (b *trackedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		b.tooLarge.Store(true)
	}
	return n, err
}

// respondForwardError answers 413 when forwarding failed because the client's
// body is over the limit, and 502 otherwise.
func respondForwardError(c *gin.Context, body *trackedBody, err error) {
	if body.tooLarge.Load() {
		brerr.RespondError(c, brerr.RequestTooLarge())
		return
	}
	brerr.RespondError(c, brerr.Wrap(brerr.ErrExternalAPI, "downstream request failed", err))
}

func writeDownstreamResponse(c *gin.Context, resp *http.Response) {
	copyResponseHeaders(c.Writer.Header(), resp.Header, isDownstreamCORSHeader)
	c.Status(resp.StatusCode)
	if isEventStream(resp.Header.Get(headerContentType)) {
		copyStreamingResponse(c.Writer, resp.Body)
		return
	}
	_, _ = io.Copy(c.Writer, resp.Body)
}

func copyResponseHeaders(dst, src http.Header, skip func(string) bool) {
	for k, values := range src {
		if isGatewayResponseHeader(k) {
			continue
		}
		if skip != nil && skip(k) {
			continue
		}
		for _, v := range values {
			dst.Add(k, v)
		}
	}
}

func isEventStream(contentType string) bool {
	return strings.Contains(strings.ToLower(contentType), "text/event-stream")
}

func copyStreamingResponse(w http.ResponseWriter, body io.Reader) {
	flusher, canFlush := w.(http.Flusher)
	buf := make([]byte, 32*1024)
	for {
		n, err := body.Read(buf)
		if n > 0 {
			if _, writeErr := w.Write(buf[:n]); writeErr != nil {
				return
			}
			if canFlush {
				flusher.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}

// stripUntrustedCompatibilityHeaders removes headers that clients must not
// control on the compatibility (/v1) routes. Unlike the native routes,
// Authorization is kept so the router's Bearer-token extraction works.
func stripUntrustedCompatibilityHeaders(headers http.Header) {
	stripHeaders(headers, untrustedIdentityHeaders)
}

func stripUntrustedGatewayHeaders(headers http.Header) {
	headers.Del(headerAuthorization)
	stripHeaders(headers, untrustedIdentityHeaders)
}

func stripHeaders(headers http.Header, names []string) {
	for _, header := range names {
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

// isGatewayResponseHeader reports headers the gateway sets on every response
// itself. A copy from the router would reach the client twice. The router uses
// the request id it was sent, so the gateway's value is the one it logged.
func isGatewayResponseHeader(name string) bool {
	return strings.EqualFold(name, requestid.HeaderXRequestID) ||
		strings.EqualFold(name, "X-Content-Type-Options")
}

func isReencodedResponseHeader(name string) bool {
	if isDownstreamCORSHeader(name) {
		return true
	}
	switch strings.ToLower(name) {
	case "content-length", "content-encoding", "content-type",
		"etag", "content-md5", "digest", "transfer-encoding":
		return true
	default:
		return false
	}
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
	return middlewares.SelectConfiguredValue(os.Getenv(gatewaySecretEnv), brconfig.GetString(gatewaySecretConfig))
}
