package middlewares

import (
	"context"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/basktre/api-gateway/pkg/config"
	brerr "github.com/basktre/api-gateway/pkg/errors"
	"github.com/basktre/api-gateway/pkg/logger"
	"github.com/didip/tollbooth/v7"
	tberrors "github.com/didip/tollbooth/v7/errors"
	"github.com/didip/tollbooth/v7/limiter"
	"github.com/gin-gonic/gin"
)

const (
	rateLimitConfigKey                 = "server.security.rateLimit"
	defaultRateLimitQPS                = 100
	defaultRateLimitTTLSeconds         = 300
	defaultRateLimitWarningThrottleSec = 60
	defaultRateLimitIPHeader           = "X-Real-IP"
	headerRetryAfter                   = "Retry-After"
	secondsPerMinute                   = 60.0

	emailOTPRateLimitConfigKey     = "auth.email_otp"
	defaultEmailOTPSendPerMinute   = 10
	defaultEmailOTPSendBurst       = 5
	defaultEmailOTPVerifyPerMinute = 20
	defaultEmailOTPVerifyBurst     = 10

	githubAuthRateLimitConfigKey   = "auth.github"
	defaultGitHubExchangePerMinute = 10
	defaultGitHubExchangeBurst     = 5
)

var (
	defaultRateLimitTrustedProxies = []string{"127.0.0.1", "::1"}
	rateLimitWarnf                 = logger.Warnf
)

type rateLimitConfig struct {
	qps            float64
	burst          int
	ttl            time.Duration
	warnThrottle   time.Duration
	now            func() time.Time
	trustedProxies []string
	clientIPHeader string
}

// RateLimitMiddleware limits requests per client IP using IPAllowlist.ClientIP
// behind trusted proxies, expiring idle entries after the configured TTL.
func RateLimitMiddleware() gin.HandlerFunc {
	qps := config.GetPositiveIntDefault(rateLimitConfigKey+".qps", defaultRateLimitQPS)
	burst := config.GetPositiveIntDefault(rateLimitConfigKey+".burst", qps)
	cfg := baseRateLimitConfig()
	cfg.qps = float64(qps)
	cfg.burst = burst
	handler, _ := newRateLimitHandler(context.Background(), cfg)
	return handler
}

// EmailOTPSendRateLimitMiddleware applies per-IP limits to POST /api/v1/auth/email/send-otp.
func EmailOTPSendRateLimitMiddleware() gin.HandlerFunc {
	perMinute := config.GetPositiveIntDefault(emailOTPRateLimitConfigKey+".send_per_minute", defaultEmailOTPSendPerMinute)
	burst := config.GetPositiveIntDefault(emailOTPRateLimitConfigKey+".send_burst", defaultEmailOTPSendBurst)
	return routeRateLimitMiddleware(perMinute, burst)
}

// EmailOTPVerifyRateLimitMiddleware applies per-IP limits to POST /api/v1/auth/email/verify-otp.
func EmailOTPVerifyRateLimitMiddleware() gin.HandlerFunc {
	perMinute := config.GetPositiveIntDefault(emailOTPRateLimitConfigKey+".verify_per_minute", defaultEmailOTPVerifyPerMinute)
	burst := config.GetPositiveIntDefault(emailOTPRateLimitConfigKey+".verify_burst", defaultEmailOTPVerifyBurst)
	return routeRateLimitMiddleware(perMinute, burst)
}

// GitHubExchangeRateLimitMiddleware applies per-IP limits to POST /api/v1/auth/github/exchange.
func GitHubExchangeRateLimitMiddleware() gin.HandlerFunc {
	perMinute := config.GetPositiveIntDefault(githubAuthRateLimitConfigKey+".exchange_per_minute", defaultGitHubExchangePerMinute)
	burst := config.GetPositiveIntDefault(githubAuthRateLimitConfigKey+".exchange_burst", defaultGitHubExchangeBurst)
	return routeRateLimitMiddleware(perMinute, burst)
}

func routeRateLimitMiddleware(perMinute, burst int) gin.HandlerFunc {
	cfg := baseRateLimitConfig()
	cfg.qps = float64(perMinute) / secondsPerMinute
	cfg.burst = burst
	handler, _ := newRateLimitHandler(context.Background(), cfg)
	return handler
}

func baseRateLimitConfig() rateLimitConfig {
	ttlSeconds := config.GetPositiveIntDefault(rateLimitConfigKey+".ttl_seconds", defaultRateLimitTTLSeconds)
	warnThrottleSec := config.GetPositiveIntDefault(rateLimitConfigKey+".warning_throttle_seconds", defaultRateLimitWarningThrottleSec)
	trusted := config.GetStringSlice(rateLimitConfigKey + ".trusted_proxies")
	if trusted == nil {
		trusted = defaultRateLimitTrustedProxies
	}
	clientIPHeader := config.GetStringDefault(rateLimitConfigKey+".client_ip_header", defaultRateLimitIPHeader)
	return rateLimitConfig{
		ttl:            time.Duration(ttlSeconds) * time.Second,
		warnThrottle:   time.Duration(warnThrottleSec) * time.Second,
		trustedProxies: trusted,
		clientIPHeader: clientIPHeader,
	}
}

func parseTrustedProxies(entries []string) []netip.Prefix {
	prefixes, err := parsePrefixes(entries)
	if err != nil {
		rateLimitWarnf("[rate_limit] invalid trusted_proxies config (%v); falling back to %v", err, defaultRateLimitTrustedProxies)
		prefixes, _ = parsePrefixes(defaultRateLimitTrustedProxies)
	}
	return prefixes
}

func newRateLimitHandler(ctx context.Context, cfg rateLimitConfig) (gin.HandlerFunc, *limiter.Limiter) {
	if cfg.qps <= 0 {
		cfg.qps = defaultRateLimitQPS
	}
	if cfg.burst <= 0 {
		cfg.burst = int(math.Max(1, cfg.qps))
	}
	if cfg.ttl <= 0 {
		cfg.ttl = defaultRateLimitTTLSeconds * time.Second
	}
	header := strings.TrimSpace(cfg.clientIPHeader)
	if header == "" {
		header = defaultRateLimitIPHeader
	}

	ipResolver := &IPAllowlist{
		TrustedProxies: parseTrustedProxies(cfg.trustedProxies),
		ClientIPHeader: header,
	}

	lmt := tollbooth.NewLimiter(cfg.qps, &limiter.ExpirableOptions{DefaultExpirationTTL: cfg.ttl})
	lmt.SetBurst(cfg.burst)
	lmt.SetTokenBucketExpirationTTL(cfg.ttl)
	lmt.SetIPLookups([]string{"RemoteAddr"})
	throttle := newWarnThrottle(cfg.warnThrottle, cfg.now)

	cleanupInterval := cfg.ttl / 2
	if cleanupInterval < 10*time.Millisecond {
		cleanupInterval = 10 * time.Millisecond
	}
	go func() {
		ticker := time.NewTicker(cleanupInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				lmt.DeleteExpiredTokenBuckets()
			}
		}
	}()

	retryAfterSeconds := 1
	if cfg.qps < 1 {
		retryAfterSeconds = int(math.Ceil(1 / cfg.qps))
	}
	retryAfter := strconv.Itoa(retryAfterSeconds)

	return func(c *gin.Context) {
		var httpErr *tberrors.HTTPError
		if ip, ok := ipResolver.ClientIP(c.Request); ok {
			httpErr = tollbooth.LimitByKeys(lmt, []string{ip.String()})
		} else {
			if throttle.allow() {
				rateLimitWarnf("[rate_limit] missing or invalid %s from peer %s; falling back to default IP lookup", ipResolver.ClientIPHeader, c.Request.RemoteAddr)
			}
			httpErr = tollbooth.LimitByRequest(lmt, c.Writer, c.Request)
		}
		if httpErr != nil {
			c.Header(headerRetryAfter, retryAfter)
			brerr.RespondError(c, brerr.RateLimitExceeded())
			c.Abort()
			return
		}
		c.Next()
	}, lmt
}

type warnThrottle struct {
	intervalNanos int64
	lastWarnNanos atomic.Int64
	now           func() time.Time
}

func newWarnThrottle(interval time.Duration, now func() time.Time) *warnThrottle {
	if now == nil {
		now = time.Now
	}
	return &warnThrottle{
		intervalNanos: interval.Nanoseconds(),
		now:           now,
	}
}

func (w *warnThrottle) allow() bool {
	if w.intervalNanos <= 0 {
		return true
	}
	nowNanos := w.now().UnixNano()
	for {
		prev := w.lastWarnNanos.Load()
		if prev != 0 && nowNanos-prev < w.intervalNanos {
			return false
		}
		if w.lastWarnNanos.CompareAndSwap(prev, nowNanos) {
			return true
		}
	}
}
