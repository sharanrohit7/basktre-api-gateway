package middlewares

import (
	"time"

	"github.com/basktre/api-gateway/pkg/logger"
	"github.com/gin-gonic/gin"
)

// RequestLoggerMiddleware logs the method, path, status and latency of every
// request. Bodies and query strings can hold API keys and prompts, so they are
// never read or logged here.
func RequestLoggerMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		ctx := c.Request.Context()

		logger.InfofWithContext(ctx, "[API Incoming] %s %s", c.Request.Method, c.Request.URL.Path)

		c.Next()

		logger.InfofWithContext(ctx, "[API Completed] Status: %d | Latency: %v", c.Writer.Status(), time.Since(start))
	}
}
