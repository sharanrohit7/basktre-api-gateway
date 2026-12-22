package routes

import (
	"net/http"
	"slices"
	"strings"

	brerr "github.com/basktre/api-gateway/pkg/errors"
	"github.com/gin-gonic/gin"
)

// fallbackTagRequired answers PUT and DELETE on the fallback list, which take
// a model tag: only GET works without one.
func fallbackTagRequired(c *gin.Context) {
	c.Header("Allow", http.MethodGet)
	brerr.RespondError(c, brerr.New(brerr.ErrMethodNotAllowed, "method not allowed on this endpoint"))
}

// modelTagPath guards a route whose catch-all parameter holds a model tag. A
// catch-all matches more than the single segment the route took before, so two
// behaviours are kept here:
//   - a trailing slash redirects to the path without it, as gin does;
//   - a tag of several segments may not contain "." or "..": the path is
//     forwarded as received, and anything that normalised it on the way would
//     reach a route the gateway does not expose, with the gateway's secret.
func modelTagPath(param string) gin.HandlerFunc {
	return func(c *gin.Context) {
		tag := strings.TrimPrefix(c.Param(param), "/")
		segments := strings.Split(tag, "/")
		switch {
		case len(segments) > 1 && (slices.Contains(segments, ".") || slices.Contains(segments, "..")):
			brerr.RespondError(c, brerr.New(brerr.ErrNotFound, "endpoint not found"))
		case tag == "" && c.Request.Method != http.MethodGet:
			fallbackTagRequired(c)
		case tag == "" || strings.HasSuffix(tag, "/"):
			target := *c.Request.URL
			target.Path, target.RawPath = strings.TrimSuffix(target.Path, "/"), ""
			status := http.StatusTemporaryRedirect
			if c.Request.Method == http.MethodGet {
				status = http.StatusMovedPermanently
			}
			http.Redirect(c.Writer, c.Request, target.String(), status)
		default:
			return
		}
		c.Abort()
	}
}
