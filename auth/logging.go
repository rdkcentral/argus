// SPDX-FileCopyrightText: 2026 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"net"
	"net/http"
	"strings"

	"github.com/justinas/alice"
	"github.com/rdkcentral/bascule"
	"github.com/rdkcentral/candlelight"
	"github.com/rdkcentral/sallust"
	"go.uber.org/zap"
)

// sanitizeHeaders returns a copy of headers with sensitive values redacted.
// Authorization is replaced by Authorization-Type, which holds only its scheme.
func sanitizeHeaders(headers http.Header) http.Header {
	filtered := headers.Clone()

	// Replace Authorization with only the auth scheme (for example, "Bearer").
	if authHeader := filtered.Get("Authorization"); authHeader != "" {
		filtered.Del("Authorization")
		if scheme, _, ok := strings.Cut(authHeader, " "); ok {
			filtered.Set("Authorization-Type", scheme)
		}
	}

	// Redact other commonly sensitive authentication/session headers.
	sensitiveHeaders := []string{
		"Cookie",
		"Set-Cookie",
		"Proxy-Authorization",
		"X-Api-Key",
		"X-Auth-Token",
		"X-Csrf-Token",
	}
	for _, h := range sensitiveHeaders {
		if filtered.Get(h) != "" {
			filtered.Set(h, "[REDACTED]")
		}
	}

	return filtered
}

// setRequestLogger puts a logger for the request in its context, with the
// request's details, so that what is logged while handling it can be traced
// back to it.  sallust.Get returns it.
func setRequestLogger(logger *zap.Logger) alice.Constructor {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tid := r.Header.Get(candlelight.HeaderWPATIDKeyName)
			if tid == "" {
				tid = candlelight.GenTID()
			}

			source := r.RemoteAddr
			if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
				source = host
			}

			l := logger.With(
				zap.Any("request.Headers", sanitizeHeaders(r.Header)),
				zap.String("request.URL", r.URL.EscapedPath()),
				zap.String("request.Method", r.Method),
				zap.String("request.address", source),
				zap.String("request.path", r.URL.Path),
				zap.String("request.query", r.URL.RawQuery),
				zap.String("request.tid", tid),
			)

			if traceID, spanID, ok := candlelight.ExtractTraceInfo(r.Context()); ok {
				l = l.With(
					zap.String(candlelight.TraceIdLogKeyName, traceID),
					zap.String(candlelight.SpanIDLogKeyName, spanID),
				)
			}

			next.ServeHTTP(w, r.WithContext(sallust.With(r.Context(), l)))
		})
	}
}

// setClientID adds the authenticated principal to the request's logger.
func setClientID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clientID := "N/A"
		if t, ok := bascule.Get(r.Context()); ok {
			clientID = t.Principal()
		}

		ctx := r.Context()
		next.ServeHTTP(w, r.WithContext(sallust.With(ctx, sallust.Get(ctx).With(zap.String("satClientID", clientID)))))
	})
}
