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

// loggedHeaders are the only request headers written to the logs.  Everything
// else is left out, so that a credential in a header nobody thought of is not
// logged either.
var loggedHeaders = []string{
	"Accept",
	"Content-Length",
	"Content-Type",
	"Traceparent",
	"User-Agent",
	"X-Forwarded-For",
	"X-Xmidt-Owner",
	candlelight.HeaderWPATIDKeyName,
}

// knownSchemes are the Authorization schemes whose names are logged.  Any
// other scheme is logged as "other", since a malformed header can put a
// credential where the scheme belongs.
var knownSchemes = map[string]string{
	"basic":  "Basic",
	"bearer": "Bearer",
}

// loggableHeaders returns the request headers that are safe to log: those in
// loggedHeaders, and Authorization-Type, which holds only the Authorization
// header's scheme.
func loggableHeaders(headers http.Header) http.Header {
	out := make(http.Header, len(loggedHeaders)+1)
	for _, name := range loggedHeaders {
		if values := headers.Values(name); len(values) > 0 {
			out[http.CanonicalHeaderKey(name)] = append([]string(nil), values...)
		}
	}

	if authorization := headers.Get("Authorization"); authorization != "" {
		scheme, _, _ := strings.Cut(authorization, " ")
		name, ok := knownSchemes[strings.ToLower(scheme)]
		if !ok {
			name = "other"
		}

		out.Set("Authorization-Type", name)
	}

	return out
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
				zap.Any("request.Headers", loggableHeaders(r.Header)),
				zap.String("request.URL", r.URL.EscapedPath()),
				zap.String("request.Method", r.Method),
				zap.String("request.address", source),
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
