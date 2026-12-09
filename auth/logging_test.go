// SPDX-FileCopyrightText: 2026 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/justinas/alice"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

func TestLoggableHeaders(t *testing.T) {
	in := http.Header{}
	in.Set("Authorization", "Bearer eyJhbGciOi.secret.token")
	in.Set("Proxy-Authorization", "Basic dXNlcjpwYXNz")
	in.Set("Cookie", "session=secret")
	in.Set("X-Some-Vendor-Token", "secret")
	in.Set("User-Agent", "curl/8")
	in.Set("X-Xmidt-Owner", "owner")
	in.Set("X-Webpa-Transaction-Id", "tid")
	in.Add("Accept", "a")
	in.Add("Accept", "b")

	out := loggableHeaders(in)

	assert.Equal(t, http.Header{
		"Authorization-Type":     {"Bearer"},
		"User-Agent":             {"curl/8"},
		"X-Xmidt-Owner":          {"owner"},
		"X-Webpa-Transaction-Id": {"tid"},
		"Accept":                 {"a", "b"},
	}, out)

	// The result does not share storage with the request's headers.
	out["Accept"][0] = "changed"
	assert.Equal(t, "a", in.Values("Accept")[0])
}

func TestLoggableHeadersScheme(t *testing.T) {
	for authorization, want := range map[string]string{
		"basic dXNlcjpwYXNz":      "Basic",
		"BEARER x":                "Bearer",
		"dXNlcjpwYXNz":            "other",
		"Digest username=\"bob\"": "other",
	} {
		in := http.Header{}
		in.Set("Authorization", authorization)
		assert.Equal(t, want, loggableHeaders(in).Get("Authorization-Type"), authorization)
	}

	assert.Empty(t, loggableHeaders(http.Header{}).Get("Authorization-Type"))
}

// TestNoCredentialsInLogs sends malformed and rejected credentials and checks
// that none of them reaches the logs.
func TestNoCredentialsInLogs(t *testing.T) {
	const secret = "dXNlcjpzM2NyM3Q="

	core, logs := observer.New(zapcore.DebugLevel)
	m, err := NewMiddleware(MiddlewareConfig{
		Inbound: inboundConfig{
			Basic: []string{basicValue("user", "pass")},
			Capabilities: CapabilitiesConfig{
				Type: CapabilitiesEnforce,
			},
		},
		APIBase: testAPIBase,
		Logger:  zap.New(core),
	})
	require.NoError(t, err)

	h := alice.New(setRequestLogger(zap.New(core)), m.Then, setClientID).ThenFunc(func(http.ResponseWriter, *http.Request) {})
	for _, authorization := range []string{
		secret,
		secret + " trailing",
		"Basic " + secret,
		"Bearer " + secret,
		"Digest " + secret,
	} {
		r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, itemPath, nil)
		r.Header.Set("Authorization", authorization)
		r.Header.Set("X-Api-Key", secret)
		h.ServeHTTP(httptest.NewRecorder(), r)
	}

	require.NotZero(t, logs.Len())
	for _, entry := range logs.All() {
		encoded, err := zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig()).EncodeEntry(entry.Entry, entry.Context)
		require.NoError(t, err)
		assert.NotContains(t, encoded.String(), secret)
		assert.NotContains(t, encoded.String(), "s3cr3t")
	}
}

func TestRedactURL(t *testing.T) {
	assert.Equal(t, "http://keys.example.com/{keyID}", redactURL("http://keys.example.com/{keyID}"))
	assert.Equal(t, "http://user:xxxxx@keys.example.com/x", redactURL("http://user:secret@keys.example.com/x"))
	assert.Equal(t, "<unparseable URL>", redactURL("http://[::1"))
}
