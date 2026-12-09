// SPDX-FileCopyrightText: 2026 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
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
