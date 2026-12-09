// SPDX-FileCopyrightText: 2026 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/fx"
	"go.uber.org/fx/fxtest"
	"go.uber.org/zap"
)

const testConfig = `
servers:
  primary:
    address: 127.0.0.1:0
  metrics:
    address: 127.0.0.1:0
  health:
    address: 127.0.0.1:0
authx:
  inbound:
    basic: ["dXNlcjpwYXNz"]
userInputValidation:
  itemMaxTTL: 24h
  itemDataMaxDepth: 30
`

// TestApp starts the whole application, with the in-memory store, and sends
// requests through its routers.
func TestApp(t *testing.T) {
	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader(testConfig)))

	var routers struct {
		fx.In
		Primary *mux.Router `name:"server_primary"`
		Health  *mux.Router `name:"server_health"`
		Metrics *mux.Router `name:"server_metrics"`
	}

	app := fxtest.New(t,
		newApp(v, zap.NewNop()),
		fx.Populate(&routers),
	)
	app.RequireStart()
	defer app.RequireStop()

	send := func(router http.Handler, method, path, body string, basic bool) *httptest.ResponseRecorder {
		var r *http.Request
		if body == "" {
			r = httptest.NewRequestWithContext(context.Background(), method, path, nil)
		} else {
			r = httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(body))
		}

		if basic {
			r.SetBasicAuth("user", "pass")
		}

		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}

	item := `{"id":"5e1bd8e9e2dcbbe8f5b2f5bcd0cd3d2a1e9a1ee7e29f0c5cc6e56c4f4d6d1d0f","data":{"x":1},"ttl":60}`
	path := "/api/v1/store/bucket/5e1bd8e9e2dcbbe8f5b2f5bcd0cd3d2a1e9a1ee7e29f0c5cc6e56c4f4d6d1d0f"

	w := send(routers.Primary, http.MethodPut, path, item, false)
	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.Equal(t, "Bearer", w.Header().Get("WWW-Authenticate"))

	w = send(routers.Primary, http.MethodPut, path, item, true)
	assert.Contains(t, []int{http.StatusOK, http.StatusCreated}, w.Code, w.Body.String())

	w = send(routers.Primary, http.MethodGet, path, "", true)
	require.Equal(t, http.StatusOK, w.Code)
	body, _ := io.ReadAll(w.Body)
	assert.Contains(t, string(body), `"x":1`)

	w = send(routers.Health, http.MethodGet, "/health", "", false)
	assert.Equal(t, http.StatusOK, w.Code)

	w = send(routers.Metrics, http.MethodGet, "/metrics", "", false)
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), "auth_validation")
}

// TestShippedConfig starts the application from argus.yaml, with the servers
// moved to free ports.  The key server it names is not running, which must
// not stop the application from starting.
func TestShippedConfig(t *testing.T) {
	v := viper.New()
	v.SetConfigFile("argus.yaml")
	require.NoError(t, v.ReadInConfig())

	for _, s := range []string{"primary", "metrics", "health"} {
		v.Set("servers."+s+".address", "127.0.0.1:0")
	}

	app := fxtest.New(t, newApp(v, zap.NewNop()))
	app.RequireStart()
	app.RequireStop()
}
