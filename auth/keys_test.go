// SPDX-FileCopyrightText: 2026 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/justinas/alice"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/rdkcentral/clortho"
	"github.com/rdkcentral/touchstone"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/fx"
	"go.uber.org/fx/fxtest"
	"go.uber.org/zap"
)

func TestNewClorthoConfig(t *testing.T) {
	cfg := newClorthoConfig(keysConfig{
		KeySets: []clortho.KeySetConfig{{
			Sources: []clortho.RefreshSource{
				{URI: "https://keys.example.com/available"},
				{URI: "/etc/argus/keys.jwks"},
			},
		}},
		PerKeys: []clortho.PerKeyConfig{{Template: "https://keys.example.com/{keyID}"}},
	}, zap.NewNop())

	require.Len(t, cfg.KeySets, 1)
	assert.NotNil(t, cfg.KeySets[0].Sources[0].Client, "an https source gets the client")
	assert.Nil(t, cfg.KeySets[0].Sources[1].Client, "a file source takes no client")

	require.Len(t, cfg.PerKeys, 1)
	require.NotNil(t, cfg.PerKeys[0].Client)
	assert.Equal(t, defaultKeyClientTimeout, cfg.PerKeys[0].Client.Timeout)
}

func TestLegacyKeysConfig(t *testing.T) {
	read := func(t *testing.T, yaml string) keysConfig {
		t.Helper()

		v := viper.New()
		v.SetConfigType("yaml")
		require.NoError(t, v.ReadConfig(strings.NewReader(yaml)))

		var kc keysConfig
		require.NoError(t, v.UnmarshalKey(jwtValidatorConfigKey, &kc))
		return kc
	}

	t.Run("Translated", func(t *testing.T) {
		cfg := newClorthoConfig(read(t, `
jwtValidator:
  Config:
    Resolve:
      Template: "http://keys.example.com/{keyID}"
      Timeout: 7s
    Refresh:
      Sources:
        - URI: "http://keys.example.com/available"
          Interval: 1h
          MinInterval: 5m
`), zap.NewNop())

		require.Len(t, cfg.KeySets, 1)
		require.Len(t, cfg.KeySets[0].Sources, 1)
		source := cfg.KeySets[0].Sources[0]
		assert.Equal(t, "http://keys.example.com/available", source.URI)
		assert.Equal(t, time.Hour, source.RefreshInterval)
		assert.Equal(t, 5*time.Minute, source.MinRefreshInterval)
		assert.NotNil(t, source.Client)

		require.Len(t, cfg.PerKeys, 1)
		assert.Equal(t, "http://keys.example.com/{keyID}", cfg.PerKeys[0].Template)
		assert.Equal(t, 7*time.Second, cfg.PerKeys[0].Client.Timeout)
	})

	t.Run("TemplateWithoutKeyIDDropped", func(t *testing.T) {
		cfg := newClorthoConfig(read(t, `
jwtValidator:
  Config:
    Resolve:
      Template: "http://localhost/{key_name}"
    Refresh:
      Sources:
        - URI: "http://localhost/available"
`), zap.NewNop())

		assert.Len(t, cfg.KeySets, 1)
		assert.Empty(t, cfg.PerKeys)
	})

	t.Run("CurrentWins", func(t *testing.T) {
		cfg := newClorthoConfig(read(t, `
jwtValidator:
  keySets:
    - sources:
        - uri: "http://current.example.com/available"
  Config:
    Refresh:
      Sources:
        - URI: "http://legacy.example.com/available"
`), zap.NewNop())

		require.Len(t, cfg.KeySets, 1)
		assert.Equal(t, "http://current.example.com/available", cfg.KeySets[0].Sources[0].URI)
	})
}

// TestProvide wires the package into an fx application from a configuration,
// with keys served by a key set server, and sends requests through the chain.
func TestProvide(t *testing.T) {
	s := newSigner(t, "k1")

	pub, err := jwk.PublicKeyOf(s.private)
	require.NoError(t, err)
	require.NoError(t, pub.Set(jwk.KeyIDKey, s.kid))

	set := jwk.NewSet()
	require.NoError(t, set.AddKey(pub))

	keyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(set)
	}))
	defer keyServer.Close()

	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader(`
authx:
  inbound:
    basic: ["`+basicValue("user", "pass")+`"]
    capabilities:
      type: enforce
      prefix: "x1:argus:"
      acceptAllMethod: all
jwtValidator:
  keySets:
    - sources:
        - uri: "`+keyServer.URL+`"
`)))

	var chain alice.Chain
	app := fxtest.New(t,
		fx.Supply(v, zap.NewNop()),
		fx.Supply(
			fx.Annotated{Name: "api_base", Target: testAPIBase},
			fx.Annotated{Name: "default_key_id", Target: "current"},
		),
		touchstone.Provide(),
		Provide(v),
		fx.Populate(fx.Annotate(&chain, fx.ParamTags(`name:"auth_chain"`))),
	)
	app.RequireStart()
	defer app.RequireStop()

	h := chain.ThenFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	send := func(authorization string) int {
		r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, itemPath, nil)
		r.Header.Set("Authorization", authorization)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}

	assert.Equal(t, http.StatusOK, send("Basic "+basicValue("user", "pass")))

	// The key set is fetched in the background once the application starts.
	good := "Bearer " + s.sign(t, defaultClaims(), true)
	assert.Eventually(t, func() bool { return send(good) == http.StatusOK }, 5*time.Second, 20*time.Millisecond)
	assert.Equal(t, http.StatusForbidden, send("Bearer "+s.sign(t, defaultClaims().with("capabilities", []string{"x1:argus:other:all"}), true)))
	assert.Equal(t, http.StatusUnauthorized, send("Bearer "+newSigner(t, "k1").sign(t, defaultClaims(), true)))
}

// TestProvideBasicOnly has no jwtValidator section, so no keys are fetched
// and only basic credentials are accepted.
func TestProvideBasicOnly(t *testing.T) {
	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader(`
authx:
  inbound:
    basic: ["`+basicValue("user", "pass")+`"]
`)))

	var (
		chain alice.Chain
		level AccessLevel
	)

	app := fxtest.New(t,
		fx.Supply(v, zap.NewNop()),
		fx.Supply(
			fx.Annotated{Name: "api_base", Target: testAPIBase},
			fx.Annotated{Name: "default_key_id", Target: "current"},
		),
		touchstone.Provide(),
		Provide(v),
		fx.Populate(fx.Annotate(&chain, fx.ParamTags(`name:"auth_chain"`)), &level),
	)
	app.RequireStart()
	defer app.RequireStop()

	assert.Equal(t, DefaultAccessLevelAttributeKey, level.AttributeKey)
	assert.NotNil(t, level.Resolve)

	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, itemPath, nil)
	r.SetBasicAuth("user", "pass")
	w := httptest.NewRecorder()
	chain.ThenFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }).ServeHTTP(w, r)
	assert.Equal(t, http.StatusOK, w.Code)
}
