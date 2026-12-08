// SPDX-FileCopyrightText: 2026 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/rdkcentral/bascule"
	"github.com/rdkcentral/clortho"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
)

const testAPIBase = "api/v1"

// signer is an RSA key that signs test JWTs and is served to the middleware
// by a clortho fixed key provider.
type signer struct {
	kid     string
	private jwk.Key
	pem     string
}

func newSigner(t *testing.T, kid string) signer {
	t.Helper()

	raw, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	private, err := jwk.Import[jwk.Key](raw)
	require.NoError(t, err)

	der, err := x509.MarshalPKIXPublicKey(&raw.PublicKey)
	require.NoError(t, err)

	return signer{
		kid:     kid,
		private: private,
		pem:     string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
	}
}

// claims are the claims of a test JWT.  A nil value leaves the claim out.
type claims map[string]any

func defaultClaims() claims {
	return claims{
		"sub":          "test-client",
		"iat":          time.Now().Add(-time.Minute),
		"exp":          time.Now().Add(time.Hour),
		"capabilities": []string{"x1:argus:store/.*:all"},
		"allowedResources": map[string]any{
			"allowedPartners": []string{"comcast"},
		},
	}
}

func (c claims) with(key string, value any) claims {
	out := make(claims, len(c)+1)
	for k, v := range c {
		out[k] = v
	}

	if value == nil {
		delete(out, key)
	} else {
		out[key] = value
	}

	return out
}

// sign builds a JWT with c, signed by s.  When withKID is false the JWT has no
// kid header.
func (s signer) sign(t *testing.T, c claims, withKID bool) string {
	t.Helper()

	b := jwt.NewBuilder()
	for k, v := range c {
		b = b.Claim(k, v)
	}

	tok, err := b.Build()
	require.NoError(t, err)

	headers := jws.NewHeaders()
	if withKID {
		require.NoError(t, headers.Set(jws.KeyIDKey, s.kid))
	}

	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256(), s.private, jws.WithProtectedHeaders(headers)))
	require.NoError(t, err)

	return string(signed)
}

func fixedKeys(t *testing.T, signers ...signer) jws.KeyProvider {
	t.Helper()

	var cfg clortho.FixedKeyConfig
	for _, s := range signers {
		cfg.Keys = append(cfg.Keys, clortho.FixedKey{KeyID: s.kid, Key: s.pem})
	}

	p, err := clortho.NewFixedKeyProvider(cfg)
	require.NoError(t, err)

	return p
}

func basicValue(user, password string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + password))
}

type MiddlewareSuite struct {
	suite.Suite

	signer     signer
	other      signer
	validation *prometheus.CounterVec
	caps       *prometheus.CounterVec
}

func TestMiddleware(t *testing.T) {
	suite.Run(t, new(MiddlewareSuite))
}

func (s *MiddlewareSuite) SetupSuite() {
	s.signer = newSigner(s.T(), "current")
	s.other = newSigner(s.T(), "current")
}

func (s *MiddlewareSuite) SetupTest() {
	s.validation = prometheus.NewCounterVec(prometheus.CounterOpts{Name: AuthValidationOutcome}, []string{ServerLabel, OutcomeLabel})
	s.caps = prometheus.NewCounterVec(prometheus.CounterOpts{Name: AuthCapabilityCheckOutcome},
		[]string{ServerLabel, OutcomeLabel, ReasonLabel, ClientIDLabel, PartnerIDLabel, EndpointLabel, MethodLabel})
}

// middleware builds the middleware under test.  The defaults accept the
// basic credential user:pass and JWTs signed by s.signer.
func (s *MiddlewareSuite) middleware(edit func(*MiddlewareConfig)) http.Handler {
	accessLevelCfg := accessLevelConfig{}
	cfg := MiddlewareConfig{
		Inbound: inboundConfig{
			Basic: []string{basicValue("user", "pass")},
		},
		AccessLevel:     newContainsAttributeAccessLevel(&accessLevelCfg),
		APIBase:         testAPIBase,
		DefaultKeyID:    "current",
		KeyProvider:     fixedKeys(s.T(), s.signer),
		Validation:      s.validation,
		CapabilityCheck: s.caps,
	}

	if edit != nil {
		edit(&cfg)
	}

	m, err := NewMiddleware(cfg)
	s.Require().NoError(err)

	return m.ThenFunc(func(w http.ResponseWriter, r *http.Request) {
		t, ok := bascule.Get(r.Context())
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}

		w.Header().Set("X-Principal", t.Principal())
		w.WriteHeader(http.StatusOK)
	})
}

func (s *MiddlewareSuite) do(h http.Handler, method, path, authorization string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(context.Background(), method, path, nil)
	if authorization != "" {
		r.Header.Set("Authorization", authorization)
	}

	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	return w
}

func (s *MiddlewareSuite) assertUnauthorized(w *httptest.ResponseRecorder) {
	s.Equal(http.StatusUnauthorized, w.Code)
	s.Equal("Bearer", w.Header().Get("WWW-Authenticate"))
	s.Empty(w.Body.String())
}

func (s *MiddlewareSuite) validationCount(outcome string) float64 {
	return testutil.ToFloat64(s.validation.With(prometheus.Labels{ServerLabel: "", OutcomeLabel: outcome}))
}

const itemPath = "/api/v1/store/bucket/id"

func (s *MiddlewareSuite) TestBasic() {
	h := s.middleware(nil)

	w := s.do(h, http.MethodGet, itemPath, "Basic "+basicValue("user", "pass"))
	s.Equal(http.StatusOK, w.Code)
	s.Equal("user", w.Header().Get("X-Principal"))

	s.assertUnauthorized(s.do(h, http.MethodGet, itemPath, "Basic "+basicValue("user", "wrong")))
	s.assertUnauthorized(s.do(h, http.MethodGet, itemPath, "Basic "+basicValue("nobody", "pass")))
	s.assertUnauthorized(s.do(h, http.MethodGet, itemPath, "Basic not-base64!"))

	s.InDelta(1.0, s.validationCount(AcceptedOutcome), 0)
	s.InDelta(3.0, s.validationCount(ParseFailedOutcome), 0)
}

func (s *MiddlewareSuite) TestBasicNotConfigured() {
	h := s.middleware(func(c *MiddlewareConfig) { c.Inbound.Basic = nil })

	s.assertUnauthorized(s.do(h, http.MethodGet, itemPath, "Basic "+basicValue("user", "pass")))
	s.InDelta(1.0, s.validationCount(KeyNotSupportedOutcome), 0)
}

func (s *MiddlewareSuite) TestBadHeader() {
	h := s.middleware(nil)

	s.assertUnauthorized(s.do(h, http.MethodGet, itemPath, ""))
	s.assertUnauthorized(s.do(h, http.MethodGet, itemPath, "Bearer"))
	s.assertUnauthorized(s.do(h, http.MethodGet, itemPath, "Digest abc"))

	s.InDelta(1.0, s.validationCount(MissingHeaderOutcome), 0)
	s.InDelta(1.0, s.validationCount(InvalidHeaderOutcome), 0)
	s.InDelta(1.0, s.validationCount(KeyNotSupportedOutcome), 0)
}

func (s *MiddlewareSuite) TestBearer() {
	h := s.middleware(nil)
	base := defaultClaims()

	w := s.do(h, http.MethodGet, itemPath, "Bearer "+s.signer.sign(s.T(), base, true))
	s.Equal(http.StatusOK, w.Code)
	s.Equal("test-client", w.Header().Get("X-Principal"))

	s.Run("NoKIDUsesDefaultKeyID", func() {
		w := s.do(h, http.MethodGet, itemPath, "Bearer "+s.signer.sign(s.T(), base, false))
		s.Equal(http.StatusOK, w.Code)
	})

	s.Run("WrongKey", func() {
		s.assertUnauthorized(s.do(h, http.MethodGet, itemPath, "Bearer "+s.other.sign(s.T(), base, true)))
	})

	s.Run("UnknownKID", func() {
		other := newSigner(s.T(), "unknown")
		s.assertUnauthorized(s.do(h, http.MethodGet, itemPath, "Bearer "+other.sign(s.T(), base, true)))
	})

	s.Run("Expired", func() {
		s.assertUnauthorized(s.do(h, http.MethodGet, itemPath, "Bearer "+s.signer.sign(s.T(), base.with("exp", time.Now().Add(-time.Minute)), true)))
	})

	s.Run("NotYetValid", func() {
		s.assertUnauthorized(s.do(h, http.MethodGet, itemPath, "Bearer "+s.signer.sign(s.T(), base.with("nbf", time.Now().Add(time.Minute)), true)))
	})

	s.Run("IssuedInTheFuture", func() {
		s.assertUnauthorized(s.do(h, http.MethodGet, itemPath, "Bearer "+s.signer.sign(s.T(), base.with("iat", time.Now().Add(time.Minute)), true)))
	})

	s.Run("NoSubject", func() {
		s.assertUnauthorized(s.do(h, http.MethodGet, itemPath, "Bearer "+s.signer.sign(s.T(), base.with("sub", nil), true)))
	})

	s.Run("NoExpirationIsAccepted", func() {
		w := s.do(h, http.MethodGet, itemPath, "Bearer "+s.signer.sign(s.T(), base.with("exp", nil), true))
		s.Equal(http.StatusOK, w.Code)
	})

	s.Run("Malformed", func() {
		s.assertUnauthorized(s.do(h, http.MethodGet, itemPath, "Bearer not.a.jwt"))
	})
}

func (s *MiddlewareSuite) TestLeeway() {
	h := s.middleware(func(c *MiddlewareConfig) {
		c.Inbound.Bearer.Leeway = Leeway{EXP: 120, NBF: 120, IAT: 120}
	})
	base := defaultClaims()

	for name, c := range map[string]claims{
		"Expired":           base.with("exp", time.Now().Add(-time.Minute)),
		"NotYetValid":       base.with("nbf", time.Now().Add(time.Minute)),
		"IssuedInTheFuture": base.with("iat", time.Now().Add(time.Minute)),
	} {
		s.Run(name, func() {
			w := s.do(h, http.MethodGet, itemPath, "Bearer "+s.signer.sign(s.T(), c, true))
			s.Equal(http.StatusOK, w.Code)
		})
	}

	s.Run("BeyondLeeway", func() {
		s.assertUnauthorized(s.do(h, http.MethodGet, itemPath, "Bearer "+s.signer.sign(s.T(), base.with("exp", time.Now().Add(-5*time.Minute)), true)))
	})
}

func (s *MiddlewareSuite) TestNoBearerWithoutKeys() {
	h := s.middleware(func(c *MiddlewareConfig) { c.KeyProvider = nil })

	s.assertUnauthorized(s.do(h, http.MethodGet, itemPath, "Bearer "+s.signer.sign(s.T(), defaultClaims(), true)))

	w := s.do(h, http.MethodGet, itemPath, "Basic "+basicValue("user", "pass"))
	s.Equal(http.StatusOK, w.Code)
}

func (s *MiddlewareSuite) TestNothingConfigured() {
	_, err := NewMiddleware(MiddlewareConfig{APIBase: testAPIBase})
	s.Error(err)
}

func (s *MiddlewareSuite) TestBadBasicCredentialConfig() {
	_, err := NewMiddleware(MiddlewareConfig{
		APIBase: testAPIBase,
		Inbound: inboundConfig{Basic: []string{"not-base64!"}},
	})
	s.Error(err)
}

func (s *MiddlewareSuite) enforced(edit func(*CapabilitiesConfig)) http.Handler {
	return s.middleware(func(c *MiddlewareConfig) {
		c.Inbound.Capabilities = CapabilitiesConfig{
			Type:            CapabilitiesEnforce,
			Prefix:          "x1:argus:",
			AcceptAllMethod: "all",
			EndpointBuckets: []string{`/store/\w+`},
		}

		if edit != nil {
			edit(&c.Inbound.Capabilities)
		}
	})
}

func (s *MiddlewareSuite) capCount(outcome, reason, partner, endpoint, method string) float64 {
	return testutil.ToFloat64(s.caps.With(prometheus.Labels{
		ServerLabel:    "",
		OutcomeLabel:   outcome,
		ReasonLabel:    reason,
		ClientIDLabel:  "test-client",
		PartnerIDLabel: partner,
		EndpointLabel:  endpoint,
		MethodLabel:    method,
	}))
}

func (s *MiddlewareSuite) TestCapabilitiesEnforced() {
	h := s.enforced(nil)
	base := defaultClaims()
	bearer := func(c claims) string { return "Bearer " + s.signer.sign(s.T(), c, true) }

	tests := []struct {
		name   string
		method string
		path   string
		claims claims
		want   int
	}{
		{"AllMethods", http.MethodPut, itemPath, base, http.StatusOK},
		{"RootedPattern", http.MethodGet, itemPath, base.with("capabilities", []string{"x1:argus:/store/.*:all"}), http.StatusOK},
		{"MatchingMethod", http.MethodGet, itemPath, base.with("capabilities", []string{"x1:argus:store/.*:get"}), http.StatusOK},
		{"OtherMethod", http.MethodPut, itemPath, base.with("capabilities", []string{"x1:argus:store/.*:get"}), http.StatusForbidden},
		{"OtherEndpoint", http.MethodGet, itemPath, base.with("capabilities", []string{"x1:argus:other/.*:all"}), http.StatusForbidden},
		{"PatternIncludingAPIBase", http.MethodGet, itemPath, base.with("capabilities", []string{"x1:argus:api/v1/store/.*:all"}), http.StatusForbidden},
		{"OtherPrefix", http.MethodGet, itemPath, base.with("capabilities", []string{"x1:other:store/.*:all"}), http.StatusForbidden},
		{"PrefixMatchesStart", http.MethodGet, itemPath, base.with("capabilities", []string{"x1:argus:store:all"}), http.StatusOK},
		{"NoCapabilities", http.MethodGet, itemPath, base.with("capabilities", nil), http.StatusForbidden},
		{"EmptyCapabilities", http.MethodGet, itemPath, base.with("capabilities", []string{}), http.StatusForbidden},
		{"NoPartners", http.MethodGet, itemPath, base.with("allowedResources", nil), http.StatusForbidden},
	}

	for _, tc := range tests {
		s.Run(tc.name, func() {
			w := s.do(h, tc.method, tc.path, bearer(tc.claims))
			s.Equal(tc.want, w.Code)
			s.Empty(w.Body.String())
			s.Empty(w.Header().Get("WWW-Authenticate"))
		})
	}

	s.InDelta(1.0, s.capCount(AcceptedOutcome, "", "comcast", `/store/\w+`, http.MethodPut), 0)
	s.InDelta(1.0, s.capCount(RejectedOutcome, NoCapabilitiesMatch, "comcast", `/store/\w+`, http.MethodPut), 0)
	s.InDelta(1.0, s.capCount(RejectedOutcome, UndeterminedCapabilities, "comcast", `/store/\w+`, http.MethodGet), 0)
	s.InDelta(1.0, s.capCount(RejectedOutcome, EmptyCapabilitiesList, "comcast", `/store/\w+`, http.MethodGet), 0)
	s.InDelta(1.0, s.capCount(RejectedOutcome, UndeterminedPartnerID, "", "", http.MethodGet), 0)
	s.InDelta(3.0, s.capCount(RejectedOutcome, NoCapabilitiesMatch, "comcast", `/store/\w+`, http.MethodGet), 0)
	s.InDelta(7.0, s.validationCount(ChecksFailedOutcome), 0)
	s.InDelta(4.0, s.validationCount(AcceptedOutcome), 0)
}

func (s *MiddlewareSuite) TestCapabilitiesSkipBasic() {
	h := s.enforced(nil)

	w := s.do(h, http.MethodPut, itemPath, "Basic "+basicValue("user", "pass"))
	s.Equal(http.StatusOK, w.Code)
}

func (s *MiddlewareSuite) TestCapabilitiesNoAcceptAllMethod() {
	h := s.enforced(func(c *CapabilitiesConfig) { c.AcceptAllMethod = "" })

	w := s.do(h, http.MethodGet, itemPath, "Bearer "+s.signer.sign(s.T(), defaultClaims(), true))
	s.Equal(http.StatusForbidden, w.Code)
}

func (s *MiddlewareSuite) TestCapabilitiesEmptyPrefix() {
	h := s.enforced(func(c *CapabilitiesConfig) { c.Prefix = "" })

	w := s.do(h, http.MethodGet, itemPath, "Bearer "+s.signer.sign(s.T(), defaultClaims().with("capabilities", []string{"store/.*:all"}), true))
	s.Equal(http.StatusOK, w.Code)
}

func (s *MiddlewareSuite) TestCapabilitiesMonitored() {
	h := s.enforced(func(c *CapabilitiesConfig) { c.Type = CapabilitiesMonitor })
	c := defaultClaims().with("capabilities", []string{"x1:argus:other/.*:all"})

	w := s.do(h, http.MethodGet, itemPath, "Bearer "+s.signer.sign(s.T(), c, true))
	s.Equal(http.StatusOK, w.Code)
	s.InDelta(1.0, s.capCount(AcceptedOutcome, NoCapabilitiesMatch, "comcast", `/store/\w+`, http.MethodGet), 0)
	s.InDelta(1.0, s.validationCount(AcceptedOutcome), 0)
}

func (s *MiddlewareSuite) TestCapabilitiesOff() {
	h := s.enforced(func(c *CapabilitiesConfig) { c.Type = "" })

	w := s.do(h, http.MethodGet, itemPath, "Bearer "+s.signer.sign(s.T(), defaultClaims().with("capabilities", nil).with("allowedResources", nil), true))
	s.Equal(http.StatusOK, w.Code)
}

func (s *MiddlewareSuite) TestAccessLevel() {
	var got bascule.Token
	cfg := accessLevelConfig{}
	m, err := NewMiddleware(MiddlewareConfig{
		Inbound:      inboundConfig{Basic: []string{basicValue("user", "pass")}},
		AccessLevel:  newContainsAttributeAccessLevel(&cfg),
		APIBase:      testAPIBase,
		DefaultKeyID: "current",
		KeyProvider:  fixedKeys(s.T(), s.signer),
	})
	s.Require().NoError(err)

	h := m.ThenFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = bascule.Get(r.Context())
	})

	level := func(authorization string) (any, bool) {
		got = nil
		s.do(h, http.MethodGet, itemPath, authorization)
		s.Require().NotNil(got)
		return got.(bascule.AttributesAccessor).Get(DefaultAccessLevelAttributeKey)
	}

	admin := defaultClaims().with("capabilities", []string{"x1:argus:store/.*:all", "xmidt:svc:admin"})
	v, ok := level("Bearer " + s.signer.sign(s.T(), admin, true))
	s.True(ok)
	s.Equal(ElevatedAccessLevelAttributeValue, v)

	v, ok = level("Bearer " + s.signer.sign(s.T(), defaultClaims(), true))
	s.True(ok)
	s.Equal(DefaultAccessLevelAttributeValue, v)

	_, ok = level("Basic " + basicValue("user", "pass"))
	s.False(ok)
	s.IsType(BasicToken{}, got)
}

func TestAccessLevelConfigured(t *testing.T) {
	al := newContainsAttributeAccessLevel(&accessLevelConfig{
		AttributeKey: "level",
		CapabilitySource: accessLevelCapabilitySource{
			Name: "boss",
			Path: []string{"company", "caps"},
		},
	})

	assert.Equal(t, "level", al.AttributeKey)
	assert.Equal(t, ElevatedAccessLevelAttributeValue, al.Resolve(attrs{"company": map[string]any{"caps": []any{"x", "boss"}}}))
	assert.Equal(t, DefaultAccessLevelAttributeValue, al.Resolve(attrs{"company": map[string]any{"caps": []any{"x"}}}))
	assert.Equal(t, DefaultAccessLevelAttributeValue, al.Resolve(attrs{"caps": []any{"boss"}}))
}

type attrs map[string]any

func (a attrs) Get(key string) (any, bool) {
	v, ok := a[key]
	return v, ok
}
