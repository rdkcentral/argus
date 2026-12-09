// SPDX-FileCopyrightText: 2026 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/rdkcentral/clortho"
	"github.com/rdkcentral/clortho/clorthofx"
	"go.uber.org/zap"
)

const (
	// defaultKeyClientTimeout bounds an exchange with a key server when the
	// configuration gives no timeout.
	defaultKeyClientTimeout = 30 * time.Second

	// defaultKeyDialerTimeout bounds connecting to a key server when the
	// configuration gives no timeout.
	defaultKeyDialerTimeout = 5 * time.Second

	// keyIDParameter is the placeholder clortho replaces in a per-key URL.
	keyIDParameter = "{keyID}"
)

// keysConfig is the jwtValidator section: where the keys that verify JWTs
// come from.
//
// KeySets, PerKeys and Fixed are clortho's own configuration types.  They have
// no struct tags, so each key in the file is the field name, matched without
// regard to case: keySets, sources, uri, refreshInterval, template, and so on.
type keysConfig struct {
	// Client configures the HTTP client used for every http or https key
	// source and every per-key server.
	Client keyClientConfig

	// KeySets are servers, or files, that publish a whole key set.
	KeySets []clortho.KeySetConfig

	// PerKeys are servers that serve one key per request, by key ID.
	PerKeys []clortho.PerKeyConfig

	// Fixed are keys written into the configuration.
	Fixed []clortho.FixedKeyConfig

	// Config is the jwtValidator.Config section argus read before it moved to
	// clortho v0.5: Refresh.Sources and Resolve.Template.  It is used only
	// when KeySets, PerKeys and Fixed are all empty.
	Config *legacyKeysConfig
}

// keyClientConfig configures the HTTP client used to fetch keys.
type keyClientConfig struct {
	// ClientTimeout bounds a whole exchange with a key server.  Defaults to
	// 30s.
	ClientTimeout time.Duration

	// NetDialerTimeout bounds connecting to a key server.  Defaults to 5s.
	NetDialerTimeout time.Duration
}

// legacyKeysConfig is the clortho v0.0.x configuration argus used to read.
type legacyKeysConfig struct {
	Resolve struct {
		Template string
		Timeout  time.Duration
	}

	Refresh struct {
		Sources []struct {
			URI         string
			Interval    time.Duration
			MinInterval time.Duration
		}
	}
}

// translate turns the legacy configuration into the current one.  A template
// without a {keyID} placeholder could never have fetched a key, so it is
// dropped rather than failing startup.
func (lc *legacyKeysConfig) translate(client keyClientConfig, logger *zap.Logger) keysConfig {
	out := keysConfig{Client: client}

	if len(lc.Refresh.Sources) > 0 {
		var ks clortho.KeySetConfig
		for _, s := range lc.Refresh.Sources {
			ks.Sources = append(ks.Sources, clortho.RefreshSource{
				URI:                s.URI,
				RefreshInterval:    s.Interval,
				MinRefreshInterval: s.MinInterval,
			})
		}

		out.KeySets = append(out.KeySets, ks)
	}

	switch template := lc.Resolve.Template; {
	case strings.Contains(template, keyIDParameter):
		out.PerKeys = append(out.PerKeys, clortho.PerKeyConfig{Template: template})
		if out.Client.ClientTimeout <= 0 {
			out.Client.ClientTimeout = lc.Resolve.Timeout
		}

	case template != "":
		logger.Warn("ignoring jwtValidator.Config.Resolve.Template: it has no "+keyIDParameter+" placeholder",
			zap.String("template", redactURL(template)))
	}

	logger.Warn("jwtValidator.Config is the old key configuration; move it to jwtValidator.keySets and jwtValidator.perKeys")

	return out
}

// newClorthoConfig hands clortho the configured key providers, with the HTTP
// client set on every one that reaches a server.
func newClorthoConfig(cfg keysConfig, logger *zap.Logger) clorthofx.Config {
	if len(cfg.KeySets) == 0 && len(cfg.PerKeys) == 0 && len(cfg.Fixed) == 0 && cfg.Config != nil {
		cfg = cfg.Config.translate(cfg.Client, logger)
	}

	client := newKeyClient(cfg.Client)
	out := clorthofx.Config{
		KeySets: cfg.KeySets,
		PerKeys: cfg.PerKeys,
		Fixed:   cfg.Fixed,
	}

	for i := range out.KeySets {
		for j := range out.KeySets[i].Sources {
			source := &out.KeySets[i].Sources[j]
			if isHTTPSource(source.URI) {
				source.Client = client
			}
		}
	}

	for i := range out.PerKeys {
		out.PerKeys[i].Client = client
	}

	return out
}

// redactURL hides the password in a URL, so that it can be logged.
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<unparseable URL>"
	}

	if _, hasPassword := u.User.Password(); !hasPassword {
		return raw
	}

	return u.Redacted()
}

// isHTTPSource reports whether a key set source is reached over http or https
// rather than being a file.
func isHTTPSource(uri string) bool {
	u, err := url.Parse(uri)
	if err != nil {
		return false
	}

	return u.Scheme == "http" || u.Scheme == "https"
}

// newKeyClient builds the client keys are fetched with.  Keys come from the
// configured URL and nowhere else, so redirects are not followed.
func newKeyClient(cfg keyClientConfig) *http.Client {
	if cfg.ClientTimeout <= 0 {
		cfg.ClientTimeout = defaultKeyClientTimeout
	}
	if cfg.NetDialerTimeout <= 0 {
		cfg.NetDialerTimeout = defaultKeyDialerTimeout
	}

	return &http.Client{
		Timeout: cfg.ClientTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout: cfg.NetDialerTimeout,
			}).DialContext,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
	}
}
