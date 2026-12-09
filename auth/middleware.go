// SPDX-FileCopyrightText: 2026 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"errors"
	"net/http"

	"github.com/justinas/alice"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/rdkcentral/argus/internal/viperfx"
	"github.com/rdkcentral/bascule"
	"github.com/rdkcentral/bascule/basculehttp"
	"github.com/rdkcentral/clortho/clorthofx"
	"github.com/rdkcentral/sallust"
	"github.com/spf13/viper"
	"go.uber.org/fx"
	"go.uber.org/zap"
)

const module = "argus.auth"

// Provide wires inbound authentication.  It provides the AccessLevel, an
// alice.Chain named auth_chain, and sallust.Get, which returns the logger the
// chain puts in each request's context.
//
// The configuration is consulted before the fx graph is built because
// clorthofx refuses an empty configuration: without a jwtValidator section
// there are no keys to verify JWTs with, so the Bearer scheme is not offered.
func Provide(v *viper.Viper) fx.Option {
	opts := []fx.Option{
		provideMetrics(),
		provideAccessLevel(accessLevelConfigKey),
		fx.Supply(sallust.Get),
		fx.Provide(
			viperfx.Unmarshal(inboundConfigKey, inboundConfig{}),
			provideChain,
		),
	}

	if v.IsSet(jwtValidatorConfigKey) {
		opts = append(opts,
			clorthofx.Provide(),
			fx.Provide(
				viperfx.Unmarshal(jwtValidatorConfigKey, keysConfig{}),
				newClorthoConfig,
			),
		)
	}

	return fx.Module(module, opts...)
}

type chainIn struct {
	fx.In

	Config       inboundConfig
	AccessLevel  AccessLevel
	APIBase      string `name:"api_base"`
	DefaultKeyID string `name:"default_key_id"`
	Logger       *zap.Logger

	// KeyProvider supplies the keys that verify JWTs.  It is absent when no
	// jwtValidator section is configured.
	KeyProvider jws.KeyProvider `optional:"true"`

	Validation      *prometheus.CounterVec `name:"auth_validation"`
	CapabilityCheck *prometheus.CounterVec `name:"auth_capability_check"`
}

type chainOut struct {
	fx.Out

	Chain alice.Chain `name:"auth_chain"`
}

func provideChain(in chainIn) (chainOut, error) {
	m, err := NewMiddleware(MiddlewareConfig{
		Inbound:         in.Config,
		AccessLevel:     in.AccessLevel,
		APIBase:         in.APIBase,
		DefaultKeyID:    in.DefaultKeyID,
		KeyProvider:     in.KeyProvider,
		Logger:          in.Logger,
		Validation:      in.Validation,
		CapabilityCheck: in.CapabilityCheck,
	})
	if err != nil {
		return chainOut{}, err
	}

	return chainOut{Chain: alice.New(setRequestLogger(in.Logger), m.Then, setClientID)}, nil
}

// MiddlewareConfig is everything NewMiddleware needs.
type MiddlewareConfig struct {
	Inbound      inboundConfig
	AccessLevel  AccessLevel
	APIBase      string
	DefaultKeyID string

	// KeyProvider verifies JWTs.  When nil, the Bearer scheme is not
	// accepted.
	KeyProvider jws.KeyProvider

	Logger          *zap.Logger
	Validation      *prometheus.CounterVec
	CapabilityCheck *prometheus.CounterVec
}

// NewMiddleware builds the authentication middleware.
//
// A request needs an Authorization header with either a configured basic
// credential or a JWT verified by the key provider.  A failure to
// authenticate is a 401 with a Bearer challenge; a JWT that fails an enforced
// capability check is a 403.  Neither response has a body.
func NewMiddleware(cfg MiddlewareConfig) (*basculehttp.Middleware, error) {
	logger := cfg.Logger
	if logger == nil {
		logger = zap.NewNop()
	}

	var schemes []basculehttp.AuthorizationParserOption
	if len(cfg.Inbound.Basic) > 0 {
		bp, err := newBasicParser(cfg.Inbound.Basic)
		if err != nil {
			return nil, err
		}

		schemes = append(schemes, basculehttp.WithScheme(basculehttp.SchemeBasic, bp))
	}

	if cfg.KeyProvider != nil {
		bp, err := newBearerParser(cfg.KeyProvider, cfg.DefaultKeyID, cfg.Inbound.Bearer.Leeway, cfg.AccessLevel)
		if err != nil {
			return nil, err
		}

		schemes = append(schemes, basculehttp.WithScheme(basculehttp.SchemeBearer, bp))
	}

	if len(schemes) == 0 {
		return nil, errors.New("no authentication is configured: set authx.inbound.basic, jwtValidator, or both")
	}

	ap, err := basculehttp.NewAuthorizationParser(schemes...)
	if err != nil {
		return nil, err
	}

	l := listener{
		logger:     logger,
		validation: cfg.Validation,
	}

	authorizerOpts := []bascule.AuthorizerOption[*http.Request]{
		bascule.WithAuthorizeListenerFuncs(l.onAuthorize),
	}

	cc, err := newCapabilityCheck(cfg.Inbound.Capabilities, cfg.APIBase, cfg.CapabilityCheck, logger)
	if err != nil {
		return nil, err
	}

	if cc != nil {
		authorizerOpts = append(authorizerOpts, bascule.WithApprovers[*http.Request](cc))
	}

	return basculehttp.NewMiddleware(
		basculehttp.UseAuthenticator(
			basculehttp.NewAuthenticator(
				bascule.WithTokenParsers[*http.Request](ap),
				bascule.WithAuthenticateListenerFuncs(l.onAuthenticate),
			),
		),
		basculehttp.UseAuthorizer(
			basculehttp.NewAuthorizer(authorizerOpts...),
		),
		basculehttp.WithChallenges(basculehttp.Challenge{Scheme: basculehttp.SchemeBearer}),
		basculehttp.WithErrorStatusCoder(errorStatusCode),
		basculehttp.WithErrorMarshaler(noErrorBody),
	)
}

// errorStatusCode gives a failed authorization a 403 and any other failure a
// 401.
func errorStatusCode(_ *http.Request, err error) int {
	if errors.Is(err, bascule.ErrUnauthorized) {
		return http.StatusForbidden
	}

	return http.StatusUnauthorized
}

// noErrorBody leaves the reason out of the response; it is logged instead.
func noErrorBody(*http.Request, error) (string, []byte, error) {
	return "text/plain; charset=utf-8", nil, nil
}

// listener logs and counts authentication and authorization outcomes.
type listener struct {
	logger     *zap.Logger
	validation *prometheus.CounterVec
}

func (l listener) count(outcome string) {
	if l.validation != nil {
		l.validation.With(prometheus.Labels{ServerLabel: "", OutcomeLabel: outcome}).Inc()
	}
}

func (l listener) onAuthenticate(e bascule.AuthenticateEvent[*http.Request]) {
	if e.Err == nil {
		return
	}

	outcome := authenticationOutcome(e.Err)
	l.count(outcome)
	sallust.GetDefault(e.Source.Context(), l.logger).Info("request failed authentication",
		zap.String("outcome", outcome),
		zap.String("method", e.Source.Method),
		zap.String("path", e.Source.URL.EscapedPath()),
		zap.Error(loggableError(e.Err)),
	)
}

// errUnsupportedScheme stands in for bascule's UnsupportedSchemeError in the
// logs.
var errUnsupportedScheme = errors.New("unsupported authorization scheme")

// loggableError returns err with nothing from the Authorization header in it.
// bascule's UnsupportedSchemeError quotes the header's first word, which is
// the credential itself when a client leaves out the scheme.
func loggableError(err error) error {
	var use *basculehttp.UnsupportedSchemeError
	if errors.As(err, &use) {
		return errUnsupportedScheme
	}

	return err
}

func (l listener) onAuthorize(e bascule.AuthorizeEvent[*http.Request]) {
	if e.Err != nil {
		l.count(ChecksFailedOutcome)
		return
	}

	l.count(AcceptedOutcome)
}

// authenticationOutcome gives the auth_validation outcome for a request that
// failed authentication.
func authenticationOutcome(err error) string {
	var (
		pe  parseError
		use *basculehttp.UnsupportedSchemeError
	)

	switch {
	case errors.As(err, &pe):
		return ParseFailedOutcome
	case errors.As(err, &use):
		return KeyNotSupportedOutcome
	case errors.Is(err, bascule.ErrMissingCredentials):
		return MissingHeaderOutcome
	default:
		return InvalidHeaderOutcome
	}
}
