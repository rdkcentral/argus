// SPDX-FileCopyrightText: 2021 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"net/http"
	"sync"

	"github.com/gorilla/mux"
	"github.com/justinas/alice"
	"github.com/rdkcentral/argus/internal/viperfx"
	"github.com/rdkcentral/argus/store"
	"github.com/rdkcentral/arrange/arrangehttp"
	"github.com/rdkcentral/candlelight"
	"github.com/rdkcentral/httpaux"
	"github.com/rdkcentral/touchstone"
	"github.com/rdkcentral/touchstone/touchhttp"
	"go.opentelemetry.io/contrib/instrumentation/github.com/gorilla/mux/otelmux"
	"go.uber.org/fx"
)

// The HTTP servers.  Each name is both the name of the server's *mux.Router
// component and the prefix of the components arrangehttp builds it from.
const (
	primaryServer = "server_primary"
	healthServer  = "server_health"
	metricsServer = "server_metrics"
)

type PrimaryRouterIn struct {
	fx.In
	Router    *mux.Router `name:"server_primary"`
	APIBase   string      `name:"api_base"`
	AuthChain alice.Chain `name:"auth_chain"`
	// Tracing will be used to set up tracing instrumentation code.
	Tracing  candlelight.Tracing
	Handlers PrimaryHandlersIn
}

type PrimaryHandlersIn struct {
	fx.In
	Set    store.Handler `name:"set_handler"`
	Delete store.Handler `name:"delete_handler"`
	Get    store.Handler `name:"get_handler"`
	GetAll store.Handler `name:"get_all_handler"`
}

type MetricRouterIn struct {
	fx.In
	Router  *mux.Router `name:"server_metrics"`
	Handler touchhttp.Handler
}

type HealthRouterIn struct {
	fx.In
	Router *mux.Router `name:"server_health"`
}

type MetricMiddlewareOut struct {
	fx.Out
	Primary alice.Chain `name:"middleware_primary_metrics"`
	Health  alice.Chain `name:"middleware_health_metrics"`
}

// serialShutdowner lets several goroutines ask the application to shut down
// at once.  arrangehttp has every server report its exit through the
// application's fx.Shutdowner, and when the application stops all of the
// servers do so together.
type serialShutdowner struct {
	lock     sync.Mutex
	delegate fx.Shutdowner
}

func (s *serialShutdowner) Shutdown(opts ...fx.ShutdownOption) error {
	s.lock.Lock()
	defer s.lock.Unlock()

	return s.delegate.Shutdown(opts...)
}

func serializeShutdown(sh fx.Shutdowner) fx.Shutdowner {
	return &serialShutdowner{delegate: sh}
}

// nameTag is the fx tag for a named component.
func nameTag(name string) string {
	return fmt.Sprintf(`name:"%s"`, name)
}

// provideServer wires one HTTP server into the application.  It provides a
// *mux.Router component called name for routes to be added to, unmarshals the
// server's configuration from key, and binds the server to the application
// lifecycle.
//
// When middleware is not empty it names an alice.Chain component that wraps
// the whole router, so that it sees every request.
func provideServer(name, key, middleware string) fx.Option {
	handler := fx.Annotate(
		func(r *mux.Router) http.Handler { return r },
		fx.ParamTags(nameTag(name)),
		fx.ResultTags(nameTag(name+".handler")),
	)
	if middleware != "" {
		handler = fx.Annotate(
			func(r *mux.Router, chain alice.Chain) http.Handler { return chain.Then(r) },
			fx.ParamTags(nameTag(name), nameTag(middleware)),
			fx.ResultTags(nameTag(name+".handler")),
		)
	}

	return fx.Options(
		fx.Provide(
			fx.Annotate(mux.NewRouter, fx.ResultTags(nameTag(name))),
			handler,
			fx.Annotate(
				viperfx.Unmarshal(key, arrangehttp.ServerConfig{}),
				fx.ResultTags(nameTag(name+".config")),
			),
		),
		arrangehttp.ProvideServer(name),
	)
}

func provideServers() fx.Option {
	return fx.Options(
		fx.Provide(metricMiddleware),
		fx.Decorate(serializeShutdown),
		provideServer(primaryServer, "servers.primary", "middleware_primary_metrics"),
		provideServer(healthServer, "servers.health", "middleware_health_metrics"),
		provideServer(metricsServer, "servers.metrics", ""),
		fx.Invoke(
			handlePrimaryEndpoint,
			handleHealthEndpoint,
			handleMetricEndpoint,
		),
	)
}

func handlePrimaryEndpoint(in PrimaryRouterIn) {
	options := []otelmux.Option{
		otelmux.WithTracerProvider(in.Tracing.TracerProvider()),
		otelmux.WithPropagators(in.Tracing.Propagator()),
	}
	in.Router.Use(
		in.AuthChain.Then,
		otelmux.Middleware("server_primary", options...),
		candlelight.EchoFirstTraceNodeInfo(in.Tracing, false),
	)

	bucketPath := fmt.Sprintf("/%s/store/{bucket}", in.APIBase)
	itemPath := bucketPath + "/{id}"
	in.Router.Handle(itemPath, in.Handlers.Set).Methods(http.MethodPut)
	in.Router.Handle(itemPath, in.Handlers.Get).Methods(http.MethodGet)
	in.Router.Handle(bucketPath, in.Handlers.GetAll).Methods(http.MethodGet)
	in.Router.Handle(itemPath, in.Handlers.Delete).Methods(http.MethodDelete)
}

func metricMiddleware(f *touchstone.Factory) (out MetricMiddlewareOut) {
	var bundle touchhttp.ServerBundle

	primary, err1 := bundle.NewInstrumenter(
		touchhttp.ServerLabel, "server_primary",
	)(f)
	health, err2 := bundle.NewInstrumenter(
		touchhttp.ServerLabel, "server_health",
	)(f)

	if err1 != nil || err2 != nil {
		return
	}

	out.Primary = alice.New(primary.Then)
	out.Health = alice.New(health.Then)

	return
}

func handleHealthEndpoint(in HealthRouterIn) {
	in.Router.Handle("/health", httpaux.ConstantHandler{
		StatusCode: http.StatusOK,
	}).Methods("GET")
}

func handleMetricEndpoint(in MetricRouterIn) {
	in.Router.Handle("/metrics", in.Handler).Methods("GET")
}
