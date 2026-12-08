// SPDX-FileCopyrightText: 2021 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/rdkcentral/argus/auth"
	"github.com/rdkcentral/argus/internal/viperfx"
	"github.com/rdkcentral/argus/store"
	"github.com/rdkcentral/argus/store/db"
	"github.com/rdkcentral/argus/store/db/metric"
	"github.com/rdkcentral/candlelight"
	"github.com/rdkcentral/touchstone"
	"github.com/rdkcentral/touchstone/touchhttp"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"go.uber.org/fx"
	"go.uber.org/fx/fxevent"
	"go.uber.org/zap"
)

const (
	applicationName = "argus"
	apiBase         = "api/v1"
	defaultKeyID    = "current"
)

var (
	GitCommit = "undefined"
	Version   = "undefined"
	BuildTime = "undefined"
)

type tracingIn struct {
	fx.In
	Config candlelight.Config
	Logger *zap.Logger
}

func loadTracing(in tracingIn) (candlelight.Tracing, error) {
	cfg := in.Config
	cfg.ApplicationName = applicationName

	tracing, err := candlelight.New(cfg)
	if err != nil {
		return candlelight.Tracing{}, err
	}

	in.Logger.Info("tracing status", zap.Bool("enabled", !tracing.IsNoop()))
	return tracing, nil
}

// newApp assembles the argus application from its configuration.
func newApp(v *viper.Viper, logger *zap.Logger) fx.Option {
	return fx.Options(
		fx.WithLogger(func() fxevent.Logger {
			return &fxevent.ZapLogger{Logger: logger}
		}),
		fx.Supply(logger),
		fx.Supply(v),
		metric.ProvideMetrics(),
		auth.Provide(v),
		touchhttp.Provide(),
		touchstone.Provide(),
		store.ProvideHandlers(),
		db.Provide(),
		fx.Provide(
			consts,
			viperfx.Unmarshal("userInputValidation", store.UserInputValidationConfig{}),
			viperfx.Unmarshal("prometheus", touchstone.Config{}),
			viperfx.Unmarshal("prometheus.handler", touchhttp.Config{}),
			viperfx.Unmarshal("tracing", candlelight.Config{}),
			loadTracing,
		),
		provideServers(),
	)
}

func main() {
	v, logger, err := setup(os.Args[1:])
	if errors.Is(err, pflag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	app := fx.New(newApp(v, logger))
	if err := app.Err(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	app.Run()
}

// Provide the constants in the main package for other uber fx components to use.
type ConstOut struct {
	fx.Out
	APIBase      string `name:"api_base"`
	DefaultKeyID string `name:"default_key_id"`
}

func consts() ConstOut {
	return ConstOut{
		APIBase:      apiBase,
		DefaultKeyID: defaultKeyID,
	}
}
