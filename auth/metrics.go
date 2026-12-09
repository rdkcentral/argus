// SPDX-FileCopyrightText: 2026 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/rdkcentral/touchstone"
	"go.uber.org/fx"
)

// Metric names.  They, their labels, and their label values are the ones
// bascule v0 recorded, so that existing dashboards keep working.
const (
	// AuthValidationOutcome counts every request by the outcome of
	// authentication and authorization.
	AuthValidationOutcome = "auth_validation"

	// AuthCapabilityCheckOutcome counts every capability check on a JWT.
	AuthCapabilityCheckOutcome = "auth_capability_check"
)

// Metric labels.
const (
	ServerLabel    = "server"
	OutcomeLabel   = "outcome"
	ReasonLabel    = "reason"
	ClientIDLabel  = "clientid"
	PartnerIDLabel = "partnerid"
	EndpointLabel  = "endpoint"
	MethodLabel    = "method"
)

// Outcome label values.
const (
	AcceptedOutcome = "accepted"
	RejectedOutcome = "rejected"
)

// auth_validation outcomes for a request that was turned away.
const (
	MissingHeaderOutcome   = "missing_header"
	InvalidHeaderOutcome   = "invalid_header"
	KeyNotSupportedOutcome = "key_not_supported"
	ParseFailedOutcome     = "parse_failed"
	ChecksFailedOutcome    = "checks_failed"
)

// auth_capability_check reasons.
const (
	UndeterminedPartnerID    = "undetermined_partner_ID"
	UndeterminedCapabilities = "undetermined_capabilities"
	EmptyCapabilitiesList    = "empty_capabilities_list"
	NoCapabilitiesMatch      = "no_capabilities_match"
)

// Partner and endpoint label values.
const (
	NonePartner           = "none"
	WildcardPartner       = "wildcard"
	ManyPartner           = "many"
	NoneEndpoint          = "no_endpoints"
	NotRecognizedEndpoint = "not_recognized"
)

func provideMetrics() fx.Option {
	return fx.Options(
		touchstone.CounterVec(
			prometheus.CounterOpts{
				Name: AuthValidationOutcome,
				Help: "Counter for success and failure reason results through bascule",
			},
			ServerLabel,
			OutcomeLabel,
		),
		touchstone.CounterVec(
			prometheus.CounterOpts{
				Name: AuthCapabilityCheckOutcome,
				Help: "Counter for the capability checker, providing outcome information by client, partner, and endpoint",
			},
			ServerLabel,
			OutcomeLabel,
			ReasonLabel,
			ClientIDLabel,
			PartnerIDLabel,
			EndpointLabel,
			MethodLabel,
		),
	)
}
