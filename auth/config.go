// SPDX-FileCopyrightText: 2026 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"time"
)

// Configuration keys read by this package.
const (
	inboundConfigKey      = "authx.inbound"
	accessLevelConfigKey  = "authx.inbound.accessLevel"
	jwtValidatorConfigKey = "jwtValidator"
)

// The values the capability check's Type may take.  Any other value, including
// none, turns the check off.
const (
	// CapabilitiesEnforce rejects a bearer token that has no capability for
	// the request.
	CapabilitiesEnforce = "enforce"

	// CapabilitiesMonitor checks and counts, but never rejects.
	CapabilitiesMonitor = "monitor"
)

// inboundConfig is the authx.inbound section.  Its access level settings are
// read separately, from authx.inbound.accessLevel.
type inboundConfig struct {
	// Basic lists the accepted basic credentials, each the base64 encoding of
	// user:password.  When it is empty, the Basic scheme is not accepted.
	Basic []string

	// Bearer configures how JWTs are validated.
	Bearer bearerConfig

	// Capabilities configures the capability check applied to JWTs.
	Capabilities CapabilitiesConfig
}

// bearerConfig is the authx.inbound.bearer section.
type bearerConfig struct {
	// Leeway is how far past a JWT's time claims it is still accepted.
	Leeway Leeway
}

// Leeway gives, in seconds, how far each of a JWT's time claims may be missed
// by and the token still be accepted.
type Leeway struct {
	// EXP is the time after the exp claim during which the token is still
	// accepted.
	EXP int64

	// NBF is the time before the nbf claim from which the token is accepted.
	NBF int64

	// IAT is the time before the iat claim from which the token is accepted.
	IAT int64
}

func seconds(n int64) time.Duration {
	if n < 0 {
		return 0
	}

	return time.Duration(n) * time.Second
}

// CapabilitiesConfig is the authx.inbound.capabilities section.
//
// A capability has the form {prefix}{endpoint}:{method}.  The endpoint is a
// regular expression matched against the start of the request path, with the
// api base (/api/v1) removed.  The method is the request method in lower case,
// or AcceptAllMethod.
type CapabilitiesConfig struct {
	// Type is CapabilitiesEnforce or CapabilitiesMonitor.  Anything else turns
	// the check off.
	Type string

	// Prefix is a regular expression matched against the start of each
	// capability.  It may be empty, which selects every capability.
	Prefix string

	// AcceptAllMethod is the method that grants every HTTP method.  When it is
	// empty, no method does.
	AcceptAllMethod string

	// EndpointBuckets are regular expressions that group request paths for the
	// endpoint label of the capability check metric.
	EndpointBuckets []string
}
