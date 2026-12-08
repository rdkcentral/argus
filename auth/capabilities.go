// SPDX-FileCopyrightText: 2026 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/rdkcentral/bascule"
	"github.com/rdkcentral/bascule/basculehttp/basculecaps"
	"github.com/rdkcentral/sallust"
	"go.uber.org/zap"
)

// noAllMethod is given to basculecaps when no accept-all method is configured.
// A capability's method never contains a colon before its last character, so
// no capability can match it.
const noAllMethod = ":none:"

// wildcardPartner is the allowed partner that stands for every partner.
const wildcardPartner = "*"

// capabilityCheck approves JWTs whose capabilities cover the request.  Other
// tokens, i.e. basic credentials, are always approved.
//
// It is the bascule v0 regex capabilities validator: in enforce mode a JWT
// with no matching capability is rejected, and in monitor mode it is only
// counted.  Either way a JWT must carry an allowed partners claim, as bascule
// v0 required, and every check is counted in auth_capability_check.
type capabilityCheck struct {
	approver  *basculecaps.Approver
	enforce   bool
	endpoints []*regexp.Regexp
	stripPath func(url.URL) url.URL
	counter   *prometheus.CounterVec
	logger    *zap.Logger
}

// newCapabilityCheck builds the check, or returns nil when cfg turns it off.
// apiBase is removed from the request path before it is matched.
func newCapabilityCheck(cfg CapabilitiesConfig, apiBase string, counter *prometheus.CounterVec, logger *zap.Logger) (*capabilityCheck, error) {
	if cfg.Type != CapabilitiesEnforce && cfg.Type != CapabilitiesMonitor {
		return nil, nil
	}

	allMethod := cfg.AcceptAllMethod
	if allMethod == "" {
		allMethod = noAllMethod
	}

	strip := removePrefix("/" + strings.Trim(apiBase, "/"))
	approver, err := basculecaps.NewApprover(
		basculecaps.WithPrefixRegexes(cfg.Prefix),
		basculecaps.WithAllMethod(allMethod),
		basculecaps.WithURLNormalizeFunc(strip),
	)
	if err != nil {
		return nil, fmt.Errorf("invalid capabilities configuration: %w", err)
	}

	cc := &capabilityCheck{
		approver:  approver,
		enforce:   cfg.Type == CapabilitiesEnforce,
		stripPath: strip,
		counter:   counter,
		logger:    logger,
	}

	for _, e := range cfg.EndpointBuckets {
		r, err := regexp.Compile(e)
		if err != nil {
			logger.Warn("ignoring endpoint bucket that does not compile", zap.String("bucket", e), zap.Error(err))
			continue
		}

		cc.endpoints = append(cc.endpoints, r)
	}

	return cc, nil
}

// removePrefix returns a URL with prefix removed from the start of its path.
func removePrefix(prefix string) func(url.URL) url.URL {
	return func(u url.URL) url.URL {
		escaped := u.EscapedPath()
		if trimmed, ok := strings.CutPrefix(escaped, prefix); ok {
			if path, err := url.PathUnescape(trimmed); err == nil {
				u.Path = path
				u.RawPath = trimmed
			}
		}

		return u
	}
}

// Approve implements bascule.Approver.
func (cc *capabilityCheck) Approve(ctx context.Context, request *http.Request, token bascule.Token) error {
	jt, ok := token.(*JWTToken)
	if !ok {
		return nil
	}

	stripped := cc.stripPath(*request.URL)
	labels := prometheus.Labels{
		ServerLabel:    "",
		OutcomeLabel:   AcceptedOutcome,
		ReasonLabel:    "",
		ClientIDLabel:  jt.Principal(),
		PartnerIDLabel: "",
		EndpointLabel:  "",
		MethodLabel:    request.Method,
	}

	reason, err := cc.check(ctx, request, jt, labels, stripped)
	if err != nil {
		labels[ReasonLabel] = reason
		if cc.enforce {
			labels[OutcomeLabel] = RejectedOutcome
		}
	}

	cc.counter.With(labels).Inc()

	if err == nil {
		return nil
	}

	sallust.GetDefault(ctx, cc.logger).Info("capability check failed",
		zap.String("principal", jt.Principal()),
		zap.String("method", request.Method),
		zap.String("path", stripped.EscapedPath()),
		zap.Bool("enforced", cc.enforce),
		zap.Error(err),
	)

	if !cc.enforce {
		return nil
	}

	return errors.Join(bascule.ErrUnauthorized, err)
}

// check runs the capability check, filling in the partner and endpoint
// labels.  It returns the reason label and error for a failure.
func (cc *capabilityCheck) check(ctx context.Context, request *http.Request, jt *JWTToken, labels prometheus.Labels, stripped url.URL) (string, error) {
	partners, err := stringSliceAttribute(jt, partnersPath...)
	if err != nil {
		return UndeterminedPartnerID, fmt.Errorf("couldn't get partner IDs: %w", err)
	}

	labels[PartnerIDLabel] = partnerLabel(partners)
	labels[EndpointLabel] = cc.endpointLabel(stripped.EscapedPath())

	caps, err := stringSliceAttribute(jt, capabilitiesPath...)
	switch {
	case err != nil:
		return UndeterminedCapabilities, fmt.Errorf("couldn't get capabilities: %w", err)
	case len(caps) == 0:
		return EmptyCapabilitiesList, errors.New("expected at least one capability")
	}

	if err := cc.approver.Approve(ctx, request, jt); err != nil {
		return NoCapabilitiesMatch, fmt.Errorf("no valid capability for endpoint in %v: %w", caps, err)
	}

	return "", nil
}

func partnerLabel(partners []string) string {
	switch {
	case len(partners) == 0:
		return NonePartner
	case len(partners) == 1 && partners[0] != wildcardPartner:
		return partners[0]
	}

	for _, p := range partners {
		if p == wildcardPartner {
			return WildcardPartner
		}
	}

	return ManyPartner
}

func (cc *capabilityCheck) endpointLabel(path string) string {
	if len(cc.endpoints) == 0 {
		return NoneEndpoint
	}

	for _, r := range cc.endpoints {
		if loc := r.FindStringIndex(path); loc != nil && loc[0] == 0 {
			return strings.ReplaceAll(r.String(), " ", "_")
		}
	}

	return NotRecognizedEndpoint
}
