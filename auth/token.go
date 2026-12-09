// SPDX-FileCopyrightText: 2026 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/rdkcentral/bascule"
	"github.com/rdkcentral/bascule/basculejwt"
	"github.com/spf13/cast"
)

// capabilitiesPath is where a JWT's capabilities are.
var capabilitiesPath = []string{"capabilities"}

// partnersPath is where a JWT's allowed partners are.
var partnersPath = []string{"allowedResources", "allowedPartners"}

// parseError marks an error from one of this package's token parsers, so that
// it can be told apart from an error reading the Authorization header.
type parseError struct {
	err error
}

func (pe parseError) Error() string { return pe.err.Error() }
func (pe parseError) Unwrap() error { return pe.err }

func newParseError(err error) error {
	if err == nil {
		return nil
	}

	return parseError{err: err}
}

// BasicToken is the token for a request with basic credentials.  It carries
// no attributes, so it never has elevated access.
type BasicToken struct {
	principal string
}

// Principal is the user name.
func (bt BasicToken) Principal() string { return bt.principal }

// Get returns no attributes.
func (bt BasicToken) Get(string) (any, bool) { return nil, false }

// noSuchUserStandIn is compared against when the user name is not
// configured.  It contains a NUL, which no configured password does.
const noSuchUserStandIn = "\x00 no such user"

// basicParser accepts the configured basic credentials.
type basicParser struct {
	passwords map[string]string
}

// newBasicParser builds a parser from base64 encoded user:password values.
func newBasicParser(encoded []string) (*basicParser, error) {
	bp := &basicParser{passwords: make(map[string]string, len(encoded))}

	var errs []error
	for i, e := range encoded {
		user, password, err := decodeBasic(e)
		if err != nil {
			errs = append(errs, fmt.Errorf("basic credential #%d: %w", i, err))
			continue
		}

		bp.passwords[user] = password
	}

	return bp, errors.Join(errs...)
}

func decodeBasic(value string) (user, password string, err error) {
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return "", "", fmt.Errorf("not base64: %w", err)
	}

	i := bytes.IndexByte(decoded, ':')
	if i <= 0 {
		return "", "", errors.New("expected <user>:<password> in decoded value")
	}

	return string(decoded[:i]), string(decoded[i+1:]), nil
}

// Parse checks a basic credential against the configured ones.
func (bp *basicParser) Parse(_ context.Context, value string) (bascule.Token, error) {
	user, password, err := decodeBasic(value)
	if err != nil {
		return nil, newParseError(errors.Join(bascule.ErrInvalidCredentials, err))
	}

	// Compare against a stand-in for an unknown user too, so that the time
	// taken does not reveal which user names exist.
	expected, known := bp.passwords[user]
	if !known {
		expected = noSuchUserStandIn
	}

	if subtle.ConstantTimeCompare([]byte(expected), []byte(password)) != 1 || !known {
		return nil, newParseError(bascule.ErrBadCredentials)
	}

	return BasicToken{principal: user}, nil
}

// JWTToken is the token for a request with a valid JWT.  Its attributes are
// the JWT's claims, plus its access level under the configured key.
type JWTToken struct {
	jwt            bascule.Token
	claims         bascule.AttributesAccessor
	accessLevelKey string
	accessLevel    int
}

// Principal is the JWT's sub claim.
func (jt *JWTToken) Principal() string { return jt.jwt.Principal() }

// Get returns the access level for the access level key, and otherwise the
// claim with that name.
func (jt *JWTToken) Get(key string) (any, bool) {
	if key == jt.accessLevelKey {
		return jt.accessLevel, true
	}

	return jt.claims.Get(key)
}

// Capabilities returns the JWT's capabilities claim.
func (jt *JWTToken) Capabilities() []string {
	caps, _ := stringSliceAttribute(jt.claims, capabilitiesPath...)
	return caps
}

// AccessLevel is the access level assigned to the token.
func (jt *JWTToken) AccessLevel() int { return jt.accessLevel }

// stringSliceAttribute reads the attribute at path as a list of strings.  It
// fails with errAttributeMissing when there is no such attribute, and with a
// conversion error when the attribute is not a list of strings.
func stringSliceAttribute(a bascule.AttributesAccessor, path ...string) (vals []string, err error) {
	raw, ok := bascule.GetAttribute[any](a, path...)
	if !ok {
		return nil, errAttributeMissing
	}

	return cast.ToStringSliceE(raw)
}

var errAttributeMissing = errors.New("attribute not found")

// bearerParser validates a JWT and assigns its access level.
type bearerParser struct {
	jwt         bascule.TokenParser[string]
	accessLevel AccessLevel
}

// newBearerParser builds a parser that verifies JWTs with keys, uses
// defaultKeyID for a JWT with no kid header, and allows leeway on the time
// claims.
func newBearerParser(keys jws.KeyProvider, defaultKeyID string, leeway Leeway, accessLevel AccessLevel) (*bearerParser, error) {
	if accessLevel.AttributeKey == "" {
		accessLevel = defaultAccessLevel()
	}

	tp, err := basculejwt.NewTokenParser(
		jwt.WithKeyProvider(defaultKeyIDProvider{keyID: defaultKeyID, next: keys}),
		jwt.WithValidate(true),
		jwt.WithResetValidators(true),
		jwt.WithValidator(withSkew(jwt.IsExpirationValid(), seconds(leeway.EXP))),
		jwt.WithValidator(withSkew(jwt.IsNbfValid(), seconds(leeway.NBF))),
		jwt.WithValidator(withSkew(jwt.IsIssuedAtValid(), seconds(leeway.IAT))),
	)
	if err != nil {
		return nil, err
	}

	return &bearerParser{jwt: tp, accessLevel: accessLevel}, nil
}

// Parse verifies a JWT and wraps it in a JWTToken.
func (bp *bearerParser) Parse(ctx context.Context, value string) (bascule.Token, error) {
	t, err := bp.jwt.Parse(ctx, value)
	if err != nil {
		return nil, newParseError(err)
	}

	if t.Principal() == "" {
		return nil, newParseError(errors.Join(bascule.ErrBadCredentials, errors.New("the JWT has no sub claim")))
	}

	claims, ok := t.(bascule.AttributesAccessor)
	if !ok {
		return nil, newParseError(errors.New("the JWT token has no claims"))
	}

	jt := &JWTToken{
		jwt:            t,
		claims:         claims,
		accessLevelKey: bp.accessLevel.AttributeKey,
		accessLevel:    DefaultAccessLevelAttributeValue,
	}

	if bp.accessLevel.Resolve != nil {
		jt.accessLevel = bp.accessLevel.Resolve(claims)
	}

	return jt, nil
}

// withSkew runs a jwx time claim validator with its own skew, so that each
// time claim can have its own leeway.
func withSkew(v jwt.Validator, skew time.Duration) jwt.Validator {
	return jwt.ValidatorFunc(func(ctx context.Context, t jwt.Token) error {
		return v.Validate(jwt.SetValidationCtxSkew(ctx, skew), t)
	})
}

// defaultKeyIDProvider looks up a JWT that has no kid header as though its
// kid were keyID.
type defaultKeyIDProvider struct {
	keyID string
	next  jws.KeyProvider
}

func (p defaultKeyIDProvider) FetchKeys(ctx context.Context, sink jws.KeySink, sig *jws.Signature, msg *jws.Message) error {
	headers := sig.ProtectedHeaders()
	if kid, ok := headers.KeyID(); (ok && kid != "") || p.keyID == "" {
		return p.next.FetchKeys(ctx, sink, sig, msg)
	}

	withKeyID, err := headers.Clone()
	if err != nil {
		return err
	}

	if err := withKeyID.Set(jws.KeyIDKey, p.keyID); err != nil {
		return err
	}

	return p.next.FetchKeys(ctx, sink, jws.NewSignature().SetProtectedHeaders(withKeyID), msg)
}
