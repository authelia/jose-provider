// SPDX-FileCopyrightText: 2014 Square Inc.
// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"

	"authelia.com/provider/jose/internal/json"
)

// NonceSource represents a source of random nonces to go into JWS objects.
type NonceSource interface {
	Nonce() (string, error)
}

// Signer represents a signer which takes a payload and produces a signed JWS object.
type Signer interface {
	Sign(payload []byte) (*JSONWebSignature, error)
	Options() SignerOptions
}

// SigningKey represents an algorithm/key used to sign a message.
//
// Key must have one of these types:
//   - [ed25519.PrivateKey]
//   - *[mldsa.PrivateKey] (requires Go 1.27 or later)
//   - *[ecdsa.PrivateKey]
//   - *[rsa.PrivateKey]
//   - *JSONWebKey
//   - JSONWebKey
//   - []byte (an HMAC key)
//   - Any type that satisfies the OpaqueSigner interface
//
// If the key is an HMAC key, it must have at least as many bytes as the relevant hash output:
//   - HS256: 32 bytes
//   - HS384: 48 bytes
//   - HS512: 64 bytes
type SigningKey struct {
	Algorithm SignatureAlgorithm
	Key       any
}

// SignerOptions represents options that can be set when creating signers.
type SignerOptions struct {
	NonceSource NonceSource
	EmbedJWK    bool

	// Optional map of additional keys to be inserted into the protected header
	// of a JWS object. Some specifications which make use of JWS like to insert
	// additional values here.
	//
	// Values will be serialized by [json.Marshal] and must be valid inputs to
	// that function.
	//
	// These are written over the protected header the signer assembles, so "alg"
	// is rejected by [NewSigner] and [NewMultiSigner]: it follows from the
	// signing key, and a value supplied here would be the header a recipient
	// trusts while the signature was made with something else. "kid", "typ",
	// "cty" and any extension parameter are the caller's to set. "b64" is too,
	// but only alongside a "crit" which lists it, as RFC 7797 Section 6
	// requires; [SignerOptions.WithBase64] sets the pair together.
	//
	// [json.Marshal]: https://pkg.go.dev/encoding/json#Marshal
	ExtraHeaders map[HeaderKey]any

	// Limits bounds the signing keys and the number of signatures. The zero
	// value is the default limits.
	Limits Limits
}

// WithHeader adds an arbitrary value to the ExtraHeaders map, initializing it
// if necessary, and returns the updated SignerOptions.
//
// The v argument will be serialized by [json.Marshal] and must be a valid
// input to that function.
//
// [json.Marshal]: https://pkg.go.dev/encoding/json#Marshal
func (so *SignerOptions) WithHeader(k HeaderKey, v any) *SignerOptions {
	if so.ExtraHeaders == nil {
		so.ExtraHeaders = map[HeaderKey]any{}
	}

	so.ExtraHeaders[k] = v

	return so
}

// WithContentType adds a content type ("cty") header and returns the updated
// SignerOptions.
func (so *SignerOptions) WithContentType(contentType ContentType) *SignerOptions {
	return so.WithHeader(HeaderContentType, contentType)
}

// WithType adds a type ("typ") header and returns the updated SignerOptions.
func (so *SignerOptions) WithType(typ ContentType) *SignerOptions {
	return so.WithHeader(HeaderType, typ)
}

// WithCritical adds the given names to the critical ("crit") header and returns
// the updated SignerOptions. An existing "crit" set through WithHeader as a
// []string or a []any has the names appended to it. One of any other type is
// left as it is, and is rejected by NewSigner as not a list of names.
func (so *SignerOptions) WithCritical(names ...string) *SignerOptions {
	switch crit := so.ExtraHeaders[headerCritical].(type) {
	case nil:
		so.WithHeader(headerCritical, append(make([]string, 0, len(names)), names...))
	case []string:
		so.ExtraHeaders[headerCritical] = append(crit, names...)
	case []any:
		for _, name := range names {
			crit = append(crit, name)
		}

		so.ExtraHeaders[headerCritical] = crit
	}

	return so
}

// WithBase64 adds a base64url-encode payload ("b64") header and returns the updated
// SignerOptions. When the "b64" value is "false", the payload is not base64 encoded.
func (so *SignerOptions) WithBase64(b64 bool) *SignerOptions {
	if !b64 {
		so.WithHeader(headerB64, b64)
		so.WithCritical(headerB64)
	}

	return so
}

// checkExtraB64Critical applies RFC 7797 Section 6 to a signer's extra headers. Unlike "alg", "b64" is the
// caller's to set; SignerOptions.WithBase64 routes through the same map; but only alongside a "crit" which
// lists it. WithBase64 sets the pair together; a caller reaching for WithHeader on its own would otherwise emit
// a JWS this package refuses to parse.
func checkExtraB64Critical(extra map[HeaderKey]any) error {
	if _, ok := extra[headerB64]; !ok {
		return nil
	}

	var names []string

	// WithCritical builds a []string, while a caller which round-trips its headers through JSON has an []any.
	switch crit := extra[headerCritical].(type) {
	case []string:
		names = crit
	case []any:
		for _, name := range crit {
			if s, ok := name.(string); ok {
				names = append(names, s)
			}
		}
	}

	for _, name := range names {
		if name == headerB64 {
			return nil
		}
	}

	return ErrB64NotCritical
}

func checkExtraJWK(extra map[HeaderKey]any, limits Limits) error {
	v, ok := extra[headerJWK]
	if !ok {
		return nil
	}

	raw, err := marshalHeaderValue(v, limits)
	if err != nil {
		return fmt.Errorf("go-jose/go-jose: invalid jwk header parameter: %w", err)
	}

	var jwk JSONWebKey

	if err = jwk.unmarshalJSON(raw, true, limits); err != nil {
		return fmt.Errorf("go-jose/go-jose: invalid jwk header parameter: %w", err)
	}

	if !jwk.IsPublic() {
		return ErrNotPublic
	}

	return nil
}

func (ctx *genericSigner) checkExtraHeaders() error {
	// RFC 7515 Section 4.1.1 makes "alg" the parameter a recipient trusts to pick its verification, and it
	// follows from the signing key rather than from the caller.
	if err := checkExtraHeaders(ctx.extraHeaders, headerAlgorithm); err != nil {
		return err
	}

	if ctx.embedJWK {
		if err := checkExtraHeaders(ctx.extraHeaders, headerJWK); err != nil {
			return err
		}
	}

	if err := checkExtraCritical(ctx.extraHeaders); err != nil {
		return err
	}

	if err := checkExtraB64Critical(ctx.extraHeaders); err != nil {
		return err
	}

	return checkExtraJWK(ctx.extraHeaders, ctx.limits)
}

var jwsRegisteredHeaders = map[HeaderKey]struct{}{
	"alg": {}, "jku": {}, "jwk": {}, "kid": {}, "x5u": {}, "x5c": {}, "x5t": {}, "x5t#S256": {}, "typ": {}, "cty": {}, "crit": {},
}

func checkExtraCritical(extra map[HeaderKey]any) error {
	v, ok := extra[headerCritical]
	if !ok {
		return nil
	}

	var names []string

	switch crit := v.(type) {
	case []string:
		names = crit
	case []any:
		for _, name := range crit {
			s, ok := name.(string)
			if !ok {
				return fmt.Errorf("%w: names must be strings", ErrInvalidCriticalHeader)
			}

			names = append(names, s)
		}
	default:
		return fmt.Errorf("%w: must be a list of names", ErrInvalidCriticalHeader)
	}

	if len(names) == 0 {
		return fmt.Errorf("%w: must not be empty", ErrInvalidCriticalHeader)
	}

	seen := make(map[string]struct{}, len(names))

	for _, name := range names {
		if _, ok := seen[name]; ok {
			return fmt.Errorf("%w: %q is listed more than once", ErrInvalidCriticalHeader, name)
		}

		seen[name] = struct{}{}

		if _, ok := jwsRegisteredHeaders[HeaderKey(name)]; ok {
			return fmt.Errorf("%w: %q is defined by RFC 7515", ErrInvalidCriticalHeader, name)
		}

		if _, ok := extra[HeaderKey(name)]; !ok {
			return fmt.Errorf("%w: %q is not in the header", ErrInvalidCriticalHeader, name)
		}
	}

	return nil
}

type payloadSigner interface {
	signPayload(payload []byte, alg SignatureAlgorithm) (Signature, error)
}

type payloadVerifier interface {
	verifyPayload(payload []byte, signature []byte, alg SignatureAlgorithm) error
}

var errInvalidVerificationKey = errors.New("go-jose/go-jose: invalid verification key")

type genericSigner struct {
	recipients   []recipientSigInfo
	nonceSource  NonceSource
	embedJWK     bool
	extraHeaders map[HeaderKey]any
	limits       Limits
}

type recipientSigInfo struct {
	sigAlg SignatureAlgorithm
	// publicKey returns a synthetic JSONWebKey for the signer.
	// For opaque signers, it calls OpaqueSigner.Public().
	publicKey func() *JSONWebKey
	// keyID is the key ID of a JWK whose signer has no public key, such as an HMAC key. It is held on its own,
	// rather than in a JSONWebKey returned by publicKey, so that no key is available to embed as the "jwk" header.
	keyID  string
	signer payloadSigner
}

// getPublicKey gets the public key, with a nil check on the func.
func (r recipientSigInfo) getPublicKey() *JSONWebKey {
	if r.publicKey == nil {
		return nil
	}

	return r.publicKey()
}

func staticPublicKey(jwk *JSONWebKey) func() *JSONWebKey {
	return func() *JSONWebKey {
		return jwk
	}
}

// NewSigner creates an appropriate signer based on the key type.
func NewSigner(sig SigningKey, opts *SignerOptions) (Signer, error) {
	return NewMultiSigner([]SigningKey{sig}, opts)
}

// NewMultiSigner creates a signer for multiple recipients.
func NewMultiSigner(sigs []SigningKey, opts *SignerOptions) (Signer, error) {
	signer := &genericSigner{recipients: []recipientSigInfo{}}

	if opts != nil {
		signer.limits = opts.Limits
	}

	if err := signer.limits.checkSignatures(len(sigs)); err != nil {
		return nil, err
	}

	if opts != nil {
		signer.nonceSource = opts.NonceSource
		signer.embedJWK = opts.EmbedJWK
		signer.extraHeaders = opts.ExtraHeaders

		if err := signer.checkExtraHeaders(); err != nil {
			return nil, err
		}
	}

	for _, sig := range sigs {
		err := signer.addRecipient(sig.Algorithm, sig.Key)
		if err != nil {
			return nil, err
		}
	}

	return signer, nil
}

// newVerifier creates a verifier based on the key type.
func newVerifier(verificationKey any, limits Limits) (payloadVerifier, error) {
	switch verificationKey := verificationKey.(type) {
	case ed25519.PublicKey:
		if len(verificationKey) == 0 {
			return nil, errInvalidVerificationKey
		}

		return &edEncrypterVerifier{
			publicKey: verificationKey,
		}, nil
	case *rsa.PublicKey:
		if verificationKey == nil {
			return nil, errInvalidVerificationKey
		}

		return &rsaEncrypterVerifier{
			publicKey: verificationKey,
			limits:    limits,
		}, nil
	case *ecdsa.PublicKey:
		if verificationKey == nil {
			return nil, errInvalidVerificationKey
		}

		return &ecEncrypterVerifier{
			publicKey: verificationKey,
		}, nil
	case []byte:
		return &symmetricMac{
			key: verificationKey,
		}, nil
	case JSONWebKey:
		return newVerifier(verificationKey.Key, limits)
	case *JSONWebKey:
		if verificationKey == nil {
			return nil, errInvalidVerificationKey
		}

		return newVerifier(verificationKey.Key, limits)
	case OpaqueVerifier:
		return &opaqueVerifier{verifier: verificationKey}, nil
	default:
		if verifier, ok, err := mldsaVerifier(verificationKey); ok {
			return verifier, err
		}

		return nil, ErrUnsupportedKeyType
	}
}

func (ctx *genericSigner) addRecipient(alg SignatureAlgorithm, signingKey any) error {
	recipient, err := makeJWSRecipient(alg, signingKey, ctx.limits)
	if err != nil {
		return err
	}

	ctx.recipients = append(ctx.recipients, recipient)

	return nil
}

func makeJWSRecipient(alg SignatureAlgorithm, signingKey any, limits Limits) (recipientSigInfo, error) {
	switch signingKey := signingKey.(type) {
	case ed25519.PrivateKey:
		return newEd25519Signer(alg, signingKey)
	case *rsa.PrivateKey:
		return newRSASigner(alg, signingKey, limits)
	case *ecdsa.PrivateKey:
		return newECDSASigner(alg, signingKey)
	case []byte:
		return newSymmetricSigner(alg, signingKey)
	case JSONWebKey:
		return newJWKSigner(alg, signingKey, limits)
	case *JSONWebKey:
		if signingKey == nil {
			return recipientSigInfo{}, ErrUnsupportedKeyType
		}

		return newJWKSigner(alg, *signingKey, limits)
	case OpaqueSigner:
		return newOpaqueSigner(alg, signingKey, limits)
	default:
		if recipient, ok, err := mldsaSigner(alg, signingKey); ok {
			return recipient, err
		}

		return recipientSigInfo{}, ErrUnsupportedKeyType
	}
}

func newJWKSigner(alg SignatureAlgorithm, signingKey JSONWebKey, limits Limits) (recipientSigInfo, error) {
	if err := checkSuitableJWK(signingKey, jwkUseSignature, string(alg), "", jwkOpsSign); err != nil {
		return recipientSigInfo{}, err
	}

	recipient, err := makeJWSRecipient(alg, signingKey.Key, limits)
	if err != nil {
		return recipientSigInfo{}, err
	}

	if recipientPubKey := recipient.getPublicKey(); recipientPubKey != nil {
		// This should be impossible, but let's check anyway.
		if !recipientPubKey.IsPublic() {
			return recipientSigInfo{}, ErrNotPublic
		}

		// recipient.publicKey is a JWK synthesized for embedding when recipientSigInfo
		// was created for the inner key (such as a RSA or ECDSA public key). It contains
		// the pub key for embedding, but doesn't have extra params like key id.
		publicKey := signingKey
		publicKey.Key = recipientPubKey.Key

		if publicKey.KeyOps != nil {
			publicKey.KeyOps = []string{keyOpVerify}
		}

		recipient.publicKey = staticPublicKey(&publicKey)
	} else {
		recipient.keyID = signingKey.KeyID
	}

	return recipient, nil
}

func (ctx *genericSigner) Sign(payload []byte) (*JSONWebSignature, error) { //nolint:gocyclo // The steps are easier to audit together.
	obj := &JSONWebSignature{limits: ctx.limits}
	obj.payload = payload
	obj.Signatures = make([]Signature, len(ctx.recipients))

	for i, recipient := range ctx.recipients {
		protected := map[HeaderKey]any{
			headerAlgorithm: string(recipient.sigAlg),
		}

		if recipientPubKey := recipient.getPublicKey(); recipientPubKey != nil {
			// We want to embed the JWK or set the kid header, but not both. Having a protected
			// header that contains an embedded JWK while also simultaneously containing the kid
			// header is confusing, and at least in ACME the two are considered to be mutually
			// exclusive. The fact that both can exist at the same time is a somewhat unfortunate
			// result of the JOSE spec. We've decided that this library will only include one or
			// the other to avoid this confusion.
			//
			// See https://github.com/square/go-jose/issues/157 for more context.
			if ctx.embedJWK {
				if !recipientPubKey.IsPublic() {
					return nil, ErrNotPublic
				}

				// MarshalJSON can fail for a semantically inconsistent key (an AKP
				// key whose Algorithm contradicts its parameter set). Surface that
				// as its own error rather than one wrapped by marshalling the header below.
				rawKey, err := marshalHeaderValue(recipientPubKey, ctx.limits)
				if err != nil {
					return nil, err
				}

				protected[headerJWK] = rawKey
			} else {
				keyID := recipientPubKey.KeyID
				if keyID != "" {
					protected[headerKeyID] = keyID
				}
			}
		} else if recipient.keyID != "" {
			// There is no public key to embed, so the header can't contain both, and the RFC 7515 Section 4.1.4 "kid"
			// is the only hint of which key was used. It is therefore written even when embedJWK is set.
			protected[headerKeyID] = recipient.keyID
		}

		if ctx.nonceSource != nil {
			nonce, err := ctx.nonceSource.Nonce()
			if err != nil {
				return nil, fmt.Errorf("go-jose/go-jose: Error generating nonce: %v", err)
			}

			protected[headerNonce] = nonce
		}

		if err := ctx.checkExtraHeaders(); err != nil {
			return nil, err
		}

		for k, v := range ctx.extraHeaders {
			if k == headerJWK {
				rawKey, err := marshalHeaderValue(v, ctx.limits)
				if err != nil {
					return nil, err
				}

				v = rawKey
			}

			protected[k] = v
		}

		serializedProtected, err := json.Marshal(protected)
		if err != nil {
			return nil, err
		}

		needsBase64 := true

		if b64, ok := protected[headerB64]; ok {
			if needsBase64, ok = b64.(bool); !ok {
				return nil, errors.New("go-jose/go-jose: Invalid b64 header parameter")
			}
		}

		var input bytes.Buffer

		input.WriteString(base64.RawURLEncoding.EncodeToString(serializedProtected))
		input.WriteByte('.')

		if needsBase64 {
			input.WriteString(base64.RawURLEncoding.EncodeToString(payload))
		} else {
			input.Write(payload)
		}

		signatureInfo, err := recipient.signer.signPayload(input.Bytes(), recipient.sigAlg)
		if err != nil {
			return nil, err
		}

		signatureInfo.protected = &rawHeader{}
		if err = json.Unmarshal(serializedProtected, signatureInfo.protected); err != nil {
			return nil, err
		}

		if signatureInfo.Header, err = signatureInfo.protected.sanitized(ctx.limits); err != nil {
			return nil, err
		}

		if signatureInfo.Protected, err = signatureInfo.protected.sanitized(ctx.limits); err != nil {
			return nil, err
		}

		obj.Signatures[i] = signatureInfo
	}

	return obj, nil
}

func (ctx *genericSigner) Options() SignerOptions {
	return SignerOptions{
		NonceSource:  ctx.nonceSource,
		EmbedJWK:     ctx.embedJWK,
		ExtraHeaders: ctx.extraHeaders,
		Limits:       ctx.limits,
	}
}

// Verify validates the signature on the object and returns the payload.
// This function does not support multi-signature. If you desire multi-signature
// verification use VerifyMulti instead.
//
// Be careful when verifying signatures based on embedded JWKs inside the
// payload header. You cannot assume that the key received in a payload is
// trusted.
//
// A successful verification says that the signature is valid under the key supplied, and nothing more. It does
// not bind the identity headers to that key: the "kid", "jwk" and "x5c" of the verified signature are whatever
// the sender wrote, so a signer holding any key the caller accepts can name a different one. Where the accepted
// keys are not equivalent authorities; a multi-tenant issuer, or per-client key sets; select the key by
// "kid" before verifying and use the identity of the key you selected afterwards, rather than reading it back
// out of Signature.Header. Passing a JSONWebKeySet leaves that selection to this package, which will try every
// key the "kid" and "alg" admit and report only whether one of them worked.
//
// The verificationKey argument must have one of these types:
//   - [ed25519.PublicKey]
//   - *[mldsa.PublicKey] (requires Go 1.27 or later)
//   - *[ecdsa.PublicKey]
//   - *[rsa.PublicKey]
//   - *JSONWebKey
//   - JSONWebKey
//   - *JSONWebKeySet
//   - JSONWebKeySet
//   - []byte (an HMAC key)
//   - Any type that implements the OpaqueVerifier interface.
//
// If the key is an HMAC key, it must have at least as many bytes as the relevant hash output:
//   - HS256: 32 bytes
//   - HS384: 48 bytes
//   - HS512: 64 bytes
func (obj JSONWebSignature) Verify(verificationKey any) ([]byte, error) {
	err := obj.DetachedVerify(obj.payload, verificationKey)
	if err != nil {
		return nil, err
	}

	return obj.payload, nil
}

// UnsafePayloadWithoutVerification returns the payload without
// verifying it. The content returned from this function cannot be
// trusted.
func (obj JSONWebSignature) UnsafePayloadWithoutVerification() []byte {
	return obj.payload
}

// DetachedVerify validates a detached signature on the given payload. In
// most cases, you will probably want to use Verify instead. DetachedVerify
// is only useful if you have a payload and signature that are separated from
// each other.
//
// The verificationKey argument must have one of the types allowed for the
// verificationKey argument of JSONWebSignature.Verify(), and the note there about identity headers not being
// bound to the verifying key applies here too.
func (obj JSONWebSignature) DetachedVerify(payload []byte, verificationKey any) error {
	if len(obj.Signatures) != 1 {
		return errors.New("go-jose/go-jose: expecting exactly one signature in payload")
	}

	signature := obj.Signatures[0]

	// The header checks below do not depend on the key, so they run once rather than per candidate key, and
	// their errors reach the caller rather than being flattened into ErrCryptoFailure.
	if signature.header != nil {
		// Per https://www.rfc-editor.org/rfc/rfc7515.html#section-4.1.11,
		// 4.1.11. "crit" (Critical) Header Parameter
		// "When used, this Header Parameter MUST be integrity
		// protected; therefore, it MUST occur only within the JWS
		// Protected Header.".
		if err := signature.header.checkNoCritical(); err != nil {
			return err
		}
	}

	if signature.protected != nil {
		if err := signature.protected.checkSupportedCritical(supportedCritical); err != nil {
			return err
		}
	}

	keys, err := tryJWKS(verificationKey, signature.Header, "", jwkUseSignature, jwkOpsVerify)
	if err != nil {
		return err
	}

	input, err := obj.computeAuthData(payload, &signature)
	if err != nil {
		return ErrCryptoFailure
	}

	headers := signature.mergedHeaders()
	alg := headers.getSignatureAlgorithm()

	var (
		usable bool
		errKey error
	)

	// A JWK Set may hold several keys under one "kid", so each candidate is tried before the signature is
	// rejected. Which candidate failed is not reported: that would disclose how the set was searched.
	for _, key := range keys {
		verifier, err := newVerifier(key, obj.limits)
		if err != nil {
			if errKey == nil {
				errKey = err
			}

			continue
		}

		usable = true

		if verifier.verifyPayload(input, signature.Signature, alg) == nil {
			return nil
		}
	}

	// No candidate was a key this package can verify with, which is a caller error worth reporting as itself.
	if !usable {
		return errKey
	}

	return ErrCryptoFailure
}

// VerifyMulti validates (one of the multiple) signatures on the object and
// returns the index of the signature that was verified, along with the signature
// object and the payload. We return the signature and index to guarantee that
// callers are getting the verified value.
//
// The verificationKey argument must have one of the types allowed for the
// verificationKey argument of JSONWebSignature.Verify().
func (obj JSONWebSignature) VerifyMulti(verificationKey any) (int, Signature, []byte, error) {
	idx, sig, err := obj.DetachedVerifyMulti(obj.payload, verificationKey)
	if err != nil {
		return -1, Signature{}, nil, err
	}

	return idx, sig, obj.payload, nil
}

// DetachedVerifyMulti validates a detached signature on the given payload with
// a signature/object that has potentially multiple signers. This returns the index
// of the signature that was verified, along with the signature object. We return
// the signature and index to guarantee that callers are getting the verified value.
//
// In most cases, you will probably want to use Verify or VerifyMulti instead.
// DetachedVerifyMulti is only useful if you have a payload and signature that are
// separated from each other, and the signature can have multiple signers at the
// same time.
//
// The verificationKey argument must have one of the types allowed for the
// verificationKey argument of JSONWebSignature.Verify().
func (obj JSONWebSignature) DetachedVerifyMulti(payload []byte, verificationKey any) (int, Signature, error) {
	for i, signature := range obj.Signatures {
		if signature.header != nil {
			// Per https://www.rfc-editor.org/rfc/rfc7515.html#section-4.1.11,
			// 4.1.11. "crit" (Critical) Header Parameter
			// "When used, this Header Parameter MUST be integrity
			// protected; therefore, it MUST occur only within the JWS
			// Protected Header.".
			err := signature.header.checkNoCritical()
			if err != nil {
				continue
			}
		}

		if signature.protected != nil {
			// Check for only supported critical headers.
			err := signature.protected.checkSupportedCritical(supportedCritical)
			if err != nil {
				continue
			}
		}

		// If the verification key is a JWK Set, narrow it to the keys this signature's "kid" and "alg"
		// admit. If none match, skip this signature.
		keys, err := tryJWKS(verificationKey, signature.Header, "", jwkUseSignature, jwkOpsVerify)
		if err != nil {
			continue
		}

		input, err := obj.computeAuthData(payload, &signature)
		if err != nil {
			continue
		}

		headers := signature.mergedHeaders()
		alg := headers.getSignatureAlgorithm()

		// One "kid" may name several keys in a set, so every candidate is tried before moving on.
		for _, key := range keys {
			verifier, err := newVerifier(key, obj.limits)
			if err != nil {
				continue
			}

			if verifier.verifyPayload(input, signature.Signature, alg) == nil {
				return i, signature, nil
			}
		}

		continue
	}

	return -1, Signature{}, ErrCryptoFailure
}
