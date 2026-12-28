// SPDX-FileCopyrightText: 2014 Square Inc.
// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"authelia.com/provider/jose/internal/json"
)

// RejectCompactPayloadSpaces has spaces refused in the unencoded payload of a compact serialization, both when parsing
// and when serializing. RFC 7797 Section 5.2 permits them where the application can transmit the token without
// modification, so they are accepted unless this is set. Set it where tokens pass through something which treats a
// space as a separator, such as an HTTP header. Other whitespace is always refused, and so is a space anywhere else in
// the token.
//
// If modifying RejectCompactPayloadSpaces, do it before any parsing or serializing occurs.
var RejectCompactPayloadSpaces = false

// rawPayload is the payload member of a JWS.
//
// RFC 7797 lets a JWS carry its payload either base64url encoded or literally, selected by the "b64" header
// parameter. That parameter lives in the protected header, so the encoding is not known while the message is being
// unmarshalled: the value is kept as it arrived and resolved once the header is available.
type rawPayload struct {
	wire string

	// resolved holds octets supplied out of band by the compact and detached paths, which know the encoding before
	// sanitized runs.
	resolved   []byte
	isResolved bool
}

// payloadIsBase64 reports whether a signature's payload is base64url encoded. RFC 7797 Section 3 defaults "b64" to
// true, which is also the answer for a JWS carrying no protected header at all.
func payloadIsBase64(protected *rawHeader) (bool, error) {
	if protected == nil {
		return true, nil
	}

	return protected.getB64()
}

// checkCriticalHeader verifies that a "crit" header parameter is formed the way RFC 7515 Section 4.1.11 permits:
// it must not be an empty list, must not repeat a name, and must not name a parameter which does not occur in the
// header. Enforcement is a recipient MAY, but each of the three is a meaningless instruction rather than a
// difference of opinion about what is critical, and "crit" now decides whether "b64" is honoured.
func checkCriticalHeader(protected *rawHeader) error {
	if protected == nil {
		return nil
	}

	if _, ok := (*protected)[headerCritical]; !ok {
		return nil
	}

	crit, err := protected.getCritical()
	if err != nil {
		return err
	}

	if len(crit) == 0 {
		return ErrInvalidCriticalHeader
	}

	seen := make(map[string]struct{}, len(crit))

	for _, name := range crit {
		if _, ok := seen[name]; ok {
			return ErrInvalidCriticalHeader
		}

		seen[name] = struct{}{}

		if _, ok := (*protected)[HeaderKey(name)]; !ok {
			return ErrInvalidCriticalHeader
		}
	}

	return nil
}

// checkB64Critical verifies that a header which uses the "b64" parameter also marks it critical. RFC 7797
// Section 6 requires that pairing so an implementation which does not implement "b64" rejects the JWS rather than
// reading the payload under the wrong encoding, which Section 8 describes as the misinterpretation it prevents.
// The requirement is on the parameter being used at all, not on the value it carries.
func checkB64Critical(protected *rawHeader) error {
	if protected == nil {
		return nil
	}

	if _, ok := (*protected)[headerB64]; !ok {
		return nil
	}

	crit, err := protected.getCritical()
	if err != nil {
		return err
	}

	for _, name := range crit {
		if name == headerB64 {
			return nil
		}
	}

	return ErrB64NotCritical
}

func checkUnprotectedB64(header *rawHeader) error {
	if header == nil {
		return nil
	}

	if _, ok := (*header)[headerB64]; ok {
		return errors.New("go-jose/go-jose: b64 header parameter must be in the protected header")
	}

	return nil
}

// resolvedPayload wraps payload octets whose encoding has already been resolved.
func resolvedPayload(payload []byte) *rawPayload {
	return &rawPayload{resolved: payload, isResolved: true}
}

// wirePayload renders payload octets for transmission under the given encoding.
func wirePayload(payload []byte, b64 bool) *rawPayload {
	if b64 {
		return &rawPayload{wire: base64.RawURLEncoding.EncodeToString(payload)}
	}

	return &rawPayload{wire: string(payload)}
}

func (p *rawPayload) UnmarshalJSON(data []byte) error {
	return json.Unmarshal(data, &p.wire)
}

func (p rawPayload) MarshalJSON() ([]byte, error) {
	return json.Marshal(p.wire)
}

// octets returns the payload under the given encoding.
func (p *rawPayload) octets(b64 bool) ([]byte, error) {
	switch {
	case p == nil:
		return nil, nil
	case p.isResolved:
		return p.resolved, nil
	case !b64:
		// RFC 7797 Section 5.3: in a JSON serialization the payload is the string as it appears, after JSON escape
		// processing, which json.Unmarshal has already performed.
		return []byte(p.wire), nil
	default:
		return base64URLDecode(p.wire)
	}
}

// rawJSONWebSignature represents a raw JWS JSON object. Used for parsing/serializing.
type rawJSONWebSignature struct {
	Payload    *rawPayload        `json:"payload,omitempty"`
	Signatures []rawSignatureInfo `json:"signatures,omitempty"`
	Protected  *byteBuffer        `json:"protected,omitempty"`
	Header     *rawHeader         `json:"header,omitempty"`
	Signature  *byteBuffer        `json:"signature,omitempty"`
}

// rawSignatureInfo represents a single JWS signature over the JWS payload and protected header.
type rawSignatureInfo struct {
	Protected *byteBuffer `json:"protected,omitempty"`
	Header    *rawHeader  `json:"header,omitempty"`
	Signature *byteBuffer `json:"signature,omitempty"`
}

// JSONWebSignature represents a signed JWS object after parsing.
type JSONWebSignature struct {
	payload []byte
	// Signatures attached to this object (may be more than one for multi-sig).
	// Be careful about accessing these directly, prefer to use Verify() or
	// VerifyMulti() to ensure that the data you're getting is verified.
	Signatures []Signature

	// The limits the object was parsed or created with.
	limits Limits
}

// Signature represents a single signature over the JWS payload and protected header.
type Signature struct {
	// Merged header fields. Contains both protected and unprotected header
	// values. Prefer using Protected and Unprotected fields instead of this.
	// Values in this header may or may not have been signed and in general
	// should not be trusted.
	Header Header

	// Protected header. Values in this header were signed and
	// will be verified as part of the signature verification process.
	Protected Header

	// Unprotected header. Values in this header were not signed
	// and in general should not be trusted.
	Unprotected Header

	// The actual signature value.
	Signature []byte

	protected *rawHeader
	header    *rawHeader
	original  *rawSignatureInfo
}

// ParseSigned parses a signed message in JWS Compact or JWS JSON Serialization. Validation fails if
// the JWS is signed with an algorithm that isn't in the provided list of signature algorithms.
// Applications should decide for themselves which signature algorithms are acceptable. If you're
// not sure which signature algorithms your application might receive, consult the documentation of
// the program which provides them or the protocol that you are implementing. You can also try
// getting an example JWS and decoding it with a tool like https://jwt.io to see what its "alg"
// header parameter indicates. The signature on the JWS does not get validated during parsing. Call
// Verify() after parsing to validate the signature and obtain the payload.
//
// https://datatracker.ietf.org/doc/html/rfc7515#section-7
//
// The signatureAlgorithms parameter contains the allowable algorithms in the "alg" header parameter.
// It must be non-empty. Non-matching algorithms cause a parse error.
//
// The opts can be used to change the [Limits] of the message, which also apply when it is verified.
//
// Deprecated: call ParseSignedJSON or ParseSignedCompact depending on which serialization you expect.
func ParseSigned(
	signature string,
	signatureAlgorithms []SignatureAlgorithm,
	opts ...Option,
) (*JSONWebSignature, error) {
	trimmed := strings.TrimSpace(signature)
	if strings.HasPrefix(trimmed, "{") {
		return ParseSignedJSON(trimmed, signatureAlgorithms, opts...)
	}

	return parseSignedCompact(trimmed, nil, signatureAlgorithms, limitsFrom(opts))
}

// ParseSignedCompact parses a message in JWS Compact Serialization. Validation fails if the JWS is
// signed with an algorithm that isn't in the provided list of signature algorithms. Applications
// should decide for themselves which signature algorithms are acceptable.If you're not sure which
// signature algorithms your application might receive, consult the documentation of the program
// which provides them or the protocol that you are implementing. You can also try getting an
// example JWS and decoding it with a tool like https://jwt.io to see what its "alg" header
// parameter indicates. The signature on the JWS does not get validated during parsing. Call
// Verify() after parsing to validate the signature and obtain the payload.
//
// https://datatracker.ietf.org/doc/html/rfc7515#section-7.1
//
// The signatureAlgorithms parameter contains the allowable algorithms in the "alg" header parameter.
// It must be non-empty. Non-matching algorithms cause a parse error.
//
// The opts can be used to change the [Limits] of the message, which also apply when it is verified.
func ParseSignedCompact(
	signature string,
	signatureAlgorithms []SignatureAlgorithm,
	opts ...Option,
) (*JSONWebSignature, error) {
	return parseSignedCompact(signature, nil, signatureAlgorithms, limitsFrom(opts))
}

// ParseDetached parses a signed message in compact serialization format with detached payload. Use ParseDetachedJSON
// for the JSON serialization.
// Validation fails if the JWS is signed with an algorithm that isn't in the provided list of
// signature algorithms. Applications should decide for themselves which signature algorithms are
// acceptable. If you're not sure which signature algorithms your application might receive, consult
// the documentation of the program which provides them or the protocol that you are implementing.
// You can also try getting an example JWS and decoding it with a tool like https://jwt.io to see
// what its "alg" header parameter indicates. The signature on the JWS does not get validated during
// parsing. Call Verify() after parsing to validate the signature and obtain the payload.
//
// https://datatracker.ietf.org/doc/html/rfc7515#appendix-F
//
// The signatureAlgorithms parameter contains the allowable algorithms in the "alg" header parameter.
// It must be non-empty. Non-matching algorithms cause a parse error.
//
// The opts can be used to change the [Limits] of the message, which also apply when it is verified.
func ParseDetached(
	signature string,
	payload []byte,
	signatureAlgorithms []SignatureAlgorithm,
	opts ...Option,
) (*JSONWebSignature, error) {
	if payload == nil {
		return nil, errors.New("go-jose/go-jose: nil payload")
	}

	return parseSignedCompact(strings.TrimSpace(signature), payload, signatureAlgorithms, limitsFrom(opts))
}

// ParseDetachedJSON parses a signed message in JWS JSON Serialization with detached payload. RFC 7515 Appendix F
// detaches it by deleting the "payload" member, and other implementations leave the member as an empty string, so both
// are accepted. A message which has any other "payload" is rejected, as are messages with more signatures than
// [Limits] permits. The signatures do not get validated during parsing. Call Verify() or VerifyMulti() after parsing to
// validate them.
//
// https://datatracker.ietf.org/doc/html/rfc7515#appendix-F
//
// The signatureAlgorithms parameter contains the allowable algorithms in the "alg" header parameter.
// It must be non-empty. Non-matching algorithms cause a parse error.
//
// The opts can be used to change the [Limits] of the message, which also apply when it is verified.
func ParseDetachedJSON(
	signature string,
	payload []byte,
	signatureAlgorithms []SignatureAlgorithm,
	opts ...Option,
) (*JSONWebSignature, error) {
	if payload == nil {
		return nil, errors.New("go-jose/go-jose: nil payload")
	}

	return parseSignedJSON(signature, payload, signatureAlgorithms, limitsFrom(opts))
}

// Get a header value.
func (sig Signature) mergedHeaders() rawHeader {
	out := rawHeader{}
	out.merge(sig.protected)
	out.merge(sig.header)

	return out
}

// Compute data to be signed.
func (obj JSONWebSignature) computeAuthData(payload []byte, signature *Signature) ([]byte, error) {
	var authData bytes.Buffer

	protectedHeader := new(rawHeader)

	if signature.original != nil && signature.original.Protected != nil {
		if err := json.Unmarshal(signature.original.Protected.bytes(), protectedHeader); err != nil {
			return nil, err
		}

		authData.WriteString(signature.original.Protected.base64())
	} else if signature.protected != nil {
		protectedHeader = signature.protected

		serializedProtected, err := json.Marshal(protectedHeader)
		if err != nil {
			return nil, err
		}

		authData.WriteString(base64.RawURLEncoding.EncodeToString(serializedProtected))
	}

	needsBase64 := true

	if protectedHeader != nil {
		var err error
		if needsBase64, err = protectedHeader.getB64(); err != nil {
			needsBase64 = true
		}
	}

	authData.WriteByte('.')

	if needsBase64 {
		authData.WriteString(base64.RawURLEncoding.EncodeToString(payload))
	} else {
		authData.Write(payload)
	}

	return authData.Bytes(), nil
}

// ParseSignedJSON parses a message in JWS JSON Serialization. Messages with
// more signatures than [Limits] permits are rejected.
//
// https://datatracker.ietf.org/doc/html/rfc7515#section-7.2
//
// The signatureAlgorithms parameter contains the allowable algorithms in the "alg" header parameter.
// It must be non-empty. Non-matching algorithms cause a parse error.
//
// The opts can be used to change the [Limits] of the message, which also apply when it is verified.
func ParseSignedJSON(
	input string,
	signatureAlgorithms []SignatureAlgorithm,
	opts ...Option,
) (*JSONWebSignature, error) {
	return parseSignedJSON(input, nil, signatureAlgorithms, limitsFrom(opts))
}

// parseSignedJSON parses the JSON serialization. The payload is nil unless it is detached.
func parseSignedJSON(input string, payload []byte, signatureAlgorithms []SignatureAlgorithm, limits Limits) (*JSONWebSignature, error) {
	if len(input) == 0 {
		return nil, errEmptyInput
	}

	var parsed rawJSONWebSignature

	err := json.Unmarshal([]byte(input), &parsed)
	if err != nil {
		return nil, err
	}

	// RFC 7515 Section 7.2.2: "protected", "header" and "signature" belong to the flattened serialization, which has
	// no "signatures". Accepting both would drop one reading of the signature in favour of the other. Presence is
	// checked on the members themselves, as a null value decodes to the same nil as an absent one.
	if mixed, err := hasMixedJSONSerialization(input, "signatures", "protected", "header", "signature"); err != nil {
		return nil, err
	} else if mixed {
		return nil, errors.New("go-jose/go-jose: JWS carries both signatures and flattened signature members")
	}

	if payload != nil {
		// Presence is checked on the member itself, as a null value decodes to the same nil as an absent one.
		var members map[string]json.RawMessage
		if err = json.Unmarshal([]byte(input), &members); err != nil {
			return nil, err
		}

		if member, ok := members["payload"]; ok && string(member) != `""` {
			return nil, errPayloadNotDetached
		}

		parsed.Payload = resolvedPayload(payload)
	}

	return parsed.sanitized(signatureAlgorithms, limits)
}

func containsSignatureAlgorithm(haystack []SignatureAlgorithm, needle SignatureAlgorithm) bool {
	for _, algorithm := range haystack {
		if algorithm == needle {
			return true
		}
	}

	return false
}

// ErrUnexpectedSignatureAlgorithm is returned when the signature algorithm in
// the JWS header does not match one of the expected algorithms.
type ErrUnexpectedSignatureAlgorithm struct {
	// Got is the signature algorithm found in the JWS header.
	Got      SignatureAlgorithm
	expected []SignatureAlgorithm
}

// Error implements the error interface.
func (e *ErrUnexpectedSignatureAlgorithm) Error() string {
	return fmt.Sprintf("unexpected signature algorithm %q; expected %q", e.Got, e.expected)
}

func newErrUnexpectedSignatureAlgorithm(got SignatureAlgorithm, expected []SignatureAlgorithm) error {
	return &ErrUnexpectedSignatureAlgorithm{
		Got:      got,
		expected: expected,
	}
}

// sanitized produces a cleaned-up JWS object from the raw JSON.
func (parsed *rawJSONWebSignature) sanitized(signatureAlgorithms []SignatureAlgorithm, limits Limits) (*JSONWebSignature, error) { //nolint:gocyclo // The checks are easier to audit together.
	if len(signatureAlgorithms) == 0 {
		return nil, errors.New("go-jose/go-jose: no signature algorithms specified")
	}

	if parsed.Payload == nil {
		return nil, fmt.Errorf("go-jose/go-jose: missing payload in JWS message")
	}

	if err := limits.checkSignatures(len(parsed.Signatures)); err != nil {
		return nil, err
	}

	obj := &JSONWebSignature{
		Signatures: make([]Signature, len(parsed.Signatures)),
		limits:     limits,
	}

	if len(parsed.Signatures) == 0 {
		// No signatures array, must be flattened serialization.
		signature := Signature{}

		protected, err := parseProtectedHeader(parsed.Protected)
		if err != nil {
			return nil, err
		}

		signature.protected = protected

		// Check that there is not a nonce in the unprotected header.
		if parsed.Header != nil && parsed.Header.getNonce() != "" {
			return nil, ErrUnprotectedNonce
		}

		if err := checkUnprotectedB64(parsed.Header); err != nil {
			return nil, err
		}

		signature.header = parsed.Header

		if err := checkDisjoint(signature.protected, signature.header); err != nil {
			return nil, err
		}

		signature.Signature = parsed.Signature.bytes()
		// Make a fake "original" rawSignatureInfo to store the unprocessed
		// Protected header. This is necessary because the Protected header can
		// contain arbitrary fields not registered as part of the spec. See
		// https://tools.ietf.org/html/draft-ietf-jose-json-web-signature-41#section-4
		// If we unmarshal Protected into a rawHeader with its explicit list of fields,
		// we cannot marshal losslessly. So we have to keep around the original bytes.
		// This is used in computeAuthData, which will first attempt to use
		// the original bytes of a protected header, and fall back on marshaling the
		// header struct only if those bytes are not available.
		signature.original = &rawSignatureInfo{
			Protected: parsed.Protected,
			Header:    parsed.Header,
			Signature: parsed.Signature,
		}

		mergedHeaders := signature.mergedHeaders()

		alg := mergedHeaders.getSignatureAlgorithm()
		if !containsSignatureAlgorithm(signatureAlgorithms, alg) {
			return nil, newErrUnexpectedSignatureAlgorithm(alg, signatureAlgorithms)
		}

		signature.Header, err = mergedHeaders.sanitized(limits)
		if err != nil {
			return nil, err
		}

		if signature.header != nil {
			signature.Unprotected, err = signature.header.sanitized(limits)
			if err != nil {
				return nil, err
			}
		}

		if signature.protected != nil {
			signature.Protected, err = signature.protected.sanitized(limits)
			if err != nil {
				return nil, err
			}
		}

		// As per RFC 7515 Section 4.1.3, only public keys are allowed to be embedded.
		jwk := signature.Header.JSONWebKey
		if jwk != nil && (!jwk.Valid(WithLimits(limits)) || !jwk.IsPublic()) {
			return nil, errors.New("go-jose/go-jose: invalid embedded jwk, must be public key")
		}

		if err = checkCriticalHeader(signature.protected); err != nil {
			return nil, err
		}

		if err = checkB64Critical(signature.protected); err != nil {
			return nil, err
		}

		b64, err := payloadIsBase64(signature.protected)
		if err != nil {
			return nil, err
		}

		if obj.payload, err = parsed.Payload.octets(b64); err != nil {
			return nil, err
		}

		obj.Signatures = append(obj.Signatures, signature)
	}

	var payloadB64 bool

	for i, sig := range parsed.Signatures {
		protected, err := parseProtectedHeader(sig.Protected)
		if err != nil {
			return nil, err
		}

		obj.Signatures[i].protected = protected

		// Check that there is not a nonce in the unprotected header.
		if sig.Header != nil && sig.Header.getNonce() != "" {
			return nil, ErrUnprotectedNonce
		}

		if err := checkUnprotectedB64(sig.Header); err != nil {
			return nil, err
		}

		// Assign before the headers below are read, otherwise the per-signature
		// unprotected header is merged into neither Header nor Unprotected.
		obj.Signatures[i].header = sig.Header

		if err := checkDisjoint(obj.Signatures[i].protected, obj.Signatures[i].header); err != nil {
			return nil, err
		}

		mergedHeaders := obj.Signatures[i].mergedHeaders()

		alg := mergedHeaders.getSignatureAlgorithm()
		if !containsSignatureAlgorithm(signatureAlgorithms, alg) {
			return nil, newErrUnexpectedSignatureAlgorithm(alg, signatureAlgorithms)
		}

		obj.Signatures[i].Header, err = mergedHeaders.sanitized(limits)
		if err != nil {
			return nil, err
		}

		if obj.Signatures[i].header != nil {
			obj.Signatures[i].Unprotected, err = obj.Signatures[i].header.sanitized(limits)
			if err != nil {
				return nil, err
			}
		}

		if obj.Signatures[i].protected != nil {
			obj.Signatures[i].Protected, err = obj.Signatures[i].protected.sanitized(limits)
			if err != nil {
				return nil, err
			}
		}

		obj.Signatures[i].Signature = sig.Signature.bytes()

		// As per RFC 7515 Section 4.1.3, only public keys are allowed to be embedded.
		jwk := obj.Signatures[i].Header.JSONWebKey
		if jwk != nil && (!jwk.Valid(WithLimits(limits)) || !jwk.IsPublic()) {
			return nil, errors.New("go-jose/go-jose: invalid embedded jwk, must be public key")
		}

		// Copy value of sig.
		original := sig

		obj.Signatures[i].original = &original

		if err = checkCriticalHeader(obj.Signatures[i].protected); err != nil {
			return nil, err
		}

		if err = checkB64Critical(obj.Signatures[i].protected); err != nil {
			return nil, err
		}

		b64, err := payloadIsBase64(obj.Signatures[i].protected)
		if err != nil {
			return nil, err
		}

		// RFC 7797 Section 3 requires "b64" to be the same for every signature. The values are compared rather than the
		// payloads they give, as a detached payload is the same under either.
		if i == 0 {
			payloadB64 = b64
		} else if b64 != payloadB64 {
			return nil, errB64Mismatch
		}

		if obj.payload, err = parsed.Payload.octets(b64); err != nil {
			return nil, err
		}
	}

	return obj, nil
}

const tokenDelim = "."

var (
	errCompactWhitespace  = errors.New("go-jose/go-jose: compact JWS format must not contain whitespace")
	errB64Mismatch        = errors.New("go-jose/go-jose: signatures disagree about the b64 header parameter")
	errPayloadNotDetached = errors.New("go-jose/go-jose: payload is not detached")
)

// hasCompactPayloadWhitespace reports whether the payload segment of a compact serialization has whitespace it must not
// have. RFC 7797 Section 5.2 permits only the ASCII space, and only when the payload is unencoded.
func hasCompactPayloadWhitespace(payload string, b64 bool) bool {
	if !b64 && !RejectCompactPayloadSpaces {
		payload = strings.ReplaceAll(payload, " ", "")
	}

	return containsWhitespace(payload)
}

// parseSignedCompact parses a message in compact format.
func parseSignedCompact( //nolint:gocyclo // The checks are easier to audit together.
	input string,
	payload []byte,
	signatureAlgorithms []SignatureAlgorithm,
	limits Limits,
) (*JSONWebSignature, error) {
	if len(input) == 0 {
		return nil, errEmptyInput
	}

	protected, s, ok := strings.Cut(input, tokenDelim)
	if !ok { // no period found.
		return nil, fmt.Errorf("go-jose/go-jose: compact JWS format must have three parts")
	}

	claims, sig, ok := strings.Cut(s, tokenDelim)
	if !ok { // only one period found.
		return nil, fmt.Errorf("go-jose/go-jose: compact JWS format must have three parts")
	}

	if strings.ContainsRune(sig, '.') { // too many periods found.
		return nil, fmt.Errorf("go-jose/go-jose: compact JWS format must have three parts")
	}

	if claims != "" && payload != nil {
		return nil, errPayloadNotDetached
	}

	if containsWhitespace(protected) || containsWhitespace(sig) {
		return nil, errCompactWhitespace
	}

	rawProtected, err := base64URLDecode(protected)
	if err != nil {
		return nil, err
	}

	if payload == nil {
		var protectedHeader *rawHeader

		if len(rawProtected) > 0 {
			protectedHeader = &rawHeader{}

			if err = json.Unmarshal(rawProtected, protectedHeader); err != nil {
				return nil, err
			}
		}

		b64, err := payloadIsBase64(protectedHeader)
		if err != nil {
			return nil, err
		}

		if hasCompactPayloadWhitespace(claims, b64) {
			return nil, errCompactWhitespace
		}

		if b64 {
			if payload, err = base64URLDecode(claims); err != nil {
				return nil, err
			}
		} else {
			// RFC 7797 Section 5.2 allows an unencoded non-detached payload provided it carries no '.', which the
			// three way split above has already established.
			payload = []byte(claims)
		}
	}

	signature, err := base64URLDecode(sig)
	if err != nil {
		return nil, err
	}

	raw := &rawJSONWebSignature{
		Payload:   resolvedPayload(payload),
		Protected: newBuffer(rawProtected),
		Signature: newBuffer(signature),
	}

	return raw.sanitized(signatureAlgorithms, limits)
}

func (sig Signature) serializedProtected() ([]byte, error) {
	if sig.original != nil && sig.original.Protected != nil {
		return sig.original.Protected.bytes(), nil
	}

	return json.Marshal(sig.protected)
}

func (obj JSONWebSignature) compactSerialize(detached bool) (string, error) {
	if len(obj.Signatures) != 1 || obj.Signatures[0].header != nil || obj.Signatures[0].protected == nil {
		return "", ErrNotSupported
	}

	serializedProtected, err := obj.Signatures[0].serializedProtected()
	if err != nil {
		return "", err
	}

	b64, err := payloadIsBase64(obj.Signatures[0].protected)
	if err != nil {
		return "", err
	}

	var payload []byte
	if !detached {
		payload = obj.payload
	}

	if b64 {
		return base64JoinWithDots(
			serializedProtected,
			payload,
			obj.Signatures[0].Signature,
		), nil
	}

	// RFC 7797 Section 5.2: a '.' in an unencoded non-detached payload would be read as a segment separator. The
	// whitespace which parsing refuses would produce a token this package could not read back.
	if bytes.ContainsRune(payload, '.') || hasCompactPayloadWhitespace(string(payload), false) {
		return "", ErrNotSupported
	}

	return base64.RawURLEncoding.EncodeToString(serializedProtected) + "." +
		string(payload) + "." +
		base64.RawURLEncoding.EncodeToString(obj.Signatures[0].Signature), nil
}

// CompactSerialize serializes an object using the compact serialization format.
func (obj JSONWebSignature) CompactSerialize() (string, error) {
	return obj.compactSerialize(false)
}

// DetachedCompactSerialize serializes an object using the compact serialization format with detached payload.
func (obj JSONWebSignature) DetachedCompactSerialize() (string, error) {
	return obj.compactSerialize(true)
}

// FullSerialize serializes an object using the full JSON serialization format.
//
// It returns "" if obj cannot be serialized, for example if it has no signatures.
func (obj JSONWebSignature) FullSerialize() string {
	if len(obj.Signatures) == 0 {
		return ""
	}

	b64, _ := payloadIsBase64(obj.Signatures[0].protected)

	raw := rawJSONWebSignature{
		Payload: wirePayload(obj.payload, b64),
	}

	if len(obj.Signatures) == 1 {
		if obj.Signatures[0].protected != nil {
			serializedProtected, err := obj.Signatures[0].serializedProtected()
			if err != nil {
				return ""
			}

			raw.Protected = newBuffer(serializedProtected)
		}

		raw.Header = obj.Signatures[0].header
		raw.Signature = newBuffer(obj.Signatures[0].Signature)
	} else {
		raw.Signatures = make([]rawSignatureInfo, len(obj.Signatures))
		for i, signature := range obj.Signatures {
			raw.Signatures[i] = rawSignatureInfo{
				Header:    signature.header,
				Signature: newBuffer(signature.Signature),
			}

			if signature.protected != nil {
				serializedProtected, err := signature.serializedProtected()
				if err != nil {
					return ""
				}

				raw.Signatures[i].Protected = newBuffer(serializedProtected)
			}
		}
	}

	out, err := json.Marshal(raw)
	if err != nil {
		return ""
	}

	return string(out)
}
