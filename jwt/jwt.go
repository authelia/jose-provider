// SPDX-FileCopyrightText: 2016 Zbigniew Mandziejewicz
// SPDX-FileCopyrightText: 2016 Square, Inc.
// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"fmt"
	"strings"

	"authelia.com/provider/jose"
	"authelia.com/provider/jose/internal/json"
)

// JSONWebToken represents a JSON Web Token (as specified in RFC7519).
type JSONWebToken struct {
	payload           func(k any) ([]byte, error)
	unverifiedPayload func() []byte
	Headers           []jose.Header
}

// NestedJSONWebToken represents a signed JSON Web Token which is encrypted.
type NestedJSONWebToken struct {
	enc     *jose.JSONWebEncryption
	Headers []jose.Header
	// Used when parsing and decrypting an input.
	allowedSignatureAlgorithms []jose.SignatureAlgorithm
	opts                       []jose.Option
}

// Claims deserializes a JSONWebToken into dest using the provided key.
func (t *JSONWebToken) Claims(key any, dest ...any) error {
	b, err := t.payload(key)
	if err != nil {
		return err
	}

	if !isJSONObject(b) {
		return ErrInvalidClaims
	}

	for _, d := range dest {
		if err := json.Unmarshal(b, d); err != nil {
			return err
		}
	}

	return nil
}

// UnsafeClaimsWithoutVerification deserializes the claims of a
// JSONWebToken into the dests. For signed JWTs, the claims are not
// verified. This function won't work for encrypted JWTs.
func (t *JSONWebToken) UnsafeClaimsWithoutVerification(dest ...any) error {
	if t.unverifiedPayload == nil {
		return fmt.Errorf("go-jose/go-jose: Cannot get unverified claims")
	}

	claims := t.unverifiedPayload()
	if !isJSONObject(claims) {
		return ErrInvalidClaims
	}

	for _, d := range dest {
		if err := json.Unmarshal(claims, d); err != nil {
			return err
		}
	}

	return nil
}

// Decrypt decrypts the token, and parses the signed token inside, whose signature is yet to be verified.
func (t *NestedJSONWebToken) Decrypt(decryptionKey any) (*JSONWebToken, error) {
	b, err := t.enc.Decrypt(decryptionKey)
	if err != nil {
		return nil, err
	}

	sig, err := ParseSigned(string(b), t.allowedSignatureAlgorithms, t.opts...)
	if err != nil {
		return nil, err
	}

	return sig, nil
}

// ParseSigned parses a JWT in the JWS Compact Serialization.
//
// https://datatracker.ietf.org/doc/html/rfc7515#section-3.1
//
// The signatureAlgorithms parameter contains the allowable algorithms in the "alg" header parameter.
// It must be non-empty. Non-matching algorithms cause a parse error.
//
// The opts can be used to change the [jose.Limits] of the token, which also apply to the key given to [JSONWebToken.Claims].
func ParseSigned(s string, signatureAlgorithms []jose.SignatureAlgorithm, opts ...jose.Option) (*JSONWebToken, error) {
	sig, err := jose.ParseSignedCompact(s, signatureAlgorithms, opts...)
	if err != nil {
		return nil, err
	}

	headers := make([]jose.Header, len(sig.Signatures))
	for i, signature := range sig.Signatures {
		if isUnencoded(signature.Header.ExtraHeaders) {
			return nil, ErrUnencodedPayload
		}

		headers[i] = signature.Header
	}

	return &JSONWebToken{
		payload:           sig.Verify,
		unverifiedPayload: sig.UnsafePayloadWithoutVerification,
		Headers:           headers,
	}, nil
}

func validateKeyEncryptionAlgorithm(algs []jose.KeyAlgorithm) error {
	for _, alg := range algs {
		switch alg {
		case jose.ED25519,
			jose.RSA1_5,
			jose.RSA_OAEP,
			jose.RSA_OAEP_256,
			jose.RSA_OAEP_384,
			jose.RSA_OAEP_512,
			jose.ECDH_ES,
			jose.ECDH_ES_A128KW,
			jose.ECDH_ES_A192KW,
			jose.ECDH_ES_A256KW,
			jose.HPKE_0,
			jose.HPKE_1,
			jose.HPKE_2,
			jose.HPKE_3,
			jose.HPKE_4,
			jose.HPKE_7,
			jose.HPKE_0_KE,
			jose.HPKE_1_KE,
			jose.HPKE_2_KE,
			jose.HPKE_3_KE,
			jose.HPKE_7_KE,
			jose.HPKE_8_KE,
			jose.HPKE_9_KE,
			jose.HPKE_10_KE,
			jose.HPKE_12_KE,
			jose.HPKE_13_KE:
			return fmt.Errorf("asymmetric encryption algorithms not supported for JWT: "+
				"invalid key encryption algorithm: %s", alg)
		case jose.PBES2_HS256_A128KW,
			jose.PBES2_HS384_A192KW,
			jose.PBES2_HS512_A256KW:
			return fmt.Errorf("password-based encryption not supported for JWT: "+
				"invalid key encryption algorithm: %s", alg)
		}
	}

	return nil
}

func parseEncryptedCompact(
	s string,
	keyAlgorithms []jose.KeyAlgorithm,
	contentEncryption []jose.ContentEncryption,
	opts ...jose.Option,
) (*jose.JSONWebEncryption, error) {
	err := validateKeyEncryptionAlgorithm(keyAlgorithms)
	if err != nil {
		return nil, err
	}

	enc, err := jose.ParseEncryptedCompact(s, keyAlgorithms, contentEncryption, opts...)
	if err != nil {
		return nil, err
	}

	return enc, nil
}

// ParseEncrypted parses a JWT in the JWE Compact Serialization.
//
// The keyAlgorithms and contentEncryption parameters contain the allowable algorithms in the "alg" and "enc"
// header parameters respectively. They must be non-empty. Non-matching algorithms cause a parse error.
//
// The opts can be used to change the [jose.Limits] of the token, which also apply to the key given to [JSONWebToken.Claims].
func ParseEncrypted(s string,
	keyAlgorithms []jose.KeyAlgorithm,
	contentEncryption []jose.ContentEncryption,
	opts ...jose.Option,
) (*JSONWebToken, error) {
	enc, err := parseEncryptedCompact(s, keyAlgorithms, contentEncryption, opts...)
	if err != nil {
		return nil, err
	}

	return &JSONWebToken{
		payload: enc.Decrypt,
		Headers: []jose.Header{enc.Header},
	}, nil
}

// ParseSignedAndEncrypted parses a signed-then-encrypted token in the JWE Compact Serialization.
//
// The encryptionKeyAlgorithms, contentEncryption, and signatureAlgorithms parameters contain the allowable
// algorithms. They must be non-empty. Non-matching encryption algorithms cause a parse error here, while the inner
// JWS is only parsed once decrypted, so a non-matching signature algorithm causes an error from
// [NestedJSONWebToken.Decrypt]. Unlike ParseEncrypted, asymmetric and password-based key management algorithms are
// accepted, as the inner JWS rather than the encryption authenticates the sender.
//
// The opts can be used to change the [jose.Limits] of the token. They apply to both the JWE and the JWS within it, and to
// the keys given to [NestedJSONWebToken.Decrypt] and [JSONWebToken.Claims].
func ParseSignedAndEncrypted(s string,
	encryptionKeyAlgorithms []jose.KeyAlgorithm,
	contentEncryption []jose.ContentEncryption,
	signatureAlgorithms []jose.SignatureAlgorithm,
	opts ...jose.Option,
) (*NestedJSONWebToken, error) {
	enc, err := jose.ParseEncryptedCompact(s, encryptionKeyAlgorithms, contentEncryption, opts...)
	if err != nil {
		return nil, err
	}

	if !isNestedContentType(enc.Header.ExtraHeaders[jose.HeaderContentType]) {
		return nil, ErrInvalidContentType
	}

	return &NestedJSONWebToken{
		allowedSignatureAlgorithms: signatureAlgorithms,
		opts:                       opts,
		enc:                        enc,
		Headers:                    []jose.Header{enc.Header},
	}, nil
}

func isJSONObject(data []byte) bool {
	for _, c := range data {
		switch c {
		case ' ', '\t', '\n', '\r':
			continue
		}

		return c == '{'
	}

	return false
}

func isUnencoded(headers map[jose.HeaderKey]any) bool {
	b64, ok := headers["b64"]

	return ok && b64 == false
}

func isNestedContentType(v any) bool {
	var contentType string

	switch v := v.(type) {
	case jose.ContentType:
		contentType = string(v)
	case string:
		contentType = v
	default:
		return false
	}

	if len(contentType) > len("application/") && strings.EqualFold(contentType[:len("application/")], "application/") {
		contentType = contentType[len("application/"):]
	}

	return strings.EqualFold(contentType, "JWT")
}
