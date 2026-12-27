// SPDX-FileCopyrightText: 2014 Square Inc.
// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"

	"authelia.com/provider/jose/internal/json"
)

// KeyAlgorithm represents a key management algorithm.
type KeyAlgorithm string

// SignatureAlgorithm represents a signature (or MAC) algorithm.
type SignatureAlgorithm string

// ContentEncryption represents a content encryption algorithm.
type ContentEncryption string

// CompressionAlgorithm represents an algorithm used for plaintext compression.
type CompressionAlgorithm string

// ContentType represents type of the contained data.
type ContentType string

var (
	// ErrCryptoFailure represents an error in cryptographic primitive. This
	// occurs when, for example, a message had an invalid authentication tag or
	// could not be decrypted.
	ErrCryptoFailure = errors.New("go-jose/go-jose: error in cryptographic primitive")

	// ErrUnsupportedAlgorithm indicates that a selected algorithm is not
	// supported. This occurs when trying to instantiate an encrypter for an
	// algorithm that is not yet implemented.
	ErrUnsupportedAlgorithm = errors.New("go-jose/go-jose: unknown/unsupported algorithm")

	// ErrUnsupportedKeyType indicates that the given key type/format is not
	// supported. This occurs when trying to instantiate an encrypter and passing
	// it a key of an unrecognized type or with unsupported parameters, such as
	// an RSA private key with more than two primes.
	//
	// It also occurs when parsing a JWK which may be valid but which this
	// package does not support: one with an unrecognized "kty", "crv" or AKP
	// "alg" value, or an RSA modulus outside of MinRSAModulusBits and
	// MaxRSAModulusBits. Using such an RSA key is also reported this way. A malformed
	// key of a supported type does not match it, so it can be used to decide
	// which keys to skip, as RFC 7517 Section 5 recommends for a JWK Set. The
	// error may be wrapped, so it should be matched with errors.Is.
	ErrUnsupportedKeyType = errors.New("go-jose/go-jose: unsupported key type/format")

	// ErrInvalidKeySize indicates that the given key is not the correct size
	// for the selected algorithm. This can occur, for example, when trying to
	// encrypt with AES-256 but passing only a 128-bit key as input.
	//
	// It also occurs for an RSA key with a modulus outside of MinRSAModulusBits
	// and MaxRSAModulusBits, for which the error is always wrapped.
	ErrInvalidKeySize = errors.New("go-jose/go-jose: invalid key size for algorithm")

	// ErrNotSupported serialization of object is not supported. This occurs when
	// trying to compact-serialize an object which can't be represented in
	// compact form, such as a JWE carrying additional authenticated data.
	ErrNotSupported = errors.New("go-jose/go-jose: compact serialization not supported for object")

	// ErrUnprotectedNonce indicates that while parsing a JWS or JWE object, a
	// nonce header parameter was included in an unprotected header object.
	ErrUnprotectedNonce = errors.New("go-jose/go-jose: Nonce parameter included in unprotected header")

	// ErrMissingX5cHeader indicates that the JWT header is missing x5c headers.
	ErrMissingX5cHeader = errors.New("go-jose/go-jose: no x5c header present in message")

	// ErrUnsupportedEllipticCurve indicates unsupported or unknown elliptic curve has been found. It wraps
	// ErrUnsupportedKeyType, so an error matching it with errors.Is matches both.
	ErrUnsupportedEllipticCurve = fmt.Errorf("%w: unsupported/unknown elliptic curve", ErrUnsupportedKeyType)

	// ErrUnsupportedCriticalHeader is returned when a header is marked critical but not supported by go-jose.
	ErrUnsupportedCriticalHeader = errors.New("go-jose/go-jose: unsupported critical header")

	// errEmptyInput is returned when go-jose was asked to parse an empty string.
	errEmptyInput = errors.New("go-jose/go-jose: empty input")

	// ErrNotPublic indicates a private key was passed where a public key was expected
	ErrNotPublic = errors.New("go-jose/go-jose: public key was unexpectedly not public")

	// ErrDuplicateHeaderParameter indicates the same header parameter name appeared in more than one of the header
	// objects which together form the JOSE Header.
	ErrDuplicateHeaderParameter = errors.New("go-jose/go-jose: duplicate header parameter")

	// ErrUnsupportedRecipientParameter indicates a Recipient carried a parameter which the key encrypter it names
	// cannot apply, such as PBES2 parameters given to an OpaqueKeyEncrypter.
	ErrUnsupportedRecipientParameter = errors.New("go-jose/go-jose: recipient parameter not supported by the key encrypter")

	// ErrSymmetricThumbprint indicates a thumbprint was requested for a symmetric key. RFC 7638 Section 3.2
	// defines the computation, but its input is the key itself, and Section 8.1 warns that the result is
	// brute-forceable for a key which does not carry much entropy. This package declines to compute one.
	ErrSymmetricThumbprint = errors.New("go-jose/go-jose: thumbprint of a symmetric key is not supported")

	// ErrB64NotCritical indicates a JWS used the "b64" header parameter without listing it in "crit", which
	// RFC 7797 Section 6 requires.
	ErrB64NotCritical = errors.New("go-jose/go-jose: b64 header parameter used without being marked critical")

	// ErrInvalidCriticalHeader indicates a "crit" header parameter which RFC 7515 Section 4.1.11 does not permit
	// to be formed that way: an empty list, a repeated name, or a name which the header does not carry.
	ErrInvalidCriticalHeader = errors.New("go-jose/go-jose: invalid critical header")

	// ErrReservedHeaderParameter indicates extra headers carried a parameter which the signer or encrypter
	// determines for itself, and which it would therefore have to either ignore or contradict.
	ErrReservedHeaderParameter = errors.New("go-jose/go-jose: reserved header parameter")

	// ErrUnsuitableKey indicates a JWK was given for an operation its "use" or "alg" member, RFC 7517 Sections 4.2
	// and 4.4, excludes it from.
	ErrUnsuitableKey = errors.New("go-jose/go-jose: key use or algorithm does not permit the operation")

	// ErrPBES2WorkLimit indicates decrypting a JWE would take more PBES2 key derivation than one message is
	// allowed. The sender chooses "p2c" for every recipient, and each recipient, and each candidate key for it,
	// costs a derivation, so the total is bounded as well as the count of each recipient.
	ErrPBES2WorkLimit = errors.New("go-jose/go-jose: PBES2 work limit exceeded")
)

// Key management algorithms
const (
	ED25519            = KeyAlgorithm("ED25519")
	RSA1_5             = KeyAlgorithm("RSA1_5")             // RSA-PKCS1v1.5
	RSA_OAEP           = KeyAlgorithm("RSA-OAEP")           // RSA-OAEP-SHA1
	RSA_OAEP_256       = KeyAlgorithm("RSA-OAEP-256")       // RSA-OAEP-SHA256
	RSA_OAEP_384       = KeyAlgorithm("RSA-OAEP-384")       // RSA-OAEP-SHA384 (W3C Web Cryptography API)
	RSA_OAEP_512       = KeyAlgorithm("RSA-OAEP-512")       // RSA-OAEP-SHA512 (W3C Web Cryptography API)
	A128KW             = KeyAlgorithm("A128KW")             // AES key wrap (128)
	A192KW             = KeyAlgorithm("A192KW")             // AES key wrap (192)
	A256KW             = KeyAlgorithm("A256KW")             // AES key wrap (256)
	DIRECT             = KeyAlgorithm("dir")                // Direct encryption
	ECDH_ES            = KeyAlgorithm("ECDH-ES")            // ECDH-ES
	ECDH_ES_A128KW     = KeyAlgorithm("ECDH-ES+A128KW")     // ECDH-ES + AES key wrap (128)
	ECDH_ES_A192KW     = KeyAlgorithm("ECDH-ES+A192KW")     // ECDH-ES + AES key wrap (192)
	ECDH_ES_A256KW     = KeyAlgorithm("ECDH-ES+A256KW")     // ECDH-ES + AES key wrap (256)
	A128GCMKW          = KeyAlgorithm("A128GCMKW")          // AES-GCM key wrap (128)
	A192GCMKW          = KeyAlgorithm("A192GCMKW")          // AES-GCM key wrap (192)
	A256GCMKW          = KeyAlgorithm("A256GCMKW")          // AES-GCM key wrap (256)
	PBES2_HS256_A128KW = KeyAlgorithm("PBES2-HS256+A128KW") // PBES2 + HMAC-SHA256 + AES key wrap (128)
	PBES2_HS384_A192KW = KeyAlgorithm("PBES2-HS384+A192KW") // PBES2 + HMAC-SHA384 + AES key wrap (192)
	PBES2_HS512_A256KW = KeyAlgorithm("PBES2-HS512+A256KW") // PBES2 + HMAC-SHA512 + AES key wrap (256)
)

// HPKE key management algorithms, which encrypt the content encryption key with HPKE using an elliptic curve. They are not
// quantum-resistant.
//
// Experimental: these implement draft-ietf-jose-hpke-encrypt-22, whose identifiers are registered with IANA. They may
// be changed incompatibly, or removed, in any release until the draft is published as an RFC.
const (
	HPKE_0_KE = KeyAlgorithm("HPKE-0-KE") // HPKE key encryption using P-256, HKDF-SHA256 and AES-128-GCM
	HPKE_1_KE = KeyAlgorithm("HPKE-1-KE") // HPKE key encryption using P-384, HKDF-SHA384 and AES-256-GCM
	HPKE_2_KE = KeyAlgorithm("HPKE-2-KE") // HPKE key encryption using P-521, HKDF-SHA512 and AES-256-GCM
	HPKE_3_KE = KeyAlgorithm("HPKE-3-KE") // HPKE key encryption using X25519, HKDF-SHA256 and AES-128-GCM
	HPKE_7_KE = KeyAlgorithm("HPKE-7-KE") // HPKE key encryption using P-256, HKDF-SHA256 and AES-256-GCM
)

// HPKE integrated encryption algorithms, which encrypt the plaintext itself with HPKE. A JWE using one of them has no
// content encryption algorithm: NewEncrypter requires it to be empty, and there is only ever one recipient. They are not
// quantum-resistant.
//
// Experimental: these implement draft-ietf-jose-hpke-encrypt-22, whose identifiers are registered with IANA. They may
// be changed incompatibly, or removed, in any release until the draft is published as an RFC.
const (
	HPKE_0 = KeyAlgorithm("HPKE-0") // HPKE integrated encryption using P-256, HKDF-SHA256 and AES-128-GCM
	HPKE_1 = KeyAlgorithm("HPKE-1") // HPKE integrated encryption using P-384, HKDF-SHA384 and AES-256-GCM
	HPKE_2 = KeyAlgorithm("HPKE-2") // HPKE integrated encryption using P-521, HKDF-SHA512 and AES-256-GCM
	HPKE_3 = KeyAlgorithm("HPKE-3") // HPKE integrated encryption using X25519, HKDF-SHA256 and AES-128-GCM
	HPKE_4 = KeyAlgorithm("HPKE-4") // HPKE integrated encryption using X25519, HKDF-SHA256 and ChaCha20-Poly1305
	HPKE_7 = KeyAlgorithm("HPKE-7") // HPKE integrated encryption using P-256, HKDF-SHA256 and AES-256-GCM
)

// Post-quantum key management algorithms, which encrypt the content encryption key with HPKE using SHAKE256 and
// AES-256-GCM.
//
// Experimental: these implement draft-ietf-jose-hpke-pq-pqt-02, whose identifiers are not yet registered with IANA.
// They may be changed incompatibly, or removed, in any release until the draft is published as an RFC.
const (
	HPKE_8_KE  = KeyAlgorithm("HPKE-8-KE")  // HPKE key encryption using MLKEM768-P256
	HPKE_9_KE  = KeyAlgorithm("HPKE-9-KE")  // HPKE key encryption using MLKEM768-X25519
	HPKE_10_KE = KeyAlgorithm("HPKE-10-KE") // HPKE key encryption using MLKEM1024-P384
	HPKE_12_KE = KeyAlgorithm("HPKE-12-KE") // HPKE key encryption using ML-KEM-768
	HPKE_13_KE = KeyAlgorithm("HPKE-13-KE") // HPKE key encryption using ML-KEM-1024
)

// Signature algorithms
const (
	// EdDSA is the polymorphic Edwards-curve identifier from RFC 8037. RFC 9864
	// Section 4.1.2 marks it deprecated in the IANA registry in favour of the
	// fully-specified Ed25519 below, because "EdDSA" alone does not say which
	// curve is in use and so cannot be negotiated. It stays fully supported here
	// for compatibility, which is why it carries no Deprecated marker: that would
	// warn every existing caller about an identifier this package still accepts.
	EdDSA = SignatureAlgorithm("EdDSA")
	// Ed25519 is the fully-specified identifier for the Ed25519 parameter set of
	// RFC 8032 Section 5.1, registered by RFC 9864 Section 2.2.
	//
	// RFC 9864 also registers Ed448, which is not implemented here because the
	// standard library has no Ed448.
	Ed25519   = SignatureAlgorithm("Ed25519")
	HS256     = SignatureAlgorithm("HS256")     // HMAC using SHA-256
	HS384     = SignatureAlgorithm("HS384")     // HMAC using SHA-384
	HS512     = SignatureAlgorithm("HS512")     // HMAC using SHA-512
	RS256     = SignatureAlgorithm("RS256")     // RSASSA-PKCS-v1.5 using SHA-256
	RS384     = SignatureAlgorithm("RS384")     // RSASSA-PKCS-v1.5 using SHA-384
	RS512     = SignatureAlgorithm("RS512")     // RSASSA-PKCS-v1.5 using SHA-512
	ES256     = SignatureAlgorithm("ES256")     // ECDSA using P-256 and SHA-256
	ES384     = SignatureAlgorithm("ES384")     // ECDSA using P-384 and SHA-384
	ES512     = SignatureAlgorithm("ES512")     // ECDSA using P-521 and SHA-512
	PS256     = SignatureAlgorithm("PS256")     // RSASSA-PSS using SHA256 and MGF1-SHA256
	PS384     = SignatureAlgorithm("PS384")     // RSASSA-PSS using SHA384 and MGF1-SHA384
	PS512     = SignatureAlgorithm("PS512")     // RSASSA-PSS using SHA512 and MGF1-SHA512
	ML_DSA_44 = SignatureAlgorithm("ML-DSA-44") // ML-DSA-44 (FIPS 204, RFC 9964), requires Go 1.27 or later
	ML_DSA_65 = SignatureAlgorithm("ML-DSA-65") // ML-DSA-65 (FIPS 204, RFC 9964), requires Go 1.27 or later
	ML_DSA_87 = SignatureAlgorithm("ML-DSA-87") // ML-DSA-87 (FIPS 204, RFC 9964), requires Go 1.27 or later
)

// Content encryption algorithms
const (
	A128CBC_HS256 = ContentEncryption("A128CBC-HS256") // AES-CBC + HMAC-SHA256 (128)
	A192CBC_HS384 = ContentEncryption("A192CBC-HS384") // AES-CBC + HMAC-SHA384 (192)
	A256CBC_HS512 = ContentEncryption("A256CBC-HS512") // AES-CBC + HMAC-SHA512 (256)
	A128GCM       = ContentEncryption("A128GCM")       // AES-GCM (128)
	A192GCM       = ContentEncryption("A192GCM")       // AES-GCM (192)
	A256GCM       = ContentEncryption("A256GCM")       // AES-GCM (256)
)

// Compression algorithms
const (
	NONE    = CompressionAlgorithm("")    // No compression
	DEFLATE = CompressionAlgorithm("DEF") // DEFLATE (RFC 1951)
)

// A key in the protected header of a JWS object. Use of the Header...
// constants is preferred to enhance type safety.
type HeaderKey string

const (
	HeaderType        = "typ" // string
	HeaderContentType = "cty" // string

	// These are set by go-jose and shouldn't need to be set by consumers of the
	// library.
	headerAlgorithm   = "alg"  // string
	headerEncryption  = "enc"  // ContentEncryption
	headerCompression = "zip"  // CompressionAlgorithm
	headerCritical    = "crit" // []string

	headerAPU = "apu" // *byteBuffer
	headerAPV = "apv" // *byteBuffer
	headerEPK = "epk" // *JSONWebKey
	headerIV  = "iv"  // *byteBuffer
	headerTag = "tag" // *byteBuffer
	headerX5c = "x5c" // []*x509.Certificate

	headerJWK   = "jwk"   // *JSONWebKey
	headerKeyID = "kid"   // string
	headerNonce = "nonce" // string
	headerB64   = "b64"   // bool

	headerP2C = "p2c" // *byteBuffer (int)
	headerP2S = "p2s" // *byteBuffer ([]byte)

	headerEK    = "ek"     // *byteBuffer
	headerPSKID = "psk_id" // *byteBuffer
)

// supportedCritical is the set of supported extensions that are understood and processed.
var supportedCritical = map[string]struct{}{
	headerB64: {},
}

// rawHeader represents the JOSE header for JWE/JWS objects (used for parsing).
//
// The decoding of the constituent items is deferred because we want to marshal
// some members into particular structs rather than generic maps, but at the
// same time we need to receive any extra fields unhandled by this library to
// pass through to consuming code in case it wants to examine them.
type rawHeader map[HeaderKey]*json.RawMessage

// Header represents the read-only JOSE header for JWE/JWS objects.
type Header struct {
	KeyID      string
	JSONWebKey *JSONWebKey
	Algorithm  string
	Nonce      string

	// Unverified certificate chain parsed from x5c header.
	certificates []*x509.Certificate

	// At parse time, each header parameter with a name other than "kid",
	// "jwk", "alg", "nonce", or "x5c"  will have its value passed to
	// [json.Unmarshal] to unmarshal it into an interface value.
	// The resulting value will be stored in this map, with the header
	// parameter name as the key.
	//
	// [json.Unmarshal]: https://pkg.go.dev/encoding/json#Unmarshal
	ExtraHeaders map[HeaderKey]any
}

// Certificates verifies & returns the certificate chain present
// in the x5c header field of a message, if one was present. Returns
// an error if there was no x5c header present, any certificate in the
// chain has an RSA key outside of [MinRSAModulusBits] and
// [MaxRSAModulusBits] or with an invalid exponent, or the chain could
// not be validated with the given verify options.
//
// The same limits apply to the verified chains, which can have certificates
// from opts that the message did not: a chain with more certificates than
// [MaxCertificateChainDepth], or with an RSA key which those limits
// refuse, is not returned, and it is an error if no other chain
// was found.
func (h Header) Certificates(opts x509.VerifyOptions) ([][]*x509.Certificate, error) {
	if len(h.certificates) == 0 {
		return nil, ErrMissingX5cHeader
	}

	// This has to come before Verify, which does the work an oversized key would make expensive.
	if err := checkCertificateLimits(h.certificates); err != nil {
		return nil, err
	}

	leaf := h.certificates[0]
	if opts.Intermediates == nil {
		opts.Intermediates = x509.NewCertPool()
		for _, intermediate := range h.certificates[1:] {
			opts.Intermediates.AddCert(intermediate)
		}
	}

	chains, err := leaf.Verify(opts)
	if err != nil {
		return nil, err
	}

	var (
		permitted [][]*x509.Certificate
		limitErr  error
	)

	for _, chain := range chains {
		if err = checkCertificateLimits(chain); err != nil {
			limitErr = err

			continue
		}

		permitted = append(permitted, chain)
	}

	if len(permitted) == 0 {
		return nil, limitErr
	}

	return permitted, nil
}

func (parsed rawHeader) set(k HeaderKey, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}

	parsed[k] = makeRawMessage(b)
	return nil
}

// getString gets a string from the raw JSON, defaulting to "".
func (parsed rawHeader) getString(k HeaderKey) string {
	v, ok := parsed[k]
	if !ok || v == nil {
		return ""
	}
	var s string
	err := json.Unmarshal(*v, &s)
	if err != nil {
		return ""
	}
	return s
}

// getByteBuffer gets a byte buffer from the raw JSON. Returns (nil, nil) if
// not specified.
func (parsed rawHeader) getByteBuffer(k HeaderKey) (*byteBuffer, error) {
	v := parsed[k]
	if v == nil {
		return nil, nil
	}
	var bb *byteBuffer
	err := json.Unmarshal(*v, &bb)
	if err != nil {
		return nil, err
	}
	return bb, nil
}

// getAlgorithm extracts parsed "alg" from the raw JSON as a KeyAlgorithm.
func (parsed rawHeader) getAlgorithm() KeyAlgorithm {
	return KeyAlgorithm(parsed.getString(headerAlgorithm))
}

// getSignatureAlgorithm extracts parsed "alg" from the raw JSON as a SignatureAlgorithm.
func (parsed rawHeader) getSignatureAlgorithm() SignatureAlgorithm {
	return SignatureAlgorithm(parsed.getString(headerAlgorithm))
}

// getEncryption extracts parsed "enc" from the raw JSON.
func (parsed rawHeader) getEncryption() ContentEncryption {
	return ContentEncryption(parsed.getString(headerEncryption))
}

// getCompression extracts parsed "zip" from the raw JSON.
func (parsed rawHeader) getCompression() CompressionAlgorithm {
	return CompressionAlgorithm(parsed.getString(headerCompression))
}

func (parsed rawHeader) getNonce() string {
	return parsed.getString(headerNonce)
}

// getEPK extracts parsed "epk" from the raw JSON.
func (parsed rawHeader) getEPK() (*JSONWebKey, error) {
	v := parsed[headerEPK]
	if v == nil {
		return nil, nil
	}
	// RFC 7518 Section 4.6.1.1: the "epk" header is the ephemeral public key
	// of the originator. Reject private key material before parsing it.
	epk := new(JSONWebKey)
	if err := epk.unmarshalJSON(*v, false); err != nil {
		return nil, err
	}
	return epk, nil
}

// getAPU extracts parsed "apu" from the raw JSON.
func (parsed rawHeader) getAPU() (*byteBuffer, error) {
	return parsed.getByteBuffer(headerAPU)
}

// getAPV extracts parsed "apv" from the raw JSON.
func (parsed rawHeader) getAPV() (*byteBuffer, error) {
	return parsed.getByteBuffer(headerAPV)
}

// getEK extracts parsed "ek" from the raw JSON.
func (parsed rawHeader) getEK() (*byteBuffer, error) {
	return parsed.getByteBuffer(headerEK)
}

// getIV extracts parsed "iv" from the raw JSON.
func (parsed rawHeader) getIV() (*byteBuffer, error) {
	return parsed.getByteBuffer(headerIV)
}

// getTag extracts parsed "tag" from the raw JSON.
func (parsed rawHeader) getTag() (*byteBuffer, error) {
	return parsed.getByteBuffer(headerTag)
}

// getCritical extracts parsed "crit" from the raw JSON. If omitted, it
// returns an empty slice.
func (parsed rawHeader) getCritical() ([]string, error) {
	v := parsed[headerCritical]
	if v == nil {
		return nil, nil
	}

	var q []string
	err := json.Unmarshal(*v, &q)
	if err != nil {
		return nil, err
	}
	return q, nil
}

var errProtectedHeaderNotObject = errors.New("go-jose/go-jose: protected header is not a JSON object")

// parseProtectedHeader parses the decoded "protected" member of a JWS or JWE. An absent member gives a nil header.
//
// A member which is present must hold a JSON object. That excludes an empty value: RFC 7515 Section 7.2.1 and RFC 7516
// Section 7.2.1 require the member to be absent when the protected header is empty.
func parseProtectedHeader(in *byteBuffer) (*rawHeader, error) {
	if in == nil {
		return nil, nil
	}

	if !isJSONObject(in.bytes()) {
		return nil, errProtectedHeaderNotObject
	}

	header := &rawHeader{}
	if err := json.Unmarshal(in.bytes(), header); err != nil {
		return nil, fmt.Errorf("go-jose/go-jose: invalid protected header: %w", err)
	}

	return header, nil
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

// checkExtraHeaders reports whether caller-supplied extra headers can be honoured as given. The reserved names
// are the ones the signer or encrypter determines for itself: they are seeded into the protected header and the
// extra headers are then copied over the top, so a caller-supplied value replaces what the operation actually
// did. The result is signed or authenticated over the header as supplied, leaving a message which is internally
// consistent and which nothing can read back.
func checkExtraHeaders(extra map[HeaderKey]any, reserved ...HeaderKey) error {
	for _, name := range reserved {
		if _, ok := extra[name]; ok {
			return fmt.Errorf("%w: %q is determined by the operation and cannot be supplied", ErrReservedHeaderParameter, name)
		}
	}

	return nil
}

func (parsed rawHeader) checkParses() error {
	raw, err := json.Marshal(parsed)
	if err != nil {
		return err
	}

	var header rawHeader

	if err = json.Unmarshal(raw, &header); err != nil {
		return fmt.Errorf("go-jose/go-jose: invalid protected header: %w", err)
	}

	if _, err = header.sanitized(); err != nil {
		return fmt.Errorf("go-jose/go-jose: invalid protected header: %w", err)
	}

	return nil
}

// checkNoCritical verifies there are no critical headers present.
func (parsed rawHeader) checkNoCritical() error {
	if _, ok := parsed[headerCritical]; ok {
		return ErrUnsupportedCriticalHeader
	}

	return nil
}

// checkSupportedCritical verifies there are no unsupported critical headers.
// Supported headers are passed in as a set: map of names to empty structs
func (parsed rawHeader) checkSupportedCritical(supported map[string]struct{}) error {
	crit, err := parsed.getCritical()
	if err != nil {
		return err
	}

	for _, name := range crit {
		if _, ok := supported[name]; !ok {
			return ErrUnsupportedCriticalHeader
		}
	}

	return nil
}

// getS2C extracts parsed "p2c" from the raw JSON.
func (parsed rawHeader) getP2C() (int, error) {
	v := parsed[headerP2C]
	if v == nil {
		return 0, nil
	}

	var p2c int
	err := json.Unmarshal(*v, &p2c)
	if err != nil {
		return 0, err
	}
	return p2c, nil
}

// getS2S extracts parsed "p2s" from the raw JSON.
func (parsed rawHeader) getP2S() (*byteBuffer, error) {
	return parsed.getByteBuffer(headerP2S)
}

// getB64 extracts parsed "b64" from the raw JSON, defaulting to true.
func (parsed rawHeader) getB64() (bool, error) {
	v := parsed[headerB64]
	if v == nil {
		return true, nil
	}

	var b64 bool
	err := json.Unmarshal(*v, &b64)
	if err != nil {
		return true, err
	}
	return b64, nil
}

// sanitized produces a cleaned-up header object from the raw JSON.
func (parsed rawHeader) sanitized() (h Header, err error) {
	for k, v := range parsed {
		if v == nil {
			continue
		}
		switch k {
		case headerJWK:
			// RFC 7515 Section 4.1.3 and RFC 7516 Section 4.1.5: the "jwk"
			// header is the public key that corresponds to the key used to
			// sign the JWS or encrypt the JWE. Reject private key material
			// before parsing it.
			jwk := new(JSONWebKey)
			err = jwk.unmarshalJSON(*v, false)
			if err != nil {
				err = fmt.Errorf("failed to unmarshal JWK: %w", err)
				return
			}
			h.JSONWebKey = jwk
		case headerKeyID:
			var s string
			err = json.Unmarshal(*v, &s)
			if err != nil {
				err = fmt.Errorf("failed to unmarshal key ID: %v: %#v", err, string(*v))
				return
			}
			h.KeyID = s
		case headerAlgorithm:
			var s string
			err = json.Unmarshal(*v, &s)
			if err != nil {
				err = fmt.Errorf("failed to unmarshal algorithm: %v: %#v", err, string(*v))
				return
			}
			h.Algorithm = s
		case headerNonce:
			var s string
			err = json.Unmarshal(*v, &s)
			if err != nil {
				err = fmt.Errorf("failed to unmarshal nonce: %v: %#v", err, string(*v))
				return
			}
			h.Nonce = s
		case headerX5c:
			c := []string{}
			err = json.Unmarshal(*v, &c)
			if err != nil {
				err = fmt.Errorf("failed to unmarshal x5c header: %v: %#v", err, string(*v))
				return
			}
			h.certificates, err = parseCertificateChain(c)
			if err != nil {
				err = fmt.Errorf("failed to unmarshal x5c header: %v: %#v", err, string(*v))
				return
			}
		default:
			if h.ExtraHeaders == nil {
				h.ExtraHeaders = map[HeaderKey]any{}
			}
			var v2 any
			err = json.Unmarshal(*v, &v2)
			if err != nil {
				err = fmt.Errorf("failed to unmarshal value: %v: %#v", err, string(*v))
				return
			}
			h.ExtraHeaders[k] = v2
		}
	}
	return
}

// MaxCertificateChainDepth is the largest number of certificates permitted in a certificate chain, whatever the type of
// their keys. The leaf and the root both count towards it. It applies to an "x5c" header parameter or JWK member as it is
// parsed, to the certificates of a JWK as it is marshaled, and to the chains built by [Header.Certificates], which can be
// longer than the "x5c" value they were built from. Applications can raise or lower it.
//
// Neither RFC 7515 Section 4.1.6 nor RFC 5280 gives a limit, so this is a defensive one rather than a conformance rule:
// the chain is decoded and X.509-parsed while the message is being unmarshalled, before any signature has been checked,
// and that work should not scale with what an unauthenticated sender chose to write. Ten is well above any chain a real
// PKI issues.
//
// If modifying MaxCertificateChainDepth, do it before any other use of this package, as access to it is not synchronized.
var MaxCertificateChainDepth = 10

func checkCertificateChainDepth(depth int) error {
	if depth > MaxCertificateChainDepth {
		return fmt.Errorf("go-jose/go-jose: too many certificates in chain, got %d and the limit is %d", depth, MaxCertificateChainDepth)
	}

	return nil
}

// checkCertificateLimits returns an error if a chain is longer than MaxCertificateChainDepth, or if any certificate in it
// has an RSA key outside of MinRSAModulusBits and MaxRSAModulusBits or with an exponent which a JWK could not have.
//
// crypto/x509 parses a certificate whatever the exponent is, and crypto/rsa only refuses one when the key is used, which
// the key of a leaf is not when its chain is verified.
func checkCertificateLimits(chain []*x509.Certificate) error {
	if err := checkCertificateChainDepth(len(chain)); err != nil {
		return err
	}

	for _, cert := range chain {
		if pub, ok := cert.PublicKey.(*rsa.PublicKey); ok {
			if err := checkRSAModulusSize(pub.N); err != nil {
				return fmt.Errorf("go-jose/go-jose: invalid RSA key in x5c certificate: %w", err)
			}

			if !validRSAExponent(pub.E) {
				return fmt.Errorf("go-jose/go-jose: invalid RSA key in x5c certificate: %w", errInvalidRSAExponent)
			}
		}
	}

	return nil
}

func parseCertificateChain(chain []string) ([]*x509.Certificate, error) {
	if len(chain) > 0 {
		if err := checkCertificateChainDepth(len(chain)); err != nil {
			return nil, err
		}
	}

	out := make([]*x509.Certificate, len(chain))
	for i, cert := range chain {
		raw, err := base64.StdEncoding.DecodeString(cert)
		if err != nil {
			return nil, err
		}

		if base64.StdEncoding.EncodeToString(raw) != cert {
			return nil, errors.New("go-jose/go-jose: non-canonical base64 encoding in x5c")
		}

		out[i], err = x509.ParseCertificate(raw)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (parsed rawHeader) isSet(k HeaderKey) bool {
	_, ok := parsed[k]

	return ok
}

// checkDisjoint returns an error when the same parameter name appears in more than one of the header objects which
// together form the JOSE Header.
//
// RFC 7515 Section 5.2 step 4 makes this a validation step rather than only a production constraint: "verify that the
// resulting JOSE Header does not contain duplicate Header Parameter names ... this restriction includes that the same
// Header Parameter name also MUST NOT occur in distinct JSON object values that together comprise the JOSE Header".
// RFC 7516 Section 7.2.1 states the three location equivalent for JWE.
//
// Merging alone is not enough: it resolves a collision by precedence, which silently discards the duplicate instead of
// rejecting a message the specification forbids anyone to produce.
func checkDisjoint(headers ...*rawHeader) error {
	seen := make(map[HeaderKey]struct{})

	for _, header := range headers {
		if header == nil {
			continue
		}

		for name := range *header {
			if _, ok := seen[name]; ok {
				return fmt.Errorf("%w %q", ErrDuplicateHeaderParameter, string(name))
			}

			seen[name] = struct{}{}
		}
	}

	return nil
}

// Merge headers from src into dst, giving precedence to headers from l.
func (parsed rawHeader) merge(src *rawHeader) {
	if src == nil {
		return
	}

	for k, v := range *src {
		if parsed.isSet(k) {
			continue
		}

		parsed[k] = v
	}
}

// Get JOSE name of curve
func curveName(crv elliptic.Curve) (string, error) {
	switch crv {
	case elliptic.P256():
		return "P-256", nil
	case elliptic.P384():
		return "P-384", nil
	case elliptic.P521():
		return "P-521", nil
	default:
		return "", ErrUnsupportedEllipticCurve
	}
}

// Get size of curve in bytes
func curveSize(crv elliptic.Curve) int {
	bits := crv.Params().BitSize

	div := bits / 8
	mod := bits % 8

	if mod == 0 {
		return div
	}

	return div + 1
}

func makeRawMessage(b []byte) *json.RawMessage {
	rm := json.RawMessage(b)
	return &rm
}

func hasJSONMember(input string, name string) (bool, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal([]byte(input), &members); err != nil {
		return false, err
	}

	_, ok := members[name]

	return ok, nil
}

// hasMixedJSONSerialization reports whether the JSON object in input has the general serialization member named by
// general alongside any of the flattened serialization members, whatever their values, including null.
func hasMixedJSONSerialization(input string, general string, flattened ...string) (bool, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal([]byte(input), &members); err != nil {
		return false, err
	}

	if _, ok := members[general]; !ok {
		return false, nil
	}

	for _, member := range flattened {
		if _, ok := members[member]; ok {
			return true, nil
		}
	}

	return false, nil
}
