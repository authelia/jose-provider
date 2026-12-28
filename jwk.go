// SPDX-FileCopyrightText: 2014 Square Inc.
// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // G505: RFC 7517 Section 4.8 defines "x5t" with it.
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"reflect"
	"slices"
	"strings"

	"authelia.com/provider/jose/internal/json"
)

// rawJSONWebKey represents a public or private key in JWK format, used for parsing/serializing.
type rawJSONWebKey struct {
	Use    string      `json:"use,omitempty"`
	KeyOps []string    `json:"key_ops,omitempty"`
	Kty    string      `json:"kty,omitempty"`
	Kid    string      `json:"kid,omitempty"`
	Crv    string      `json:"crv,omitempty"`
	Alg    string      `json:"alg,omitempty"`
	K      *byteBuffer `json:"k,omitempty"`
	X      *byteBuffer `json:"x,omitempty"`
	Y      *byteBuffer `json:"y,omitempty"`
	N      *byteBuffer `json:"n,omitempty"`
	E      *byteBuffer `json:"e,omitempty"`
	// AKP (RFC 9964). "pub" is the encoded public key; "priv" is the
	// encoded private key, which for ML-DSA is the 32-byte seed. An AKP key has
	// no "crv" / "alg" identifies the parameter set, and is REQUIRED.
	Pub  *byteBuffer `json:"pub,omitempty"`
	Priv *byteBuffer `json:"priv,omitempty"`
	// -- Following fields are only used for private keys --
	// RSA uses D, P and Q, while ECDSA uses only D. Fields Dp, Dq, and Qi are
	// completely optional. Therefore for RSA/ECDSA, D != nil is a contract that
	// we have a private key whereas D == nil means we have only a public key.
	D  *byteBuffer `json:"d,omitempty"`
	P  *byteBuffer `json:"p,omitempty"`
	Q  *byteBuffer `json:"q,omitempty"`
	Dp *byteBuffer `json:"dp,omitempty"`
	Dq *byteBuffer `json:"dq,omitempty"`
	Qi *byteBuffer `json:"qi,omitempty"`
	// Certificates.
	X5c       []string `json:"x5c,omitempty"`
	X5u       string   `json:"x5u,omitempty"`
	X5tSHA1   string   `json:"x5t,omitempty"`
	X5tSHA256 string   `json:"x5t#S256,omitempty"`
}

// JSONWebKey represents a public or private key in JWK format. It can be
// marshaled into JSON and unmarshaled from JSON.
type JSONWebKey struct {
	// Key is the Go in-memory representation of this key. It must have one
	// of these types:
	//  - ed25519.PublicKey
	//  - ed25519.PrivateKey
	//  - *ecdsa.PublicKey
	//  - *ecdsa.PrivateKey
	//  - *ecdh.PublicKey (X25519 only)
	//  - *ecdh.PrivateKey (X25519 only)
	//  - *rsa.PublicKey
	//  - *rsa.PrivateKey
	//  - *mldsa.PublicKey (requires Go 1.27)
	//  - *mldsa.PrivateKey (requires Go 1.27)
	//  - hpke.PublicKey (experimental, requires Algorithm to be set)
	//  - hpke.PrivateKey (experimental, requires Algorithm to be set)
	//  - []byte (a symmetric key)
	//
	// When marshaling this JSONWebKey into JSON, the "kty" header parameter
	// will be automatically set based on the type of this field.
	Key any
	// Key identifier, parsed from `kid` header.
	KeyID string
	// Key algorithm, parsed from `alg` header.
	Algorithm string
	// Key use, parsed from `use` header.
	Use string
	// Key operations, parsed from `key_ops` header. RFC 7517 Section 4.3 forbids duplicate values, and requires
	// them to be consistent with Use when both are present.
	KeyOps []string

	// X.509 certificate chain, parsed from `x5c` header. Only the first certificate is checked against Key. The chain is
	// not verified, and the certificates after the first may have RSA keys smaller than Limits permits.
	Certificates []*x509.Certificate
	// X.509 certificate URL, parsed from `x5u` header.
	CertificatesURL *url.URL
	// X.509 certificate thumbprint (SHA-1), parsed from `x5t` header.
	CertificateThumbprintSHA1 []byte
	// X.509 certificate thumbprint (SHA-256), parsed from `x5t#S256` header.
	CertificateThumbprintSHA256 []byte
}

// MarshalJSON serializes the given key to its JSON representation. The default [Limits] apply, and [MarshalJSONWebKey]
// accepts others.
func (k JSONWebKey) MarshalJSON() ([]byte, error) {
	return k.marshalJSON(Limits{})
}

// MarshalJSONWebKey serializes the given key as [JSONWebKey.MarshalJSON] does, but accepts options such as [WithLimits].
func MarshalJSONWebKey(key JSONWebKey, opts ...Option) ([]byte, error) {
	return key.marshalJSON(limitsFrom(opts))
}

func (k JSONWebKey) marshalJSON(limits Limits) ([]byte, error) { //nolint:gocyclo // One case for each type of key or algorithm.
	var (
		raw *rawJSONWebKey
		err error
	)

	switch key := k.Key.(type) {
	case ed25519.PublicKey:
		raw, err = fromEdPublicKey(key)
	case *ecdsa.PublicKey:
		raw, err = fromEcPublicKey(key)
	case *ecdh.PublicKey:
		raw, err = fromX25519PublicKey(key)
	case *rsa.PublicKey:
		raw, err = fromRsaPublicKey(key, limits)
	case ed25519.PrivateKey:
		raw, err = fromEdPrivateKey(key)
	case *ecdsa.PrivateKey:
		raw, err = fromEcPrivateKey(key)
	case *ecdh.PrivateKey:
		raw, err = fromX25519PrivateKey(key)
	case *rsa.PrivateKey:
		raw, err = fromRsaPrivateKey(key, limits)
	case []byte:
		raw, err = fromSymmetricKey(key)
	default:
		var ok bool
		if raw, ok, err = mldsaRawJWK(k.Key); !ok {
			raw, ok, err = hpkeRawJWK(&k)
		}

		if !ok {
			return nil, fmt.Errorf("go-jose/go-jose: unknown key type '%s'", reflect.TypeOf(key))
		}
	}

	if err != nil {
		return nil, err
	}

	if err = checkKeyOps(k.Use, k.KeyOps); err != nil {
		return nil, err
	}

	raw.Kid = k.KeyID
	raw.Use = k.Use
	raw.KeyOps = k.KeyOps

	if raw.Kty == ktyAKP {
		// RFC 9964 requires "alg" on every AKP key, and mldsaRawJWK already
		// derived it from the key's parameter set, while hpkeRawJWK requires the
		// caller's Algorithm and has checked it against the key. Rather than let a caller's
		// Algorithm silently overwrite it, treat a disagreement as an error.
		if k.Algorithm != "" && k.Algorithm != raw.Alg {
			return nil, fmt.Errorf("go-jose/go-jose: JWK algorithm %q does not match ML-DSA key parameter set %q", k.Algorithm, raw.Alg)
		}
	} else {
		raw.Alg = k.Algorithm
	}

	if len(k.Certificates) > 0 {
		if err = checkJWKCertificates(k.Certificates, limits); err != nil {
			return nil, err
		}

		if err = checkCertificateKey(k.Key, k.Certificates[0]); err != nil {
			return nil, err
		}
	}

	for _, cert := range k.Certificates {
		raw.X5c = append(raw.X5c, base64.StdEncoding.EncodeToString(cert.Raw))
	}

	x5tSHA1Len := len(k.CertificateThumbprintSHA1)
	x5tSHA256Len := len(k.CertificateThumbprintSHA256)

	if x5tSHA1Len > 0 {
		if x5tSHA1Len != sha1.Size {
			return nil, fmt.Errorf("go-jose/go-jose: invalid SHA-1 thumbprint (must be %d bytes, not %d)", sha1.Size, x5tSHA1Len)
		}

		raw.X5tSHA1 = base64.RawURLEncoding.EncodeToString(k.CertificateThumbprintSHA1)
	}

	if x5tSHA256Len > 0 {
		if x5tSHA256Len != sha256.Size {
			return nil, fmt.Errorf("go-jose/go-jose: invalid SHA-256 thumbprint (must be %d bytes, not %d)", sha256.Size, x5tSHA256Len)
		}

		raw.X5tSHA256 = base64.RawURLEncoding.EncodeToString(k.CertificateThumbprintSHA256)
	}

	// If cert chain is attached (as opposed to being behind a URL), check the
	// keys thumbprints to make sure they match what is expected. This is to
	// ensure we don't accidentally produce a JWK with semantically inconsistent
	// data in the headers.
	if len(k.Certificates) > 0 {
		expectedSHA1 := sha1.Sum(k.Certificates[0].Raw) //nolint:gosec // G401: see the import.
		expectedSHA256 := sha256.Sum256(k.Certificates[0].Raw)

		if len(k.CertificateThumbprintSHA1) > 0 && !bytes.Equal(k.CertificateThumbprintSHA1, expectedSHA1[:]) {
			return nil, errors.New("go-jose/go-jose: invalid SHA-1 thumbprint, does not match cert chain")
		}

		if len(k.CertificateThumbprintSHA256) > 0 && !bytes.Equal(k.CertificateThumbprintSHA256, expectedSHA256[:]) {
			return nil, errors.New("go-jose/go-jose: invalid or SHA-256 thumbprint, does not match cert chain")
		}
	}

	if k.CertificatesURL != nil {
		raw.X5u = k.CertificatesURL.String()
	}

	return json.Marshal(raw)
}

// UnmarshalJSON reads a key from its JSON representation.
//
// An error matching [ErrUnsupportedKeyType] with [errors.Is] means the key may well be valid, but is not one this package
// supports: its "kty", "crv" or AKP "alg" value is not recognized, or it has an RSA modulus of a size which [Limits] does not
// permit or its "x5c" chain has one which is too large, which also matches [ErrInvalidKeySize]. An unrecognized EC "crv"
// value also matches [ErrUnsupportedEllipticCurve]. A malformed key of a supported type, or one without a "kty", matches
// none of them.
//
// Directly unmarshaling a JWK is not safe for untrusted input: a private key is validated when it is parsed, which
// is expensive.
//
// The default [Limits] apply, and [UnmarshalJSONWebKey] accepts others.
func (k *JSONWebKey) UnmarshalJSON(data []byte) error {
	return k.unmarshalJSON(data, true, Limits{})
}

// UnmarshalJSONWebKey reads a key as [JSONWebKey.UnmarshalJSON] does, but accepts options such as [WithLimits]. Like that
// method it accepts private keys and is not safe for untrusted input, for which [ParseJSONWebKeySet] can be used.
func UnmarshalJSONWebKey(data []byte, opts ...Option) (*JSONWebKey, error) {
	key := new(JSONWebKey)

	if err := key.unmarshalJSON(data, true, limitsFrom(opts)); err != nil {
		return nil, err
	}

	return key, nil
}

// errPrivateKey is returned when a JWK which must be public has private or symmetric key material.
var errPrivateKey = errors.New("go-jose/go-jose: JWK contains private parameters")

// unmarshalJSON reads a key from its JSON representation.
//
// If allowPrivate is false, a JWK with private key material is rejected with errPrivateKey before any of it is parsed,
// which makes the function safe for use against untrusted input. A key of an unsupported type or curve is reported as
// unsupported whether or not it appears to have private key material.
func (k *JSONWebKey) unmarshalJSON(data []byte, allowPrivate bool, limits Limits) (err error) { //nolint:gocyclo // One case for each type of key or algorithm.
	var raw rawJSONWebKey

	err = json.Unmarshal(data, &raw)
	if err != nil {
		return err
	}

	if err = raw.checkSupported(); err != nil {
		return err
	}

	if !allowPrivate &&
		(raw.K != nil || raw.D != nil || raw.P != nil || raw.Q != nil ||
			raw.Dp != nil || raw.Dq != nil || raw.Qi != nil || raw.Priv != nil) {
		return errPrivateKey
	}

	if err = checkKeyOps(raw.Use, raw.KeyOps); err != nil {
		return err
	}

	certs, err := parseCertificateChain(raw.X5c, limits)
	if err != nil {
		return fmt.Errorf("go-jose/go-jose: failed to unmarshal x5c field: %s", err)
	}

	if err = checkJWKCertificates(certs, limits); err != nil {
		return fmt.Errorf("go-jose/go-jose: invalid x5c field: %w", err)
	}

	var (
		key     any
		certPub any
		keyPub  any
	)

	if len(certs) > 0 {
		// We need to check that leaf public key matches the key embedded in this
		// JWK, as required by the standard (see RFC 7517, Section 4.7). Otherwise
		// the JWK parsed could be semantically invalid. Technically, should also
		// check key usage fields and other extensions on the cert here, but the
		// standard doesn't exactly explain how they're supposed to map from the
		// JWK representation to the X.509 extensions.
		certPub = certs[0].PublicKey
	}

	switch raw.Kty {
	case ktyEC:
		if raw.D != nil {
			key, err = raw.ecPrivateKey()
			if err != nil {
				return err
			}

			keyPub = key.(*ecdsa.PrivateKey).Public()
		} else {
			key, err = raw.ecPublicKey()
			if err != nil {
				return err
			}

			keyPub = key
		}
	case ktyRSA:
		if raw.D != nil {
			key, err = raw.rsaPrivateKey(limits)
			if err != nil {
				return err
			}

			keyPub = key.(*rsa.PrivateKey).Public()
		} else {
			key, err = raw.rsaPublicKey(limits)
			if err != nil {
				return err
			}

			keyPub = key
		}
	case ktyOct:
		if len(certs) > 0 {
			return errors.New("go-jose/go-jose: invalid JWK, found 'oct' (symmetric) key with cert chain")
		}

		key, err = raw.symmetricKey()
		if err != nil {
			return err
		}
	case ktyOKP:
		// RFC 8037 Section 2: the "crv" parameter MUST be present.
		if raw.Crv == "" {
			return errors.New("go-jose/go-jose: invalid OKP key, missing crv value")
		}

		switch raw.Crv {
		case crvEd25519:
			if raw.D != nil {
				key, err = raw.edPrivateKey()
				if err != nil {
					return err
				}

				keyPub = key.(ed25519.PrivateKey).Public()
			} else {
				key, err = raw.edPublicKey()
				if err != nil {
					return err
				}

				keyPub = key
			}
		case crvX25519:
			if raw.D != nil {
				key, err = raw.x25519PrivateKey()
				if err != nil {
					return err
				}

				keyPub = key.(*ecdh.PrivateKey).PublicKey()
			} else {
				key, err = raw.x25519PublicKey()
				if err != nil {
					return err
				}

				keyPub = key
			}
		}
	case ktyAKP:
		if isPostQuantumHPKE(KeyAlgorithm(raw.Alg)) {
			// crypto/x509 decodes no key of this type, so a chain can never be shown to match.
			if len(certs) > 0 {
				return errors.New("go-jose/go-jose: invalid JWK, an HPKE key cannot have a certificate chain")
			}

			key, err = hpkeParseJWK(&raw)
		} else {
			key, err = mldsaParseJWK(&raw, certPub)
		}

		if err != nil {
			return err
		}
	case "":
		// kty MUST be present.
		return fmt.Errorf("go-jose/go-jose: missing json web key type")
	}

	if key == nil {
		return ErrUnsupportedKeyType
	}

	// crypto/x509 leaves PublicKey nil for a key type it cannot decode rather than failing to parse the certificate,
	// so a nil certPub with a chain present is a key that cannot be shown to match. keyPub is nil for AKP keys alone,
	// for which mldsaParseJWK has already compared certPub, and an HPKE key has already been refused a chain.
	if len(certs) > 0 && (certPub == nil || (keyPub != nil && !reflect.DeepEqual(certPub, keyPub))) {
		return errors.New("go-jose/go-jose: invalid JWK, public keys in key and x5c fields do not match")
	}

	*k = JSONWebKey{Key: key, KeyID: raw.Kid, Algorithm: raw.Alg, Use: raw.Use, KeyOps: raw.KeyOps, Certificates: certs}

	if raw.X5u != "" {
		k.CertificatesURL, err = url.Parse(raw.X5u)
		if err != nil {
			return fmt.Errorf("go-jose/go-jose: invalid JWK, x5u header is invalid URL: %w", err)
		}
	}

	// x5t parameters are base64url-encoded SHA thumbprints
	// See RFC 7517, Section 4.8, https://tools.ietf.org/html/rfc7517#section-4.8
	x5tSHA1bytes, err := base64URLDecode(raw.X5tSHA1)
	if err != nil {
		return errors.New("go-jose/go-jose: invalid JWK, x5t header has invalid encoding")
	}

	// RFC 7517, Section 4.8 is ambiguous as to whether the digest output should be byte or hex,
	// for this reason, after base64 decoding, if the size is sha1.Size it's likely that the value is a byte encoded
	// checksum so we skip this. Otherwise if the checksum was hex encoded we expect a 40 byte sized array so we'll
	// try to hex decode it. When Marshalling this value we'll always use a base64 encoded version of byte format checksum.
	if len(x5tSHA1bytes) == 2*sha1.Size {
		hx, err := hex.DecodeString(string(x5tSHA1bytes))
		if err != nil {
			return fmt.Errorf("go-jose/go-jose: invalid JWK, unable to hex decode x5t: %v", err)
		}

		x5tSHA1bytes = hx
	}

	k.CertificateThumbprintSHA1 = x5tSHA1bytes

	x5tSHA256bytes, err := base64URLDecode(raw.X5tSHA256)
	if err != nil {
		return errors.New("go-jose/go-jose: invalid JWK, x5t#S256 header has invalid encoding")
	}

	if len(x5tSHA256bytes) == 2*sha256.Size {
		hx256, err := hex.DecodeString(string(x5tSHA256bytes))
		if err != nil {
			return fmt.Errorf("go-jose/go-jose: invalid JWK, unable to hex decode x5t#S256: %v", err)
		}

		x5tSHA256bytes = hx256
	}

	k.CertificateThumbprintSHA256 = x5tSHA256bytes

	x5tSHA1Len := len(k.CertificateThumbprintSHA1)
	x5tSHA256Len := len(k.CertificateThumbprintSHA256)

	if x5tSHA1Len > 0 && x5tSHA1Len != sha1.Size {
		return errors.New("go-jose/go-jose: invalid JWK, x5t header is of incorrect size")
	}

	if x5tSHA256Len > 0 && x5tSHA256Len != sha256.Size {
		return errors.New("go-jose/go-jose: invalid JWK, x5t#S256 header is of incorrect size")
	}

	// If certificate chain *and* thumbprints are set, verify correctness.
	if len(k.Certificates) > 0 {
		leaf := k.Certificates[0]
		sha1sum := sha1.Sum(leaf.Raw) //nolint:gosec // G401: see the import.
		sha256sum := sha256.Sum256(leaf.Raw)

		if len(k.CertificateThumbprintSHA1) > 0 && !bytes.Equal(sha1sum[:], k.CertificateThumbprintSHA1) {
			return errors.New("go-jose/go-jose: invalid JWK, x5c thumbprint does not match x5t value")
		}

		if len(k.CertificateThumbprintSHA256) > 0 && !bytes.Equal(sha256sum[:], k.CertificateThumbprintSHA256) {
			return errors.New("go-jose/go-jose: invalid JWK, x5c thumbprint does not match x5t#S256 value")
		}
	}

	return
}

// checkSupported returns an error matching ErrUnsupportedKeyType if the "kty" or "crv" value is one this package does not
// support. Members such as "d" and "x5c" must not be looked at before this check: "d" may not be private in an unknown
// key type, and crypto/x509 may not be able to parse a certificate for an unsupported key.
//
// A missing "kty" or "crv" is a malformed key rather than an unsupported one, and is left for unmarshalJSON to report
// once it has checked for private key material.
//
// RFC 7517 Section 5 (JWK Set Format):
//
//	Implementations SHOULD ignore JWKs within a JWK Set that use "kty"
//	(key type) values that are not understood by them, that are missing
//	required members, or for which values are out of the supported
//	ranges.
func (key rawJSONWebKey) checkSupported() error {
	switch key.Kty {
	case ktyEC:
		if key.Crv == "" {
			return nil
		}

		_, err := ellipticCurve(key.Crv)

		return err
	case ktyOKP:
		if key.Crv != "" && key.Crv != crvEd25519 && key.Crv != crvX25519 {
			return ErrUnsupportedKeyType
		}

		return nil
	case ktyRSA, ktyOct, ktyAKP, "":
		return nil
	default:
		return ErrUnsupportedKeyType
	}
}

// JSONWebKeySet represents a JWK Set object.
type JSONWebKeySet struct {
	Keys []JSONWebKey `json:"keys"`
}

// rawJSONWebKeySet represents a JWK Set with the individual keys left unparsed, used for parsing.
type rawJSONWebKeySet struct {
	Keys []json.RawMessage `json:"keys"`
}

// MarshalJSON serializes the given JWK Set to its JSON representation.
//
// RFC 7517 Section 5.1 (keys Parameter):
//
//	The value of the "keys" parameter is an array of JWK values.
//
// A JWK Set with no keys is therefore serialized with an empty array rather than a null value.
func (s JSONWebKeySet) MarshalJSON() ([]byte, error) {
	keys := s.Keys

	if keys == nil {
		keys = []JSONWebKey{}
	}

	return json.Marshal(struct {
		Keys []JSONWebKey `json:"keys"`
	}{Keys: keys})
}

// UnmarshalJSON deserializes the given JWK Set, ignoring any key within it which cannot be used.
//
// RFC 7517 Section 5 (JWK Set Format):
//
//	Implementations SHOULD ignore JWKs within a JWK Set that use "kty"
//	(key type) values that are not understood by them, that are missing
//	required members, or for which values are out of the supported
//	ranges.
//
// A single unusable key therefore does not prevent the remaining keys in the set from being used. Errors which relate
// to the structure of the set itself, rather than to an individual key, are still returned.
//
// Private and symmetric keys are accepted. Use [ParseJSONWebKeySet] for a set from an untrusted source.
func (s *JSONWebKeySet) UnmarshalJSON(data []byte) (err error) {
	var raw rawJSONWebKeySet

	if err = json.Unmarshal(data, &raw); err != nil {
		return err
	}

	if raw.Keys == nil {
		return errors.New("go-jose/go-jose: invalid JWK Set, keys member is required")
	}

	keys := make([]JSONWebKey, 0, len(raw.Keys))

	for _, rawKey := range raw.Keys {
		var key JSONWebKey

		if kerr := key.UnmarshalJSON(rawKey); kerr != nil {
			continue
		}

		keys = append(keys, key)
	}

	s.Keys = keys

	return nil
}

// JSONWebKeySetOptions changes how [ParseJSONWebKeySet] behaves.
type JSONWebKeySetOptions struct {
	// Limits bounds the keys which are accepted. A key outside of them is skipped. They are not kept by the keys, so they
	// have to be given again where a key is used.
	Limits Limits
}

// NewJSONWebKeySet returns a JWK Set containing a copy of the given keys.
func NewJSONWebKeySet(keys ...JSONWebKey) *JSONWebKeySet {
	return &JSONWebKeySet{Keys: append([]JSONWebKey{}, keys...)}
}

// ParseJSONWebKeySet parses a JWK Set of public keys. It is safe for use against untrusted input, such as a document
// fetched from a jwks_uri. The opts may be nil.
//
// RFC 7517 Section 5 (JWK Set Format):
//
//	Implementations SHOULD ignore JWKs within a JWK Set that use "kty"
//	(key type) values that are not understood by them, that are missing
//	required members, or for which values are out of the supported
//	ranges.
//
// Such keys are skipped, as is any element which is not an object, and if every key is skipped the set is empty. The
// "alg" of an RSA, EC or OKP key is not checked.
//
// An error is returned if the input is not an object with a "keys" array, if any object within it has duplicate member
// names, or if a key with a supported "kty" and "crv" has private or symmetric key material, even if that key is
// otherwise invalid.
func ParseJSONWebKeySet(data []byte, opts *JSONWebKeySetOptions) (*JSONWebKeySet, error) {
	var raw rawJSONWebKeySet

	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("go-jose/go-jose: invalid JWK Set: %w", err)
	}

	if raw.Keys == nil {
		return nil, errors.New("go-jose/go-jose: invalid JWK Set, keys member is required")
	}

	var limits Limits

	if opts != nil {
		limits = opts.Limits
	}

	keys := make([]JSONWebKey, 0, len(raw.Keys))

	for i, rawKey := range raw.Keys {
		var key JSONWebKey

		err := checkPublicJWK(rawKey)
		if err == nil {
			err = key.unmarshalJSON(rawKey, false, limits)
		}

		if errors.Is(err, errPrivateKey) {
			return nil, fmt.Errorf("go-jose/go-jose: invalid JWK Set, key %d: %w", i, err)
		}

		if err != nil {
			continue
		}

		keys = append(keys, key)
	}

	return &JSONWebKeySet{Keys: keys}, nil
}

// checkPublicJWK returns errPrivateKey if a JWK with a supported "kty" and "crv" has private or symmetric key material,
// and ErrUnsupportedKeyType if the "kty" or "crv" is not supported, since a member such as "d" is not necessarily
// private there.
//
// Only the presence of the private members is considered, so that key material is reported even if it, or any other
// member, is malformed.
func checkPublicJWK(data []byte) error {
	var members map[string]json.RawMessage

	if err := json.Unmarshal(data, &members); err != nil {
		return err
	}

	// A member which is absent or not a string is left empty, which is not a supported value.
	var kty, crv string

	_ = json.Unmarshal(members["kty"], &kty)
	_ = json.Unmarshal(members["crv"], &crv)

	switch kty {
	case ktyRSA, ktyOct, ktyAKP:
	case ktyEC:
		switch crv {
		case crvP256, crvP384, crvP521:
		default:
			return ErrUnsupportedKeyType
		}
	case ktyOKP:
		if crv != crvEd25519 && crv != crvX25519 {
			return ErrUnsupportedKeyType
		}
	default:
		return ErrUnsupportedKeyType
	}

	// RFC 7518 Section 6.3.2.7 (oth) is included as it carries the additional prime factors of an RSA key.
	for _, name := range []string{"k", "d", "p", "q", "dp", "dq", "qi", "oth", "priv"} {
		// A null member is the same as an absent one, as it is when the key is parsed.
		if value, ok := members[name]; ok && string(value) != "null" {
			return errPrivateKey
		}
	}

	return nil
}

// Key convenience method returns keys by key ID. Specification states
// that a JWK Set "SHOULD" use distinct key IDs, but allows for some
// cases where they are not distinct. Hence method returns a slice
// of JSONWebKeys.
func (s *JSONWebKeySet) Key(kid string) []JSONWebKey {
	var keys []JSONWebKey

	for _, key := range s.Keys {
		if key.KeyID == kid {
			keys = append(keys, key)
		}
	}

	return keys
}

const rsaThumbprintTemplate = `{"e":"%s","kty":"RSA","n":"%s"}`
const ecThumbprintTemplate = `{"crv":"%s","kty":"EC","x":"%s","y":"%s"}`
const okpThumbprintTemplate = `{"crv":"%s","kty":"OKP","x":"%s"}`

// akpThumbprintTemplate is the JWK Thumbprint input for AKP keys. RFC 9964
// gives the required members as "alg", "kty" and "pub"; RFC 7638 requires them
// in lexicographic order with no whitespace. Note that AKP is the only key type
// in this package whose thumbprint includes "alg".
const akpThumbprintTemplate = `{"alg":"%s","kty":"AKP","pub":"%s"}`

func akpThumbprintInput(alg string, pub []byte) string {
	return fmt.Sprintf(akpThumbprintTemplate, alg, newBuffer(pub).base64())
}

func ecThumbprintInput(curve elliptic.Curve, x, y *big.Int) (string, error) {
	if curve == nil || x == nil || y == nil {
		return "", errors.New("go-jose/go-jose: invalid elliptic key, curve and coordinates are required")
	}

	crv, err := curveName(curve)
	if err != nil {
		return "", err
	}

	coordLength := curveSize(curve)

	if len(x.Bytes()) > coordLength || len(y.Bytes()) > coordLength {
		return "", errors.New("go-jose/go-jose: invalid elliptic key (too large)")
	}

	if _, err = (&ecdsa.PublicKey{Curve: curve, X: x, Y: y}).ECDH(); err != nil {
		return "", errors.New("go-jose/go-jose: invalid elliptic key, X/Y are not on declared curve")
	}

	return fmt.Sprintf(ecThumbprintTemplate, crv,
		newFixedSizeBuffer(x.Bytes(), coordLength).base64(),
		newFixedSizeBuffer(y.Bytes(), coordLength).base64()), nil
}

func rsaThumbprintInput(n *big.Int, e int, limits Limits) (string, error) {
	// A JWK carrying empty "n" and "e" members parses into a zero modulus and a
	// zero exponent, which is not a key any thumbprint can describe.
	if n == nil || n.Sign() <= 0 || e <= 0 {
		return "", errors.New("go-jose/go-jose: invalid RSA key, n and e must be positive")
	}

	if !validRSAExponent(e) {
		return "", errInvalidRSAExponent
	}

	if err := limits.checkRSAModulus(n); err != nil {
		return "", err
	}

	return fmt.Sprintf(rsaThumbprintTemplate,
		newBufferFromInt(uint64(e)).base64(),
		newBuffer(n.Bytes()).base64()), nil
}

func edThumbprintInput(ed ed25519.PublicKey) (string, error) {
	crv := crvEd25519

	if err := validateEd25519PublicKey(ed); err != nil {
		return "", err
	}

	return fmt.Sprintf(okpThumbprintTemplate, crv,
		newFixedSizeBuffer(ed, ed25519.PublicKeySize).base64()), nil
}

// Thumbprint computes the JWK Thumbprint of a key using the
// indicated hash algorithm. The opts can be used to change the [Limits] the key is subject to.
func (k *JSONWebKey) Thumbprint(hash crypto.Hash, opts ...Option) ([]byte, error) { //nolint:gocyclo // One case for each type of key or algorithm.
	limits := limitsFrom(opts)

	// A typed nil satisfies the type switch below, and each case arm reads a field of the key it matched, so the
	// nil has to be turned away before the switch rather than inside any one of its arms.
	if value := reflect.ValueOf(k.Key); value.Kind() == reflect.Pointer && value.IsNil() {
		return nil, fmt.Errorf("go-jose/go-jose: nil key of type '%s'", value.Type())
	}

	var (
		input string
		err   error
	)

	switch key := k.Key.(type) {
	case ed25519.PublicKey:
		input, err = edThumbprintInput(key)
	case *ecdsa.PublicKey:
		input, err = ecThumbprintInput(key.Curve, key.X, key.Y)
	case *ecdsa.PrivateKey:
		if key.D != nil && !ecPrivateKeyMatches(key) {
			return nil, errors.New("go-jose/go-jose: invalid EC private key, x and y do not match d")
		}

		input, err = ecThumbprintInput(key.Curve, key.X, key.Y)
	case *ecdh.PublicKey:
		input, err = x25519ThumbprintInput(key)
	case *ecdh.PrivateKey:
		if err = validateX25519PrivateKey(key); err != nil {
			return nil, err
		}

		input, err = x25519ThumbprintInput(key.PublicKey())
	case *rsa.PublicKey:
		input, err = rsaThumbprintInput(key.N, key.E, limits)
	case *rsa.PrivateKey:
		if err = checkRSAPrivateParameters(key, limits); err != nil {
			return nil, err
		}

		input, err = rsaThumbprintInput(key.N, key.E, limits)
	case ed25519.PrivateKey:
		if len(key) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("go-jose/go-jose: invalid ed25519 private key, expected %d bytes, got %d", ed25519.PrivateKeySize, len(key))
		}

		if !ed25519HalvesMatch(key) {
			return nil, errors.New("go-jose/go-jose: invalid ed25519 private key, public half does not match the seed")
		}

		input, err = edThumbprintInput(ed25519.PublicKey(key[32:]))
	case []byte:
		// RFC 7638 Section 3.2 defines {"k":…,"kty":"oct"} as the input, so this is implementable, and is
		// declined rather than unimplemented: the input is the key, and Section 8.1 warns the digest of a key
		// with little entropy can be searched back to the key.
		return nil, ErrSymmetricThumbprint
	case OpaqueSigner:
		return key.Public().Thumbprint(hash, opts...)
	default:
		var ok bool
		if input, ok, err = mldsaThumbprintInput(k.Key); !ok {
			input, ok, err = hpkeThumbprintInput(k)
		}

		if !ok {
			return nil, fmt.Errorf("go-jose/go-jose: unknown key type '%s'", reflect.TypeOf(key))
		}
	}

	if err != nil {
		return nil, err
	}

	h := hash.New()
	_, _ = h.Write([]byte(input))

	return h.Sum(nil), nil
}

// IsPublic returns true if the JWK represents a public key (not symmetric, not private).
func (k *JSONWebKey) IsPublic() bool {
	switch key := k.Key.(type) {
	case *ecdsa.PublicKey, *rsa.PublicKey, ed25519.PublicKey, hpke.PublicKey:
		return true
	case *ecdh.PublicKey:
		return validateX25519PublicKey(key) == nil
	default:
		isPublic, ok := mldsaKeyInfo(k.Key)
		return ok && isPublic
	}
}

// Public creates JSONWebKey with corresponding public key if JWK represents asymmetric private key.
//
// The "key_ops" of a private key name the private side of each operation, which RFC 7517 Section 4.3 pairs with
// a public side: "sign" with "verify", "decrypt" with "encrypt" and "unwrapKey" with "wrapKey". The returned key
// lists the public side of each in their place, once each, so it permits the operations that undo the private
// key's work. Every other value is kept as it is.
func (k *JSONWebKey) Public() JSONWebKey { //nolint:gocyclo // One case for each type of key or algorithm.
	switch key := k.Key.(type) {
	case *ecdsa.PublicKey:
		if key == nil {
			return JSONWebKey{}
		}
	case *rsa.PublicKey:
		if key == nil {
			return JSONWebKey{}
		}
	}

	if k.IsPublic() {
		return *k
	}

	ret := *k
	switch key := k.Key.(type) {
	case *ecdsa.PrivateKey:
		if key == nil {
			return JSONWebKey{} // returning invalid key.
		}

		ret.Key = key.Public()
	case *rsa.PrivateKey:
		if key == nil {
			return JSONWebKey{} // returning invalid key.
		}

		ret.Key = key.Public()
	case ed25519.PrivateKey:
		if len(key) != ed25519.PrivateKeySize {
			return JSONWebKey{} // returning invalid key.
		}

		ret.Key = key.Public()
	case *ecdh.PrivateKey:
		if validateX25519PrivateKey(key) != nil {
			return JSONWebKey{} // returning invalid key.
		}

		ret.Key = key.PublicKey()
	case hpke.PrivateKey:
		ret.Key = key.PublicKey()
	default:
		pub, ok := mldsaPublicOf(k.Key)
		if !ok {
			return JSONWebKey{} // returning invalid key.
		}

		ret.Key = pub
	}

	ret.KeyOps = publicKeyOps(k.KeyOps)

	return ret
}

var jwkPublicKeyOps = map[string]string{
	keyOpSign:      keyOpVerify,
	keyOpDecrypt:   keyOpEncrypt,
	keyOpUnwrapKey: keyOpWrapKey,
}

func publicKeyOps(keyOps []string) []string {
	if keyOps == nil {
		return nil
	}

	out := make([]string, 0, len(keyOps))

	for _, op := range keyOps {
		if public, ok := jwkPublicKeyOps[op]; ok {
			op = public
		}

		if !slices.Contains(out, op) {
			out = append(out, op)
		}
	}

	return out
}

// Valid checks that the key contains the expected parameters. The opts can be used to change the [Limits] the key is
// subject to.
func (k *JSONWebKey) Valid(opts ...Option) bool { //nolint:gocyclo // One case for each type of key or algorithm.
	limits := limitsFrom(opts)

	if k.Key == nil {
		return false
	}

	switch key := k.Key.(type) {
	case *ecdsa.PublicKey:
		if key == nil || key.Curve == nil || key.X == nil || key.Y == nil {
			return false
		}

		if _, err := key.ECDH(); err != nil {
			return false
		}
	case *ecdsa.PrivateKey:
		if key == nil || key.Curve == nil || key.X == nil || key.Y == nil || key.D == nil {
			return false
		}

		if !ecPrivateKeyMatches(key) {
			return false
		}
	case *ecdh.PublicKey:
		return validateX25519PublicKey(key) == nil
	case *ecdh.PrivateKey:
		return validateX25519PrivateKey(key) == nil
	case *rsa.PublicKey:
		if key == nil || key.N == nil || key.N.Sign() <= 0 || !validRSAExponent(key.E) || limits.checkRSAModulus(key.N) != nil {
			return false
		}
	case *rsa.PrivateKey:
		if key == nil || key.N == nil || key.N.Sign() <= 0 || !validRSAExponent(key.E) || limits.checkRSAModulus(key.N) != nil || key.D == nil || len(key.Primes) < 2 || slices.Contains(key.Primes, nil) {
			return false
		}

		if checkRSAPrivateParameters(key, limits) != nil {
			return false
		}
	case ed25519.PublicKey:
		if len(key) != 32 {
			return false
		}
	case ed25519.PrivateKey:
		if len(key) != 64 || !ed25519HalvesMatch(key) {
			return false
		}
	default:
		if _, ok, err := hpkeJWKPublic(k); ok {
			return err == nil
		}

		_, ok := mldsaKeyInfo(k.Key)

		return ok
	}

	return true
}

func hasLeadingZero(b *byteBuffer) bool {
	data := b.bytes()

	return len(data) > 0 && data[0] == 0
}

func (key rawJSONWebKey) rsaPublicKey(limits Limits) (*rsa.PublicKey, error) {
	if key.N == nil || key.E == nil {
		return nil, fmt.Errorf("go-jose/go-jose: invalid RSA key, missing n/e values")
	}

	if hasLeadingZero(key.N) || hasLeadingZero(key.E) {
		return nil, errors.New("go-jose/go-jose: invalid RSA key, n and e must use the minimum number of octets")
	}

	e, err := key.E.toInt()
	if err != nil {
		return nil, fmt.Errorf("go-jose/go-jose: invalid RSA key, e is out of range: %w", err)
	}

	// An empty or zero "n" or "e" is no key at all, and would marshal back out without the member.
	n := key.N.bigInt()
	if n.Sign() <= 0 || e <= 0 {
		return nil, fmt.Errorf("go-jose/go-jose: invalid RSA key, n and e must be positive")
	}

	if err = limits.checkRSAModulus(n); err != nil {
		return nil, err
	}

	if !validRSAExponent(e) {
		return nil, errInvalidRSAExponent
	}

	return &rsa.PublicKey{
		N: n,
		E: e,
	}, nil
}

func fromEdPublicKey(pub ed25519.PublicKey) (*rawJSONWebKey, error) {
	if err := validateEd25519PublicKey(pub); err != nil {
		return nil, err
	}

	return &rawJSONWebKey{
		Kty: ktyOKP,
		Crv: crvEd25519,
		X:   newBuffer(pub),
	}, nil
}

var errInvalidRSAExponent = errors.New("go-jose/go-jose: invalid RSA key, e must be odd and between 3 and 2^31-1")

func validRSAExponent(e int) bool {
	return e >= 3 && e%2 == 1 && e <= 1<<31-1
}

func fromRsaPublicKey(pub *rsa.PublicKey, limits Limits) (*rawJSONWebKey, error) {
	if pub == nil || pub.N == nil || pub.N.Sign() <= 0 || pub.E <= 0 {
		return nil, errors.New("go-jose/go-jose: invalid RSA key (nil, or n/e missing)")
	}

	if !validRSAExponent(pub.E) {
		return nil, errInvalidRSAExponent
	}

	if err := limits.checkRSAModulus(pub.N); err != nil {
		return nil, err
	}

	return &rawJSONWebKey{
		Kty: ktyRSA,
		N:   newBuffer(pub.N.Bytes()),
		E:   newBufferFromInt(uint64(pub.E)),
	}, nil
}

// ellipticCurve returns the curve an EC key's "crv" value names, and is the inverse of curveName.
func ellipticCurve(crv string) (elliptic.Curve, error) {
	switch crv {
	case crvP256:
		return elliptic.P256(), nil
	case crvP384:
		return elliptic.P384(), nil
	case crvP521:
		return elliptic.P521(), nil
	case "":
		// RFC 7518 Section 6.2.1: the "crv" parameter MUST be present.
		return nil, errors.New("go-jose/go-jose: invalid EC key, missing crv value")
	default:
		return nil, fmt.Errorf("%w: '%s'", ErrUnsupportedEllipticCurve, crv)
	}
}

func (key rawJSONWebKey) ecPublicKey() (*ecdsa.PublicKey, error) {
	curve, err := ellipticCurve(key.Crv)
	if err != nil {
		return nil, err
	}

	if key.X == nil || key.Y == nil {
		return nil, errors.New("go-jose/go-jose: invalid EC key, missing x/y values")
	}

	// The length of this octet string MUST be the full size of a coordinate for
	// the curve specified in the "crv" parameter.
	// https://tools.ietf.org/html/rfc7518#section-6.2.1.2
	if curveSize(curve) != len(key.X.bytes()) {
		return nil, fmt.Errorf("go-jose/go-jose: invalid EC public key, wrong length for x")
	}

	if curveSize(curve) != len(key.Y.bytes()) {
		return nil, fmt.Errorf("go-jose/go-jose: invalid EC public key, wrong length for y")
	}

	x := key.X.bigInt()
	y := key.Y.bigInt()

	pub := &ecdsa.PublicKey{
		Curve: curve,
		X:     x,
		Y:     y,
	}

	if _, err := pub.ECDH(); err != nil {
		return nil, errors.New("go-jose/go-jose: invalid EC key, X/Y are not on declared curve")
	}

	return pub, nil
}

func fromEcPublicKey(pub *ecdsa.PublicKey) (*rawJSONWebKey, error) {
	if pub == nil || pub.X == nil || pub.Y == nil {
		return nil, fmt.Errorf("go-jose/go-jose: invalid EC key (nil, or X/Y missing)")
	}

	name, err := curveName(pub.Curve)
	if err != nil {
		return nil, err
	}

	size := curveSize(pub.Curve)

	xBytes := pub.X.Bytes()
	yBytes := pub.Y.Bytes()

	if len(xBytes) > size || len(yBytes) > size {
		return nil, fmt.Errorf("go-jose/go-jose: invalid EC key (X/Y too large)")
	}

	if _, err = pub.ECDH(); err != nil {
		return nil, errors.New("go-jose/go-jose: invalid EC key, X/Y are not on declared curve")
	}

	key := &rawJSONWebKey{
		Kty: ktyEC,
		Crv: name,
		X:   newFixedSizeBuffer(xBytes, size),
		Y:   newFixedSizeBuffer(yBytes, size),
	}

	return key, nil
}

func (key rawJSONWebKey) edPrivateKey() (ed25519.PrivateKey, error) {
	var missing []string
	if key.D == nil {
		missing = append(missing, "D")
	}

	if key.X == nil {
		missing = append(missing, "X")
	}

	if len(missing) > 0 {
		return nil, fmt.Errorf("go-jose/go-jose: invalid Ed25519 private key, missing %s value(s)", strings.Join(missing, ", "))
	}

	publicKey := key.X.bytes()

	if err := validateEd25519PublicKey(publicKey); err != nil {
		return nil, err
	}

	seed := key.D.bytes()
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("go-jose/go-jose: invalid Ed25519 private key, wrong length for d")
	}

	privateKey := ed25519.NewKeyFromSeed(seed)

	if !bytes.Equal(privateKey.Public().(ed25519.PublicKey), publicKey) {
		return nil, errors.New("go-jose/go-jose: invalid Ed25519 private key, x does not match d")
	}

	return privateKey, nil
}

func (key rawJSONWebKey) edPublicKey() (ed25519.PublicKey, error) {
	if key.X == nil {
		return nil, fmt.Errorf("go-jose/go-jose: invalid Ed key, missing x value")
	}

	publicKey := key.X.bytes()

	if err := validateEd25519PublicKey(publicKey); err != nil {
		return nil, err
	}

	return ed25519.PublicKey(bytes.Clone(publicKey)), nil
}

func (key rawJSONWebKey) rsaPrivateKey(limits Limits) (*rsa.PrivateKey, error) {
	var missing []string
	if key.N == nil {
		missing = append(missing, "N")
	}

	if key.E == nil {
		missing = append(missing, "E")
	}

	if key.D == nil {
		missing = append(missing, "D")
	}

	if key.P == nil {
		missing = append(missing, "P")
	}

	if key.Q == nil {
		missing = append(missing, "Q")
	}

	if len(missing) > 0 {
		return nil, fmt.Errorf("go-jose/go-jose: invalid RSA private key, missing %s value(s)", strings.Join(missing, ", "))
	}

	// RFC 7518 Section 6.3.2: the CRT parameters come as a set or not at all. crypto/rsa only checks them as a
	// complete set, so a partial one would otherwise be kept unchecked and written back out as given.
	if (key.Dp == nil) != (key.Dq == nil) || (key.Dp == nil) != (key.Qi == nil) {
		return nil, errors.New("go-jose/go-jose: invalid RSA private key, dp, dq and qi must all be present or all be absent")
	}

	pub, err := key.rsaPublicKey(limits)
	if err != nil {
		return nil, err
	}

	// Validate below tests the primes for primality, so degenerate ones must be ruled out while it is still cheap.
	p, q := key.P.bigInt(), key.Q.bigInt()
	if p.BitLen()+q.BitLen() > pub.N.BitLen()+1 || new(big.Int).Mul(p, q).Cmp(pub.N) != 0 {
		return nil, errors.New("go-jose/go-jose: invalid RSA private key, p * q != n")
	}

	rv := &rsa.PrivateKey{
		PublicKey: *pub,
		D:         key.D.bigInt(),
		Primes:    []*big.Int{p, q},
	}

	if key.Dp != nil {
		rv.Precomputed.Dp = key.Dp.bigInt()
		rv.Precomputed.Dq = key.Dq.bigInt()
		rv.Precomputed.Qinv = key.Qi.bigInt()
	}

	err = rv.Validate()

	return rv, err
}

func ed25519HalvesMatch(ed ed25519.PrivateKey) bool {
	return bytes.Equal(ed25519.NewKeyFromSeed(ed.Seed())[32:], ed[32:])
}

// checkJWKCertificates applies the limits to the chain of a JWK, except for the minimum size of an RSA key.
//
// The certificates are not trusted for anything: the key is used as it is, and has to match the first certificate, so a
// weak issuer has no bearing on whether it is safe to use. Refusing the chain would have a JWK Set skip a usable key. The
// maximum is kept, as it bounds the work of an application which verifies the chain itself.
func checkJWKCertificates(chain []*x509.Certificate, limits Limits) error {
	return limits.withoutRSAMinimum().checkCertificates(chain)
}

func checkCertificateKey(key any, cert *x509.Certificate) error {
	var pub any

	switch key := key.(type) {
	case []byte:
		return errors.New("go-jose/go-jose: invalid JWK, a symmetric key cannot have a certificate chain")
	case *ecdsa.PrivateKey:
		pub = &key.PublicKey
	case *ecdh.PrivateKey:
		pub = key.PublicKey()
	case *rsa.PrivateKey:
		pub = &key.PublicKey
	case ed25519.PrivateKey:
		pub = key.Public()
	default:
		var ok bool
		if pub, ok = mldsaPublicOf(key); !ok {
			pub = key
		}
	}

	if eq, ok := pub.(interface{ Equal(crypto.PublicKey) bool }); !ok || !eq.Equal(cert.PublicKey) {
		return errors.New("go-jose/go-jose: invalid JWK, public keys in key and x5c fields do not match")
	}

	return nil
}

func fromEdPrivateKey(ed ed25519.PrivateKey) (*rawJSONWebKey, error) {
	if len(ed) != ed25519.PrivateKeySize {
		return nil, errors.New("go-jose/go-jose: invalid Ed25519 private key length")
	}

	if !ed25519HalvesMatch(ed) {
		return nil, errors.New("go-jose/go-jose: invalid Ed25519 private key, public half does not match the seed")
	}

	raw, err := fromEdPublicKey(ed.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, err
	}

	raw.D = newBuffer(ed.Seed())

	return raw, nil
}

func checkRSAPrivateParameters(key *rsa.PrivateKey, limits Limits) error {
	if key.D == nil || len(key.Primes) < 2 || slices.Contains(key.Primes, nil) {
		return errors.New("go-jose/go-jose: invalid RSA private key (d or a prime missing)")
	}

	if key.D.Sign() <= 0 || slices.ContainsFunc(key.Primes, func(p *big.Int) bool { return p.Sign() <= 0 }) {
		return errors.New("go-jose/go-jose: invalid RSA private key (d and primes must be positive)")
	}

	dp, dq, qi := key.Precomputed.Dp, key.Precomputed.Dq, key.Precomputed.Qinv

	if (dp == nil) != (dq == nil) || (dp == nil) != (qi == nil) {
		return errors.New("go-jose/go-jose: invalid RSA private key, dp, dq and qi must all be present or all be absent")
	}

	if dp != nil && (dp.Sign() <= 0 || dq.Sign() <= 0 || qi.Sign() <= 0) {
		return errors.New("go-jose/go-jose: invalid RSA private key (dp, dq and qi must be positive)")
	}

	// Validate tests the primes for primality, the cost of which grows with their size.
	if key.N != nil {
		if err := limits.checkRSAModulus(key.N); err != nil {
			return err
		}
	}

	if err := key.Validate(); err != nil {
		return fmt.Errorf("go-jose/go-jose: invalid RSA private key: %w", err)
	}

	return nil
}

func fromRsaPrivateKey(rsa *rsa.PrivateKey, limits Limits) (*rawJSONWebKey, error) {
	if rsa == nil {
		return nil, errors.New("go-jose/go-jose: invalid RSA private key (nil)")
	}

	if len(rsa.Primes) != 2 {
		return nil, ErrUnsupportedKeyType
	}

	if err := checkRSAPrivateParameters(rsa, limits); err != nil {
		return nil, err
	}

	dp, dq, qi := rsa.Precomputed.Dp, rsa.Precomputed.Dq, rsa.Precomputed.Qinv

	raw, err := fromRsaPublicKey(&rsa.PublicKey, limits)
	if err != nil {
		return nil, err
	}

	raw.D = newBuffer(rsa.D.Bytes())
	raw.P = newBuffer(rsa.Primes[0].Bytes())
	raw.Q = newBuffer(rsa.Primes[1].Bytes())

	if dp != nil {
		raw.Dp = newBuffer(dp.Bytes())
		raw.Dq = newBuffer(dq.Bytes())
		raw.Qi = newBuffer(qi.Bytes())
	}

	return raw, nil
}

func (key rawJSONWebKey) ecPrivateKey() (*ecdsa.PrivateKey, error) {
	curve, err := ellipticCurve(key.Crv)
	if err != nil {
		return nil, err
	}

	var missing []string
	if key.X == nil {
		missing = append(missing, "X")
	}

	if key.Y == nil {
		missing = append(missing, "Y")
	}

	if key.D == nil {
		missing = append(missing, "D")
	}

	if len(missing) > 0 {
		return nil, fmt.Errorf("go-jose/go-jose: invalid EC private key, missing %s value(s)", strings.Join(missing, ", "))
	}

	// The length of this octet string MUST be the full size of a coordinate for
	// the curve specified in the "crv" parameter.
	// https://tools.ietf.org/html/rfc7518#section-6.2.1.2
	if curveSize(curve) != len(key.X.bytes()) {
		return nil, fmt.Errorf("go-jose/go-jose: invalid EC private key, wrong length for x")
	}

	if curveSize(curve) != len(key.Y.bytes()) {
		return nil, fmt.Errorf("go-jose/go-jose: invalid EC private key, wrong length for y")
	}

	// https://tools.ietf.org/html/rfc7518#section-6.2.2.1
	if dSize(curve) != len(key.D.bytes()) {
		return nil, fmt.Errorf("go-jose/go-jose: invalid EC private key, wrong length for d")
	}

	x := key.X.bigInt()
	y := key.Y.bigInt()

	priv := &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{
			Curve: curve,
			X:     x,
			Y:     y,
		},
		D: key.D.bigInt(),
	}

	ecdhKey, err := priv.ECDH()
	if err != nil {
		return nil, fmt.Errorf("go-jose/go-jose: invalid EC key: %w", err)
	}

	// ECDH validates the point and the scalar separately, never that d is the private key for x and y.
	point := make([]byte, 0, 1+2*curveSize(curve))
	point = append(append(append(point, 0x04), key.X.bytes()...), key.Y.bytes()...)

	if !bytes.Equal(ecdhKey.PublicKey().Bytes(), point) {
		return nil, errors.New("go-jose/go-jose: invalid EC private key, x and y do not match d")
	}

	return priv, nil
}

func fromEcPrivateKey(ec *ecdsa.PrivateKey) (*rawJSONWebKey, error) {
	if ec == nil {
		return nil, fmt.Errorf("go-jose/go-jose: invalid EC private key (nil)")
	}

	raw, err := fromEcPublicKey(&ec.PublicKey)
	if err != nil {
		return nil, err
	}

	if ec.D == nil || ec.D.Sign() <= 0 || len(ec.D.Bytes()) > dSize(ec.Curve) || ec.D.Cmp(ec.Curve.Params().N) >= 0 {
		return nil, fmt.Errorf("go-jose/go-jose: invalid EC private key")
	}

	if !ecPrivateKeyMatches(ec) {
		return nil, errors.New("go-jose/go-jose: invalid EC private key, x and y do not match d")
	}

	raw.D = newFixedSizeBuffer(ec.D.Bytes(), dSize(ec.Curve))

	return raw, nil
}

func ecPrivateKeyMatches(priv *ecdsa.PrivateKey) bool {
	if priv.Curve == nil || priv.X == nil || priv.Y == nil || priv.D == nil {
		return false
	}

	pub, err := priv.PublicKey.ECDH()
	if err != nil {
		return false
	}

	ecdhKey, err := priv.ECDH()
	if err != nil {
		return false
	}

	return bytes.Equal(ecdhKey.PublicKey().Bytes(), pub.Bytes())
}

// dSize returns the size in octets for the "d" member of an elliptic curve
// private key.
// The length of this octet string MUST be ceiling(log-base-2(n)/8)
// octets (where n is the order of the curve).
// https://tools.ietf.org/html/rfc7518#section-6.2.2.1
// dSize returns the octet length of a private key value on the given curve. RFC 7518 Section 6.2.2.1 defines it
// as ceiling(log2(n)/8), where n is the order of the group rather than the prime of the underlying field. The two
// have the same bit length on every curve this package supports, so the distinction is one of derivation.
func dSize(curve elliptic.Curve) int {
	order := curve.Params().N
	bitLen := order.BitLen()

	size := bitLen / 8
	if bitLen%8 != 0 {
		size++
	}

	return size
}

func fromSymmetricKey(key []byte) (*rawJSONWebKey, error) {
	if len(key) == 0 {
		return nil, errors.New("go-jose/go-jose: invalid OCT (symmetric) key, key is empty")
	}

	return &rawJSONWebKey{
		Kty: ktyOct,
		K:   newBuffer(key),
	}, nil
}

func (key rawJSONWebKey) symmetricKey() ([]byte, error) {
	// An empty "k" is no key at all, and would marshal back out without the member.
	if key.K == nil || len(key.K.bytes()) == 0 {
		return nil, fmt.Errorf("go-jose/go-jose: invalid OCT (symmetric) key, missing k value")
	}

	return key.K.bytes(), nil
}

var (
	// ErrJWKSKidNotFound is returned when a JWKS does not contain a JWK with a
	// key ID which matches one in the provided tokens headers.
	ErrJWKSKidNotFound = errors.New("go-jose/go-jose: JWK with matching kid not found in JWK Set")
)

// Key usage values for the "use" JWK member, per RFC 7517 Section 4.2.
const (
	jwkUseSignature  = "sig"
	jwkUseEncryption = "enc"
)

var (
	jwkOpsSign   = []string{keyOpSign}
	jwkOpsVerify = []string{keyOpVerify}
)

func jweKeyOps(alg KeyAlgorithm, encrypt bool) []string {
	switch alg {
	case DIRECT, HPKE_0, HPKE_1, HPKE_2, HPKE_3, HPKE_4, HPKE_7:
		if encrypt {
			return []string{keyOpEncrypt}
		}

		return []string{keyOpDecrypt}
	case ECDH_ES, ECDH_ES_A128KW, ECDH_ES_A192KW, ECDH_ES_A256KW, PBES2_HS256_A128KW, PBES2_HS384_A192KW, PBES2_HS512_A256KW:
		return []string{keyOpDeriveKey}
	default:
		if encrypt {
			return []string{keyOpWrapKey}
		}

		return []string{keyOpUnwrapKey}
	}
}

var jwkKeyOpsUse = map[string]string{
	keyOpSign:      jwkUseSignature,
	keyOpVerify:    jwkUseSignature,
	keyOpEncrypt:   jwkUseEncryption,
	keyOpDecrypt:   jwkUseEncryption,
	keyOpWrapKey:   jwkUseEncryption,
	keyOpUnwrapKey: jwkUseEncryption,
	keyOpDeriveKey: jwkUseEncryption,
	"deriveBits":   jwkUseEncryption,
}

func checkKeyOps(use string, keyOps []string) error {
	if keyOps != nil && len(keyOps) == 0 {
		return errors.New("go-jose/go-jose: invalid JWK, key_ops must list at least one operation")
	}

	seen := make(map[string]struct{}, len(keyOps))

	for _, op := range keyOps {
		if op == "" {
			return errors.New("go-jose/go-jose: invalid JWK, key_ops values must be non-empty strings")
		}

		if _, ok := seen[op]; ok {
			return fmt.Errorf("go-jose/go-jose: invalid JWK, duplicate key_ops value %q", op)
		}

		seen[op] = struct{}{}

		if opUse, ok := jwkKeyOpsUse[op]; ok && (use == jwkUseSignature || use == jwkUseEncryption) && opUse != use {
			return fmt.Errorf("go-jose/go-jose: invalid JWK, key_ops value %q is inconsistent with use %q", op, use)
		}
	}

	return nil
}

// tryJWKS returns the keys which may be used to process a message with the given header. When the supplied key is
// not a JWK Set it is the sole candidate and is returned as is.
//
// A JWK Set may hold more than one key under a single "kid": RFC 7517 Section 4.5 only recommends that key IDs be
// distinct, so a set which reuses one across an encryption key and a signing key, or across two algorithms, is
// well formed. Candidates are therefore narrowed by the "use" and "alg" members of each JWK rather than resolved
// to a single key here, and the caller tries each in turn.
//
// The enc parameter is the content encryption algorithm of a JWE, and is empty for a JWS.
func tryJWKS(key any, header Header, enc ContentEncryption, use string, ops []string) ([]any, error) {
	var jwks JSONWebKeySet

	switch jwksType := key.(type) {
	case *JSONWebKeySet:
		if jwksType == nil {
			return nil, ErrUnsupportedKeyType
		}

		jwks = *jwksType
	case JSONWebKeySet:
		jwks = jwksType
	default:
		// If the specified key is not a JWKS, return as is.
		if err := checkSuitableJWK(key, use, header.Algorithm, enc, ops); err != nil {
			return nil, err
		}

		return []any{key}, nil
	}

	// If no KID is specified in the header, reject.
	kid := header.KeyID
	if kid == "" {
		return nil, ErrJWKSKidNotFound
	}

	// Find the JWKs with the matching KID which are suitable for this message. If none is found, reject.
	var keys []any

	for _, jwk := range jwks.Key(kid) {
		if !jwk.suitableFor(use, header.Algorithm, enc, ops) {
			continue
		}

		keys = append(keys, jwk.Key)
	}

	if len(keys) == 0 {
		return nil, ErrJWKSKidNotFound
	}

	return keys, nil
}

func checkSuitableJWK(key any, use, alg string, enc ContentEncryption, ops []string) error {
	var jwk *JSONWebKey

	switch k := key.(type) {
	case JSONWebKey:
		jwk = &k
	case *JSONWebKey:
		jwk = k
	}

	if jwk == nil || jwk.suitableFor(use, alg, enc, ops) {
		return nil
	}

	return ErrUnsuitableKey
}

// suitableFor reports whether this key may be used for the given purpose ("sig" or "enc") and JOSE algorithm.
//
// RFC 7517 Section 4.2 and Section 4.4 make the "use" and "alg" members optional, and both are advisory rather
// than binding on the recipient. A key which omits one is therefore a candidate whatever the message asks for;
// only a key which states a purpose or an algorithm and contradicts the message is dropped.
//
// The enc parameter is the content encryption algorithm of a JWE, and is empty where there is none.
func (k JSONWebKey) suitableFor(use, alg string, enc ContentEncryption, ops []string) bool {
	if k.Use != "" && use != "" && k.Use != use {
		return false
	}

	if k.KeyOps != nil && !slices.ContainsFunc(k.KeyOps, func(op string) bool { return slices.Contains(ops, op) }) {
		return false
	}

	if k.Algorithm == "" || alg == "" || k.Algorithm == alg {
		return true
	}

	// RFC 7518 Section 4.5 has "dir" use the key as the content encryption key, so the algorithm it is intended for
	// may be the "enc" of the message, as RFC 7520 Section 5.6 has it. With any other "alg" the key does not encrypt
	// the content.
	if alg == string(DIRECT) && enc != "" && k.Algorithm == string(enc) {
		return true
	}

	// RFC 9864 Section 4.1.1 registers "Ed25519" as a fully specified alternative to the polymorphic "EdDSA".
	// The two name one operation, so a key published under either identifier serves a message declaring the
	// other; see isEdDSAAlg, which the signing paths share.
	return isEdDSAAlg(SignatureAlgorithm(k.Algorithm)) && isEdDSAAlg(SignatureAlgorithm(alg))
}

var weakEd25519PublicKeys = map[[ed25519.PublicKeySize]byte]struct{}{
	{
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}: {},
	{
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80,
	}: {},
	{
		0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}: {},
	{
		0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80,
	}: {},
	{
		0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0,
		0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
		0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39,
		0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05,
	}: {},
	{
		0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0,
		0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
		0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39,
		0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x85,
	}: {},
	{
		0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f,
		0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
		0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6,
		0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a,
	}: {},
	{
		0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f,
		0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
		0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6,
		0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0xfa,
	}: {},
	{
		0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
	}: {},
	{
		0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	}: {},
	{
		0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
	}: {},
	{
		0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	}: {},
	{
		0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
	}: {},
	{
		0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	}: {},
}

// validateEd25519PublicKey rejects an Ed25519 public key which is not the 32 octets RFC 8037 Section 2 requires, or
// which is one of the low-order encodings. A low-order key is not rejected by Go's verifier, yet a signature over any
// payload can be produced for it without possession of a private key.
func validateEd25519PublicKey(publicKey ed25519.PublicKey) error {
	if len(publicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("go-jose/go-jose: invalid Ed25519 public key, wrong length for x")
	}

	var encoded [ed25519.PublicKeySize]byte

	copy(encoded[:], publicKey)

	if _, ok := weakEd25519PublicKeys[encoded]; ok {
		return errors.New("go-jose/go-jose: invalid Ed25519 public key, low-order point")
	}

	return nil
}

// validateEd25519PrivateKey rejects an Ed25519 private key which is not the 64 octets crypto/ed25519 requires.
// Signing with any other length panics rather than returning an error.
func validateEd25519PrivateKey(privateKey ed25519.PrivateKey) error {
	if len(privateKey) != ed25519.PrivateKeySize {
		return errors.New("go-jose/go-jose: invalid Ed25519 private key, wrong length")
	}

	if !ed25519HalvesMatch(privateKey) {
		return errors.New("go-jose/go-jose: invalid Ed25519 private key, public half does not match the seed")
	}

	return nil
}
