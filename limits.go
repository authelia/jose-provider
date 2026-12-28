// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
)

// The limits which apply when a field of [Limits] is not set.
const (
	// DefaultMinRSAModulusBits is the size RFC 7518 Sections 3.3, 3.5, 4.2 and 4.3 require.
	DefaultMinRSAModulusBits = 2048

	// DefaultMaxRSAModulusBits is the limit crypto/tls has. RFC 7518 has no maximum.
	DefaultMaxRSAModulusBits = 8192

	// DefaultMaxCertificateChainDepth is well above any chain a real PKI issues. Neither RFC 7515 Section 4.1.6 nor
	// RFC 5280 gives a limit.
	DefaultMaxCertificateChainDepth = 10

	// DefaultMaxSignatures is the default for [Limits.MaxSignatures].
	DefaultMaxSignatures = 32

	// DefaultMaxRecipients is the default for [Limits.MaxRecipients].
	DefaultMaxRecipients = 32

	// DefaultMaxRSADecryptions is the default for [Limits.MaxRSADecryptions], unless [Limits.MaxRecipients] is larger.
	DefaultMaxRSADecryptions = 32
)

// Limits bounds the keys, certificates and messages which are accepted. A field which is zero or negative has its default,
// so the zero value is the default limits and only the fields which differ need to be set.
//
// They are chosen for each use. [SignerOptions], [EncrypterOptions] and [JSONWebKeySetOptions] have a field for them, and
// other functions accept [WithLimits]. The limits a message was parsed or created with also apply to verifying or
// decrypting it, and to [Header.Certificates] for its headers. They are never kept by a key, so a key parsed with different
// limits is subject to the defaults wherever it is used without them.
type Limits struct {
	// MinRSAModulusBits and MaxRSAModulusBits are the smallest and largest RSA modulus sizes, in bits. They apply to public
	// and private keys alike, however the key was obtained, and to the certificates of a chain. They do not apply to a key
	// which only an [OpaqueVerifier], [OpaqueKeyEncrypter] or [OpaqueKeyDecrypter] can see, and the minimum does not apply
	// to the certificates of a JWK, which are not used to decide whether its key is trusted.
	//
	// A minimum lower than the default permits keys which do not conform to RFC 7518. The crypto/rsa package separately
	// refuses to use a key smaller than 1024 bits.
	//
	// An error for a key outside of these matches both [ErrInvalidKeySize] and [ErrUnsupportedKeyType] with [errors.Is].
	MinRSAModulusBits int
	MaxRSAModulusBits int

	// MaxCertificateChainDepth is the largest number of certificates in a chain, whatever the type of their keys. The leaf
	// and the root both count towards it. It applies to an "x5c" header parameter or JWK member, and to the chains built by
	// [Header.Certificates], which can be longer than the "x5c" value they were built from.
	//
	// The certificates of a message are parsed before its signature can be checked, so this bounds the work an
	// unauthenticated sender can cause.
	MaxCertificateChainDepth int

	// MaxSignatures is the largest number of signatures in a JWS.
	MaxSignatures int

	// MaxRecipients is the largest number of recipients of a JWE.
	MaxRecipients int

	// MaxRSADecryptions is the largest number of RSA private key operations which decrypting one JWE may take. Each
	// recipient takes one for each candidate key, and the sender chooses how many recipients there are. An operation with a
	// key larger than 4096 bits counts as several, in proportion to its cost: one with an 8192-bit key counts as 8.
	//
	// The default is [DefaultMaxRSADecryptions], or MaxRecipients if that is larger. Decrypting a message which would take
	// more results in [ErrRSAWorkLimit].
	MaxRSADecryptions int
}

func limitOrDefault(limit, value int) int {
	if limit <= 0 {
		return value
	}

	return limit
}

func (l Limits) minRSAModulusBits() int {
	return limitOrDefault(l.MinRSAModulusBits, DefaultMinRSAModulusBits)
}

func (l Limits) maxRSAModulusBits() int {
	return limitOrDefault(l.MaxRSAModulusBits, DefaultMaxRSAModulusBits)
}

func (l Limits) maxCertificateChainDepth() int {
	return limitOrDefault(l.MaxCertificateChainDepth, DefaultMaxCertificateChainDepth)
}

func (l Limits) maxSignatures() int {
	return limitOrDefault(l.MaxSignatures, DefaultMaxSignatures)
}

func (l Limits) maxRecipients() int {
	return limitOrDefault(l.MaxRecipients, DefaultMaxRecipients)
}

func (l Limits) maxRSADecryptions() int {
	return limitOrDefault(l.MaxRSADecryptions, max(DefaultMaxRSADecryptions, l.maxRecipients()))
}

// withoutRSAMinimum returns limits which permit an RSA modulus of any size up to the maximum.
func (l Limits) withoutRSAMinimum() Limits {
	l.MinRSAModulusBits = 1

	return l
}

// Option changes how a single call behaves.
type Option func(*options)

type options struct {
	limits Limits
}

// WithLimits uses the given limits in place of the defaults. If it is given more than once the last one applies.
func WithLimits(limits Limits) Option {
	return func(o *options) { o.limits = limits }
}

func limitsFrom(opts []Option) Limits {
	var o options

	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}

	return o.limits
}

var (
	errRSAModulusTooSmall = fmt.Errorf("%w: %w: RSA modulus too small", ErrUnsupportedKeyType, ErrInvalidKeySize)
	errRSAModulusTooLarge = fmt.Errorf("%w: %w: RSA modulus too large", ErrUnsupportedKeyType, ErrInvalidKeySize)

	errInvalidRSAModulus = errors.New("go-jose/go-jose: invalid RSA key, n must be odd")
)

// checkRSAModulus returns an error if a modulus is not of a permitted size, or is even. The product of two odd primes is
// always odd, and crypto/rsa refuses to use a key with any other modulus.
func (l Limits) checkRSAModulus(n *big.Int) error {
	switch bits := n.BitLen(); {
	case bits < l.minRSAModulusBits():
		return errRSAModulusTooSmall
	case bits > l.maxRSAModulusBits():
		return errRSAModulusTooLarge
	case n.Bit(0) == 0:
		return errInvalidRSAModulus
	default:
		return nil
	}
}

func (l Limits) checkSignatures(count int) error {
	if limit := l.maxSignatures(); count > limit {
		return fmt.Errorf("go-jose/go-jose: too many signatures in JWS; maximum is %d", limit)
	}

	return nil
}

func (l Limits) checkRecipients(count int) error {
	if limit := l.maxRecipients(); count > limit {
		return fmt.Errorf("go-jose/go-jose: too many recipients in JWE; maximum is %d", limit)
	}

	return nil
}

func (l Limits) checkCertificateChainDepth(depth int) error {
	if limit := l.maxCertificateChainDepth(); depth > limit {
		return fmt.Errorf("go-jose/go-jose: too many certificates in chain, got %d and the limit is %d", depth, limit)
	}

	return nil
}

// checkCertificates returns an error if a chain is too long, or if any certificate in it has an RSA key which is not of a
// permitted size or is not valid in a JWK.
//
// crypto/x509 parses a certificate whatever its modulus and exponent are, and crypto/rsa only refuses one when the key is
// used, which the key of a leaf is not when its chain is verified.
func (l Limits) checkCertificates(chain []*x509.Certificate) error {
	if err := l.checkCertificateChainDepth(len(chain)); err != nil {
		return err
	}

	for _, cert := range chain {
		if pub, ok := cert.PublicKey.(*rsa.PublicKey); ok {
			if err := l.checkRSAModulus(pub.N); err != nil {
				return fmt.Errorf("go-jose/go-jose: invalid RSA key in x5c certificate: %w", err)
			}

			if !validRSAExponent(pub.E) {
				return fmt.Errorf("go-jose/go-jose: invalid RSA key in x5c certificate: %w", errInvalidRSAExponent)
			}
		}
	}

	return nil
}
