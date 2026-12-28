// SPDX-FileCopyrightText: 2018 Square Inc.
// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"fmt"
)

// OpaqueSigner is an interface that supports signing payloads with opaque
// private key(s). Private key operations performed by implementers may, for
// example, occur in a hardware module. An OpaqueSigner may rotate signing keys
// transparently to the user of this interface.
type OpaqueSigner interface {
	// Public returns the public key of the current signing key. A key which
	// verification would refuse, such as an RSA key of a size
	// which the Limits of the SignerOptions do not permit, or an ECDSA key on a curve other than the one the algorithm requires, is
	// refused when the signer is created and each time it signs.
	Public() *JSONWebKey
	// Algs returns a list of supported signing algorithms.
	Algs() []SignatureAlgorithm
	// SignPayload signs a payload with the current signing key using the given
	// algorithm.
	SignPayload(payload []byte, alg SignatureAlgorithm) ([]byte, error)
}

type opaqueSigner struct {
	signer OpaqueSigner
	limits Limits
}

func newOpaqueSigner(alg SignatureAlgorithm, signer OpaqueSigner, limits Limits) (recipientSigInfo, error) {
	var algSupported bool

	for _, salg := range signer.Algs() {
		if alg == salg {
			algSupported = true
			break
		}
	}

	if !algSupported {
		return recipientSigInfo{}, ErrUnsupportedAlgorithm
	}

	pk := signer.Public()
	if pk != nil && !pk.IsPublic() {
		return recipientSigInfo{}, ErrNotPublic
	}

	if err := checkOpaquePublicKey(pk, alg, limits); err != nil {
		return recipientSigInfo{}, err
	}

	return recipientSigInfo{
		sigAlg:    alg,
		publicKey: signer.Public,
		signer: &opaqueSigner{
			signer: signer,
			limits: limits,
		},
	}, nil
}

func checkOpaquePublicKey(pk *JSONWebKey, alg SignatureAlgorithm, limits Limits) error {
	if pk == nil {
		return nil
	}

	switch key := pk.Key.(type) {
	case *rsa.PublicKey:
		switch alg {
		case RS256, RS384, RS512, PS256, PS384, PS512:
		default:
			return ErrUnsupportedAlgorithm
		}

		return checkRSAPublicKey(key, limits)
	case *ecdsa.PublicKey:
		curve, _, ok := ecdsaAlgCurve(alg)
		if !ok || key == nil {
			return ErrUnsupportedAlgorithm
		}

		if key.Curve != curve {
			return fmt.Errorf("go-jose/go-jose: %s requires the %s curve", alg, curve.Params().Name)
		}
	case ed25519.PublicKey:
		if !isEdDSAAlg(alg) {
			return ErrUnsupportedAlgorithm
		}

		return validateEd25519PublicKey(key)
	case *ecdh.PublicKey:
		// X25519 is a key agreement curve, which no signature algorithm uses.
		return ErrUnsupportedAlgorithm
	}

	return nil
}

func (o *opaqueSigner) signPayload(payload []byte, alg SignatureAlgorithm) (Signature, error) {
	if err := checkOpaquePublicKey(o.signer.Public(), alg, o.limits); err != nil {
		return Signature{}, err
	}

	out, err := o.signer.SignPayload(payload, alg)
	if err != nil {
		return Signature{}, err
	}

	return Signature{
		Signature: out,
		protected: &rawHeader{},
	}, nil
}

// OpaqueVerifier is an interface that supports verifying payloads with opaque
// public key(s). An OpaqueSigner may rotate signing keys transparently to the
// user of this interface.
type OpaqueVerifier interface {
	VerifyPayload(payload []byte, signature []byte, alg SignatureAlgorithm) error
}

type opaqueVerifier struct {
	verifier OpaqueVerifier
}

func (o *opaqueVerifier) verifyPayload(payload []byte, signature []byte, alg SignatureAlgorithm) error {
	return o.verifier.VerifyPayload(payload, signature, alg)
}

// OpaqueKeyEncrypter is an interface that supports encrypting keys with an opaque key.
//
// Note: this cannot currently be implemented outside this package because of its
// unexported method.
type OpaqueKeyEncrypter interface {
	// KeyID returns the kid.
	KeyID() string
	// Algs returns a list of supported key encryption algorithms.
	Algs() []KeyAlgorithm
	// encryptKey encrypts the CEK using the given algorithm.
	encryptKey(cek []byte, alg KeyAlgorithm) (recipientInfo, error)
}

type opaqueKeyEncrypter struct {
	encrypter OpaqueKeyEncrypter
}

func newOpaqueKeyEncrypter(alg KeyAlgorithm, encrypter OpaqueKeyEncrypter) (recipientKeyInfo, error) {
	var algSupported bool

	for _, salg := range encrypter.Algs() {
		if alg == salg {
			algSupported = true
			break
		}
	}

	if !algSupported {
		return recipientKeyInfo{}, ErrUnsupportedAlgorithm
	}

	return recipientKeyInfo{
		keyID:  encrypter.KeyID(),
		keyAlg: alg,
		keyEncrypter: &opaqueKeyEncrypter{
			encrypter: encrypter,
		},
	}, nil
}

func (oke *opaqueKeyEncrypter) encryptKey(cek []byte, alg KeyAlgorithm) (recipientInfo, error) {
	return oke.encrypter.encryptKey(cek, alg)
}

// OpaqueKeyDecrypter is an interface that supports decrypting keys with an opaque key.
type OpaqueKeyDecrypter interface {
	DecryptKey(encryptedKey []byte, header Header) ([]byte, error)
}

type opaqueKeyDecrypter struct {
	decrypter OpaqueKeyDecrypter
	limits    Limits
}

func (okd *opaqueKeyDecrypter) decryptKey(headers rawHeader, recipient *recipientInfo, generator keyGenerator) ([]byte, error) {
	mergedHeaders := rawHeader{}
	mergedHeaders.merge(&headers)
	mergedHeaders.merge(recipient.header)

	header, err := mergedHeaders.sanitized(okd.limits)
	if err != nil {
		return nil, err
	}

	return okd.decrypter.DecryptKey(recipient.encryptedKey, header)
}
