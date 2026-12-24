// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"errors"
	"fmt"

	josecipher "authelia.com/provider/jose/cipher"
	"authelia.com/provider/jose/internal/json"
)

const (
	crvX25519  = "X25519"
	x25519Size = 32
)

// validateX25519PublicKey rejects a key which is nil, is the zero value, or belongs to another curve. The NIST curves
// are represented by *ecdsa.PublicKey, so that each kind of JWK has exactly one Go type.
func validateX25519PublicKey(publicKey *ecdh.PublicKey) error {
	if publicKey == nil {
		return errors.New("go-jose/go-jose: invalid X25519 public key (nil)")
	}

	if publicKey.Curve() != ecdh.X25519() {
		return fmt.Errorf("%w: an ECDH key must use X25519", ErrUnsupportedEllipticCurve)
	}

	return nil
}

// validateX25519PrivateKey is validateX25519PublicKey for a private key.
func validateX25519PrivateKey(privateKey *ecdh.PrivateKey) error {
	if privateKey == nil {
		return errors.New("go-jose/go-jose: invalid X25519 private key (nil)")
	}

	if privateKey.Curve() != ecdh.X25519() {
		return fmt.Errorf("%w: an ECDH key must use X25519", ErrUnsupportedEllipticCurve)
	}

	return nil
}

func (key rawJSONWebKey) x25519PublicKey() (*ecdh.PublicKey, error) {
	if key.X == nil {
		return nil, errors.New("go-jose/go-jose: invalid X25519 key, missing x value")
	}

	// RFC 7748 Section 5 encodes both a public key and a private key as 32 octets.
	if len(key.X.bytes()) != x25519Size {
		return nil, errors.New("go-jose/go-jose: invalid X25519 key, wrong length for x")
	}

	publicKey, err := ecdh.X25519().NewPublicKey(key.X.bytes())
	if err != nil {
		return nil, fmt.Errorf("go-jose/go-jose: invalid X25519 key: %w", err)
	}

	return publicKey, nil
}

func (key rawJSONWebKey) x25519PrivateKey() (*ecdh.PrivateKey, error) {
	publicKey, err := key.x25519PublicKey()
	if err != nil {
		return nil, err
	}

	if key.D == nil {
		return nil, errors.New("go-jose/go-jose: invalid X25519 private key, missing d value")
	}

	if len(key.D.bytes()) != x25519Size {
		return nil, errors.New("go-jose/go-jose: invalid X25519 private key, wrong length for d")
	}

	privateKey, err := ecdh.X25519().NewPrivateKey(key.D.bytes())
	if err != nil {
		return nil, fmt.Errorf("go-jose/go-jose: invalid X25519 private key: %w", err)
	}

	if !bytes.Equal(privateKey.PublicKey().Bytes(), publicKey.Bytes()) {
		return nil, errors.New("go-jose/go-jose: invalid X25519 private key, x does not match d")
	}

	return privateKey, nil
}

func fromX25519PublicKey(publicKey *ecdh.PublicKey) (*rawJSONWebKey, error) {
	if err := validateX25519PublicKey(publicKey); err != nil {
		return nil, err
	}

	return &rawJSONWebKey{
		Kty: "OKP",
		Crv: crvX25519,
		X:   newBuffer(publicKey.Bytes()),
	}, nil
}

func fromX25519PrivateKey(privateKey *ecdh.PrivateKey) (*rawJSONWebKey, error) {
	if err := validateX25519PrivateKey(privateKey); err != nil {
		return nil, err
	}

	raw, err := fromX25519PublicKey(privateKey.PublicKey())
	if err != nil {
		return nil, err
	}

	raw.D = newBuffer(privateKey.Bytes())

	return raw, nil
}

func x25519ThumbprintInput(publicKey *ecdh.PublicKey) (string, error) {
	if err := validateX25519PublicKey(publicKey); err != nil {
		return "", err
	}

	return fmt.Sprintf(okpThumbprintTemplate, crvX25519, newBuffer(publicKey.Bytes()).base64()), nil
}

// x25519KeyEncrypter encrypts a CEK to an X25519 public key with ECDH-ES.
type x25519KeyEncrypter struct {
	publicKey *ecdh.PublicKey
	apuData   []byte
	apvData   []byte
}

// x25519KeyGenerator is the key generator for ECDH-ES with X25519.
type x25519KeyGenerator struct {
	size      int
	algID     string
	apuData   []byte
	apvData   []byte
	publicKey *ecdh.PublicKey
}

// x25519KeyDecrypter recovers a CEK with an X25519 private key, using ECDH-ES or HPKE.
type x25519KeyDecrypter struct {
	privateKey *ecdh.PrivateKey
}

// newX25519Recipient creates recipientKeyInfo based on the given key.
func newX25519Recipient(keyAlg KeyAlgorithm, publicKey *ecdh.PublicKey) (recipientKeyInfo, error) {
	switch keyAlg {
	case ECDH_ES, ECDH_ES_A128KW, ECDH_ES_A192KW, ECDH_ES_A256KW:
	default:
		return recipientKeyInfo{}, ErrUnsupportedAlgorithm
	}

	if err := validateX25519PublicKey(publicKey); err != nil {
		return recipientKeyInfo{}, err
	}

	return recipientKeyInfo{
		keyAlg:       keyAlg,
		keyEncrypter: &x25519KeyEncrypter{publicKey: publicKey},
	}, nil
}

func (ctx *x25519KeyEncrypter) setPartyInfo(apuData, apvData []byte) {
	ctx.apuData, ctx.apvData = apuData, apvData
}

func (ctx *x25519KeyEncrypter) encryptKey(cek []byte, alg KeyAlgorithm) (recipientInfo, error) {
	return ecdhESEncryptKey(cek, alg, func(algID string, size int) keyGenerator {
		return x25519KeyGenerator{
			size:      size,
			algID:     algID,
			apuData:   ctx.apuData,
			apvData:   ctx.apvData,
			publicKey: ctx.publicKey,
		}
	})
}

func (ctx x25519KeyGenerator) keySize() int {
	return ctx.size
}

func (ctx x25519KeyGenerator) genKey() ([]byte, rawHeader, error) {
	if err := validateX25519PublicKey(ctx.publicKey); err != nil {
		return nil, nil, err
	}

	ephemeral, err := ecdh.X25519().GenerateKey(randReader)
	if err != nil {
		return nil, nil, err
	}

	// This fails for a low-order public key, which produces the all-zero shared secret; see RFC 7748 Section 6.1.
	key, err := josecipher.DeriveECDHESKey(ctx.algID, ctx.apuData, ctx.apvData, ephemeral, ctx.publicKey, ctx.size)
	if err != nil {
		return nil, nil, fmt.Errorf("go-jose/go-jose: invalid X25519 public key: %w", err)
	}

	epk, err := json.Marshal(&JSONWebKey{Key: ephemeral.PublicKey()})
	if err != nil {
		return nil, nil, err
	}

	return key, rawHeader{headerEPK: makeRawMessage(epk)}, nil
}

func (ctx *x25519KeyDecrypter) decryptKey(headers rawHeader, recipient *recipientInfo, generator keyGenerator) ([]byte, error) {
	if recipient == nil {
		return nil, errors.New("go-jose/go-jose: missing recipient")
	}

	if err := validateX25519PrivateKey(ctx.privateKey); err != nil {
		return nil, err
	}

	if isHPKE(headers.getAlgorithm()) {
		hpkeKey, err := hpke.NewDHKEMPrivateKey(ctx.privateKey)
		if err != nil {
			return nil, fmt.Errorf("go-jose/go-jose: invalid X25519 private key: %w", err)
		}

		return (&hpkeKeyDecrypter{privateKey: hpkeKey}).decryptKey(headers, recipient, generator)
	}

	epk, err := headers.getEPK()
	if err != nil {
		return nil, errors.New("go-jose/go-jose: invalid epk header")
	}

	if epk == nil {
		return nil, errors.New("go-jose/go-jose: missing epk header")
	}

	publicKey, ok := epk.Key.(*ecdh.PublicKey)
	if !ok || validateX25519PublicKey(publicKey) != nil {
		return nil, errors.New("go-jose/go-jose: invalid public key in epk header")
	}

	return ecdhESDecryptKey(headers, recipient, generator, func(algID string, apuData, apvData []byte, size int) ([]byte, error) {
		key, err := josecipher.DeriveECDHESKey(algID, apuData, apvData, ctx.privateKey, publicKey, size)
		if err != nil {
			return nil, errors.New("go-jose/go-jose: invalid public key in epk header")
		}

		return key, nil
	})
}
