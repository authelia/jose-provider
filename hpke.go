// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"bytes"
	"crypto/hpke"
	"errors"
	"fmt"
)

// hpkeKEM returns the KEM of an HPKE Key Encryption algorithm. Every one of them pairs its KEM with SHAKE256 and
// AES-256-GCM; see hpkeKDF and hpkeAEAD.
func hpkeKEM(alg KeyAlgorithm) (hpke.KEM, bool) {
	switch alg {
	case HPKE_8_KE:
		return hpke.MLKEM768P256(), true
	case HPKE_9_KE:
		return hpke.MLKEM768X25519(), true
	case HPKE_10_KE:
		return hpke.MLKEM1024P384(), true
	case HPKE_12_KE:
		return hpke.MLKEM768(), true
	case HPKE_13_KE:
		return hpke.MLKEM1024(), true
	default:
		return nil, false
	}
}

func hpkeKDF() hpke.KDF { return hpke.SHAKE256() }

func hpkeAEAD() hpke.AEAD { return hpke.AES256GCM() }

// isHPKE reports whether alg is one of the HPKE Key Encryption algorithms this package implements.
func isHPKE(alg KeyAlgorithm) bool {
	_, ok := hpkeKEM(alg)

	return ok
}

// checkHPKEAlg reports whether a key belonging to kem may be used under alg.
func checkHPKEAlg(alg KeyAlgorithm, kem hpke.KEM) error {
	want, ok := hpkeKEM(alg)
	if !ok || want.ID() != kem.ID() {
		return ErrUnsupportedAlgorithm
	}

	return nil
}

// isQuantumResistant reports whether a CEK encrypted under alg stays confidential against a quantum computer.
func isQuantumResistant(alg KeyAlgorithm) bool {
	switch alg {
	case A128KW, A192KW, A256KW,
		A128GCMKW, A192GCMKW, A256GCMKW,
		PBES2_HS256_A128KW, PBES2_HS384_A192KW, PBES2_HS512_A256KW:
		return true
	default:
		return isHPKE(alg)
	}
}

// checkQuantumResistantRecipients rejects a post-quantum recipient alongside one that is not quantum-resistant.
//
// draft-ietf-jose-hpke-pq-pqt-02 Section 5 requires every recipient to use a quantum-resistant algorithm when any of
// them uses one of the algorithms it defines. They all receive the same CEK, so an adversary who records the message
// only has to break the weakest of them.
func checkQuantumResistantRecipients(recipients []Recipient) error {
	var pq, traditional KeyAlgorithm

	for _, recipient := range recipients {
		switch {
		case isHPKE(recipient.Algorithm):
			pq = recipient.Algorithm
		case !isQuantumResistant(recipient.Algorithm):
			traditional = recipient.Algorithm
		}
	}

	if pq != "" && traditional != "" {
		return fmt.Errorf("go-jose/go-jose: key algorithm '%s' is not quantum-resistant and cannot be combined with '%s'", traditional, pq)
	}

	return nil
}

// hpkeRecipientInfo builds the Recipient_structure of draft-ietf-jose-hpke-encrypt-22 Section 6.1, which is the HPKE
// info parameter and binds the encrypted CEK to the content encryption algorithm. The recipient_extra_info field is
// always empty.
func hpkeRecipientInfo(enc ContentEncryption) []byte {
	return []byte("JOSE-HPKE rcpt\xff" + string(enc) + "\xff")
}

// hpkeKeyEncrypter encrypts a CEK to an HPKE public key.
type hpkeKeyEncrypter struct {
	publicKey  hpke.PublicKey
	contentAlg ContentEncryption
}

// hpkeKeyDecrypter decrypts a CEK with an HPKE private key.
type hpkeKeyDecrypter struct {
	privateKey hpke.PrivateKey
}

// newHPKERecipient creates a recipient for an HPKE public key. The caller has to set contentAlg on the key encrypter
// before it is used.
func newHPKERecipient(alg KeyAlgorithm, publicKey hpke.PublicKey) (recipientKeyInfo, error) {
	if err := checkHPKEAlg(alg, publicKey.KEM()); err != nil {
		return recipientKeyInfo{}, err
	}

	return recipientKeyInfo{
		keyAlg:       alg,
		keyEncrypter: &hpkeKeyEncrypter{publicKey: publicKey},
	}, nil
}

func (ctx *hpkeKeyEncrypter) encryptKey(cek []byte, alg KeyAlgorithm) (recipientInfo, error) {
	if err := checkHPKEAlg(alg, ctx.publicKey.KEM()); err != nil {
		return recipientInfo{}, err
	}

	if ctx.contentAlg == "" {
		return recipientInfo{}, errors.New("go-jose/go-jose: missing content encryption algorithm")
	}

	encapsulated, sender, err := hpke.NewSender(ctx.publicKey, hpkeKDF(), hpkeAEAD(), hpkeRecipientInfo(ctx.contentAlg))
	if err != nil {
		return recipientInfo{}, err
	}

	encryptedKey, err := sender.Seal(nil, cek)
	if err != nil {
		return recipientInfo{}, err
	}

	header := &rawHeader{}

	if err = header.set(headerEK, newBuffer(encapsulated)); err != nil {
		return recipientInfo{}, err
	}

	return recipientInfo{
		encryptedKey: encryptedKey,
		header:       header,
	}, nil
}

func (ctx *hpkeKeyDecrypter) decryptKey(headers rawHeader, recipient *recipientInfo, _ keyGenerator) ([]byte, error) {
	if recipient == nil {
		return nil, errors.New("go-jose/go-jose: missing recipient")
	}

	if err := checkHPKEAlg(headers.getAlgorithm(), ctx.privateKey.KEM()); err != nil {
		return nil, err
	}

	// The presence of "psk_id" selects the HPKE mode, so it cannot be ignored.
	if headers.isSet(headerPSKID) {
		return nil, errors.New("go-jose/go-jose: the HPKE pre-shared key mode is not supported")
	}

	encapsulated, err := headers.getEK()
	if err != nil {
		return nil, errors.New("go-jose/go-jose: invalid ek header")
	}

	if encapsulated == nil {
		return nil, errors.New("go-jose/go-jose: missing ek header")
	}

	receiver, err := hpke.NewRecipient(encapsulated.bytes(), ctx.privateKey, hpkeKDF(), hpkeAEAD(), hpkeRecipientInfo(headers.getEncryption()))
	if err != nil {
		return nil, ErrCryptoFailure
	}

	cek, err := receiver.Open(nil, recipient.encryptedKey)
	if err != nil {
		return nil, ErrCryptoFailure
	}

	return cek, nil
}

// hpkePublicOf returns the public half of an HPKE key, and reports whether key was an HPKE key at all.
func hpkePublicOf(key any) (hpke.PublicKey, bool) {
	switch k := key.(type) {
	case hpke.PublicKey:
		return k, true
	case hpke.PrivateKey:
		return k.PublicKey(), true
	default:
		return nil, false
	}
}

// hpkeJWKPublic returns the public half of the HPKE key of a JWK, having checked it against the JWK's algorithm. The
// second return value reports whether the JWK holds an HPKE key at all.
//
// An HPKE key only identifies its KEM, and the draft gives each KEM both an Integrated Encryption and a Key Encryption
// algorithm. The "alg" which AKP requires therefore has to come from the caller, rather than be derived from the key
// as it is for ML-DSA.
func hpkeJWKPublic(k *JSONWebKey) (hpke.PublicKey, bool, error) {
	pub, ok := hpkePublicOf(k.Key)
	if !ok {
		return nil, false, nil
	}

	if k.Algorithm == "" {
		return nil, true, errors.New("go-jose/go-jose: a JWK holding an HPKE key requires an algorithm")
	}

	if err := checkHPKEAlg(KeyAlgorithm(k.Algorithm), pub.KEM()); err != nil {
		return nil, true, fmt.Errorf("go-jose/go-jose: JWK algorithm %q does not match the HPKE key: %w", k.Algorithm, err)
	}

	return pub, true, nil
}

// hpkeRawJWK converts a JWK holding an HPKE key to its AKP representation.
func hpkeRawJWK(k *JSONWebKey) (*rawJSONWebKey, bool, error) {
	pub, ok, err := hpkeJWKPublic(k)
	if !ok || err != nil {
		return nil, ok, err
	}

	raw := &rawJSONWebKey{
		Kty: "AKP",
		Alg: k.Algorithm,
		Pub: newBuffer(pub.Bytes()),
	}

	if priv, ok := k.Key.(hpke.PrivateKey); ok {
		// This fails for a key held in hardware, which has no serialization.
		data, err := priv.Bytes()
		if err != nil {
			return nil, true, fmt.Errorf("go-jose/go-jose: cannot serialize HPKE private key: %w", err)
		}

		raw.Priv = newBuffer(data)
	}

	return raw, true, nil
}

// hpkeParseJWK builds an HPKE key from an AKP JWK whose "alg" is an HPKE Key Encryption algorithm.
func hpkeParseJWK(raw *rawJSONWebKey) (any, error) {
	kem, ok := hpkeKEM(KeyAlgorithm(raw.Alg))
	if !ok {
		return nil, ErrUnsupportedKeyType
	}

	if raw.Pub == nil {
		return nil, errors.New("go-jose/go-jose: invalid AKP key, missing pub value")
	}

	if raw.Priv == nil {
		publicKey, err := kem.NewPublicKey(raw.Pub.bytes())
		if err != nil {
			return nil, fmt.Errorf("go-jose/go-jose: invalid AKP public key: %w", err)
		}

		return publicKey, nil
	}

	privateKey, err := kem.NewPrivateKey(raw.Priv.bytes())
	if err != nil {
		return nil, fmt.Errorf("go-jose/go-jose: invalid AKP private key: %w", err)
	}

	if !bytes.Equal(raw.Pub.bytes(), privateKey.PublicKey().Bytes()) {
		return nil, errors.New("go-jose/go-jose: invalid AKP key, pub does not match the public key derived from priv")
	}

	return privateKey, nil
}

// hpkeThumbprintInput builds the JWK Thumbprint input for a JWK holding an HPKE key. A private key thumbprints as its
// public half.
func hpkeThumbprintInput(k *JSONWebKey) (string, bool, error) {
	pub, ok, err := hpkeJWKPublic(k)
	if !ok || err != nil {
		return "", ok, err
	}

	return akpThumbprintInput(k.Algorithm, pub.Bytes()), true, nil
}
