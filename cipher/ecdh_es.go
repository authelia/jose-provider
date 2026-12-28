// SPDX-FileCopyrightText: 2014 Square Inc.
// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package josecipher

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"encoding/binary"
	"errors"
)

// maxECDHESKeySize is the largest key, in bytes, which the ECDH-ES functions derive.
const maxECDHESKeySize = 1 << 16

// DeriveECDHES derives a shared encryption key using ECDH/ConcatKDF as described in JWE/JWA.
// It is an error to call this function with a private/public key that are not on the same
// curve. Callers must ensure that the keys are valid before calling this function. Output
// size may be at most 1<<16 bytes (64 KiB).
func DeriveECDHES(alg string, apuData, apvData []byte, priv *ecdsa.PrivateKey, pub *ecdsa.PublicKey, size int) []byte {
	if size > maxECDHESKeySize {
		panic("ECDH-ES output size too large, must be less than or equal to 1<<16")
	}

	ecdhPub, err := pub.ECDH()
	if err != nil {
		panic("invalid public key")
	}

	ecdhPriv, err := priv.ECDH()
	if err != nil {
		panic("invalid private key")
	}

	// The shared secret is returned at the full width of the coordinate, so unlike a big.Int it needs no padding
	// before the key derivation.
	zBytes, err := ecdhPriv.ECDH(ecdhPub)
	if err != nil {
		panic("public key not on same curve as private key")
	}

	return deriveECDHES(alg, apuData, apvData, zBytes, size)
}

// DeriveECDHESKey is DeriveECDHES for the keys of the crypto/ecdh package, which include those on the X25519 curve
// that RFC 8037 adds to ECDH-ES. It returns an error where DeriveECDHES panics, as whether an X25519 public key is
// usable is only known once the shared secret is computed: one of low order produces the all-zero secret,
// which is rejected as RFC 7748 Section 6.1 permits.
func DeriveECDHESKey(alg string, apuData, apvData []byte, priv *ecdh.PrivateKey, pub *ecdh.PublicKey, size int) ([]byte, error) {
	if size < 0 || size > maxECDHESKeySize {
		return nil, errors.New("go-jose/go-jose: invalid ECDH-ES output size")
	}

	if priv == nil || priv.Curve() == nil {
		return nil, errors.New("go-jose/go-jose: invalid ECDH private key")
	}

	if pub == nil || pub.Curve() == nil {
		return nil, errors.New("go-jose/go-jose: invalid ECDH public key")
	}

	zBytes, err := priv.ECDH(pub)
	if err != nil {
		return nil, err
	}

	return deriveECDHES(alg, apuData, apvData, zBytes, size), nil
}

// deriveECDHES applies the Concat KDF to the shared secret, as described in RFC 7518 Section 4.6.2.
func deriveECDHES(alg string, apuData, apvData, zBytes []byte, size int) []byte {
	// algId, partyUInfo, partyVInfo inputs must be prefixed with the length.
	algID := lengthPrefixed([]byte(alg))
	ptyUInfo := lengthPrefixed(apuData)
	ptyVInfo := lengthPrefixed(apvData)

	// suppPubInfo is the encoded length of the output size in bits.
	supPubInfo := make([]byte, 4)
	binary.BigEndian.PutUint32(supPubInfo, uint32(size)*8) //nolint:gosec // G115: the size of a key.

	reader := NewConcatKDF(crypto.SHA256, zBytes, algID, ptyUInfo, ptyVInfo, supPubInfo, []byte{})
	key := make([]byte, size)

	// Read on the KDF will never fail.
	_, _ = reader.Read(key)

	return key
}

func lengthPrefixed(data []byte) []byte {
	out := make([]byte, len(data)+4)
	binary.BigEndian.PutUint32(out, uint32(len(data))) //nolint:gosec // G115: the format has 32 bits for the length of data in memory.
	copy(out[4:], data)

	return out
}
