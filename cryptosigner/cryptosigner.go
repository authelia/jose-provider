/*-
 * Copyright 2018 Square Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Package cryptosigner implements an OpaqueSigner that wraps a "crypto".Signer
//
// https://godoc.org/crypto#Signer
package cryptosigner

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/asn1"
	"errors"
	"io"
	"math/big"
	"slices"

	"authelia.com/provider/jose"
)

// Opaque creates an OpaqueSigner from a "crypto".Signer
//
// Signing goes through "crypto".SignMessage. A signer which also implements "crypto".MessageSigner is given the message
// itself, the JWS signing input, and has to do any hashing the options ask for; its Sign method is not called. This
// allows for signers which can't accept a digest computed by the caller, such as some remote signing APIs. Any other
// signer has its Sign method called with the digest of the message, or with the message itself for the algorithms which
// do not pre-hash it, which are EdDSA, Ed25519, and ML-DSA.
func Opaque(s crypto.Signer) jose.OpaqueSigner {
	pk := &jose.JSONWebKey{
		Key: s.Public(),
	}
	return &cryptoSigner{signer: s, rand: rand.Reader, pk: pk}
}

type cryptoSigner struct {
	pk     *jose.JSONWebKey
	signer crypto.Signer
	rand   io.Reader
}

func (s *cryptoSigner) Public() *jose.JSONWebKey {
	return s.pk
}

func (s *cryptoSigner) Algs() []jose.SignatureAlgorithm {
	switch key := s.signer.Public().(type) {
	case ed25519.PublicKey:
		return []jose.SignatureAlgorithm{jose.Ed25519, jose.EdDSA}
	case *ecdsa.PublicKey:
		if key == nil {
			return nil
		}

		switch key.Curve {
		case elliptic.P256():
			return []jose.SignatureAlgorithm{jose.ES256}
		case elliptic.P384():
			return []jose.SignatureAlgorithm{jose.ES384}
		case elliptic.P521():
			return []jose.SignatureAlgorithm{jose.ES512}
		default:
			return nil
		}
	case *rsa.PublicKey:
		return []jose.SignatureAlgorithm{jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512}
	default:
		if algs, ok := mldsaAlgs(s.signer.Public()); ok {
			return algs
		}
		return nil
	}
}

func (s *cryptoSigner) SignPayload(payload []byte, alg jose.SignatureAlgorithm) ([]byte, error) {
	if !slices.Contains(s.Algs(), alg) {
		return nil, jose.ErrUnsupportedAlgorithm
	}

	var hash crypto.Hash
	switch alg {
	case jose.EdDSA, jose.Ed25519, jose.ML_DSA_44, jose.ML_DSA_65, jose.ML_DSA_87:
		// No pre-hashing; the payload is signed directly.
	case jose.RS256, jose.PS256, jose.ES256:
		hash = crypto.SHA256
	case jose.RS384, jose.PS384, jose.ES384:
		hash = crypto.SHA384
	case jose.RS512, jose.PS512, jose.ES512:
		hash = crypto.SHA512
	default:
		return nil, jose.ErrUnsupportedAlgorithm
	}

	var (
		out []byte
		err error
	)
	switch alg {
	case jose.EdDSA, jose.Ed25519:
		out, err = crypto.SignMessage(s.signer, s.rand, payload, crypto.Hash(0))
	case jose.ML_DSA_44, jose.ML_DSA_65, jose.ML_DSA_87:
		algs, ok := mldsaAlgs(s.signer.Public())
		if !ok || len(algs) != 1 || algs[0] != alg {
			return nil, jose.ErrUnsupportedAlgorithm
		}
		out, err = crypto.SignMessage(s.signer, s.rand, payload, crypto.Hash(0))
	case jose.ES256, jose.ES384, jose.ES512:
		var byteLen int
		switch alg {
		case jose.ES256:
			byteLen = 32
		case jose.ES384:
			byteLen = 48
		case jose.ES512:
			byteLen = 66
		}
		var b []byte
		b, err = crypto.SignMessage(s.signer, s.rand, payload, hash)
		if err != nil {
			return nil, err
		}

		sig := struct {
			R, S *big.Int
		}{}
		rest, err := asn1.Unmarshal(b, &sig)
		if err != nil {
			return nil, err
		}

		if len(rest) != 0 || sig.R.Sign() <= 0 || sig.S.Sign() <= 0 || sig.R.BitLen() > byteLen*8 || sig.S.BitLen() > byteLen*8 {
			return nil, errors.New("go-jose/go-jose/cryptosigner: invalid ECDSA signature")
		}

		if canonical, err := asn1.Marshal(sig); err != nil || !bytes.Equal(canonical, b) {
			return nil, errors.New("go-jose/go-jose/cryptosigner: invalid ECDSA signature")
		}

		if pub, ok := s.signer.Public().(*ecdsa.PublicKey); !ok || pub == nil || pub.Curve == nil ||
			sig.R.Cmp(pub.Curve.Params().N) >= 0 || sig.S.Cmp(pub.Curve.Params().N) >= 0 {
			return nil, errors.New("go-jose/go-jose/cryptosigner: invalid ECDSA signature")
		}

		out = make([]byte, 2*byteLen)
		sig.R.FillBytes(out[:byteLen])
		sig.S.FillBytes(out[byteLen:])
	case jose.RS256, jose.RS384, jose.RS512:
		out, err = crypto.SignMessage(s.signer, s.rand, payload, hash)
	case jose.PS256, jose.PS384, jose.PS512:
		out, err = crypto.SignMessage(s.signer, s.rand, payload, &rsa.PSSOptions{
			SaltLength: rsa.PSSSaltLengthEqualsHash,
			Hash:       hash,
		})
	}
	return out, err
}
