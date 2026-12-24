// SPDX-FileCopyrightText: 2026 The Go JOSE Authors.
// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package cryptosigner

import (
	"crypto"
	"crypto/mldsa"

	"authelia.com/provider/jose"
)

// mldsaAlgs returns the single JOSE signature algorithm an ML-DSA public key
// supports, determined by its parameter set. The second return value reports
// whether pub was an ML-DSA key at all.
func mldsaAlgs(pub crypto.PublicKey) ([]jose.SignatureAlgorithm, bool) {
	key, ok := pub.(*mldsa.PublicKey)
	if !ok {
		return nil, false
	}
	// PublicKey is an exported struct with unexported fields, so a caller can
	// bypass crypto/mldsa's validating constructors with a composite literal.
	// Parameters() panics on such a zero value, so screen for it explicitly;
	// see mldsaPublicOK in package jose.
	if key == nil || *key == (mldsa.PublicKey{}) {
		return nil, false
	}

	switch key.Parameters() {
	case mldsa.MLDSA44():
		return []jose.SignatureAlgorithm{jose.ML_DSA_44}, true
	case mldsa.MLDSA65():
		return []jose.SignatureAlgorithm{jose.ML_DSA_65}, true
	case mldsa.MLDSA87():
		return []jose.SignatureAlgorithm{jose.ML_DSA_87}, true
	default:
		return nil, false
	}
}
