// SPDX-FileCopyrightText: 2026 The Go JOSE Authors.
// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package generator

import (
	"crypto"
	"crypto/mldsa"
	"errors"

	"authelia.com/provider/jose"
)

// newMLDSASigningKey generates an ML-DSA key pair for alg. The parameter set is
// fixed by alg, so bits must be zero. The third return value reports whether alg
// named an ML-DSA algorithm at all.
func newMLDSASigningKey(alg jose.SignatureAlgorithm, bits int) (crypto.PublicKey, crypto.PrivateKey, bool, error) {
	var params mldsa.Parameters

	switch alg {
	case jose.ML_DSA_44:
		params = mldsa.MLDSA44()
	case jose.ML_DSA_65:
		params = mldsa.MLDSA65()
	case jose.ML_DSA_87:
		params = mldsa.MLDSA87()
	default:
		return nil, nil, false, nil
	}

	if bits != 0 {
		return nil, nil, true, errors.New("invalid key size for ML-DSA key, the parameter set is fixed by the algorithm")
	}

	key, err := mldsa.GenerateKey(params)
	if err != nil {
		return nil, nil, true, err
	}

	return key.PublicKey(), key, true, nil
}
