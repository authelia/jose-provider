// SPDX-FileCopyrightText: 2026 The Go JOSE Authors.
// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

//go:build !go1.27

package generator

import (
	"crypto"

	"authelia.com/provider/jose"
)

// newMLDSASigningKey generates no keys on toolchains without crypto/mldsa, which
// was added in Go 1.27.
func newMLDSASigningKey(_ jose.SignatureAlgorithm, _ int) (crypto.PublicKey, crypto.PrivateKey, bool, error) {
	return nil, nil, false, nil
}
