// SPDX-FileCopyrightText: 2026 The Go JOSE Authors.
// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

//go:build !go1.27

package cryptosigner

import (
	"crypto"

	"authelia.com/provider/jose"
)

// mldsaAlgs reports no algorithms on toolchains without crypto/mldsa, which was
// added in Go 1.27.
func mldsaAlgs(_ crypto.PublicKey) ([]jose.SignatureAlgorithm, bool) { return nil, false }
