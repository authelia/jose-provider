// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jose

// Values of the "kty" member of a JWK.
const (
	ktyAKP = "AKP"
	ktyEC  = "EC"
	ktyOct = "oct"
	ktyOKP = "OKP"
	ktyRSA = "RSA"
)

// Values of the "crv" member of a JWK.
const (
	crvEd25519 = "Ed25519"
	crvP256    = "P-256"
	crvP384    = "P-384"
	crvP521    = "P-521"
)

// Values of the "key_ops" member of a JWK.
const (
	keyOpDecrypt   = "decrypt"
	keyOpDeriveKey = "deriveKey"
	keyOpEncrypt   = "encrypt"
	keyOpSign      = "sign"
	keyOpUnwrapKey = "unwrapKey"
	keyOpVerify    = "verify"
	keyOpWrapKey   = "wrapKey"
)
