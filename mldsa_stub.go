// SPDX-FileCopyrightText: 2026 The Go JOSE Authors.
// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

//go:build !go1.27

// This file provides the ML-DSA seam for toolchains without crypto/mldsa, which
// was added in Go 1.27. Every hook reports that it did not recognize the key, so
// callers fall through to their existing unsupported-key/algorithm error.
//
// Each identifier here must have a counterpart in mldsa.go.

package jose

func mldsaKeyInfo(_ any) (isPublic bool, ok bool) { return false, false }

func mldsaPublicOf(_ any) (any, bool) { return nil, false }

func mldsaSigner(_ SignatureAlgorithm, _ any) (recipientSigInfo, bool, error) {
	return recipientSigInfo{}, false, nil
}

func mldsaVerifier(_ any) (payloadVerifier, bool, error) { return nil, false, nil }

func mldsaRawJWK(_ any) (*rawJSONWebKey, bool, error) { return nil, false, nil }

func mldsaParseJWK(_ *rawJSONWebKey, _ any) (any, error) {
	return nil, ErrUnsupportedKeyType
}

func mldsaThumbprintInput(_ any) (string, bool, error) { return "", false, nil }
