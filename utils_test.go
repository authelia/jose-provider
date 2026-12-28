// SPDX-FileCopyrightText: 2014 Square Inc.
// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"regexp"
	"strings"
	"unicode"
)

// stripWhitespace is a test helper for formatting the multi line vectors taken from the RFCs. The parsers no longer
// strip whitespace themselves.
func stripWhitespace(data string) string {
	var buf strings.Builder

	buf.Grow(len(data))

	for _, r := range data {
		if !unicode.IsSpace(r) {
			buf.WriteRune(r)
		}
	}

	return buf.String()
}

// Reset random reader to original value.
func resetRandReader() {
	randReader = rand.Reader
}

// Build big int from hex-encoded string. Strips whitespace (for testing).
func fromHexInt(base16 string) *big.Int {
	re := regexp.MustCompile(`\s+`)

	val, ok := new(big.Int).SetString(re.ReplaceAllString(base16, ""), 16)
	if !ok {
		panic("Invalid test data")
	}

	return val
}

// Build big int from base64-encoded string. Strips whitespace (for testing).
func fromBase64Int(encoded string) *big.Int {
	re := regexp.MustCompile(`\s+`)

	val, err := base64.RawURLEncoding.DecodeString(re.ReplaceAllString(encoded, ""))
	if err != nil {
		panic("Invalid test data: " + err.Error())
	}

	return new(big.Int).SetBytes(val)
}

// Decode hex-encoded string into byte array. Strips whitespace (for testing).
func fromHexBytes(base16 string) []byte {
	re := regexp.MustCompile(`\s+`)

	val, err := hex.DecodeString(re.ReplaceAllString(base16, ""))
	if err != nil {
		panic("Invalid test data")
	}

	return val
}

// Decode base64-encoded string into byte array. Strips whitespace (for testing).
func fromBase64Bytes(b64 string) []byte {
	re := regexp.MustCompile(`\s+`)

	val, err := base64.StdEncoding.DecodeString(re.ReplaceAllString(b64, ""))
	if err != nil {
		panic("Invalid test data")
	}

	return val
}

// Decode base64-urlencoded string into byte array. Strips whitespace (for testing).
func fromBase64URLBytes(b64 string) []byte {
	re := regexp.MustCompile(`\s+`)

	val, err := base64.RawURLEncoding.DecodeString(re.ReplaceAllString(b64, ""))
	if err != nil {
		panic("Invalid test data")
	}

	return val
}
