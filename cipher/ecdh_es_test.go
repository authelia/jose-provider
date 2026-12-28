// SPDX-FileCopyrightText: 2014 Square Inc.
// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package josecipher

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Example keys from JWA, Appendix C.
var aliceKey = &ecdsa.PrivateKey{
	PublicKey: ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     fromBase64Int("gI0GAILBdu7T53akrFmMyGcsF3n5dO7MmwNBHKW5SV0="),
		Y:     fromBase64Int("SLW_xSffzlPWrHEVI30DHM_4egVwt3NQqeUD7nMFpps="),
	},
	D: fromBase64Int("0_NxaRPUMQoAJt50Gz8YiTr8gRTwyEaCumd-MToTmIo="),
}

var bobKey = &ecdsa.PrivateKey{
	PublicKey: ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     fromBase64Int("weNJy2HscCSM6AEDTDg04biOvhFhyyWvOHQfeF_PxMQ="),
		Y:     fromBase64Int("e8lnCO-AlStT-NJVX-crhB7QRYhiix03illJOVAOyck="),
	},
	D: fromBase64Int("VEmDZpDXXK8p8N0Cndsxs924q6nS1RXFASRl6BfUqdw="),
}

// Build big int from base64-encoded string. Strips whitespace (for testing).
func fromBase64Int(data string) *big.Int {
	val, err := base64.URLEncoding.DecodeString(data)
	if err != nil {
		panic("Invalid test data: " + err.Error())
	}

	return new(big.Int).SetBytes(val)
}

func TestVectorECDHES(t *testing.T) {
	apuData := []byte("Alice")
	apvData := []byte("Bob")

	expected := []byte{
		86, 170, 141, 234, 248, 35, 109, 32, 92, 34, 40, 205, 113, 167, 16, 26}

	output := DeriveECDHES("A128GCM", apuData, apvData, bobKey, &aliceKey.PublicKey, 16)

	assert.Equal(t, expected, output, "output did not match what we expect, got output=%v wanted expected=%v", output, expected)
}

func TestInvalidECPublicKey(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			panic("panic expected")
		}
	}()

	// Invalid key.
	invalid := &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     fromBase64Int("MTEx"),
			Y:     fromBase64Int("MTEx"),
		},
		D: fromBase64Int("0_NxaRPUMQoAJt50Gz8YiTr8gRTwyEaCumd-MToTmIo="),
	}

	DeriveECDHES("A128GCM", []byte{}, []byte{}, bobKey, &invalid.PublicKey, 16)
	require.Fail(t, "should panic if public key was invalid")
}

func BenchmarkECDHES_128(b *testing.B) {
	apuData := []byte("APU")
	apvData := []byte("APV")

	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		DeriveECDHES("ID", apuData, apvData, bobKey, &aliceKey.PublicKey, 16)
	}
}

func BenchmarkECDHES_192(b *testing.B) {
	apuData := []byte("APU")
	apvData := []byte("APV")

	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		DeriveECDHES("ID", apuData, apvData, bobKey, &aliceKey.PublicKey, 24)
	}
}

func BenchmarkECDHES_256(b *testing.B) {
	apuData := []byte("APU")
	apvData := []byte("APV")

	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		DeriveECDHES("ID", apuData, apvData, bobKey, &aliceKey.PublicKey, 32)
	}
}

func TestDeriveECDHESKey(t *testing.T) {
	bob, err := bobKey.ECDH()
	require.NoError(t, err)
	alice, err := aliceKey.PublicKey.ECDH()
	require.NoError(t, err)

	key, err := DeriveECDHESKey("A128GCM", []byte("Alice"), []byte("Bob"), bob, alice, 16)
	require.NoError(t, err)
	assert.Equal(t, DeriveECDHES("A128GCM", []byte("Alice"), []byte("Bob"), bobKey, &aliceKey.PublicKey, 16), key)

	x25519, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	low, err := ecdh.X25519().NewPublicKey(make([]byte, 32))
	require.NoError(t, err)

	testCases := []struct {
		name string
		priv *ecdh.PrivateKey
		pub  *ecdh.PublicKey
		size int
	}{
		{"ShouldRejectNilPrivateKey", nil, alice, 16},
		{"ShouldRejectNilPublicKey", bob, nil, 16},
		{"ShouldRejectZeroValues", &ecdh.PrivateKey{}, &ecdh.PublicKey{}, 16},
		{"ShouldRejectOtherCurve", x25519, alice, 16},
		{"ShouldRejectLowOrderPoint", x25519, low, 16},
		{"ShouldRejectNegativeSize", bob, alice, -1},
		{"ShouldRejectLargeSize", bob, alice, 1<<16 + 1},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DeriveECDHESKey("A128GCM", nil, nil, tc.priv, tc.pub, tc.size)
			assert.Error(t, err)
		})
	}
}
