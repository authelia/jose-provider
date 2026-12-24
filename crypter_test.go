/*-
 * Copyright 2014 Square Inc.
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

package jose

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"math/big"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	josecipher "authelia.com/provider/jose/cipher"
	"authelia.com/provider/jose/internal/json"
)

// We generate only a single RSA and EC key for testing, speeds up tests.
var rsaTestKey, _ = rsa.GenerateKey(rand.Reader, 2048)

var ecTestKey256, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
var ecTestKey384, _ = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
var ecTestKey521, _ = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)

var ed25519PublicKey, ed25519PrivateKey, _ = ed25519.GenerateKey(rand.Reader)

func TestCompressionError(t *testing.T) {
	testKey, _ := hex.DecodeString("0c5433f844097b2e910db9b3638ff824")

	// // This code was used to provide the test vector `jweBytes` below,
	// // by running with a local modification of crypter.go to set "zip" to "DEF"
	// // in the protected header, but not actually compress the payload.
	// keyAlg := A128KW
	// encAlg := A128GCM
	// rcpt := Recipient{Algorithm: keyAlg, Key: testKey}
	// enc, err := NewEncrypter(encAlg, rcpt, &EncrypterOptions{Compression: DEFLATE})
	// if err != nil {
	// 	t.Fatal(err)
	// }
	// jwe, err := enc.Encrypt([]byte("Lorem ipsum dolor sit amet"))
	// if err != nil {
	// 	t.Fatal(err)
	// }
	// t.Logf(jwe.FullSerialize())

	jweBytes := `{
		"protected":"eyJhbGciOiJBMTI4S1ciLCJlbmMiOiJBMTI4R0NNIiwiemlwIjoiREVGIn0",
		"encrypted_key":"0ZJRSSVctBhIpWvT9Ke2Z-KvSby-kjmi",
		"iv":"4nuUbYF0BR0KPz1v",
		"ciphertext":"luLq8QTsJEXbZdRvEzIiHWEitTZTORZqXIk",
		"tag":"S1j6wvSGtTUCXhED91lUGQ"
	}`
	jwe, err := ParseEncrypted(jweBytes, []KeyAlgorithm{A128KW}, []ContentEncryption{A128GCM})
	require.NoError(t, err)
	_, err = jwe.Decrypt(testKey)
	require.Error(t, err, "expected error on decompression failure")
	assert.Contains(t, err.Error(), "failed to decompress plaintext: flate: corrupt input", "expected flate error, got %s", err)
	_, _, _, err = jwe.DecryptMulti(testKey)
	require.Error(t, err, "expected error on decompression failure")
	assert.Contains(t, err.Error(), "failed to decompress plaintext: flate: corrupt input", "expected flate error, got %s", err)
}

// RFC 7516 Section 5.1 and RFC 7518 Sections 4.6.1.1, 4.7.1 and 4.8.1.
func TestEncryptRejectsExtraHeadersTheOperationDetermines(t *testing.T) {
	kek := bytes.Repeat([]byte{1}, 16)
	password := []byte("password")

	testCases := []struct {
		name      string
		recipient Recipient
		header    HeaderKey
	}{
		{"ECDHESEphemeralKey", Recipient{Algorithm: ECDH_ES, Key: &ecTestKey256.PublicKey}, headerEPK},
		{"ECDHESKeyWrapEphemeralKey", Recipient{Algorithm: ECDH_ES_A128KW, Key: &ecTestKey256.PublicKey}, headerEPK},
		{"PBES2Count", Recipient{Algorithm: PBES2_HS256_A128KW, Key: password, PBES2Count: 1000}, headerP2C},
		{"PBES2Salt", Recipient{Algorithm: PBES2_HS256_A128KW, Key: password, PBES2Count: 1000}, headerP2S},
		{"GCMKeyWrapIV", Recipient{Algorithm: A128GCMKW, Key: kek}, headerIV},
		{"GCMKeyWrapTag", Recipient{Algorithm: A128GCMKW, Key: kek}, headerTag},
		{"RecipientKeyID", Recipient{Algorithm: A128KW, Key: kek, KeyID: "recipient"}, headerKeyID},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			encrypter, err := NewEncrypter(A128GCM, tc.recipient, (&EncrypterOptions{}).WithHeader(tc.header, "AAAAAAAAAAAAAAAA"))
			if err != nil {
				require.ErrorIs(t, err, ErrReservedHeaderParameter, "NewEncrypter: got %v, want %v", err, ErrReservedHeaderParameter)

				return
			}

			_, err = encrypter.Encrypt([]byte("payload"))
			assert.ErrorIs(t, err, ErrReservedHeaderParameter, "Encrypt: got %v, want %v", err, ErrReservedHeaderParameter)
		})
	}

	encrypter, err := NewEncrypter(A128GCM, Recipient{Algorithm: A128KW, Key: kek}, (&EncrypterOptions{}).WithHeader(headerKeyID, "caller"))
	require.NoError(t, err)

	obj, err := encrypter.Encrypt([]byte("payload"))
	require.NoError(t, err, "Encrypt with a caller kid and no recipient kid")

	serialized, err := obj.CompactSerialize()
	require.NoError(t, err)

	parsed, err := ParseEncryptedCompact(serialized, []KeyAlgorithm{A128KW}, []ContentEncryption{A128GCM})
	require.NoError(t, err)

	assert.Equal(t, "caller", parsed.Header.KeyID)
}

func TestEncryptRejectsExtraHeadersTheRecipientRejects(t *testing.T) {
	key := []byte("0123456789ABCDEF")

	testCases := []struct {
		name  string
		value any
		key   HeaderKey
	}{
		{"Critical", []string{"exp"}, headerCritical},
		{"CriticalNull", nil, headerCritical},
		{"KeyIDNotString", 123, headerKeyID},
		{"NonceNotString", 1, headerNonce},
		{"JWKNotObject", "x", headerJWK},
		{"X5CNotBase64", []string{"abc"}, headerX5c},
		{"NumberOutOfRange", json.Number("1e400"), "ext"},
		{"DuplicateKeys", json.RawMessage(`{"a":1,"a":2}`), "ext"},
		{"LoneSurrogate", json.RawMessage(`"\ud800"`), "ext"},
		{"TooDeep", json.RawMessage(strings.Repeat("[", 10000) + strings.Repeat("]", 10000)), "ext"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			opts := (&EncrypterOptions{}).WithHeader(tc.key, tc.value)

			encrypter, err := NewEncrypter(A128GCM, Recipient{Algorithm: A128KW, Key: key}, opts)
			if err != nil {
				return
			}

			_, err = encrypter.Encrypt([]byte("payload"))
			require.Error(t, err, "Encrypt accepted an extra header the recipient rejects")

			multi, err := NewMultiEncrypter(A128GCM, []Recipient{{Algorithm: A128KW, Key: key}, {Algorithm: A128KW, Key: key}}, opts)
			if err != nil {
				return
			}

			_, err = multi.Encrypt([]byte("payload"))
			require.Error(t, err, "Encrypt accepted an extra header the recipient rejects")
		})
	}
}

func TestEncryptExtraHeadersRoundTrip(t *testing.T) {
	key := []byte("0123456789ABCDEF")

	opts := (&EncrypterOptions{}).WithType("JWT").WithHeader("ext", map[string]any{"a": []any{1, "b"}})

	encrypter, err := NewEncrypter(A128GCM, Recipient{Algorithm: A128KW, Key: key}, opts)
	require.NoError(t, err)

	object, err := encrypter.Encrypt([]byte("payload"))
	require.NoError(t, err)

	serialized, err := object.CompactSerialize()
	require.NoError(t, err)

	parsed, err := ParseEncryptedCompact(serialized, []KeyAlgorithm{A128KW}, []ContentEncryption{A128GCM})
	require.NoError(t, err)

	_, err = parsed.Decrypt(key)
	require.NoError(t, err)
}

// RoundtripJWE encrypts some data and then decrypts it.
//
// `corrupter` is a function that modifies the encrypted data. If it returns `true` the test is skipped.
//
// This function is used in test cases that expect successes, and also test cases that expect failures
// (i.e. corrupted data). It uses `t.Fatalf()` for failures of setup functions, or other aspects that should
// never fail even when testing corrupted data. It uses `return fmt.Errorf()` for cases that should fail
// when dealing with corrupted data but succeed otherwise.
func RoundtripJWE(
	t *testing.T,
	keyAlg KeyAlgorithm,
	encAlg ContentEncryption,
	compressionAlg CompressionAlgorithm,
	serializer func(*JSONWebEncryption) (string, error),
	corrupter func(*JSONWebEncryption) bool,
	aad []byte,
	encryptionKey any,
	decryptionKey any,
) error {
	var rcpt Recipient
	switch keyAlg {
	case PBES2_HS256_A128KW, PBES2_HS384_A192KW, PBES2_HS512_A256KW:
		// use 1k iterations instead of 100k to reduce computational cost
		rcpt = Recipient{Algorithm: keyAlg, Key: encryptionKey, PBES2Count: 1000}
	default:
		rcpt = Recipient{Algorithm: keyAlg, Key: encryptionKey}
	}
	enc, err := NewEncrypter(encAlg, rcpt, &EncrypterOptions{Compression: compressionAlg})
	require.NoError(t, err, "error on new encrypter")

	input := []byte("Lorem ipsum dolor sit amet")
	obj, err := enc.EncryptWithAuthData(input, aad)
	require.NoError(t, err, "error in encrypt")

	msg, err := serializer(obj)
	require.NoError(t, err, "error in serializer")

	parsed, err := ParseEncrypted(msg, []KeyAlgorithm{keyAlg}, []ContentEncryption{encAlg})
	require.NoError(t, err, "error in parse: %s, on msg '%s'", err, msg)

	// (Maybe) mangle object
	skip := corrupter(parsed)
	if skip {
		t.Skip("corrupter indicated message should be skipped")
	}

	if !bytes.Equal(parsed.GetAuthData(), aad) {
		return fmt.Errorf("auth data in parsed object does not match")
	}

	output, err := parsed.Decrypt(decryptionKey)
	if err != nil {
		return fmt.Errorf("error on decrypt: %s", err)
	}

	require.Equal(t, input, output, "Decrypted output does not match input, got '%s' but wanted '%s'", output, input)

	return nil
}

func TestRoundtripsJWE(t *testing.T) {
	// Test matrix
	keyAlgs := []KeyAlgorithm{
		DIRECT, ECDH_ES, ECDH_ES_A128KW, ECDH_ES_A192KW, ECDH_ES_A256KW, A128KW, A192KW, A256KW,
		RSA1_5, RSA_OAEP, RSA_OAEP_256, RSA_OAEP_384, RSA_OAEP_512, A128GCMKW, A192GCMKW, A256GCMKW,
		PBES2_HS256_A128KW, PBES2_HS384_A192KW, PBES2_HS512_A256KW,
	}
	encAlgs := []ContentEncryption{A128GCM, A192GCM, A256GCM, A128CBC_HS256, A192CBC_HS384, A256CBC_HS512}
	zipAlgs := []CompressionAlgorithm{NONE, DEFLATE}

	serializers := []func(*JSONWebEncryption) (string, error){
		func(obj *JSONWebEncryption) (string, error) { return obj.CompactSerialize() },
		func(obj *JSONWebEncryption) (string, error) { return obj.FullSerialize(), nil },
	}

	noCorruption := func(obj *JSONWebEncryption) bool { return false }

	// Note: can't use AAD with compact serialization
	aads := [][]byte{
		nil,
		[]byte("Ut enim ad minim veniam"),
	}

	// Test all different configurations
	for _, alg := range keyAlgs {
		for _, enc := range encAlgs {
			for k, key := range generateTestKeys(alg, enc) {
				for _, zip := range zipAlgs {
					for i, serializer := range serializers {
						t.Run(fmt.Sprintf("alg=%s,enc=%s,key=%d,zip=%s,serializer=%d", alg, enc, k, zip, i), func(t *testing.T) {
							t.Parallel()
							err := RoundtripJWE(t, alg, enc, zip, serializer, noCorruption, aads[i], key.enc, key.dec)
							assert.NoError(t, err, "RoundtripJWE()")
						})
					}
				}
			}
		}
	}
}

func TestRoundtripsJWECorrupted(t *testing.T) {
	// Test matrix
	keyAlgs := []KeyAlgorithm{
		DIRECT, ECDH_ES, ECDH_ES_A128KW, A128KW, RSA1_5, RSA_OAEP, RSA_OAEP_256, RSA_OAEP_384, RSA_OAEP_512,
		A128GCMKW, PBES2_HS256_A128KW,
	}
	encAlgs := []ContentEncryption{A128GCM, A192GCM, A256GCM, A128CBC_HS256, A192CBC_HS384, A256CBC_HS512}
	zipAlgs := []CompressionAlgorithm{NONE, DEFLATE}

	serializers := []func(*JSONWebEncryption) (string, error){
		func(obj *JSONWebEncryption) (string, error) { return obj.CompactSerialize() },
		func(obj *JSONWebEncryption) (string, error) { return obj.FullSerialize(), nil },
	}

	// corrupter functions return true to skip (i.e. no change was made so no error is expected),
	// or false to do the test and expect an error.
	bitflip := func(slice []byte) bool {
		if len(slice) > 0 {
			slice[0] ^= 0xFF
			return false
		}
		return true
	}

	shorten := func(slice *[]byte) bool {
		if len(*slice) > 0 {
			*slice = (*slice)[:len(*slice)-1]
			return false
		}
		return true
	}

	empty := func(slice *[]byte) bool {
		if len(*slice) > 0 {
			*slice = nil
			return false
		}
		return true
	}

	corrupters := []func(*JSONWebEncryption) bool{
		func(obj *JSONWebEncryption) bool {
			// Set invalid ciphertext
			return bitflip(obj.ciphertext)
		},
		func(obj *JSONWebEncryption) bool {
			// Set invalid auth tag
			return bitflip(obj.tag)
		},
		func(obj *JSONWebEncryption) bool {
			// Set invalid AAD
			return bitflip(obj.aad)
		},
		func(obj *JSONWebEncryption) bool {
			// Mess with encrypted key
			return bitflip(obj.recipients[0].encryptedKey)
		},
		func(obj *JSONWebEncryption) bool {
			// Remove encrypted key
			return empty(&obj.recipients[0].encryptedKey)
		},
		func(obj *JSONWebEncryption) bool {
			// Shorten encrypted key
			return shorten(&obj.recipients[0].encryptedKey)
		},
		func(obj *JSONWebEncryption) bool {
			// Mess with GCM-KW auth tag
			tag, _ := obj.protected.getTag()
			skip := bitflip(tag.bytes())
			if skip {
				return true
			}
			require.NoError(t, obj.protected.set(headerTag, tag))
			return false
		},
	}

	// Note: can't use AAD with compact serialization
	aads := [][]byte{
		nil,
		[]byte("Ut enim ad minim veniam"),
	}

	// Test all different configurations
	for _, alg := range keyAlgs {
		for _, enc := range encAlgs {
			for k, key := range generateTestKeys(alg, enc) {
				for _, zip := range zipAlgs {
					for i, serializer := range serializers {
						for j, corrupter := range corrupters {
							t.Run(fmt.Sprintf("alg=%s,enc=%s,key=%d,zip=%s,serializer=%d,corrupter=%d", alg, enc, k, zip, i, j), func(t *testing.T) {
								t.Parallel()
								err := RoundtripJWE(t, alg, enc, zip, serializer, corrupter, aads[i], key.enc, key.dec)
								assert.Error(t, err, "RoundtripJWE(): expected error, got none")
							})
						}
					}
				}
			}
		}
	}
}

func TestEncrypterWithJWKAndKeyIDByReference(t *testing.T) {
	enc, err := NewEncrypter(A128GCM, Recipient{Algorithm: A128KW, Key: &JSONWebKey{
		KeyID: "test-id",
		Key:   []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	}}, nil)
	assert.NoError(t, err)

	ciphertext, _ := enc.Encrypt([]byte("Lorem ipsum dolor sit amet"))

	serialized1, _ := ciphertext.CompactSerialize()
	serialized2 := ciphertext.FullSerialize()

	parsed1, _ := ParseEncrypted(serialized1, []KeyAlgorithm{A128KW}, []ContentEncryption{A128GCM})
	parsed2, _ := ParseEncrypted(serialized2, []KeyAlgorithm{A128KW}, []ContentEncryption{A128GCM})

	assert.Equal(t, "test-id", parsed1.Header.KeyID)
	assert.Equal(t, "test-id", parsed2.Header.KeyID)
}

func TestEncrypterWithJWKAndKeyIDByValue(t *testing.T) {
	enc, err := NewEncrypter(A128GCM, Recipient{Algorithm: A128KW, Key: JSONWebKey{
		KeyID: "test-id-value",
		Key:   []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	}}, nil)
	assert.NoError(t, err)

	ciphertext, _ := enc.Encrypt([]byte("Lorem ipsum dolor sit amet"))

	serialized1, _ := ciphertext.CompactSerialize()
	serialized2 := ciphertext.FullSerialize()

	parsed1, _ := ParseEncrypted(serialized1, []KeyAlgorithm{A128KW}, []ContentEncryption{A128GCM})
	parsed2, _ := ParseEncrypted(serialized2, []KeyAlgorithm{A128KW}, []ContentEncryption{A128GCM})

	assert.Equal(t, "test-id-value", parsed1.Header.KeyID)
	assert.Equal(t, "test-id-value", parsed2.Header.KeyID)
}

func TestEncrypterWithBrokenRand(t *testing.T) {
	keyAlgs := []KeyAlgorithm{
		ECDH_ES_A128KW, A128KW, RSA1_5, RSA_OAEP, RSA_OAEP_256, RSA_OAEP_384, RSA_OAEP_512,
		A128GCMKW, PBES2_HS256_A128KW,
	}
	encAlgs := []ContentEncryption{A128GCM, A192GCM, A256GCM, A128CBC_HS256, A192CBC_HS384, A256CBC_HS512}

	// Break rand reader
	readers := []func() io.Reader{
		// Totally broken
		func() io.Reader { return bytes.NewReader([]byte{}) },
		// Not enough bytes
		func() io.Reader { return io.LimitReader(rand.Reader, 20) },
	}

	for _, keyAlg := range keyAlgs {
		for _, encAlg := range encAlgs {
			for k, key := range generateTestKeys(keyAlg, encAlg) {
				for i, getReader := range readers {
					t.Run(fmt.Sprintf("keyAlg=%s,enc=%s,key=%d,reader=%d", keyAlg, encAlg, k, i), func(t *testing.T) {
						randReader = getReader()
						defer resetRandReader()

						var rcpt Recipient
						switch keyAlg {
						case PBES2_HS256_A128KW, PBES2_HS384_A192KW, PBES2_HS512_A256KW:
							// use 1k iterations instead of 100k to reduce computational cost
							rcpt = Recipient{Algorithm: keyAlg, Key: key.enc, PBES2Count: 1000}
						default:
							rcpt = Recipient{Algorithm: keyAlg, Key: key.enc}
						}
						enc, err := NewEncrypter(encAlg, rcpt, nil)
						require.NoError(t, err, "error on new encrypter")

						input := []byte("Lorem ipsum dolor sit amet")

						_, err = enc.Encrypt(input)
						require.Error(t, err, "Encrypt should fail if rand is broken")
					})
				}
			}
		}
	}
}

func TestNewEncrypterErrors(t *testing.T) {
	_, err := NewEncrypter("XYZ", Recipient{}, nil)
	assert.Error(t, err, "was able to instantiate encrypter with invalid cipher")

	_, err = NewMultiEncrypter("XYZ", []Recipient{}, nil)
	assert.Error(t, err, "was able to instantiate multi-encrypter with invalid cipher")

	_, err = NewEncrypter(A128GCM, Recipient{Algorithm: DIRECT, Key: nil}, nil)
	assert.Error(t, err, "was able to instantiate encrypter with invalid direct key")

	_, err = NewEncrypter(A128GCM, Recipient{Algorithm: ECDH_ES, Key: nil}, nil)
	assert.Error(t, err, "was able to instantiate encrypter with invalid EC key")
}

func TestMultiRecipientJWE(t *testing.T) {
	sharedKey := []byte{
		0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
		0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
	}

	enc, err := NewMultiEncrypter(A128GCM, []Recipient{
		{Algorithm: RSA_OAEP, Key: &rsaTestKey.PublicKey},
		{Algorithm: A256GCMKW, Key: sharedKey},
	}, nil)
	if err != nil {
		panic(err)
	}

	input := []byte("Lorem ipsum dolor sit amet")
	obj, err := enc.Encrypt(input)
	require.NoError(t, err, "error in encrypt")

	msg := obj.FullSerialize()

	parsed, err := ParseEncrypted(msg, []KeyAlgorithm{RSA_OAEP, A256GCMKW}, []ContentEncryption{A128GCM})
	require.NoError(t, err, "error in parse")

	i, _, output, err := parsed.DecryptMulti(rsaTestKey)
	require.NoError(t, err, "error on decrypt with RSA")

	require.Equal(t, 0, i, "recipient index should be 0 for RSA key")

	require.Equal(t, input, output, "Decrypted output does not match input: %v input=%v", output, input)

	i, _, output, err = parsed.DecryptMulti(sharedKey)
	require.NoError(t, err, "error on decrypt with AES")

	require.Equal(t, 1, i, "recipient index should be 1 for shared key")

	require.Equal(t, input, output, "Decrypted output does not match input output=%v input=%v", output, input)
}

func TestMultiRecipientErrors(t *testing.T) {
	_, err := NewMultiEncrypter(A128GCM, []Recipient{}, nil)
	assert.Error(t, err, "should fail to instantiate with zero recipients")
}

func TestEncrypterOptions(t *testing.T) {
	sharedKey := []byte{
		0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
		0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
	}

	opts := &EncrypterOptions{
		Compression: DEFLATE,
	}
	opts.WithType("JWT")
	opts.WithContentType("JWT")
	enc, err := NewEncrypter(A256GCM, Recipient{Algorithm: A256GCMKW, Key: sharedKey}, opts)
	if err != nil {
		fmt.Println(err)
		assert.Fail(t, "Failed to create encrypter")
	}

	assert.Equal(t, enc.Options(), *opts, "Encrypter options do not match")
}

// Test that extra headers are generated and parsed in a round trip.
func TestEncrypterExtraHeaderInclusion(t *testing.T) {
	sharedKey := []byte{
		0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
		0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
	}

	opts := &EncrypterOptions{
		Compression: DEFLATE,
	}
	opts.WithType("JWT")
	opts.WithContentType("JWT")
	opts.WithHeader(HeaderKey("myCustomHeader"), "xyz")
	enc, err := NewEncrypter(A256GCM, Recipient{Algorithm: A256GCMKW, Key: sharedKey}, opts)
	if err != nil {
		fmt.Println(err)
		assert.Fail(t, "Failed to create encrypter")
	}

	assert.Equal(t, enc.Options(), *opts, "Encrypter options do not match")

	input := []byte("Lorem ipsum dolor sit amet")
	obj, err := enc.Encrypt(input)
	require.NoError(t, err, "error in encrypt")

	parsed, err := ParseEncrypted(obj.FullSerialize(), []KeyAlgorithm{A256GCMKW}, []ContentEncryption{A256GCM})
	require.NoError(t, err, "error in parse")

	output, err := parsed.Decrypt(sharedKey)
	require.NoError(t, err, "error on decrypt")

	require.Equal(t, input, output, "Decrypted output does not match input: %v input=%v", output, input)

	if parsed.Header.ExtraHeaders[HeaderType] != "JWT" ||
		parsed.Header.ExtraHeaders[HeaderContentType] != "JWT" ||
		parsed.Header.ExtraHeaders[HeaderKey("myCustomHeader")] != "xyz" {
		require.Failf(t, "unexpected result", "Mismatch in extra headers: %#v", parsed.Header.ExtraHeaders)
	}
}

// TestPBES2JWKEncryption uses the plaintext and serialization reference of
// JWK RFC https://tools.ietf.org/html/rfc7517#appendix-C.4
func TestPBES2JWKEncryption(t *testing.T) {
	passphrase := []byte("Thus from my lips, by yours, my sin is purged.")

	plaintext := []byte(`{
      "kty":"RSA",
      "kid":"juliet@capulet.lit",
      "use":"enc",
      "n":"t6Q8PWSi1dkJj9hTP8hNYFlvadM7DflW9mWepOJhJ66w7nyoK1gPNqFMSQRy
           O125Gp-TEkodhWr0iujjHVx7BcV0llS4w5ACGgPrcAd6ZcSR0-Iqom-QFcNP
           8Sjg086MwoqQU_LYywlAGZ21WSdS_PERyGFiNnj3QQlO8Yns5jCtLCRwLHL0
           Pb1fEv45AuRIuUfVcPySBWYnDyGxvjYGDSM-AqWS9zIQ2ZilgT-GqUmipg0X
           OC0Cc20rgLe2ymLHjpHciCKVAbY5-L32-lSeZO-Os6U15_aXrk9Gw8cPUaX1
           _I8sLGuSiVdt3C_Fn2PZ3Z8i744FPFGGcG1qs2Wz-Q",
      "e":"AQAB",
      "d":"GRtbIQmhOZtyszfgKdg4u_N-R_mZGU_9k7JQ_jn1DnfTuMdSNprTeaSTyWfS
           NkuaAwnOEbIQVy1IQbWVV25NY3ybc_IhUJtfri7bAXYEReWaCl3hdlPKXy9U
           vqPYGR0kIXTQRqns-dVJ7jahlI7LyckrpTmrM8dWBo4_PMaenNnPiQgO0xnu
           ToxutRZJfJvG4Ox4ka3GORQd9CsCZ2vsUDmsXOfUENOyMqADC6p1M3h33tsu
           rY15k9qMSpG9OX_IJAXmxzAh_tWiZOwk2K4yxH9tS3Lq1yX8C1EWmeRDkK2a
           hecG85-oLKQt5VEpWHKmjOi_gJSdSgqcN96X52esAQ",
      "p":"2rnSOV4hKSN8sS4CgcQHFbs08XboFDqKum3sc4h3GRxrTmQdl1ZK9uw-PIHf
           QP0FkxXVrx-WE-ZEbrqivH_2iCLUS7wAl6XvARt1KkIaUxPPSYB9yk31s0Q8
           UK96E3_OrADAYtAJs-M3JxCLfNgqh56HDnETTQhH3rCT5T3yJws",
      "q":"1u_RiFDP7LBYh3N4GXLT9OpSKYP0uQZyiaZwBtOCBNJgQxaj10RWjsZu0c6I
           edis4S7B_coSKB0Kj9PaPaBzg-IySRvvcQuPamQu66riMhjVtG6TlV8CLCYK
           rYl52ziqK0E_ym2QnkwsUX7eYTB7LbAHRK9GqocDE5B0f808I4s",
      "dp":"KkMTWqBUefVwZ2_Dbj1pPQqyHSHjj90L5x_MOzqYAJMcLMZtbUtwKqvVDq3
           tbEo3ZIcohbDtt6SbfmWzggabpQxNxuBpoOOf_a_HgMXK_lhqigI4y_kqS1w
           Y52IwjUn5rgRrJ-yYo1h41KR-vz2pYhEAeYrhttWtxVqLCRViD6c",
      "dq":"AvfS0-gRxvn0bwJoMSnFxYcK1WnuEjQFluMGfwGitQBWtfZ1Er7t1xDkbN9
           GQTB9yqpDoYaN06H7CFtrkxhJIBQaj6nkF5KKS3TQtQ5qCzkOkmxIe3KRbBy
           mXxkb5qwUpX5ELD5xFc6FeiafWYY63TmmEAu_lRFCOJ3xDea-ots",
      "qi":"lSQi-w9CpyUReMErP1RsBLk7wNtOvs5EQpPqmuMvqW57NBUczScEoPwmUqq
           abu9V0-Py4dQ57_bapoKRu1R90bvuFnU63SHWEFglZQvJDMeAvmj4sm-Fp0o
           Yu_neotgQ0hzbI5gry7ajdYy9-2lNx_76aBZoOUu9HCJ-UsfSOI8"
     }`)

	serializationReference := `
	  eyJhbGciOiJQQkVTMi1IUzI1NitBMTI4S1ciLCJwMnMiOiIyV0NUY0paMVJ2ZF9DSn
	  VKcmlwUTF3IiwicDJjIjo0MDk2LCJlbmMiOiJBMTI4Q0JDLUhTMjU2IiwiY3R5Ijoi
	  andrK2pzb24ifQ.
	  TrqXOwuNUfDV9VPTNbyGvEJ9JMjefAVn-TR1uIxR9p6hsRQh9Tk7BA.
	  Ye9j1qs22DmRSAddIh-VnA.
	  AwhB8lxrlKjFn02LGWEqg27H4Tg9fyZAbFv3p5ZicHpj64QyHC44qqlZ3JEmnZTgQo
	  wIqZJ13jbyHB8LgePiqUJ1hf6M2HPLgzw8L-mEeQ0jvDUTrE07NtOerBk8bwBQyZ6g
	  0kQ3DEOIglfYxV8-FJvNBYwbqN1Bck6d_i7OtjSHV-8DIrp-3JcRIe05YKy3Oi34Z_
	  GOiAc1EK21B11c_AE11PII_wvvtRiUiG8YofQXakWd1_O98Kap-UgmyWPfreUJ3lJP
	  nbD4Ve95owEfMGLOPflo2MnjaTDCwQokoJ_xplQ2vNPz8iguLcHBoKllyQFJL2mOWB
	  wqhBo9Oj-O800as5mmLsvQMTflIrIEbbTMzHMBZ8EFW9fWwwFu0DWQJGkMNhmBZQ-3
	  lvqTc-M6-gWA6D8PDhONfP2Oib2HGizwG1iEaX8GRyUpfLuljCLIe1DkGOewhKuKkZ
	  h04DKNM5Nbugf2atmU9OP0Ldx5peCUtRG1gMVl7Qup5ZXHTjgPDr5b2N731UooCGAU
	  qHdgGhg0JVJ_ObCTdjsH4CF1SJsdUhrXvYx3HJh2Xd7CwJRzU_3Y1GxYU6-s3GFPbi
	  rfqqEipJDBTHpcoCmyrwYjYHFgnlqBZRotRrS95g8F95bRXqsaDY7UgQGwBQBwy665
	  d0zpvTasvfXf_c0MWAl-neFaKOW_Px6g4EUDjG1GWSXV9cLStLw_0ovdApDIFLHYHe
	  PyagyHjouQUuGiq7BsYwYrwaF06tgB8hV8omLNfMEmDPJaZUzMuHw6tBDwGkzD-tS_
	  ub9hxrpJ4UsOWnt5rGUyoN2N_c1-TQlXxm5oto14MxnoAyBQBpwIEgSH3Y4ZhwKBhH
	  PjSo0cdwuNdYbGPpb-YUvF-2NZzODiQ1OvWQBRHSbPWYz_xbGkgD504LRtqRwCO7CC
	  _CyyURi1sEssPVsMJRX_U4LFEOc82TiDdqjKOjRUfKK5rqLi8nBE9soQ0DSaOoFQZi
	  GrBrqxDsNYiAYAmxxkos-i3nX4qtByVx85sCE5U_0MqG7COxZWMOPEFrDaepUV-cOy
	  rvoUIng8i8ljKBKxETY2BgPegKBYCxsAUcAkKamSCC9AiBxA0UOHyhTqtlvMksO7AE
	  hNC2-YzPyx1FkhMoS4LLe6E_pFsMlmjA6P1NSge9C5G5tETYXGAn6b1xZbHtmwrPSc
	  ro9LWhVmAaA7_bxYObnFUxgWtK4vzzQBjZJ36UTk4OTB-JvKWgfVWCFsaw5WCHj6Oo
	  4jpO7d2yN7WMfAj2hTEabz9wumQ0TMhBduZ-QON3pYObSy7TSC1vVme0NJrwF_cJRe
	  hKTFmdlXGVldPxZCplr7ZQqRQhF8JP-l4mEQVnCaWGn9ONHlemczGOS-A-wwtnmwjI
	  B1V_vgJRf4FdpV-4hUk4-QLpu3-1lWFxrtZKcggq3tWTduRo5_QebQbUUT_VSCgsFc
	  OmyWKoj56lbxthN19hq1XGWbLGfrrR6MWh23vk01zn8FVwi7uFwEnRYSafsnWLa1Z5
	  TpBj9GvAdl2H9NHwzpB5NqHpZNkQ3NMDj13Fn8fzO0JB83Etbm_tnFQfcb13X3bJ15
	  Cz-Ww1MGhvIpGGnMBT_ADp9xSIyAM9dQ1yeVXk-AIgWBUlN5uyWSGyCxp0cJwx7HxM
	  38z0UIeBu-MytL-eqndM7LxytsVzCbjOTSVRmhYEMIzUAnS1gs7uMQAGRdgRIElTJE
	  SGMjb_4bZq9s6Ve1LKkSi0_QDsrABaLe55UY0zF4ZSfOV5PMyPtocwV_dcNPlxLgNA
	  D1BFX_Z9kAdMZQW6fAmsfFle0zAoMe4l9pMESH0JB4sJGdCKtQXj1cXNydDYozF7l8
	  H00BV_Er7zd6VtIw0MxwkFCTatsv_R-GsBCH218RgVPsfYhwVuT8R4HarpzsDBufC4
	  r8_c8fc9Z278sQ081jFjOja6L2x0N_ImzFNXU6xwO-Ska-QeuvYZ3X_L31ZOX4Llp-
	  7QSfgDoHnOxFv1Xws-D5mDHD3zxOup2b2TppdKTZb9eW2vxUVviM8OI9atBfPKMGAO
	  v9omA-6vv5IxUH0-lWMiHLQ_g8vnswp-Jav0c4t6URVUzujNOoNd_CBGGVnHiJTCHl
	  88LQxsqLHHIu4Fz-U2SGnlxGTj0-ihit2ELGRv4vO8E1BosTmf0cx3qgG0Pq0eOLBD
	  IHsrdZ_CCAiTc0HVkMbyq1M6qEhM-q5P6y1QCIrwg.
	  0HFmhOzsQ98nNWJjIHkR7A`

	// remove white spaces and line breaks
	r := regexp.MustCompile(`\s`)
	plaintext = r.ReplaceAll(plaintext, []byte(""))
	serializationReference = r.ReplaceAllString(serializationReference, "")

	rcpt := Recipient{
		Algorithm:  PBES2_HS256_A128KW,
		Key:        passphrase,
		PBES2Count: 4096,
		PBES2Salt: []byte{
			217, 96, 147, 112, 150, 117, 70,
			247, 127, 8, 155, 137, 174, 42, 80, 215,
		},
	}

	enc, err := NewEncrypter(A128CBC_HS256, rcpt, nil)
	require.NoError(t, err, "error on NewEncrypter")

	obj, err := enc.Encrypt(plaintext)
	require.NoError(t, err, "error on new Encrypt")

	serialized, err := obj.CompactSerialize()
	require.NoError(t, err, "error on CompactSerialize")

	jwe1, err := ParseEncrypted(serialized, []KeyAlgorithm{PBES2_HS256_A128KW}, []ContentEncryption{A128CBC_HS256})
	require.NoError(t, err, "error in ParseEncrypted")

	jwe2, err := ParseEncrypted(serializationReference, []KeyAlgorithm{PBES2_HS256_A128KW}, []ContentEncryption{A128CBC_HS256})
	require.NoError(t, err, "error in ParseEncrypted")

	original1, err := jwe1.Decrypt(passphrase)
	require.NoError(t, err, "error in Decrypt")

	original2, err := jwe2.Decrypt(passphrase)
	require.NoError(t, err, "error in Decrypt reference")

	assert.Equal(t, original2, original1, "decryption does not match reference decryption")

	assert.Equal(t, original1, plaintext, "decryption does not match plaintext")

	assert.Equal(t, original2, plaintext, "reference decryption does not match plaintext")
}

// RFC 7518 Section 4.8.1.1 has the salt vary the key derived from one password. A generated salt was previously
// kept on the encrypter, so every later message from it reused the first salt, and so the same key encryption key,
// while concurrent calls raced on it. A salt the caller supplied is theirs to reuse.
func TestPBES2SaltGeneratedPerMessage(t *testing.T) {
	p2s := func(t *testing.T, enc Encrypter) string {
		obj, err := enc.Encrypt([]byte("hello"))
		require.NoError(t, err)

		salt, err := obj.mergedHeaders(&obj.recipients[0]).getP2S()
		require.NoError(t, err)

		return string(salt.bytes())
	}

	t.Run("ShouldGenerateAFreshSaltForEachMessage", func(t *testing.T) {
		enc, err := NewEncrypter(A128GCM, Recipient{Algorithm: PBES2_HS256_A128KW, Key: "password", PBES2Count: 1000}, nil)
		require.NoError(t, err)

		first, second := p2s(t, enc), p2s(t, enc)
		require.NotEqual(t, second, first, "expected a fresh p2s for each message, got %x twice", first)
	})

	t.Run("ShouldKeepASuppliedSalt", func(t *testing.T) {
		salt := []byte("0123456789abcdef")

		enc, err := NewEncrypter(A128GCM, Recipient{Algorithm: PBES2_HS256_A128KW, Key: "password", PBES2Count: 1000, PBES2Salt: salt}, nil)
		require.NoError(t, err)

		require.Equal(t, p2s(t, enc), string(salt))
		require.Equal(t, p2s(t, enc), string(salt))
	})

	t.Run("ShouldEncryptConcurrently", func(t *testing.T) {
		enc, err := NewEncrypter(A128GCM, Recipient{Algorithm: PBES2_HS256_A128KW, Key: "password", PBES2Count: 1000}, nil)
		require.NoError(t, err)

		var wg sync.WaitGroup

		for range 4 {
			wg.Go(func() {
				_, err := enc.Encrypt([]byte("hello"))
				assert.NoError(t, err)
			})
		}

		wg.Wait()
	})
}

// RFC 7518 Section 4.8.1.1 requires a PBES2 salt input of at least eight octets, and Section 4.8.1.2 recommends a
// count of at least 1000. Neither was enforced, so a message derived with a one octet salt and a single iteration
// decrypted, and an encrypter could be configured to produce one.
func TestPBES2EnforcesMinimumSaltAndCount(t *testing.T) {
	password := []byte("password")

	testCases := []struct {
		name string
		p2c  int
		p2s  []byte
	}{
		{"ShouldRejectShortSalt", 1000, []byte("1234567")},
		{"ShouldRejectLowCount", 999, []byte("12345678")},
		{"ShouldRejectHighCount", 1000001, []byte("12345678")},
	}

	for _, tc := range testCases {
		t.Run(tc.name+"WhenEncrypting", func(t *testing.T) {
			_, err := NewEncrypter(A128GCM, Recipient{Algorithm: PBES2_HS256_A128KW, Key: password, PBES2Count: tc.p2c, PBES2Salt: tc.p2s}, nil)
			require.Error(t, err, "created a PBES2 encrypter outside the bounds for the salt or count")
		})

		// TestRejectTooHighP2C covers decrypting above the maximum without deriving a key at that count.
		if tc.p2c > maxP2C {
			continue
		}

		t.Run(tc.name+"WhenDecrypting", func(t *testing.T) {
			enc, err := NewEncrypter(A128GCM, Recipient{Algorithm: PBES2_HS256_A128KW, Key: password}, nil)
			require.NoError(t, err)

			// Stand in for a sender which applies no minimum.
			cipher := enc.(*genericEncrypter).recipients[0].keyEncrypter.(*symmetricKeyCipher)
			cipher.p2c, cipher.p2s = tc.p2c, tc.p2s

			obj, err := enc.Encrypt([]byte("hello"))
			require.NoError(t, err)

			serialized, err := obj.CompactSerialize()
			require.NoError(t, err)

			parsed, err := ParseEncrypted(serialized, []KeyAlgorithm{PBES2_HS256_A128KW}, []ContentEncryption{A128GCM})
			require.NoError(t, err)

			_, err = parsed.Decrypt(password)
			require.Error(t, err, "decrypted a PBES2 message below the minimum salt or count")
		})
	}

	t.Run("ShouldAcceptTheMinimums", func(t *testing.T) {
		enc, err := NewEncrypter(A128GCM, Recipient{Algorithm: PBES2_HS256_A128KW, Key: password, PBES2Count: 1000, PBES2Salt: []byte("12345678")}, nil)
		require.NoError(t, err)

		obj, err := enc.Encrypt([]byte("hello"))
		require.NoError(t, err)

		plaintext, err := obj.Decrypt(password)
		require.NoError(t, err)
		require.Equal(t, "hello", string(plaintext))
	})
}

func TestEncrypterWithPBES2(t *testing.T) {
	expected := []byte("Lorem ipsum dolor sit amet")
	algs := []KeyAlgorithm{
		PBES2_HS256_A128KW, PBES2_HS384_A192KW, PBES2_HS512_A256KW,
	}

	// Check with both strings and []byte
	recipientKeys := []any{"password", []byte("password")}
	for _, key := range recipientKeys {
		for _, alg := range algs {
			enc, err := NewEncrypter(A128GCM, Recipient{Algorithm: alg, Key: &JSONWebKey{
				KeyID: "test-id",
				Key:   key,
			}}, nil)
			assert.NoError(t, err)

			ciphertext, _ := enc.Encrypt(expected)

			serialized1, _ := ciphertext.CompactSerialize()
			serialized2 := ciphertext.FullSerialize()

			parsed1, _ := ParseEncrypted(serialized1, []KeyAlgorithm{alg}, []ContentEncryption{A128GCM})
			parsed2, _ := ParseEncrypted(serialized2, []KeyAlgorithm{alg}, []ContentEncryption{A128GCM})

			actual1, err := parsed1.Decrypt("password")
			require.NoError(t, err, "error on Decrypt")

			actual2, err := parsed2.Decrypt([]byte("password"))
			require.NoError(t, err, "error on Decrypt")

			assert.Equal(t, expected, actual1, "error comparing decrypted message (%s) and expected (%s)", actual1, expected)

			assert.Equal(t, expected, actual2, "error comparing decrypted message (%s) and expected (%s)", actual2, expected)
		}
	}
}

func TestRejectTooHighP2C(t *testing.T) {
	// Encrypted with "password" and a p2c of 1000001, so each is authentic and only the limit refuses it.
	messages := map[KeyAlgorithm][]string{
		PBES2_HS256_A128KW: {
			"eyJhbGciOiJQQkVTMi1IUzI1NitBMTI4S1ciLCJlbmMiOiJBMTI4R0NNIiwicDJjIjoxMDAwMDAxLCJwMnMiOiIxWVdSRFIwMzZ5Zi1WbUFMMEZJak93In0.9mPpzWugkIYdMowbysLyXBNmVljVuuXn.pCMLx8WH7F5TWbmx.yiveuuS6EqSMYKJiF3XBmdKSl9C2vk_2tqQ.56Q183dbvzigs9F5Iksh_Q",
			`{"protected":"eyJhbGciOiJQQkVTMi1IUzI1NitBMTI4S1ciLCJlbmMiOiJBMTI4R0NNIiwicDJjIjoxMDAwMDAxLCJwMnMiOiIxWVdSRFIwMzZ5Zi1WbUFMMEZJak93In0","encrypted_key":"9mPpzWugkIYdMowbysLyXBNmVljVuuXn","iv":"pCMLx8WH7F5TWbmx","ciphertext":"yiveuuS6EqSMYKJiF3XBmdKSl9C2vk_2tqQ","tag":"56Q183dbvzigs9F5Iksh_Q"}`,
		},
		PBES2_HS384_A192KW: {
			"eyJhbGciOiJQQkVTMi1IUzM4NCtBMTkyS1ciLCJlbmMiOiJBMTI4R0NNIiwicDJjIjoxMDAwMDAxLCJwMnMiOiJiQ2lkS3RDdnVtX1Fac1JqNWp0alpRIn0.JiUaPjZV9jfwbpxDB8VOFH2qmuuwoNBp.cdA2-T0sB8ZAFviJ.6xiwbTKlYbGWCGCCn2OdhiLXU7xcyKgAzhE.dKtm9CBobeSKCgNj3moD-g",
			`{"protected":"eyJhbGciOiJQQkVTMi1IUzM4NCtBMTkyS1ciLCJlbmMiOiJBMTI4R0NNIiwicDJjIjoxMDAwMDAxLCJwMnMiOiJiQ2lkS3RDdnVtX1Fac1JqNWp0alpRIn0","encrypted_key":"JiUaPjZV9jfwbpxDB8VOFH2qmuuwoNBp","iv":"cdA2-T0sB8ZAFviJ","ciphertext":"6xiwbTKlYbGWCGCCn2OdhiLXU7xcyKgAzhE","tag":"dKtm9CBobeSKCgNj3moD-g"}`,
		},
		PBES2_HS512_A256KW: {
			"eyJhbGciOiJQQkVTMi1IUzUxMitBMjU2S1ciLCJlbmMiOiJBMTI4R0NNIiwicDJjIjoxMDAwMDAxLCJwMnMiOiJadlZVbUJFT3NSMTZYRGhVaDRiS0NnIn0.uLuZHtYHdSUwXXeG1yOp_UheTiRVz36P.nWY5z3tAcPZaSBIF.o69wwtHIH72wrqXT9tg1jC6ZXBckHuKQX3U.ZXtHFOFFWfsLrOQA-SsQuA",
			`{"protected":"eyJhbGciOiJQQkVTMi1IUzUxMitBMjU2S1ciLCJlbmMiOiJBMTI4R0NNIiwicDJjIjoxMDAwMDAxLCJwMnMiOiJadlZVbUJFT3NSMTZYRGhVaDRiS0NnIn0","encrypted_key":"uLuZHtYHdSUwXXeG1yOp_UheTiRVz36P","iv":"nWY5z3tAcPZaSBIF","ciphertext":"o69wwtHIH72wrqXT9tg1jC6ZXBckHuKQX3U","tag":"ZXtHFOFFWfsLrOQA-SsQuA"}`,
		},
	}

	for alg, serialized := range messages {
		for _, input := range serialized {
			t.Run(string(alg), func(t *testing.T) {
				obj, err := ParseEncrypted(input, []KeyAlgorithm{alg}, []ContentEncryption{A128GCM})
				require.NoError(t, err)

				headers := obj.mergedHeaders(&obj.recipients[0])

				_, err = (&symmetricKeyCipher{key: []byte("password")}).decryptKey(headers, &obj.recipients[0], randomKeyGenerator{size: 16})
				assert.ErrorContains(t, err, "too high", "decryptKey: got %v, want an error for a P2C which is too high", err)

				for _, key := range []any{"password", []byte("password")} {
					_, err = obj.Decrypt(key)
					assert.Error(t, err, "Decrypt(%T) accepted a P2C which is too high", key)
				}
			})
		}
	}
}

// RFC 7518 Section 4.8.1.2 lets the sender choose "p2c", and the per recipient limit above only bounds one
// derivation. A message was previously free to carry any number of PBES2 recipients, and a JWK Set any number of
// keys under one "kid", each of which cost a full derivation, so the work of a single decryption was unbounded.
func TestRejectTooMuchPBES2WorkPerMessage(t *testing.T) {
	b64 := base64.RawURLEncoding.EncodeToString

	recipient := `{"header":{"alg":"PBES2-HS256+A128KW","p2c":1000000,"p2s":"` + b64(make([]byte, 16)) +
		`"},"encrypted_key":"` + b64(make([]byte, 24)) + `"}`

	build := func(n int) string {
		recipients := make([]string, n)
		for i := range recipients {
			recipients[i] = recipient
		}

		return `{"protected":"` + b64([]byte(`{"enc":"A128GCM"}`)) + `","recipients":[` +
			strings.Join(recipients, ",") + `],"iv":"` + b64(make([]byte, 12)) + `","ciphertext":"` +
			b64([]byte("x")) + `","tag":"` + b64(make([]byte, 16)) + `"}`
	}

	t.Run("ShouldRejectManyRecipients", func(t *testing.T) {
		obj, err := ParseEncrypted(build(5), []KeyAlgorithm{PBES2_HS256_A128KW}, []ContentEncryption{A128GCM})
		require.NoError(t, err)

		_, _, _, err = obj.DecryptMulti([]byte("password"))
		require.ErrorIs(t, err, ErrPBES2WorkLimit, "expected ErrPBES2WorkLimit, got %v", err)
	})

	t.Run("ShouldRejectManyKeysUnderOneKeyID", func(t *testing.T) {
		keys := &JSONWebKeySet{}
		for _, password := range []string{"a", "b", "c", "d", "e"} {
			keys.Keys = append(keys.Keys, JSONWebKey{KeyID: "k", Key: []byte(password)})
		}

		protected := `{"alg":"PBES2-HS256+A128KW","enc":"A128GCM","kid":"k","p2c":1000000,"p2s":"` +
			b64(make([]byte, 16)) + `"}`

		serialized := b64([]byte(protected)) + "." + b64(make([]byte, 24)) + "." + b64(make([]byte, 12)) + "." +
			b64([]byte("x")) + "." + b64(make([]byte, 16))

		obj, err := ParseEncrypted(serialized, []KeyAlgorithm{PBES2_HS256_A128KW}, []ContentEncryption{A128GCM})
		require.NoError(t, err)

		_, err = obj.Decrypt(keys)
		require.ErrorIs(t, err, ErrPBES2WorkLimit, "expected ErrPBES2WorkLimit, got %v", err)
	})

	t.Run("ShouldDecryptTheLastOfSeveralDefaultRecipients", func(t *testing.T) {
		passwords := []string{"first", "second", "third"}

		recipients := make([]Recipient, len(passwords))
		for i, password := range passwords {
			recipients[i] = Recipient{Algorithm: PBES2_HS256_A128KW, Key: password}
		}

		enc, err := NewMultiEncrypter(A128GCM, recipients, nil)
		require.NoError(t, err)

		obj, err := enc.Encrypt([]byte("hello"))
		require.NoError(t, err)

		parsed, err := ParseEncrypted(obj.FullSerialize(), []KeyAlgorithm{PBES2_HS256_A128KW}, []ContentEncryption{A128GCM})
		require.NoError(t, err)

		index, _, plaintext, err := parsed.DecryptMulti(passwords[len(passwords)-1])
		require.NoError(t, err)
		require.Equal(t, index, len(passwords)-1)
		require.Equal(t, "hello", string(plaintext))
	})
}

// RFC 7516 Section 5.2 and RFC 7518 Sections 5.2 and 5.3 fix the authentication tag at the cipher's tag length. The
// tag was previously only required to be at least that long before it was joined to the ciphertext, so bytes could be
// moved from the end of the ciphertext to the start of the tag, and a different string decrypted to the same message.
func TestDecryptRejectsTagOfWrongLength(t *testing.T) {
	shift := func(ciphertext, tag []byte) ([]byte, []byte) {
		return ciphertext[:len(ciphertext)-1], append([]byte{ciphertext[len(ciphertext)-1]}, tag...)
	}

	for _, enc := range []ContentEncryption{A128GCM, A128CBC_HS256} {
		t.Run("ShouldRejectContentTag"+string(enc), func(t *testing.T) {
			key := make([]byte, getContentCipher(enc).keySize())

			encrypter, err := NewEncrypter(enc, Recipient{Algorithm: DIRECT, Key: key}, nil)
			require.NoError(t, err)

			obj, err := encrypter.Encrypt([]byte("hello world"))
			require.NoError(t, err)

			obj.ciphertext, obj.tag = shift(obj.ciphertext, obj.tag)

			_, err = obj.Decrypt(key)
			require.Error(t, err, "decrypted a message whose tag was lengthened from its ciphertext")
		})
	}

	t.Run("ShouldRejectKeyWrapTag", func(t *testing.T) {
		keys := [][]byte{make([]byte, 16), bytes.Repeat([]byte{1}, 16)}

		encrypter, err := NewMultiEncrypter(A128GCM, []Recipient{
			{Algorithm: A128GCMKW, Key: keys[0]},
			{Algorithm: A128GCMKW, Key: keys[1]},
		}, nil)
		require.NoError(t, err)

		obj, err := encrypter.Encrypt([]byte("hello world"))
		require.NoError(t, err)

		// The key wrap tag travels in the recipient's unprotected header, outside the authenticated data.
		recipient := &obj.recipients[0]

		tag, err := recipient.header.getTag()
		require.NoError(t, err)

		encryptedKey, shifted := shift(recipient.encryptedKey, tag.bytes())
		recipient.encryptedKey = encryptedKey

		require.NoError(t, recipient.header.set(headerTag, newBuffer(shifted)))

		_, _, _, err = obj.DecryptMulti(keys[0])
		require.Error(t, err, "unwrapped a key whose tag was lengthened from its encrypted key")
	})
}

// RFC 7516 Section 5.2 requires the JWE Encrypted Key to be empty when direct encryption or direct key agreement is
// used. The key was previously never looked at for "dir" or "ECDH-ES", and it is not covered by the authenticated
// data, so any bytes could be put there and a different string decrypted to the same message.
func TestDecryptRejectsEncryptedKeyForDirectAlgorithms(t *testing.T) {
	testCases := []struct {
		name       string
		alg        KeyAlgorithm
		encryptKey any
		decryptKey any
	}{
		{"ShouldRejectDirect", DIRECT, make([]byte, 16), make([]byte, 16)},
		{"ShouldRejectECDHES", ECDH_ES, &ecTestKey256.PublicKey, ecTestKey256},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			encrypter, err := NewEncrypter(A128GCM, Recipient{Algorithm: tc.alg, Key: tc.encryptKey}, nil)
			require.NoError(t, err)

			obj, err := encrypter.Encrypt([]byte("hello world"))
			require.NoError(t, err)

			token, err := obj.CompactSerialize()
			require.NoError(t, err)

			parse := func(token string) *JSONWebEncryption {
				parsed, err := ParseEncrypted(token, []KeyAlgorithm{tc.alg}, []ContentEncryption{A128GCM})
				require.NoError(t, err)

				return parsed
			}

			_, err = parse(token).Decrypt(tc.decryptKey)
			require.NoError(t, err)

			segments := strings.Split(token, ".")
			segments[1] = base64.RawURLEncoding.EncodeToString([]byte("garbage"))

			_, err = parse(strings.Join(segments, ".")).Decrypt(tc.decryptKey)
			require.Error(t, err, "decrypted a message carrying an encrypted key its algorithm does not use")
		})
	}
}

// RFC 7516 Section 7.2.2 lets the flattened JSON serialization carry "kid" and "alg" in the recipient's "header"
// member. Decrypt previously selected a key from a JWK Set using the protected and shared headers alone, so a message
// naming its key there was reported as having no matching key, while DecryptMulti decrypted the same message.
func TestDecryptSelectsKeyFromRecipientHeader(t *testing.T) {
	expected := []byte("Lorem ipsum dolor sit amet")

	body := newAESGCM(16)
	cek := mustRandomBytes(t, body.keySize())

	protected := base64.RawURLEncoding.EncodeToString([]byte(`{"enc":"A128GCM"}`))

	parts, err := body.encrypt(cek, []byte(protected), expected)
	require.NoError(t, err)

	serialized := fmt.Sprintf(
		`{"protected":%q,"header":{"alg":"RSA-OAEP","kid":"k1"},"encrypted_key":%q,"iv":%q,"ciphertext":%q,"tag":%q}`,
		protected,
		base64.RawURLEncoding.EncodeToString(mustWrapKey(t, cek)),
		base64.RawURLEncoding.EncodeToString(parts.iv),
		base64.RawURLEncoding.EncodeToString(parts.ciphertext),
		base64.RawURLEncoding.EncodeToString(parts.tag),
	)

	object, err := ParseEncrypted(serialized, []KeyAlgorithm{RSA_OAEP}, []ContentEncryption{A128GCM})
	require.NoError(t, err)

	keys := &JSONWebKeySet{Keys: []JSONWebKey{{KeyID: "k1", Key: rsaTestKey}}}

	plaintext, err := object.Decrypt(keys)
	require.NoError(t, err)
	require.Equal(t, string(plaintext), string(expected))

	_, _, plaintext, err = object.DecryptMulti(keys)
	require.NoError(t, err)
	require.Equal(t, string(plaintext), string(expected))
}

func TestDecryptEmptyPlaintext(t *testing.T) {
	encAlg := A128GCM
	keyAlg := DIRECT
	testKeys := generateTestKeys(DIRECT, encAlg)
	rcpt := Recipient{Algorithm: keyAlg, Key: testKeys[0].enc}
	enc, err := NewEncrypter(encAlg, rcpt, nil)
	require.NoError(t, err, "error on new encrypter")

	var plaintext []byte
	obj, err := enc.EncryptWithAuthData(plaintext, nil)
	require.NoError(t, err, "error in encrypt")

	msg := obj.FullSerialize()

	parsed, err := ParseEncryptedJSON(msg, []KeyAlgorithm{keyAlg}, []ContentEncryption{encAlg})
	require.NoError(t, err, "error in parse: %s, on msg '%s'", err, msg)

	output, err := parsed.Decrypt(testKeys[0].dec)
	require.NoError(t, err, "error on decrypt")

	require.Equal(t, plaintext, output, "Decrypted(): got %q, want %q", output, plaintext)
}

type testKey struct {
	enc, dec any
}

func symmetricTestKey(size int) []testKey {
	key, _, _ := randomKeyGenerator{size: size}.genKey()

	return []testKey{
		{
			enc: key,
			dec: key,
		},
		{
			enc: &JSONWebKey{KeyID: "test", Key: key},
			dec: &JSONWebKey{KeyID: "test", Key: key},
		},
	}
}

func TestDirectEncryptionKeySizeCheck(t *testing.T) {
	// 16-byte key
	key16 := []byte("0123456789ABCDEF")

	// 32-byte key
	key32 := []byte("0123456789ABCDEF0123456789ABCDEF")

	// AES-128 with 32-byte key should reject
	_, err := NewEncrypter(A128GCM, Recipient{Algorithm: DIRECT, Key: key32}, nil)
	assert.Same(t, ErrInvalidKeySize, err, "Should reject AES-128 with 32-byte key")

	// AES-256 with 16-byte key should reject
	_, err = NewEncrypter(A256GCM, Recipient{Algorithm: DIRECT, Key: key16}, nil)
	assert.Same(t, ErrInvalidKeySize, err, "Should reject AES-256 with 16-byte key")
}

func generateTestKeys(keyAlg KeyAlgorithm, encAlg ContentEncryption) []testKey {
	switch keyAlg {
	case DIRECT:
		return symmetricTestKey(getContentCipher(encAlg).keySize())
	case ECDH_ES, ECDH_ES_A128KW, ECDH_ES_A192KW, ECDH_ES_A256KW:
		return []testKey{
			{
				dec: ecTestKey256,
				enc: &ecTestKey256.PublicKey,
			},
			{
				dec: ecTestKey384,
				enc: &ecTestKey384.PublicKey,
			},
			{
				dec: ecTestKey521,
				enc: &ecTestKey521.PublicKey,
			},
			{
				dec: &JSONWebKey{KeyID: "test", Key: ecTestKey256},
				enc: &JSONWebKey{KeyID: "test", Key: &ecTestKey256.PublicKey},
			},
		}
	case A128GCMKW, A128KW:
		return symmetricTestKey(16)
	case A192GCMKW, A192KW:
		return symmetricTestKey(24)
	case A256GCMKW, A256KW:
		return symmetricTestKey(32)
	case RSA1_5, RSA_OAEP, RSA_OAEP_256, RSA_OAEP_384, RSA_OAEP_512:
		return []testKey{{
			dec: rsaTestKey,
			enc: &rsaTestKey.PublicKey,
		}}
	case PBES2_HS256_A128KW, PBES2_HS384_A192KW, PBES2_HS512_A256KW:
		// size does not matter, use random integer
		i, err := rand.Int(rand.Reader, big.NewInt(64))
		if err != nil {
			panic(err)
		}
		return symmetricTestKey(int(i.Int64()))
	}

	panic("Must update test case")
}

var (
	chunks = map[string][]byte{
		"1B":   make([]byte, 1),
		"64B":  make([]byte, 64),
		"1KB":  make([]byte, 1024),
		"64KB": make([]byte, 65536),
		"1MB":  make([]byte, 1048576),
		"64MB": make([]byte, 67108864),
	}

	symKey16, _, _ = randomKeyGenerator{size: 16}.genKey()
	symKey32, _, _ = randomKeyGenerator{size: 32}.genKey()
	symKey64, _, _ = randomKeyGenerator{size: 64}.genKey()

	encrypters = map[string]Encrypter{
		"OAEPAndGCM":          mustEncrypter(RSA_OAEP, A128GCM, &rsaTestKey.PublicKey),
		"PKCSAndGCM":          mustEncrypter(RSA1_5, A128GCM, &rsaTestKey.PublicKey),
		"OAEPAndCBC":          mustEncrypter(RSA_OAEP, A128CBC_HS256, &rsaTestKey.PublicKey),
		"PKCSAndCBC":          mustEncrypter(RSA1_5, A128CBC_HS256, &rsaTestKey.PublicKey),
		"DirectGCM128":        mustEncrypter(DIRECT, A128GCM, symKey16),
		"DirectCBC128":        mustEncrypter(DIRECT, A128CBC_HS256, symKey32),
		"DirectGCM256":        mustEncrypter(DIRECT, A256GCM, symKey32),
		"DirectCBC256":        mustEncrypter(DIRECT, A256CBC_HS512, symKey64),
		"AESKWAndGCM128":      mustEncrypter(A128KW, A128GCM, symKey16),
		"AESKWAndCBC256":      mustEncrypter(A256KW, A256GCM, symKey32),
		"ECDHOnP256AndGCM128": mustEncrypter(ECDH_ES, A128GCM, &ecTestKey256.PublicKey),
		"ECDHOnP384AndGCM128": mustEncrypter(ECDH_ES, A128GCM, &ecTestKey384.PublicKey),
		"ECDHOnP521AndGCM128": mustEncrypter(ECDH_ES, A128GCM, &ecTestKey521.PublicKey),
	}
)

func BenchmarkEncrypt1BWithOAEPAndGCM(b *testing.B)   { benchEncrypt("1B", "OAEPAndGCM", b) }
func BenchmarkEncrypt64BWithOAEPAndGCM(b *testing.B)  { benchEncrypt("64B", "OAEPAndGCM", b) }
func BenchmarkEncrypt1KBWithOAEPAndGCM(b *testing.B)  { benchEncrypt("1KB", "OAEPAndGCM", b) }
func BenchmarkEncrypt64KBWithOAEPAndGCM(b *testing.B) { benchEncrypt("64KB", "OAEPAndGCM", b) }
func BenchmarkEncrypt1MBWithOAEPAndGCM(b *testing.B)  { benchEncrypt("1MB", "OAEPAndGCM", b) }
func BenchmarkEncrypt64MBWithOAEPAndGCM(b *testing.B) { benchEncrypt("64MB", "OAEPAndGCM", b) }

func BenchmarkEncrypt1BWithPKCSAndGCM(b *testing.B)   { benchEncrypt("1B", "PKCSAndGCM", b) }
func BenchmarkEncrypt64BWithPKCSAndGCM(b *testing.B)  { benchEncrypt("64B", "PKCSAndGCM", b) }
func BenchmarkEncrypt1KBWithPKCSAndGCM(b *testing.B)  { benchEncrypt("1KB", "PKCSAndGCM", b) }
func BenchmarkEncrypt64KBWithPKCSAndGCM(b *testing.B) { benchEncrypt("64KB", "PKCSAndGCM", b) }
func BenchmarkEncrypt1MBWithPKCSAndGCM(b *testing.B)  { benchEncrypt("1MB", "PKCSAndGCM", b) }
func BenchmarkEncrypt64MBWithPKCSAndGCM(b *testing.B) { benchEncrypt("64MB", "PKCSAndGCM", b) }

func BenchmarkEncrypt1BWithOAEPAndCBC(b *testing.B)   { benchEncrypt("1B", "OAEPAndCBC", b) }
func BenchmarkEncrypt64BWithOAEPAndCBC(b *testing.B)  { benchEncrypt("64B", "OAEPAndCBC", b) }
func BenchmarkEncrypt1KBWithOAEPAndCBC(b *testing.B)  { benchEncrypt("1KB", "OAEPAndCBC", b) }
func BenchmarkEncrypt64KBWithOAEPAndCBC(b *testing.B) { benchEncrypt("64KB", "OAEPAndCBC", b) }
func BenchmarkEncrypt1MBWithOAEPAndCBC(b *testing.B)  { benchEncrypt("1MB", "OAEPAndCBC", b) }
func BenchmarkEncrypt64MBWithOAEPAndCBC(b *testing.B) { benchEncrypt("64MB", "OAEPAndCBC", b) }

func BenchmarkEncrypt1BWithPKCSAndCBC(b *testing.B)   { benchEncrypt("1B", "PKCSAndCBC", b) }
func BenchmarkEncrypt64BWithPKCSAndCBC(b *testing.B)  { benchEncrypt("64B", "PKCSAndCBC", b) }
func BenchmarkEncrypt1KBWithPKCSAndCBC(b *testing.B)  { benchEncrypt("1KB", "PKCSAndCBC", b) }
func BenchmarkEncrypt64KBWithPKCSAndCBC(b *testing.B) { benchEncrypt("64KB", "PKCSAndCBC", b) }
func BenchmarkEncrypt1MBWithPKCSAndCBC(b *testing.B)  { benchEncrypt("1MB", "PKCSAndCBC", b) }
func BenchmarkEncrypt64MBWithPKCSAndCBC(b *testing.B) { benchEncrypt("64MB", "PKCSAndCBC", b) }

func BenchmarkEncrypt1BWithDirectGCM128(b *testing.B)   { benchEncrypt("1B", "DirectGCM128", b) }
func BenchmarkEncrypt64BWithDirectGCM128(b *testing.B)  { benchEncrypt("64B", "DirectGCM128", b) }
func BenchmarkEncrypt1KBWithDirectGCM128(b *testing.B)  { benchEncrypt("1KB", "DirectGCM128", b) }
func BenchmarkEncrypt64KBWithDirectGCM128(b *testing.B) { benchEncrypt("64KB", "DirectGCM128", b) }
func BenchmarkEncrypt1MBWithDirectGCM128(b *testing.B)  { benchEncrypt("1MB", "DirectGCM128", b) }
func BenchmarkEncrypt64MBWithDirectGCM128(b *testing.B) { benchEncrypt("64MB", "DirectGCM128", b) }

func BenchmarkEncrypt1BWithDirectCBC128(b *testing.B)   { benchEncrypt("1B", "DirectCBC128", b) }
func BenchmarkEncrypt64BWithDirectCBC128(b *testing.B)  { benchEncrypt("64B", "DirectCBC128", b) }
func BenchmarkEncrypt1KBWithDirectCBC128(b *testing.B)  { benchEncrypt("1KB", "DirectCBC128", b) }
func BenchmarkEncrypt64KBWithDirectCBC128(b *testing.B) { benchEncrypt("64KB", "DirectCBC128", b) }
func BenchmarkEncrypt1MBWithDirectCBC128(b *testing.B)  { benchEncrypt("1MB", "DirectCBC128", b) }
func BenchmarkEncrypt64MBWithDirectCBC128(b *testing.B) { benchEncrypt("64MB", "DirectCBC128", b) }

func BenchmarkEncrypt1BWithDirectGCM256(b *testing.B)   { benchEncrypt("1B", "DirectGCM256", b) }
func BenchmarkEncrypt64BWithDirectGCM256(b *testing.B)  { benchEncrypt("64B", "DirectGCM256", b) }
func BenchmarkEncrypt1KBWithDirectGCM256(b *testing.B)  { benchEncrypt("1KB", "DirectGCM256", b) }
func BenchmarkEncrypt64KBWithDirectGCM256(b *testing.B) { benchEncrypt("64KB", "DirectGCM256", b) }
func BenchmarkEncrypt1MBWithDirectGCM256(b *testing.B)  { benchEncrypt("1MB", "DirectGCM256", b) }
func BenchmarkEncrypt64MBWithDirectGCM256(b *testing.B) { benchEncrypt("64MB", "DirectGCM256", b) }

func BenchmarkEncrypt1BWithDirectCBC256(b *testing.B)   { benchEncrypt("1B", "DirectCBC256", b) }
func BenchmarkEncrypt64BWithDirectCBC256(b *testing.B)  { benchEncrypt("64B", "DirectCBC256", b) }
func BenchmarkEncrypt1KBWithDirectCBC256(b *testing.B)  { benchEncrypt("1KB", "DirectCBC256", b) }
func BenchmarkEncrypt64KBWithDirectCBC256(b *testing.B) { benchEncrypt("64KB", "DirectCBC256", b) }
func BenchmarkEncrypt1MBWithDirectCBC256(b *testing.B)  { benchEncrypt("1MB", "DirectCBC256", b) }
func BenchmarkEncrypt64MBWithDirectCBC256(b *testing.B) { benchEncrypt("64MB", "DirectCBC256", b) }

func BenchmarkEncrypt1BWithAESKWAndGCM128(b *testing.B)   { benchEncrypt("1B", "AESKWAndGCM128", b) }
func BenchmarkEncrypt64BWithAESKWAndGCM128(b *testing.B)  { benchEncrypt("64B", "AESKWAndGCM128", b) }
func BenchmarkEncrypt1KBWithAESKWAndGCM128(b *testing.B)  { benchEncrypt("1KB", "AESKWAndGCM128", b) }
func BenchmarkEncrypt64KBWithAESKWAndGCM128(b *testing.B) { benchEncrypt("64KB", "AESKWAndGCM128", b) }
func BenchmarkEncrypt1MBWithAESKWAndGCM128(b *testing.B)  { benchEncrypt("1MB", "AESKWAndGCM128", b) }
func BenchmarkEncrypt64MBWithAESKWAndGCM128(b *testing.B) { benchEncrypt("64MB", "AESKWAndGCM128", b) }

func BenchmarkEncrypt1BWithAESKWAndCBC256(b *testing.B)   { benchEncrypt("1B", "AESKWAndCBC256", b) }
func BenchmarkEncrypt64BWithAESKWAndCBC256(b *testing.B)  { benchEncrypt("64B", "AESKWAndCBC256", b) }
func BenchmarkEncrypt1KBWithAESKWAndCBC256(b *testing.B)  { benchEncrypt("1KB", "AESKWAndCBC256", b) }
func BenchmarkEncrypt64KBWithAESKWAndCBC256(b *testing.B) { benchEncrypt("64KB", "AESKWAndCBC256", b) }
func BenchmarkEncrypt1MBWithAESKWAndCBC256(b *testing.B)  { benchEncrypt("1MB", "AESKWAndCBC256", b) }
func BenchmarkEncrypt64MBWithAESKWAndCBC256(b *testing.B) { benchEncrypt("64MB", "AESKWAndCBC256", b) }

func BenchmarkEncrypt1BWithECDHOnP256AndGCM128(b *testing.B) {
	benchEncrypt("1B", "ECDHOnP256AndGCM128", b)
}
func BenchmarkEncrypt64BWithECDHOnP256AndGCM128(b *testing.B) {
	benchEncrypt("64B", "ECDHOnP256AndGCM128", b)
}
func BenchmarkEncrypt1KBWithECDHOnP256AndGCM128(b *testing.B) {
	benchEncrypt("1KB", "ECDHOnP256AndGCM128", b)
}
func BenchmarkEncrypt64KBWithECDHOnP256AndGCM128(b *testing.B) {
	benchEncrypt("64KB", "ECDHOnP256AndGCM128", b)
}
func BenchmarkEncrypt1MBWithECDHOnP256AndGCM128(b *testing.B) {
	benchEncrypt("1MB", "ECDHOnP256AndGCM128", b)
}
func BenchmarkEncrypt64MBWithECDHOnP256AndGCM128(b *testing.B) {
	benchEncrypt("64MB", "ECDHOnP256AndGCM128", b)
}

func BenchmarkEncrypt1BWithECDHOnP384AndGCM128(b *testing.B) {
	benchEncrypt("1B", "ECDHOnP384AndGCM128", b)
}
func BenchmarkEncrypt64BWithECDHOnP384AndGCM128(b *testing.B) {
	benchEncrypt("64B", "ECDHOnP384AndGCM128", b)
}
func BenchmarkEncrypt1KBWithECDHOnP384AndGCM128(b *testing.B) {
	benchEncrypt("1KB", "ECDHOnP384AndGCM128", b)
}
func BenchmarkEncrypt64KBWithECDHOnP384AndGCM128(b *testing.B) {
	benchEncrypt("64KB", "ECDHOnP384AndGCM128", b)
}
func BenchmarkEncrypt1MBWithECDHOnP384AndGCM128(b *testing.B) {
	benchEncrypt("1MB", "ECDHOnP384AndGCM128", b)
}
func BenchmarkEncrypt64MBWithECDHOnP384AndGCM128(b *testing.B) {
	benchEncrypt("64MB", "ECDHOnP384AndGCM128", b)
}

func BenchmarkEncrypt1BWithECDHOnP521AndGCM128(b *testing.B) {
	benchEncrypt("1B", "ECDHOnP521AndGCM128", b)
}
func BenchmarkEncrypt64BWithECDHOnP521AndGCM128(b *testing.B) {
	benchEncrypt("64B", "ECDHOnP521AndGCM128", b)
}
func BenchmarkEncrypt1KBWithECDHOnP521AndGCM128(b *testing.B) {
	benchEncrypt("1KB", "ECDHOnP521AndGCM128", b)
}
func BenchmarkEncrypt64KBWithECDHOnP521AndGCM128(b *testing.B) {
	benchEncrypt("64KB", "ECDHOnP521AndGCM128", b)
}
func BenchmarkEncrypt1MBWithECDHOnP521AndGCM128(b *testing.B) {
	benchEncrypt("1MB", "ECDHOnP521AndGCM128", b)
}
func BenchmarkEncrypt64MBWithECDHOnP521AndGCM128(b *testing.B) {
	benchEncrypt("64MB", "ECDHOnP521AndGCM128", b)
}

func benchEncrypt(chunkKey, primKey string, b *testing.B) {
	data, ok := chunks[chunkKey]
	if !ok {
		b.Fatalf("unknown chunk size %s", chunkKey)
	}

	enc, ok := encrypters[primKey]
	if !ok {
		b.Fatalf("unknown encrypter %s", primKey)
	}

	b.SetBytes(int64(len(data)))
	for i := 0; i < b.N; i++ {
		if _, err := enc.Encrypt(data); err != nil {
			b.Fatal(err)
		}
	}
}

var (
	decryptionKeys = map[string]any{
		"OAEPAndGCM": rsaTestKey,
		"PKCSAndGCM": rsaTestKey,
		"OAEPAndCBC": rsaTestKey,
		"PKCSAndCBC": rsaTestKey,

		"DirectGCM128": symKey16,
		"DirectCBC128": symKey32,
		"DirectGCM256": symKey32,
		"DirectCBC256": symKey64,

		"AESKWAndGCM128": symKey16,
		"AESKWAndCBC256": symKey32,

		"ECDHOnP256AndGCM128": ecTestKey256,
		"ECDHOnP384AndGCM128": ecTestKey384,
		"ECDHOnP521AndGCM128": ecTestKey521,
	}
)

func BenchmarkDecrypt1BWithOAEPAndGCM(b *testing.B)   { benchDecrypt("1B", "OAEPAndGCM", b) }
func BenchmarkDecrypt64BWithOAEPAndGCM(b *testing.B)  { benchDecrypt("64B", "OAEPAndGCM", b) }
func BenchmarkDecrypt1KBWithOAEPAndGCM(b *testing.B)  { benchDecrypt("1KB", "OAEPAndGCM", b) }
func BenchmarkDecrypt64KBWithOAEPAndGCM(b *testing.B) { benchDecrypt("64KB", "OAEPAndGCM", b) }
func BenchmarkDecrypt1MBWithOAEPAndGCM(b *testing.B)  { benchDecrypt("1MB", "OAEPAndGCM", b) }
func BenchmarkDecrypt64MBWithOAEPAndGCM(b *testing.B) { benchDecrypt("64MB", "OAEPAndGCM", b) }

func BenchmarkDecrypt1BWithPKCSAndGCM(b *testing.B)   { benchDecrypt("1B", "PKCSAndGCM", b) }
func BenchmarkDecrypt64BWithPKCSAndGCM(b *testing.B)  { benchDecrypt("64B", "PKCSAndGCM", b) }
func BenchmarkDecrypt1KBWithPKCSAndGCM(b *testing.B)  { benchDecrypt("1KB", "PKCSAndGCM", b) }
func BenchmarkDecrypt64KBWithPKCSAndGCM(b *testing.B) { benchDecrypt("64KB", "PKCSAndGCM", b) }
func BenchmarkDecrypt1MBWithPKCSAndGCM(b *testing.B)  { benchDecrypt("1MB", "PKCSAndGCM", b) }
func BenchmarkDecrypt64MBWithPKCSAndGCM(b *testing.B) { benchDecrypt("64MB", "PKCSAndGCM", b) }

func BenchmarkDecrypt1BWithOAEPAndCBC(b *testing.B)   { benchDecrypt("1B", "OAEPAndCBC", b) }
func BenchmarkDecrypt64BWithOAEPAndCBC(b *testing.B)  { benchDecrypt("64B", "OAEPAndCBC", b) }
func BenchmarkDecrypt1KBWithOAEPAndCBC(b *testing.B)  { benchDecrypt("1KB", "OAEPAndCBC", b) }
func BenchmarkDecrypt64KBWithOAEPAndCBC(b *testing.B) { benchDecrypt("64KB", "OAEPAndCBC", b) }
func BenchmarkDecrypt1MBWithOAEPAndCBC(b *testing.B)  { benchDecrypt("1MB", "OAEPAndCBC", b) }
func BenchmarkDecrypt64MBWithOAEPAndCBC(b *testing.B) { benchDecrypt("64MB", "OAEPAndCBC", b) }

func BenchmarkDecrypt1BWithPKCSAndCBC(b *testing.B)   { benchDecrypt("1B", "PKCSAndCBC", b) }
func BenchmarkDecrypt64BWithPKCSAndCBC(b *testing.B)  { benchDecrypt("64B", "PKCSAndCBC", b) }
func BenchmarkDecrypt1KBWithPKCSAndCBC(b *testing.B)  { benchDecrypt("1KB", "PKCSAndCBC", b) }
func BenchmarkDecrypt64KBWithPKCSAndCBC(b *testing.B) { benchDecrypt("64KB", "PKCSAndCBC", b) }
func BenchmarkDecrypt1MBWithPKCSAndCBC(b *testing.B)  { benchDecrypt("1MB", "PKCSAndCBC", b) }
func BenchmarkDecrypt64MBWithPKCSAndCBC(b *testing.B) { benchDecrypt("64MB", "PKCSAndCBC", b) }

func BenchmarkDecrypt1BWithDirectGCM128(b *testing.B)   { benchDecrypt("1B", "DirectGCM128", b) }
func BenchmarkDecrypt64BWithDirectGCM128(b *testing.B)  { benchDecrypt("64B", "DirectGCM128", b) }
func BenchmarkDecrypt1KBWithDirectGCM128(b *testing.B)  { benchDecrypt("1KB", "DirectGCM128", b) }
func BenchmarkDecrypt64KBWithDirectGCM128(b *testing.B) { benchDecrypt("64KB", "DirectGCM128", b) }
func BenchmarkDecrypt1MBWithDirectGCM128(b *testing.B)  { benchDecrypt("1MB", "DirectGCM128", b) }
func BenchmarkDecrypt64MBWithDirectGCM128(b *testing.B) { benchDecrypt("64MB", "DirectGCM128", b) }

func BenchmarkDecrypt1BWithDirectCBC128(b *testing.B)   { benchDecrypt("1B", "DirectCBC128", b) }
func BenchmarkDecrypt64BWithDirectCBC128(b *testing.B)  { benchDecrypt("64B", "DirectCBC128", b) }
func BenchmarkDecrypt1KBWithDirectCBC128(b *testing.B)  { benchDecrypt("1KB", "DirectCBC128", b) }
func BenchmarkDecrypt64KBWithDirectCBC128(b *testing.B) { benchDecrypt("64KB", "DirectCBC128", b) }
func BenchmarkDecrypt1MBWithDirectCBC128(b *testing.B)  { benchDecrypt("1MB", "DirectCBC128", b) }
func BenchmarkDecrypt64MBWithDirectCBC128(b *testing.B) { benchDecrypt("64MB", "DirectCBC128", b) }

func BenchmarkDecrypt1BWithDirectGCM256(b *testing.B)   { benchDecrypt("1B", "DirectGCM256", b) }
func BenchmarkDecrypt64BWithDirectGCM256(b *testing.B)  { benchDecrypt("64B", "DirectGCM256", b) }
func BenchmarkDecrypt1KBWithDirectGCM256(b *testing.B)  { benchDecrypt("1KB", "DirectGCM256", b) }
func BenchmarkDecrypt64KBWithDirectGCM256(b *testing.B) { benchDecrypt("64KB", "DirectGCM256", b) }
func BenchmarkDecrypt1MBWithDirectGCM256(b *testing.B)  { benchDecrypt("1MB", "DirectGCM256", b) }
func BenchmarkDecrypt64MBWithDirectGCM256(b *testing.B) { benchDecrypt("64MB", "DirectGCM256", b) }

func BenchmarkDecrypt1BWithDirectCBC256(b *testing.B)   { benchDecrypt("1B", "DirectCBC256", b) }
func BenchmarkDecrypt64BWithDirectCBC256(b *testing.B)  { benchDecrypt("64B", "DirectCBC256", b) }
func BenchmarkDecrypt1KBWithDirectCBC256(b *testing.B)  { benchDecrypt("1KB", "DirectCBC256", b) }
func BenchmarkDecrypt64KBWithDirectCBC256(b *testing.B) { benchDecrypt("64KB", "DirectCBC256", b) }
func BenchmarkDecrypt1MBWithDirectCBC256(b *testing.B)  { benchDecrypt("1MB", "DirectCBC256", b) }
func BenchmarkDecrypt64MBWithDirectCBC256(b *testing.B) { benchDecrypt("64MB", "DirectCBC256", b) }

func BenchmarkDecrypt1BWithAESKWAndGCM128(b *testing.B)   { benchDecrypt("1B", "AESKWAndGCM128", b) }
func BenchmarkDecrypt64BWithAESKWAndGCM128(b *testing.B)  { benchDecrypt("64B", "AESKWAndGCM128", b) }
func BenchmarkDecrypt1KBWithAESKWAndGCM128(b *testing.B)  { benchDecrypt("1KB", "AESKWAndGCM128", b) }
func BenchmarkDecrypt64KBWithAESKWAndGCM128(b *testing.B) { benchDecrypt("64KB", "AESKWAndGCM128", b) }
func BenchmarkDecrypt1MBWithAESKWAndGCM128(b *testing.B)  { benchDecrypt("1MB", "AESKWAndGCM128", b) }
func BenchmarkDecrypt64MBWithAESKWAndGCM128(b *testing.B) { benchDecrypt("64MB", "AESKWAndGCM128", b) }

func BenchmarkDecrypt1BWithAESKWAndCBC256(b *testing.B)   { benchDecrypt("1B", "AESKWAndCBC256", b) }
func BenchmarkDecrypt64BWithAESKWAndCBC256(b *testing.B)  { benchDecrypt("64B", "AESKWAndCBC256", b) }
func BenchmarkDecrypt1KBWithAESKWAndCBC256(b *testing.B)  { benchDecrypt("1KB", "AESKWAndCBC256", b) }
func BenchmarkDecrypt64KBWithAESKWAndCBC256(b *testing.B) { benchDecrypt("64KB", "AESKWAndCBC256", b) }
func BenchmarkDecrypt1MBWithAESKWAndCBC256(b *testing.B)  { benchDecrypt("1MB", "AESKWAndCBC256", b) }
func BenchmarkDecrypt64MBWithAESKWAndCBC256(b *testing.B) { benchDecrypt("64MB", "AESKWAndCBC256", b) }

func BenchmarkDecrypt1BWithECDHOnP256AndGCM128(b *testing.B) {
	benchDecrypt("1B", "ECDHOnP256AndGCM128", b)
}
func BenchmarkDecrypt64BWithECDHOnP256AndGCM128(b *testing.B) {
	benchDecrypt("64B", "ECDHOnP256AndGCM128", b)
}
func BenchmarkDecrypt1KBWithECDHOnP256AndGCM128(b *testing.B) {
	benchDecrypt("1KB", "ECDHOnP256AndGCM128", b)
}
func BenchmarkDecrypt64KBWithECDHOnP256AndGCM128(b *testing.B) {
	benchDecrypt("64KB", "ECDHOnP256AndGCM128", b)
}
func BenchmarkDecrypt1MBWithECDHOnP256AndGCM128(b *testing.B) {
	benchDecrypt("1MB", "ECDHOnP256AndGCM128", b)
}
func BenchmarkDecrypt64MBWithECDHOnP256AndGCM128(b *testing.B) {
	benchDecrypt("64MB", "ECDHOnP256AndGCM128", b)
}

func BenchmarkDecrypt1BWithECDHOnP384AndGCM128(b *testing.B) {
	benchDecrypt("1B", "ECDHOnP384AndGCM128", b)
}
func BenchmarkDecrypt64BWithECDHOnP384AndGCM128(b *testing.B) {
	benchDecrypt("64B", "ECDHOnP384AndGCM128", b)
}
func BenchmarkDecrypt1KBWithECDHOnP384AndGCM128(b *testing.B) {
	benchDecrypt("1KB", "ECDHOnP384AndGCM128", b)
}
func BenchmarkDecrypt64KBWithECDHOnP384AndGCM128(b *testing.B) {
	benchDecrypt("64KB", "ECDHOnP384AndGCM128", b)
}
func BenchmarkDecrypt1MBWithECDHOnP384AndGCM128(b *testing.B) {
	benchDecrypt("1MB", "ECDHOnP384AndGCM128", b)
}
func BenchmarkDecrypt64MBWithECDHOnP384AndGCM128(b *testing.B) {
	benchDecrypt("64MB", "ECDHOnP384AndGCM128", b)
}

func BenchmarkDecrypt1BWithECDHOnP521AndGCM128(b *testing.B) {
	benchDecrypt("1B", "ECDHOnP521AndGCM128", b)
}
func BenchmarkDecrypt64BWithECDHOnP521AndGCM128(b *testing.B) {
	benchDecrypt("64B", "ECDHOnP521AndGCM128", b)
}
func BenchmarkDecrypt1KBWithECDHOnP521AndGCM128(b *testing.B) {
	benchDecrypt("1KB", "ECDHOnP521AndGCM128", b)
}
func BenchmarkDecrypt64KBWithECDHOnP521AndGCM128(b *testing.B) {
	benchDecrypt("64KB", "ECDHOnP521AndGCM128", b)
}
func BenchmarkDecrypt1MBWithECDHOnP521AndGCM128(b *testing.B) {
	benchDecrypt("1MB", "ECDHOnP521AndGCM128", b)
}
func BenchmarkDecrypt64MBWithECDHOnP521AndGCM128(b *testing.B) {
	benchDecrypt("64MB", "ECDHOnP521AndGCM128", b)
}

func benchDecrypt(chunkKey, primKey string, b *testing.B) {
	chunk, ok := chunks[chunkKey]
	if !ok {
		b.Fatalf("unknown chunk size %s", chunkKey)
	}

	enc, ok := encrypters[primKey]
	if !ok {
		b.Fatalf("unknown encrypter %s", primKey)
	}

	dec, ok := decryptionKeys[primKey]
	if !ok {
		b.Fatalf("unknown decryption key %s", primKey)
	}

	data, err := enc.Encrypt(chunk)
	if err != nil {
		b.Fatal(err)
	}

	b.SetBytes(int64(len(chunk)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := data.Decrypt(dec); err != nil {
			b.Fatal(err)
		}
	}
}

func mustEncrypter(keyAlg KeyAlgorithm, encAlg ContentEncryption, encryptionKey any) Encrypter {
	enc, err := NewEncrypter(encAlg, Recipient{Algorithm: keyAlg, Key: encryptionKey}, nil)
	if err != nil {
		panic(err)
	}
	return enc
}

func TestDecryptRejectsContentEncryptionKeyOfIncorrectSize(t *testing.T) {
	testCases := []struct {
		name string
		enc  ContentEncryption
		cek  []byte
		body contentCipher
	}{
		{"ShouldRejectOversizedKeyForA128GCM", A128GCM, mustRandomBytes(t, 32), newAESGCM(32)},
		{"ShouldRejectUndersizedKeyForA256GCM", A256GCM, mustRandomBytes(t, 16), newAESGCM(16)},
		{"ShouldRejectOversizedKeyForA128CBCHS256", A128CBC_HS256, mustRandomBytes(t, 64), newAESCBC(32)},
		{"ShouldRejectKeyWithoutCorrespondingHash", A128CBC_HS256, mustRandomBytes(t, 31), nil},
		{"ShouldRejectEmptyKey", A128GCM, []byte{}, nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			serialized := craftEncryptedCompact(t, tc.enc, tc.cek, tc.body, []byte("Lorem ipsum dolor sit amet"))

			object, err := ParseEncrypted(serialized, []KeyAlgorithm{RSA_OAEP}, []ContentEncryption{tc.enc})
			require.NoError(t, err, "failed to parse crafted object")

			plaintext, err := object.Decrypt(rsaTestKey)

			assert.Same(t, ErrCryptoFailure, err, "Decrypt() error = %v, want %v", err, ErrCryptoFailure)

			assert.Nil(t, plaintext, "Decrypt() plaintext = %q, want nil", plaintext)
		})
	}
}

func TestDecryptAcceptsContentEncryptionKeyOfCorrectSize(t *testing.T) {
	expected := []byte("Lorem ipsum dolor sit amet")

	testCases := []struct {
		name string
		enc  ContentEncryption
		body contentCipher
	}{
		{"ShouldAcceptA128GCM", A128GCM, newAESGCM(16)},
		{"ShouldAcceptA256GCM", A256GCM, newAESGCM(32)},
		{"ShouldAcceptA128CBCHS256", A128CBC_HS256, newAESCBC(16)},
		{"ShouldAcceptA256CBCHS512", A256CBC_HS512, newAESCBC(32)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			cek := mustRandomBytes(t, tc.body.keySize())

			serialized := craftEncryptedCompact(t, tc.enc, cek, tc.body, expected)

			object, err := ParseEncrypted(serialized, []KeyAlgorithm{RSA_OAEP}, []ContentEncryption{tc.enc})
			require.NoError(t, err, "failed to parse crafted object")

			plaintext, err := object.Decrypt(rsaTestKey)
			require.NoError(t, err, "Decrypt() error = %v, want nil", err)

			assert.Equal(t, expected, plaintext, "Decrypt() plaintext = %q, want %q", plaintext, expected)
		})
	}
}

// RFC 7516 Section 11.5: a key wrapped with one OAEP hash and labelled as another must fail as any other
// undecryptable message does.
func TestDecryptRejectsMismatchedOAEPHash(t *testing.T) {
	expected := []byte("Lorem ipsum dolor sit amet")

	algs := []struct {
		alg  KeyAlgorithm
		hash func() hash.Hash
	}{
		{RSA_OAEP, sha1.New},
		{RSA_OAEP_256, sha256.New},
		{RSA_OAEP_384, sha512.New384},
		{RSA_OAEP_512, sha512.New},
	}

	for _, wrapped := range algs {
		for _, labelled := range algs {
			t.Run(fmt.Sprintf("wrapped=%s,labelled=%s", wrapped.alg, labelled.alg), func(t *testing.T) {
				body := newAESCBC(32)
				cek := mustRandomBytes(t, body.keySize())

				encryptedKey, err := rsa.EncryptOAEP(wrapped.hash(), rand.Reader, &rsaTestKey.PublicKey, cek, nil)
				require.NoError(t, err)

				protected := base64.RawURLEncoding.EncodeToString(
					[]byte(`{"alg":"` + string(labelled.alg) + `","enc":"A256CBC-HS512"}`))

				parts, err := body.encrypt(cek, []byte(protected), expected)
				require.NoError(t, err)

				serialized := strings.Join([]string{
					protected,
					base64.RawURLEncoding.EncodeToString(encryptedKey),
					base64.RawURLEncoding.EncodeToString(parts.iv),
					base64.RawURLEncoding.EncodeToString(parts.ciphertext),
					base64.RawURLEncoding.EncodeToString(parts.tag),
				}, ".")

				object, err := ParseEncryptedCompact(serialized, []KeyAlgorithm{labelled.alg}, []ContentEncryption{A256CBC_HS512})
				require.NoError(t, err)

				plaintext, err := object.Decrypt(rsaTestKey)
				_, _, plaintextMulti, errMulti := object.DecryptMulti(rsaTestKey)

				if wrapped.alg == labelled.alg {
					require.NoError(t, err)
					require.NoError(t, errMulti)
					assert.Equal(t, expected, plaintext)
					assert.Equal(t, expected, plaintextMulti)

					return
				}

				assert.Same(t, ErrCryptoFailure, err)
				assert.Same(t, ErrCryptoFailure, errMulti)
				assert.Nil(t, plaintext)
				assert.Nil(t, plaintextMulti)
			})
		}
	}
}

func TestDecryptMultiSkipsRecipientWithContentEncryptionKeyOfIncorrectSize(t *testing.T) {
	expected := []byte("Lorem ipsum dolor sit amet")

	body := newAESCBC(16)
	cek := mustRandomBytes(t, body.keySize())

	protected := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RSA-OAEP","enc":"A128CBC-HS256"}`))

	parts, err := body.encrypt(cek, []byte(protected), expected)
	require.NoError(t, err, "failed to encrypt plaintext")

	// The first recipient carries a key which halves to 15 bytes, for which there is no corresponding HMAC hash.
	serialized := fmt.Sprintf(
		`{"protected":%q,"recipients":[{"encrypted_key":%q},{"encrypted_key":%q}],"iv":%q,"ciphertext":%q,"tag":%q}`,
		protected,
		base64.RawURLEncoding.EncodeToString(mustWrapKey(t, mustRandomBytes(t, 31))),
		base64.RawURLEncoding.EncodeToString(mustWrapKey(t, cek)),
		base64.RawURLEncoding.EncodeToString(parts.iv),
		base64.RawURLEncoding.EncodeToString(parts.ciphertext),
		base64.RawURLEncoding.EncodeToString(parts.tag),
	)

	object, err := ParseEncrypted(serialized, []KeyAlgorithm{RSA_OAEP}, []ContentEncryption{A128CBC_HS256})
	require.NoError(t, err, "failed to parse crafted object")

	index, _, plaintext, err := object.DecryptMulti(rsaTestKey)
	require.NoError(t, err, "DecryptMulti() error = %v, want nil", err)

	assert.Equal(t, 1, index, "DecryptMulti() index = %d, want 1", index)

	assert.Equal(t, expected, plaintext, "DecryptMulti() plaintext = %q, want %q", plaintext, expected)
}

func TestValidateCEKSize(t *testing.T) {
	testCases := []struct {
		name   string
		cipher contentCipher
		size   int
		err    error
	}{
		{"ShouldAcceptExactSizeGCM", newAESGCM(16), 16, nil},
		{"ShouldAcceptExactSizeCBC", newAESCBC(16), 32, nil},
		{"ShouldRejectOversized", newAESGCM(16), 17, ErrInvalidKeySize},
		{"ShouldRejectUndersized", newAESGCM(32), 31, ErrInvalidKeySize},
		{"ShouldRejectEmpty", newAESGCM(16), 0, ErrInvalidKeySize},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateCEKSize(make([]byte, tc.size), tc.cipher)
			assert.Equal(t, tc.err, err, "validateCEKSize() error = %v, want %v", err, tc.err)
		})
	}
}

func mustRandomBytes(t *testing.T, n int) []byte {
	t.Helper()

	out := make([]byte, n)
	_, err := io.ReadFull(rand.Reader, out)
	require.NoError(t, err, "failed to read random bytes")

	return out
}

func mustWrapKey(t *testing.T, cek []byte) []byte {
	t.Helper()

	out, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, &rsaTestKey.PublicKey, cek, []byte{})
	require.NoError(t, err, "failed to wrap content encryption key")

	return out
}

func craftEncryptedCompact(t *testing.T, enc ContentEncryption, cek []byte, body contentCipher, plaintext []byte) string {
	t.Helper()

	protected := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RSA-OAEP","enc":"` + string(enc) + `"}`))

	encryptedKey, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, &rsaTestKey.PublicKey, cek, []byte{})
	require.NoError(t, err, "failed to wrap content encryption key")

	parts := &aeadParts{iv: make([]byte, 16), ciphertext: make([]byte, 16), tag: make([]byte, 16)}

	if body != nil {
		parts, err = body.encrypt(cek, []byte(protected), plaintext)
		require.NoError(t, err, "failed to encrypt plaintext")
	}

	return strings.Join([]string{
		protected,
		base64.RawURLEncoding.EncodeToString(encryptedKey),
		base64.RawURLEncoding.EncodeToString(parts.iv),
		base64.RawURLEncoding.EncodeToString(parts.ciphertext),
		base64.RawURLEncoding.EncodeToString(parts.tag),
	}, ".")
}

func TestJWEUnprotectedIdentityHeadersAreNotExposed(t *testing.T) {
	encrypter, err := NewEncrypter(A128GCM, Recipient{
		Algorithm: RSA_OAEP,
		Key:       &rsaTestKey.PublicKey,
	}, nil)
	require.NoError(t, err)

	ciphertext, err := encrypter.Encrypt([]byte("Lorem ipsum dolor sit amet"))
	require.NoError(t, err)

	header := map[string]interface{}{
		"kid":    "attacker",
		"jwk":    JSONWebKey{Key: &ecTestKey256.PublicKey, KeyID: "attacker"},
		"x5c":    []string{base64.StdEncoding.EncodeToString(testCertificates[0].Raw)},
		"custom": "preserved",
	}

	serialized := injectJWEHeader(t, ciphertext.FullSerialize(), "unprotected", header)

	parsed, err := ParseEncrypted(serialized, []KeyAlgorithm{RSA_OAEP}, []ContentEncryption{A128GCM})
	require.NoError(t, err)

	plaintext, err := parsed.Decrypt(rsaTestKey)
	require.NoError(t, err)
	require.Equal(t, "Lorem ipsum dolor sit amet", string(plaintext), "plaintext = %q", plaintext)

	// The unprotected kid must remain usable as a key selection hint, as selecting the wrong key merely fails.
	keySet := JSONWebKeySet{
		Keys: []JSONWebKey{{Key: rsaTestKey, KeyID: "attacker"}},
	}

	plaintext, err = parsed.Decrypt(keySet)
	require.NoError(t, err)
	require.Equal(t, "Lorem ipsum dolor sit amet", string(plaintext), "JWKS plaintext = %q", plaintext)

	assert.Equal(t, "", parsed.Header.KeyID)
	assert.Nil(t, parsed.Header.JSONWebKey, "unprotected jwk was exposed")
	_, err = parsed.Header.Certificates(x509.VerifyOptions{})
	assert.Same(t, ErrMissingX5cHeader, err, "unprotected x5c error = %v, want %v", err, ErrMissingX5cHeader)
	assert.Equal(t, "preserved", parsed.Header.ExtraHeaders[HeaderKey("custom")])
}

func TestJWERecipientUnprotectedIdentityHeadersAreNotExposed(t *testing.T) {
	encrypter, err := NewEncrypter(A128GCM, Recipient{
		Algorithm: RSA_OAEP,
		Key:       &rsaTestKey.PublicKey,
	}, nil)
	require.NoError(t, err)

	ciphertext, err := encrypter.Encrypt([]byte("Lorem ipsum dolor sit amet"))
	require.NoError(t, err)

	header := map[string]interface{}{
		"kid":    "attacker",
		"jwk":    JSONWebKey{Key: &ecTestKey256.PublicKey, KeyID: "attacker"},
		"x5c":    []string{base64.StdEncoding.EncodeToString(testCertificates[0].Raw)},
		"custom": "preserved",
	}

	serialized := injectJWEHeader(t, ciphertext.FullSerialize(), "header", header)

	parsed, err := ParseEncrypted(serialized, []KeyAlgorithm{RSA_OAEP}, []ContentEncryption{A128GCM})
	require.NoError(t, err)

	index, headerOut, plaintext, err := parsed.DecryptMulti(rsaTestKey)
	require.NoError(t, err)

	require.Equal(t, 0, index, "recipient index = %d, want 0", index)
	require.Equal(t, "Lorem ipsum dolor sit amet", string(plaintext), "plaintext = %q", plaintext)

	assert.Equal(t, "", headerOut.KeyID, "unprotected kid was exposed as %q", headerOut.KeyID)
	assert.Nil(t, headerOut.JSONWebKey, "unprotected jwk was exposed")
	_, err = headerOut.Certificates(x509.VerifyOptions{})
	assert.Same(t, ErrMissingX5cHeader, err, "unprotected x5c error = %v, want %v", err, ErrMissingX5cHeader)
	assert.Equal(t, "preserved", headerOut.ExtraHeaders[HeaderKey("custom")])
}

func injectJWEHeader(t *testing.T, serialized, field string, header map[string]interface{}) string {
	t.Helper()

	var raw map[string]interface{}

	require.NoError(t, json.Unmarshal([]byte(serialized), &raw))

	raw[field] = header

	out, err := json.Marshal(raw)
	require.NoError(t, err)

	return string(out)
}

// RFC 7518 Section 4.6.2 makes "apu" and "apv" inputs to the Concat KDF.
func TestECDHESRoundTripWithPartyInfo(t *testing.T) {
	recipientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	for _, alg := range []KeyAlgorithm{ECDH_ES, ECDH_ES_A128KW, ECDH_ES_A192KW, ECDH_ES_A256KW} {
		t.Run(string(alg), func(t *testing.T) {
			opts := (&EncrypterOptions{}).
				WithHeader(headerAPU, base64.RawURLEncoding.EncodeToString([]byte("Alice"))).
				WithHeader(headerAPV, base64.RawURLEncoding.EncodeToString([]byte("Bob")))

			enc, err := NewEncrypter(A128GCM, Recipient{Algorithm: alg, Key: &recipientKey.PublicKey}, opts)
			require.NoError(t, err, "NewEncrypter")

			obj, err := enc.Encrypt([]byte("plaintext"))
			require.NoError(t, err, "Encrypt")

			serialized, err := obj.CompactSerialize()
			require.NoError(t, err, "CompactSerialize")

			parsed, err := ParseEncryptedCompact(serialized, []KeyAlgorithm{alg}, []ContentEncryption{A128GCM})
			require.NoError(t, err, "ParseEncryptedCompact")

			plaintext, err := parsed.Decrypt(recipientKey)
			require.NoError(t, err, "Decrypt")

			assert.Equal(t, "plaintext", string(plaintext), "plaintext = %q, want %q", plaintext, "plaintext")
		})
	}
}

func TestECDHESPartyInfoIsBoundToTheDerivedKey(t *testing.T) {
	recipientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	apuData, apvData := []byte("Alice"), []byte("Bob")

	opts := (&EncrypterOptions{}).
		WithHeader(headerAPU, base64.RawURLEncoding.EncodeToString(apuData)).
		WithHeader(headerAPV, base64.RawURLEncoding.EncodeToString(apvData))

	enc, err := NewEncrypter(A128GCM, Recipient{Algorithm: ECDH_ES, Key: &recipientKey.PublicKey}, opts)
	require.NoError(t, err, "NewEncrypter")

	obj, err := enc.Encrypt([]byte("plaintext"))
	require.NoError(t, err, "Encrypt")

	serialized, err := obj.CompactSerialize()
	require.NoError(t, err, "CompactSerialize")

	parsed, err := ParseEncryptedCompact(serialized, []KeyAlgorithm{ECDH_ES}, []ContentEncryption{A128GCM})
	require.NoError(t, err, "ParseEncryptedCompact")

	epk, err := parsed.protected.getEPK()
	require.NoError(t, err, "getEPK")

	ephemeral, ok := epk.Key.(*ecdsa.PublicKey)
	if !ok {
		require.Failf(t, "unexpected result", "epk is a %T, want *ecdsa.PublicKey", epk.Key)
	}

	contentCipher := getContentCipher(A128GCM)
	authData, err := parsed.computeAuthData()
	require.NoError(t, err)

	parts := &aeadParts{iv: parsed.iv, ciphertext: parsed.ciphertext, tag: parsed.tag}

	unbound := josecipher.DeriveECDHES(string(A128GCM), nil, nil, recipientKey, ephemeral, contentCipher.keySize())
	_, err = contentCipher.decrypt(unbound, authData, parts)
	assert.Error(t, err, "ciphertext decrypts under a key derived without apu/apv, so the header values are not bound to the CEK")

	bound := josecipher.DeriveECDHES(string(A128GCM), apuData, apvData, recipientKey, ephemeral, contentCipher.keySize())
	_, err = contentCipher.decrypt(bound, authData, parts)
	assert.NoError(t, err, "ciphertext does not decrypt under the key derived with apu/apv")
}

func TestECDHESRejectsMalformedPartyInfo(t *testing.T) {
	recipientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	testCases := []struct {
		name  string
		value any
	}{
		{"NotBase64URL", "not valid base64url!!"},
		{"Padded", "YWxpY2U="},
		{"NotAString", 42},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			opts := (&EncrypterOptions{}).WithHeader(headerAPU, tc.value)

			_, err := NewEncrypter(A128GCM, Recipient{Algorithm: ECDH_ES, Key: &recipientKey.PublicKey}, opts)
			assert.Error(t, err, "NewEncrypter accepted %v as apu, want an error", tc.value)
		})
	}
}

// TestDecryptJWKSDuplicateKid checks that a JWK Set which reuses one "kid" across several keys is searched
// exhaustively on the decrypt path, and that a key reserved for signing by its "use" member is not offered.
func TestDecryptJWKSDuplicateKid(t *testing.T) {
	recipientKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	payload := []byte("Lorem ipsum dolor sit amet")

	enc, err := NewEncrypter(A128GCM, Recipient{
		Algorithm: RSA_OAEP_256,
		Key:       &JSONWebKey{KeyID: "shared", Key: recipientKey.Public()},
	}, nil)
	require.NoError(t, err)

	obj, err := enc.Encrypt(payload)
	require.NoError(t, err)

	msg, err := obj.CompactSerialize()
	require.NoError(t, err)

	correct := JSONWebKey{KeyID: "shared", Key: recipientKey}
	decoy := JSONWebKey{KeyID: "shared", Key: otherKey}
	signing := JSONWebKey{KeyID: "shared", Key: recipientKey, Use: "sig"}

	testCases := []struct {
		name string
		keys []JSONWebKey
		err  bool
	}{
		{"ShouldDecryptWithTheCorrectKeyFirst", []JSONWebKey{correct, decoy}, false},
		{"ShouldDecryptWithTheCorrectKeyLast", []JSONWebKey{decoy, correct}, false},
		{"ShouldSkipKeysReservedForSigning", []JSONWebKey{signing, correct}, false},
		{"ShouldRejectWhenOnlyASigningKeyMatches", []JSONWebKey{signing}, true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := ParseEncryptedCompact(msg, []KeyAlgorithm{RSA_OAEP_256}, []ContentEncryption{A128GCM})
			require.NoError(t, err)

			out, err := parsed.Decrypt(&JSONWebKeySet{Keys: tc.keys})

			if tc.err {
				require.Error(t, err, "expected decryption to fail")

				return
			}

			require.NoError(t, err, "Decrypt failed")
			assert.Equal(t, payload, out, "payload mismatch")
		})
	}
}

// PBES2 parameters were applied by type asserting the key encrypter to *symmetricKeyCipher. An OpaqueKeyEncrypter
// fails that assertion, so a caller which set PBES2Count or PBES2Salt had both discarded with no error and no way
// to tell: the message encrypts under the default count and a random salt instead. The ECDH-ES key wrapping arm
// drops "apu"/"apv" the same way, which produces a JWE whose header advertises party information the key
// derivation did not use.
func TestNewEncrypterRejectsUnhonouredRecipientParameters(t *testing.T) {
	password := []byte("secret-password")

	opaquePBES2 := func() OpaqueKeyEncrypter {
		return makeOpaqueKeyEncrypter(t, password, PBES2_HS256_A128KW, "opaque")
	}

	testCases := []struct {
		name      string
		recipient Recipient
		opts      *EncrypterOptions
		wantErr   bool
	}{
		{
			"OpaqueDropsCount",
			Recipient{Algorithm: PBES2_HS256_A128KW, Key: opaquePBES2(), PBES2Count: 8192},
			nil,
			true,
		},
		{
			"OpaqueDropsSalt",
			Recipient{Algorithm: PBES2_HS256_A128KW, Key: opaquePBES2(), PBES2Salt: []byte("0123456789abcdef")},
			nil,
			true,
		},
		{
			"OpaqueWithoutParametersIsFine",
			Recipient{Algorithm: PBES2_HS256_A128KW, Key: opaquePBES2()},
			nil,
			false,
		},
		{
			"OpaqueWithAnEmptySaltIsFine",
			Recipient{Algorithm: PBES2_HS256_A128KW, Key: opaquePBES2(), PBES2Salt: []byte{}},
			nil,
			false,
		},
		{
			"DirectKeyHonoursThem",
			Recipient{Algorithm: PBES2_HS256_A128KW, Key: password, PBES2Count: 8192},
			nil,
			false,
		},
		{
			"OpaqueDropsPartyInformation",
			Recipient{Algorithm: ECDH_ES_A128KW, Key: makeOpaqueKeyEncrypter(t, &ecTestKey256.PublicKey, ECDH_ES_A128KW, "opaque")},
			new(EncrypterOptions).WithHeader(headerAPU, base64.RawURLEncoding.EncodeToString([]byte("Alice"))),
			true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			encrypter, err := NewEncrypter(A128CBC_HS256, tc.recipient, tc.opts)

			if tc.wantErr {
				require.ErrorIs(t, err, ErrUnsupportedRecipientParameter, "NewEncrypter: got %v, want %v", err, ErrUnsupportedRecipientParameter)

				// The multi-recipient constructor shares addRecipient, so it must agree.
				_, err = NewMultiEncrypter(A128CBC_HS256, []Recipient{tc.recipient}, tc.opts)
				require.ErrorIs(t, err, ErrUnsupportedRecipientParameter, "NewMultiEncrypter: got %v, want %v", err, ErrUnsupportedRecipientParameter)

				return
			}

			require.NoError(t, err, "NewEncrypter")

			obj, err := encrypter.Encrypt([]byte("lorem ipsum"))
			require.NoError(t, err, "Encrypt")

			serialized, err := obj.CompactSerialize()
			require.NoError(t, err, "CompactSerialize")

			parsed, err := ParseEncryptedCompact(serialized, []KeyAlgorithm{PBES2_HS256_A128KW}, []ContentEncryption{A128CBC_HS256})
			require.NoError(t, err, "ParseEncryptedCompact")

			output, err := parsed.Decrypt(password)
			require.NoError(t, err, "Decrypt")

			assert.Equal(t, "lorem ipsum", string(output), "plaintext = %q, want %q", output, "lorem ipsum")

			if tc.recipient.PBES2Count == 0 {
				return
			}

			// A count the encrypter did accept has to reach the header, or the rejection above is guarding nothing.
			var header struct {
				P2C int `json:"p2c"`
			}

			protected, err := base64.RawURLEncoding.DecodeString(strings.Split(serialized, ".")[0])
			require.NoError(t, err, "decode protected header")

			err = json.Unmarshal(protected, &header)
			require.NoError(t, err, "unmarshal protected header")

			assert.Equal(t, tc.recipient.PBES2Count, header.P2C, "p2c = %d, want %d", header.P2C, tc.recipient.PBES2Count)
		})
	}
}

// The encrypter has the same collision as the signer did: "enc" and "zip" are written into the protected header
// and then ExtraHeaders is copied over the top, so a caller-supplied value replaced what the encrypter actually
// did. "alg" is per recipient and was already caught as a duplicate header parameter at encrypt time; rejecting
// it here reports the real problem, and reports it before any encryption happens.
func TestNewEncrypterRejectsUnusableExtraHeaders(t *testing.T) {
	key := []byte("0123456789ABCDEF0123456789ABCDEF")
	recipient := Recipient{Algorithm: DIRECT, Key: key}

	testCases := []struct {
		name    string
		opts    func(*EncrypterOptions)
		wantErr error
	}{
		{
			"ContentEncryptionOverride",
			func(eo *EncrypterOptions) { eo.WithHeader(headerEncryption, string(A256GCM)) },
			ErrReservedHeaderParameter,
		},
		{
			"CompressionOverride",
			func(eo *EncrypterOptions) { eo.WithHeader(headerCompression, string(DEFLATE)) },
			ErrReservedHeaderParameter,
		},
		{
			"AlgorithmOverride",
			func(eo *EncrypterOptions) { eo.WithHeader(headerAlgorithm, string(DIRECT)) },
			ErrReservedHeaderParameter,
		},
		{
			"ContentTypeIsTheCallersToSet",
			func(eo *EncrypterOptions) { eo.WithContentType("JWT") },
			nil,
		},
		{
			"NoExtraHeaders",
			func(eo *EncrypterOptions) {},
			nil,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			opts := new(EncrypterOptions)
			tc.opts(opts)

			encrypter, err := NewEncrypter(A128CBC_HS256, recipient, opts)

			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr, "NewEncrypter: got %v, want %v", err, tc.wantErr)

				// The multi-recipient constructor shares the rule.
				_, err = NewMultiEncrypter(A128CBC_HS256, []Recipient{recipient}, opts)
				require.ErrorIs(t, err, tc.wantErr, "NewMultiEncrypter: got %v, want %v", err, tc.wantErr)

				return
			}

			require.NoError(t, err, "NewEncrypter")

			obj, err := encrypter.Encrypt([]byte("lorem ipsum"))
			require.NoError(t, err, "Encrypt")

			serialized, err := obj.CompactSerialize()
			require.NoError(t, err, "CompactSerialize")

			parsed, err := ParseEncryptedCompact(serialized, []KeyAlgorithm{DIRECT}, []ContentEncryption{A128CBC_HS256})
			require.NoError(t, err, "ParseEncryptedCompact")

			output, err := parsed.Decrypt(key)
			require.NoError(t, err, "Decrypt")

			assert.Equal(t, "lorem ipsum", string(output), "plaintext = %q, want %q", output, "lorem ipsum")
		})
	}
}

func TestDecryptMultiJWKSPerRecipientKid(t *testing.T) {
	first, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	second, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	encrypter, err := NewMultiEncrypter(A128GCM, []Recipient{
		{Algorithm: ECDH_ES_A128KW, Key: &first.PublicKey, KeyID: "a"},
		{Algorithm: ECDH_ES_A128KW, Key: &second.PublicKey, KeyID: "b"},
	}, nil)
	require.NoError(t, err)

	obj, err := encrypter.Encrypt([]byte("plaintext"))
	require.NoError(t, err)

	parsed, err := ParseEncryptedJSON(obj.FullSerialize(), []KeyAlgorithm{ECDH_ES_A128KW}, []ContentEncryption{A128GCM})
	require.NoError(t, err)

	set := func(keys ...JSONWebKey) JSONWebKeySet {
		return JSONWebKeySet{Keys: keys}
	}

	testCases := []struct {
		name      string
		key       any
		wantIndex int
		wantErr   error
	}{
		{
			"FirstRecipient",
			set(JSONWebKey{KeyID: "a", Key: first, Use: jwkUseEncryption}),
			0,
			nil,
		},
		{
			"SecondRecipient",
			set(JSONWebKey{KeyID: "b", Key: second, Use: jwkUseEncryption}),
			1,
			nil,
		},
		{
			"BothRecipients",
			set(
				JSONWebKey{KeyID: "a", Key: first, Use: jwkUseEncryption},
				JSONWebKey{KeyID: "b", Key: second, Use: jwkUseEncryption},
			),
			0,
			nil,
		},
		{
			"AlgorithmContradictsTheRecipient",
			set(JSONWebKey{KeyID: "a", Key: first, Use: jwkUseEncryption, Algorithm: string(RSA_OAEP)}),
			-1,
			ErrJWKSKidNotFound,
		},
		{
			"NoMatchingKeyID",
			set(JSONWebKey{KeyID: "c", Key: first, Use: jwkUseEncryption}),
			-1,
			ErrJWKSKidNotFound,
		},
		{
			"PlainKeyStillWorks",
			second,
			1,
			nil,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			index, _, plaintext, err := parsed.DecryptMulti(tc.key)

			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr, "DecryptMulti: got %v, want %v", err, tc.wantErr)

				return
			}

			require.NoError(t, err, "DecryptMulti")

			assert.Equal(t, tc.wantIndex, index, "index = %d, want %d", index, tc.wantIndex)

			assert.Equal(t, "plaintext", string(plaintext), "plaintext = %q, want %q", plaintext, "plaintext")
		})
	}
}

func TestDecryptRejectsPerRecipientCritical(t *testing.T) {
	key := []byte("0123456789abcdef")

	encrypter, err := NewEncrypter(A128GCM, Recipient{Algorithm: A128KW, Key: key, KeyID: "k1"}, nil)
	require.NoError(t, err)

	obj, err := encrypter.Encrypt([]byte("plaintext"))
	require.NoError(t, err)

	serialized := obj.FullSerialize()

	// RFC 7516 Section 7.2.2 allows the "header" member, and nothing in the protected header collides with it, so
	// the message is well formed apart from the "crit" itself.
	injected := strings.Replace(serialized, `{"protected":`, `{"header":{"crit":["unknown-extension"]},"protected":`, 1)
	require.NotEqual(t, serialized, injected, "the message has no protected header to inject alongside")

	for name, input := range map[string]string{"withCritical": injected, "without": serialized} {
		t.Run(name, func(t *testing.T) {
			parsed, err := ParseEncryptedJSON(input, []KeyAlgorithm{A128KW}, []ContentEncryption{A128GCM})
			require.NoError(t, err, "ParseEncryptedJSON")

			plaintext, err := parsed.Decrypt(key)
			_, _, multiPlaintext, multiErr := parsed.DecryptMulti(key)

			if name == "without" {
				if err != nil || string(plaintext) != "plaintext" {
					assert.Failf(t, "unexpected result", "Decrypt = %q, %v", plaintext, err)
				}

				if multiErr != nil || string(multiPlaintext) != "plaintext" {
					assert.Failf(t, "unexpected result", "DecryptMulti = %q, %v", multiPlaintext, multiErr)
				}

				return
			}

			assert.ErrorIs(t, err, ErrUnsupportedCriticalHeader, "Decrypt: got %v, want %v", err, ErrUnsupportedCriticalHeader)

			assert.ErrorIs(t, multiErr, ErrUnsupportedCriticalHeader, "DecryptMulti: got %v, want %v", multiErr, ErrUnsupportedCriticalHeader)
		})
	}
}

func TestDecryptMultiRejectsCriticalOnAnotherRecipient(t *testing.T) {
	first, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	second, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	encrypter, err := NewMultiEncrypter(A128GCM, []Recipient{
		{Algorithm: ECDH_ES_A128KW, Key: &first.PublicKey, KeyID: "a"},
		{Algorithm: ECDH_ES_A128KW, Key: &second.PublicKey, KeyID: "b"},
	}, nil)
	require.NoError(t, err)

	obj, err := encrypter.Encrypt([]byte("plaintext"))
	require.NoError(t, err)

	serialized := obj.FullSerialize()

	injected := strings.Replace(serialized, `"kid":"b"`, `"kid":"b","crit":["unknown-extension"]`, 1)
	require.NotEqual(t, serialized, injected, "the second recipient header was not where it was expected: %s", serialized)

	parsed, err := ParseEncryptedJSON(injected, []KeyAlgorithm{ECDH_ES_A128KW}, []ContentEncryption{A128GCM})
	require.NoError(t, err, "ParseEncryptedJSON")

	// The first recipient's key decrypts, and must not be allowed to.
	_, _, plaintext, err := parsed.DecryptMulti(first)
	assert.ErrorIs(t, err, ErrUnsupportedCriticalHeader, "DecryptMulti = %q, got %v, want %v", plaintext, err, ErrUnsupportedCriticalHeader)
}

// RFC 7518 Sections 4.4 and 4.7 define one key length per symmetric key management algorithm identifier, but the
// AES variant was chosen from the length of the local key: newAESGCM(len(ctx.key)) on the "A*GCMKW" path and
// aes.NewCipher(ctx.key) on the "A*KW" path. So "alg" did not bind the operation performed. With more than one
// recipient "alg" sits in each recipient's own unprotected header, which is not covered by the AAD, so relabelling
// it costs nothing: a message declaring A128GCMKW was unwrapped as A256GCMKW whenever the local key was 32 bytes.
func TestSymmetricKeySizeIsBoundToTheAlgorithm(t *testing.T) {
	first := []byte("0123456789abcdef0123456789abcdef")
	second := []byte("fedcba9876543210fedcba9876543210")

	testCases := []struct {
		name     string
		actual   KeyAlgorithm
		declared KeyAlgorithm
	}{
		{"KeyWrapWithGCM", A256GCMKW, A128GCMKW},
		{"KeyWrap", A256KW, A128KW},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			encrypter, err := NewMultiEncrypter(A128GCM, []Recipient{
				{Algorithm: tc.actual, Key: first, KeyID: "one"},
				{Algorithm: tc.actual, Key: second, KeyID: "two"},
			}, nil)
			require.NoError(t, err)

			obj, err := encrypter.Encrypt([]byte("plaintext"))
			require.NoError(t, err)

			serialized := obj.FullSerialize()

			relabelled := strings.Replace(serialized,
				`"alg":"`+string(tc.actual)+`"`, `"alg":"`+string(tc.declared)+`"`, 1)
			require.NotEqual(t, serialized, relabelled, "the recipient header did not carry %q: %s", tc.actual, serialized)

			parsed, err := ParseEncryptedJSON(relabelled,
				[]KeyAlgorithm{tc.actual, tc.declared}, []ContentEncryption{A128GCM})
			require.NoError(t, err, "ParseEncryptedJSON")

			_, _, plaintext, err := parsed.DecryptMulti(first)
			assert.Same(t, ErrCryptoFailure, err, "DecryptMulti: got %v, want %v", err, ErrCryptoFailure)

			assert.Nil(t, plaintext, "DecryptMulti returned plaintext %q for a relabelled recipient", plaintext)

			if _, _, plaintext, err = parsed.DecryptMulti(second); err != nil || string(plaintext) != "plaintext" {
				assert.Failf(t, "unexpected result", "DecryptMulti for the untouched recipient = %q, %v", plaintext, err)
			}
		})
	}
}

func TestNewEncrypterAcceptsEmptyPartyInformation(t *testing.T) {
	recipient := Recipient{
		Algorithm: ECDH_ES_A128KW,
		Key:       makeOpaqueKeyEncrypter(t, &ecTestKey256.PublicKey, ECDH_ES_A128KW, "opaque"),
	}

	opts := new(EncrypterOptions).WithHeader(headerAPU, "").WithHeader(headerAPV, "")

	encrypter, err := NewEncrypter(A128GCM, recipient, opts)
	require.NoError(t, err, "NewEncrypter")

	obj, err := encrypter.Encrypt([]byte("plaintext"))
	require.NoError(t, err, "Encrypt")

	serialized, err := obj.CompactSerialize()
	require.NoError(t, err, "CompactSerialize")

	parsed, err := ParseEncryptedCompact(serialized, []KeyAlgorithm{ECDH_ES_A128KW}, []ContentEncryption{A128GCM})
	require.NoError(t, err, "ParseEncryptedCompact")

	plaintext, err := parsed.Decrypt(ecTestKey256)
	require.NoError(t, err, "Decrypt")

	assert.Equal(t, "plaintext", string(plaintext), "plaintext = %q, want %q", plaintext, "plaintext")
}

func TestNewEncrypterRejectsKeySizeContradictingTheAlgorithm(t *testing.T) {
	long := []byte("0123456789abcdef0123456789abcdef")
	short := []byte("0123456789abcdef")

	testCases := []struct {
		name    string
		alg     KeyAlgorithm
		key     []byte
		wantErr bool
	}{
		{"GCMKeyWrapTooLong", A128GCMKW, long, true},
		{"KeyWrapTooLong", A128KW, long, true},
		{"GCMKeyWrapTooShort", A256GCMKW, short, true},
		{"GCMKeyWrapMatches", A256GCMKW, long, false},
		{"KeyWrapMatches", A128KW, short, false},
		{"PBES2TakesAnyLength", PBES2_HS256_A128KW, []byte("pw"), false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			encrypter, err := NewEncrypter(A128GCM, Recipient{Algorithm: tc.alg, Key: tc.key}, nil)

			if tc.wantErr {
				require.Same(t, ErrInvalidKeySize, err, "NewEncrypter: got %v, want %v", err, ErrInvalidKeySize)

				return
			}

			require.NoError(t, err, "NewEncrypter")

			obj, err := encrypter.Encrypt([]byte("plaintext"))
			require.NoError(t, err, "Encrypt")

			parsed, err := ParseEncryptedCompact(mustCompactSerialize(t, obj), []KeyAlgorithm{tc.alg}, []ContentEncryption{A128GCM})
			require.NoError(t, err, "ParseEncryptedCompact")

			plaintext, err := parsed.Decrypt(tc.key)
			require.NoError(t, err, "Decrypt")

			assert.Equal(t, "plaintext", string(plaintext), "plaintext = %q, want %q", plaintext, "plaintext")
		})
	}
}

func mustCompactSerialize(t *testing.T, obj *JSONWebEncryption) string {
	t.Helper()

	serialized, err := obj.CompactSerialize()
	require.NoError(t, err, "CompactSerialize")

	return serialized
}

func TestJWENilDecryptionKey(t *testing.T) {
	key := make([]byte, 16)

	encrypter, err := NewEncrypter(A128GCM, Recipient{Algorithm: DIRECT, Key: key}, nil)
	require.NoError(t, err)

	obj, err := encrypter.Encrypt([]byte("payload"))
	require.NoError(t, err)

	for name, decryptionKey := range map[string]any{
		"JWK":  (*JSONWebKey)(nil),
		"JWKS": (*JSONWebKeySet)(nil),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := obj.Decrypt(decryptionKey)
			assert.Same(t, ErrUnsupportedKeyType, err, "Decrypt() error = %v, want %v", err, ErrUnsupportedKeyType)

			_, _, _, err = obj.DecryptMulti(decryptionKey)
			assert.Error(t, err, "DecryptMulti() accepted a nil decryption key")
		})
	}
}

func TestNewMultiEncrypterRespectsMaxRecipients(t *testing.T) {
	defer func(old int) { MaxRecipients = old }(MaxRecipients)

	MaxRecipients = 1

	rcpts := []Recipient{
		{Algorithm: A128KW, Key: make([]byte, 16)},
		{Algorithm: A128KW, Key: make([]byte, 16)},
	}

	_, err := NewMultiEncrypter(A128GCM, rcpts, nil)
	assert.ErrorContains(t, err, "too many recipients", "expected too many recipients error")

	MaxRecipients = 2

	_, err = NewMultiEncrypter(A128GCM, rcpts, nil)
	assert.NoError(t, err, "unexpected error")
}

func TestNewEncrypterRespectsMaxRecipients(t *testing.T) {
	defer func(old int) { MaxRecipients = old }(MaxRecipients)

	MaxRecipients = 0

	_, err := NewEncrypter(A128GCM, Recipient{Algorithm: DIRECT, Key: make([]byte, 16)}, nil)
	assert.ErrorContains(t, err, "too many recipients", "expected too many recipients error")
}

func TestNewEncrypterRejectsNilJSONWebKey(t *testing.T) {
	var key *JSONWebKey

	for _, alg := range []KeyAlgorithm{DIRECT, RSA_OAEP, ECDH_ES, ECDH_ES_A128KW, A128KW} {
		t.Run(string(alg), func(t *testing.T) {
			_, err := NewEncrypter(A128GCM, Recipient{Algorithm: alg, Key: key}, nil)
			assert.Same(t, ErrUnsupportedKeyType, err)
		})
	}
}

func TestNewMultiEncrypterRejectsNilJSONWebKey(t *testing.T) {
	var key *JSONWebKey

	_, err := NewMultiEncrypter(A128GCM, []Recipient{{Algorithm: A128KW, Key: key}}, nil)
	assert.Same(t, ErrUnsupportedKeyType, err)
}
