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
	"crypto/aes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash"
	"math/big"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	josecipher "authelia.com/provider/jose/cipher"
)

func TestParseEmptyEncrypted(t *testing.T) {
	_, err := ParseEncrypted("", []KeyAlgorithm{RSA_OAEP}, []ContentEncryption{A128GCM})
	assert.ErrorIs(t, err, errEmptyInput, "parsing empty input: got %s, want %s", err, errEmptyInput)

	_, err = ParseEncryptedCompact("", []KeyAlgorithm{RSA_OAEP}, []ContentEncryption{A128GCM})
	assert.ErrorIs(t, err, errEmptyInput, "parsing empty input: got %s, want %s", err, errEmptyInput)

	_, err = ParseEncryptedJSON("", []KeyAlgorithm{RSA_OAEP}, []ContentEncryption{A128GCM})
	assert.ErrorIs(t, err, errEmptyInput, "parsing empty input: got %s, want %s", err, errEmptyInput)
}

func TestCompactParseJWE(t *testing.T) {
	// Should parse
	msg := "eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkExMjhHQ00ifQ.dGVzdA.dGVzdA.dGVzdA.dGVzdA"
	_, err := ParseEncrypted(msg, []KeyAlgorithm{RSA_OAEP}, []ContentEncryption{A128GCM})
	assert.NoError(t, err, "Unable to parse valid message")

	// Messages that should fail to parse
	failures := []string{
		// Too many parts
		"eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkExMjhHQ00ifQ.dGVzdA.dGVzdA.dGVzdA.dGVzdA.dGVzdA",
		// Not enough parts
		"eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkExMjhHQ00ifQ.dGVzdA.dGVzdA.dGVzdA",
		// Invalid encrypted key
		"eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkExMjhHQ00ifQ.//////.dGVzdA.dGVzdA.dGVzdA",
		// Invalid IV
		"eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkExMjhHQ00ifQ.dGVzdA.//////.dGVzdA.dGVzdA",
		// Invalid ciphertext
		"eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkExMjhHQ00ifQ.dGVzdA.dGVzdA.//////.dGVzdA",
		// Invalid tag
		"eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkExMjhHQ00ifQ.dGVzdA.dGVzdA.dGVzdA.//////",
		// Invalid header
		"W10.dGVzdA.dGVzdA.dGVzdA.dGVzdA",
		// Invalid header
		"######.dGVzdA.dGVzdA.dGVzdA.dGVzdA",
		// Missing alc/enc params
		"e30.dGVzdA.dGVzdA.dGVzdA.dGVzdA",
	}

	for _, msg := range failures {
		_, err = ParseEncrypted(msg, []KeyAlgorithm{RSA_OAEP}, []ContentEncryption{A128GCM})
		assert.Error(t, err, "Able to parse invalid message msg=%v", msg)
	}
}

func TestFullParseJWE(t *testing.T) {
	// Messages that should succeed to parse
	successes := []string{
		// Flattened serialization, single recipient
		"{\"protected\":\"eyJhbGciOiJYWVoiLCJlbmMiOiJYWVoifQo\",\"encrypted_key\":\"QUJD\",\"iv\":\"QUJD\",\"ciphertext\":\"QUJD\",\"tag\":\"QUJD\"}",
		// Unflattened serialization, single recipient
		"{\"unprotected\":{\"enc\":\"XYZ\"},\"recipients\":[{\"header\":{\"alg\":\"XYZ\"},\"encrypted_key\":\"QUJD\"}],\"iv\":\"QUJD\",\"ciphertext\":\"QUJD\",\"tag\":\"QUJD\"}",
	}

	for i := range successes {
		_, err := ParseEncrypted(successes[i], []KeyAlgorithm{KeyAlgorithm("XYZ")}, []ContentEncryption{ContentEncryption("XYZ")})
		assert.NoError(t, err)
	}

	// Messages that should fail to parse
	failures := []string{
		// Empty
		"{}",
		// Invalid JSON
		"{XX",
		// Invalid protected header
		"{\"protected\":\"###\"}",
		// Invalid protected header
		"{\"protected\":\"e1gK\"}",
		// Invalid encrypted key
		"{\"protected\":\"e30\",\"encrypted_key\":\"###\"}",
		// Invalid IV
		"{\"protected\":\"e30\",\"encrypted_key\":\"QUJD\",\"iv\":\"###\"}",
		// Invalid ciphertext
		"{\"protected\":\"e30\",\"encrypted_key\":\"QUJD\",\"iv\":\"QUJD\",\"ciphertext\":\"###\"}",
		// Invalid tag
		"{\"protected\":\"e30\",\"encrypted_key\":\"QUJD\",\"iv\":\"QUJD\",\"ciphertext\":\"QUJD\",\"tag\":\"###\"}",
		// Invalid AAD
		"{\"protected\":\"e30\",\"encrypted_key\":\"QUJD\",\"iv\":\"QUJD\",\"ciphertext\":\"QUJD\",\"tag\":\"QUJD\",\"aad\":\"###\"}",
		// Missing alg/enc headers
		"{\"protected\":\"e30\",\"encrypted_key\":\"QUJD\",\"iv\":\"QUJD\",\"ciphertext\":\"QUJD\",\"tag\":\"QUJD\"}",
		// Missing enc header
		"{\"protected\":\"eyJhbGciOiJYWVoifQ\",\"encrypted_key\":\"QUJD\",\"iv\":\"QUJD\",\"ciphertext\":\"QUJD\",\"tag\":\"QUJD\"}",
		// Missing alg header
		"{\"protected\":\"eyJlbmMiOiJYWVoifQ\",\"encrypted_key\":\"QUJD\",\"iv\":\"QUJD\",\"ciphertext\":\"QUJD\",\"tag\":\"QUJD\"}",
		// Unflattened serialization, single recipient, invalid encrypted_key
		"{\"recipients\":[{\"header\":{\"alg\":\"XYZ\", \"enc\":\"XYZ\"},\"encrypted_key\":\"###\"}],\"iv\":\"QUJD\",\"ciphertext\":\"QUJD\",\"tag\":\"QUJD\"}",
		// Unflattened serialization, single recipient, empty protected header
		"{\"protected\":\"\",\"unprotected\":{\"enc\":\"XYZ\"},\"recipients\":[{\"header\":{\"alg\":\"XYZ\"},\"encrypted_key\":\"QUJD\"}],\"iv\":\"QUJD\",\"ciphertext\":\"QUJD\",\"tag\":\"QUJD\"}",
		// Unflattened serialization, single recipient, missing alg
		"{\"protected\":\"eyJhbGciOiJYWVoifQ\",\"recipients\":[{\"encrypted_key\":\"QUJD\"}],\"iv\":\"QUJD\",\"ciphertext\":\"QUJD\",\"tag\":\"QUJD\"}",
	}

	for i := range failures {
		_, err := ParseEncrypted(failures[i], []KeyAlgorithm{KeyAlgorithm("XYZ")}, []ContentEncryption{ContentEncryption("XYZ")})
		assert.Error(t, err)
	}
}

func TestMissingInvalidHeaders(t *testing.T) {
	protected := &rawHeader{}

	err := protected.set(headerEncryption, A128GCM)
	require.NoError(t, err)

	obj := &JSONWebEncryption{
		protected:   protected,
		unprotected: &rawHeader{},
		recipients: []recipientInfo{
			{},
		},
	}

	_, err = obj.Decrypt(nil)
	assert.Same(t, ErrUnsupportedKeyType, err, "should detect invalid key")

	err = obj.unprotected.set(headerCritical, []string{"1", "2"})
	require.NoError(t, err)

	_, err = obj.Decrypt(nil)
	assert.Error(t, err, "should reject message with crit header")

	err = obj.unprotected.set(headerCritical, nil)
	require.NoError(t, err)

	obj.protected = &rawHeader{}

	err = obj.protected.set(headerAlgorithm, RSA1_5)
	require.NoError(t, err)

	_, err = obj.Decrypt(rsaTestKey)
	if err == nil || err == ErrCryptoFailure {
		assert.Fail(t, "should detect missing enc header")
	}
}

func TestRejectUnprotectedJWENonce(t *testing.T) {
	// No need to test compact, since that's always protected

	// Flattened JSON
	input := `{
	"header":  {
		"alg": "XYZ", "enc": "XYZ",
		"nonce": "should-cause-an-error"
	},
	"encrypted_key": "QUJD",
	"aad": "QUJD",
	"iv": "QUJD",
	"ciphertext": "QUJD",
	"tag": "QUJD"
	}`
	_, err := ParseEncrypted(input, []KeyAlgorithm{KeyAlgorithm("XYZ")}, []ContentEncryption{ContentEncryption("XYZ")})
	assert.EqualError(t, err, "go-jose/go-jose: Nonce parameter included in unprotected header")

	input = `{
		"unprotected":  {
			"alg": "XYZ", "enc": "XYZ",
			"nonce": "should-cause-an-error"
		},
		"encrypted_key": "QUJD",
		"aad": "QUJD",
		"iv": "QUJD",
		"ciphertext": "QUJD",
		"tag": "QUJD"
	}`
	_, err = ParseEncrypted(input, []KeyAlgorithm{KeyAlgorithm("XYZ")}, []ContentEncryption{ContentEncryption("XYZ")})
	assert.EqualError(t, err, "go-jose/go-jose: Nonce parameter included in unprotected header")

	// Full JSON
	input = `{
		"unprotected":  { "alg": "XYZ", "enc": "XYZ" },
		"aad": "QUJD",
		"iv": "QUJD",
		"ciphertext": "QUJD",
		"tag": "QUJD",
		"recipients": [{
			"header": { "nonce": "should-cause-an-error" },
			"encrypted_key": "QUJD"
		}]
	}`
	_, err = ParseEncrypted(input, []KeyAlgorithm{KeyAlgorithm("XYZ")}, []ContentEncryption{ContentEncryption("XYZ")})
	assert.EqualError(t, err, "go-jose/go-jose: Nonce parameter included in unprotected header")
}

func TestCompactSerialize(t *testing.T) {
	// Compact serialization must fail if we have unprotected headers
	obj := &JSONWebEncryption{
		unprotected: &rawHeader{},
	}

	err := obj.unprotected.set(headerAlgorithm, "XYZ")
	require.NoError(t, err)

	_, err = obj.CompactSerialize()
	assert.Error(t, err, "Object with unprotected headers can't be compact serialized")
}

// TestCompactSerializeAuthData covers RFC 7516 Section 7.1: the compact serialization cannot carry a JWE AAD value, so
// an object which has one must be refused, and any object which is accepted must still decrypt.
func TestCompactSerializeAuthData(t *testing.T) {
	key := []byte("1234567890123456")
	plaintext := []byte("plaintext")
	keyAlgs := []KeyAlgorithm{DIRECT}
	encAlgs := []ContentEncryption{A128GCM}

	encrypter, err := NewEncrypter(A128GCM, Recipient{Algorithm: DIRECT, Key: key}, nil)
	require.NoError(t, err)

	encrypt := func(aad []byte) func(t *testing.T) *JSONWebEncryption {
		return func(t *testing.T) *JSONWebEncryption {
			obj, err := encrypter.EncryptWithAuthData(plaintext, aad)
			require.NoError(t, err)

			return obj
		}
	}

	parse := func(aad []byte, edit func(serialized string) string) func(t *testing.T) *JSONWebEncryption {
		return func(t *testing.T) *JSONWebEncryption {
			obj, err := ParseEncryptedJSON(edit(encrypt(aad)(t).FullSerialize()), keyAlgs, encAlgs)
			require.NoError(t, err)

			return obj
		}
	}

	unedited := func(serialized string) string { return serialized }
	withMember := func(member string) func(serialized string) string {
		return func(serialized string) string { return "{" + member + "," + serialized[1:] }
	}

	testCases := []struct {
		name string
		obj  func(t *testing.T) *JSONWebEncryption
		err  error
	}{
		{"ShouldSerializeNilAuthData", encrypt(nil), nil},
		{"ShouldRefuseAuthData", encrypt([]byte("aad")), ErrNotSupported},
		{"ShouldSerializeEmptyAuthData", encrypt([]byte{}), nil},
		{"ShouldSerializeParsedWithoutAuthData", parse(nil, unedited), nil},
		{"ShouldSerializeParsedEmptyAuthData", parse(nil, withMember(`"aad":""`)), nil},
		{"ShouldSerializeParsedNullAuthData", parse(nil, withMember(`"aad":null`)), nil},
		{"ShouldRefuseParsedAuthData", parse([]byte("aad"), unedited), ErrNotSupported},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			obj := tc.obj(t)

			// Every object here is a valid one, whether or not the compact serialization can represent it.
			actual, err := obj.Decrypt(key)
			require.NoError(t, err)
			require.Equal(t, plaintext, actual)

			serialized, err := obj.CompactSerialize()
			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				assert.Empty(t, serialized)

				return
			}

			require.NoError(t, err)

			parsed, err := ParseEncryptedCompact(serialized, keyAlgs, encAlgs)
			require.NoError(t, err)

			actual, err = parsed.Decrypt(key)
			require.NoError(t, err)
			assert.Equal(t, plaintext, actual)
		})
	}
}

// RFC 7516 Section 5.2 authenticates the protected header exactly as it was encoded, so an object which was parsed must
// keep it when serialized, or it can't be decrypted afterwards. The headers here differ from what this package produces
// in the order of their members, their whitespace and their escaping.
func TestSerializeParsedEncryptionKeepsProtectedHeader(t *testing.T) {
	b64 := base64.RawURLEncoding.EncodeToString
	key := []byte("1234567890123456")
	plaintext := []byte("plaintext")

	// encrypt returns the members of a JWE using the key directly, with the authenticated data of RFC 7516 Section 5.1.
	encrypt := func(t *testing.T, protected, aad string) (header, iv, ciphertext, tag string) {
		header = b64([]byte(protected))

		authData := header
		if aad != "" {
			authData += "." + b64([]byte(aad))
		}

		parts, err := getContentCipher(A128GCM).encrypt(key, []byte(authData), plaintext)
		require.NoError(t, err)

		return header, b64(parts.iv), b64(parts.ciphertext), b64(parts.tag)
	}

	parse := func(t *testing.T, serialized string) *JSONWebEncryption {
		obj, err := ParseEncrypted(serialized, []KeyAlgorithm{DIRECT, A128KW}, []ContentEncryption{A128GCM})
		require.NoError(t, err)

		return obj
	}

	requireDecrypts := func(t *testing.T, serialized string) {
		actual, err := parse(t, serialized).Decrypt(key)
		require.NoError(t, err)
		assert.Equal(t, plaintext, actual)
	}

	testCases := []struct {
		name      string
		protected string
	}{
		{"ShouldKeepOrder", `{"enc":"A128GCM","alg":"dir"}`},
		{"ShouldKeepWhitespace", `{ "alg": "dir",  "enc": "A128GCM" }`},
		{"ShouldKeepEscaping", `{"alg":"dir","enc":"A128GCM","kid":"\u0061<&>\/"}`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			header, iv, ciphertext, tag := encrypt(t, tc.protected, "")
			token := header + ".." + iv + "." + ciphertext + "." + tag
			requireDecrypts(t, token)

			compact, err := parse(t, token).CompactSerialize()
			require.NoError(t, err)
			assert.Equal(t, token, compact)

			full := parse(t, token).FullSerialize()
			requireDecrypts(t, full)

			compact, err = parse(t, full).CompactSerialize()
			require.NoError(t, err)
			assert.Equal(t, token, compact)
		})
	}

	t.Run("ShouldKeepAuthData", func(t *testing.T) {
		header, iv, ciphertext, tag := encrypt(t, `{"enc":"A128GCM", "alg":"dir"}`, "aad")
		token := `{"protected":"` + header + `","aad":"` + b64([]byte("aad")) + `","iv":"` + iv +
			`","ciphertext":"` + ciphertext + `","tag":"` + tag + `"}`
		requireDecrypts(t, token)

		serialized := parse(t, token).FullSerialize()
		requireDecrypts(t, serialized)
		assert.Equal(t, []byte("aad"), parse(t, serialized).GetAuthData())
	})

	t.Run("ShouldKeepGeneralSerialization", func(t *testing.T) {
		wrappingKeys := [][]byte{[]byte("abcdefghijklmnop"), []byte("ponmlkjihgfedcba")}
		header, iv, ciphertext, tag := encrypt(t, `{"typ":"JWE", "enc":"A128GCM"}`, "")

		recipients := make([]string, len(wrappingKeys))

		for i, wrappingKey := range wrappingKeys {
			block, err := aes.NewCipher(wrappingKey)
			require.NoError(t, err)

			encryptedKey, err := josecipher.KeyWrap(block, key)
			require.NoError(t, err)

			recipients[i] = `{"header":{"alg":"A128KW"},"encrypted_key":"` + b64(encryptedKey) + `"}`
		}

		token := `{"protected":"` + header + `","recipients":[` + strings.Join(recipients, ",") + `],"iv":"` + iv +
			`","ciphertext":"` + ciphertext + `","tag":"` + tag + `"}`

		serialized := parse(t, parse(t, token).FullSerialize())

		for i, wrappingKey := range wrappingKeys {
			index, _, actual, err := serialized.DecryptMulti(wrappingKey)
			require.NoError(t, err)
			assert.Equal(t, i, index)
			assert.Equal(t, plaintext, actual)
		}
	})

	t.Run("ShouldKeepAbsentProtectedHeader", func(t *testing.T) {
		_, iv, ciphertext, tag := encrypt(t, "", "")
		token := `{"unprotected":{"enc":"A128GCM","alg":"dir"},"iv":"` + iv + `","ciphertext":"` + ciphertext +
			`","tag":"` + tag + `"}`
		requireDecrypts(t, token)
		requireDecrypts(t, parse(t, token).FullSerialize())
	})
}

// RFC 7516 Section 7.2.1: the "aad" member MUST be absent when the JWE AAD value is empty.
func TestEncryptWithEmptyAuthData(t *testing.T) {
	key := []byte("1234567890123456")
	plaintext := []byte("plaintext")

	encrypter, err := NewEncrypter(A128GCM, Recipient{Algorithm: DIRECT, Key: key}, nil)
	require.NoError(t, err)

	testCases := []struct {
		name string
		aad  []byte
	}{
		{"ShouldOmitNil", nil},
		{"ShouldOmitEmpty", []byte{}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			obj, err := encrypter.EncryptWithAuthData(plaintext, tc.aad)
			require.NoError(t, err)
			assert.Nil(t, obj.GetAuthData())

			serialized := obj.FullSerialize()

			var members map[string]any

			require.NoError(t, json.Unmarshal([]byte(serialized), &members))
			assert.NotContains(t, members, "aad")

			parsed, err := ParseEncryptedJSON(serialized, []KeyAlgorithm{DIRECT}, []ContentEncryption{A128GCM})
			require.NoError(t, err)

			actual, err := parsed.Decrypt(key)
			require.NoError(t, err)
			assert.Equal(t, plaintext, actual)
		})
	}
}

func TestVectorsJWE(t *testing.T) {
	plaintext := []byte("The true sign of intelligence is not knowledge but imagination.")

	publicKey := &rsa.PublicKey{
		N: fromBase64Int(`
			oahUIoWw0K0usKNuOR6H4wkf4oBUXHTxRvgb48E-BVvxkeDNjbC4he8rUW
			cJoZmds2h7M70imEVhRU5djINXtqllXI4DFqcI1DgjT9LewND8MW2Krf3S
			psk_ZkoFnilakGygTwpZ3uesH-PFABNIUYpOiN15dsQRkgr0vEhxN92i2a
			sbOenSZeyaxziK72UwxrrKoExv6kc5twXTq4h-QChLOln0_mtUZwfsRaMS
			tPs6mS6XrgxnxbWhojf663tuEQueGC-FCMfra36C9knDFGzKsNa7LZK2dj
			YgyD3JR_MB_4NUJW_TqOQtwHYbxevoJArm-L5StowjzGy-_bq6Gw`),
		E: 65537,
	}

	expectedCompact := stripWhitespace(`
		eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ.ROQCfge4JPm_
		yACxv1C1NSXmwNbL6kvmCuyxBRGpW57DvlwByjyjsb6g8m7wtLMqKEyhFCn
		tV7sjippEePIlKln6BvVnz5ZLXHNYQgmubuNq8MC0KTwcaGJ_C0z_T8j4PZ
		a1nfpbhSe-ePYaALrf_nIsSRKu7cWsrwOSlaRPecRnYeDd_ytAxEQWYEKFi
		Pszc70fP9geZOB_09y9jq0vaOF0jGmpIAmgk71lCcUpSdrhNokTKo5y8MH8
		3NcbIvmuZ51cjXQj1f0_AwM9RW3oCh2Hu0z0C5l4BujZVsDuGgMsGZsjUhS
		RZsAQSXHCAmlJ2NlnN60U7y4SPJhKv5tKYw.48V1_ALb6US04U3b.5eym8T
		W_c8SuK0ltJ3rpYIzOeDQz7TALvtu6UG9oMo4vpzs9tX_EFShS8iB7j6jiS
		diwkIr3ajwQzaBtQD_A.XFBoMYUZodetZdvTiFvSkQ`)

	expectedFull := stripWhitespace(`
		{ "protected":"eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ",
		"encrypted_key":
			"ROQCfge4JPm_yACxv1C1NSXmwNbL6kvmCuyxBRGpW57DvlwByjyjsb
			 6g8m7wtLMqKEyhFCntV7sjippEePIlKln6BvVnz5ZLXHNYQgmubuNq
			 8MC0KTwcaGJ_C0z_T8j4PZa1nfpbhSe-ePYaALrf_nIsSRKu7cWsrw
			 OSlaRPecRnYeDd_ytAxEQWYEKFiPszc70fP9geZOB_09y9jq0vaOF0
			 jGmpIAmgk71lCcUpSdrhNokTKo5y8MH83NcbIvmuZ51cjXQj1f0_Aw
			 M9RW3oCh2Hu0z0C5l4BujZVsDuGgMsGZsjUhSRZsAQSXHCAmlJ2Nln
			 N60U7y4SPJhKv5tKYw",
		"iv": "48V1_ALb6US04U3b",
		"ciphertext":
			"5eym8TW_c8SuK0ltJ3rpYIzOeDQz7TALvtu6UG9oMo4vpzs9tX_EFS
			 hS8iB7j6jiSdiwkIr3ajwQzaBtQD_A",
		"tag":"XFBoMYUZodetZdvTiFvSkQ" }`)

	// Mock random reader
	randReader = bytes.NewReader([]byte{
		// Encryption key
		177, 161, 244, 128, 84, 143, 225, 115, 63, 180, 3, 255, 107, 154,
		212, 246, 138, 7, 110, 91, 112, 46, 34, 105, 47, 130, 203, 46, 122,
		234, 64, 252,
		// Randomness for RSA-OAEP
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		// Initialization vector
		227, 197, 117, 252, 2, 219, 233, 68, 180, 225, 77, 219})
	defer resetRandReader()

	// Encrypt with a dummy key
	encrypter, err := NewEncrypter(A256GCM, Recipient{Algorithm: RSA_OAEP, Key: publicKey}, nil)
	require.NoError(t, err)

	object, err := encrypter.Encrypt(plaintext)
	require.NoError(t, err)

	serialized, err := object.CompactSerialize()
	require.NoError(t, err)
	assert.Equal(t, expectedCompact, serialized, "Compact serialization is not what we expected serialized=%v expectedCompact=%v", serialized, expectedCompact)

	serialized = object.FullSerialize()
	assert.Equal(t, expectedFull, serialized, "JSON serialization is not what we expected")
}

func TestJWENilProtected(t *testing.T) {
	key := []byte("1234567890123456")
	serialized := `{"unprotected":{"alg":"dir","enc":"A128GCM"}}`
	jwe, _ := ParseEncrypted(serialized, []KeyAlgorithm{DIRECT}, []ContentEncryption{A128GCM})
	_, err := jwe.Decrypt(key)
	assert.Error(t, err)
}

func TestJWEDecryptWithoutProtectedHeader(t *testing.T) {
	key := []byte("0123456789abcdef")
	plaintext := []byte("secret")
	token := jweJSONWithoutProtectedHeader(t, key, plaintext)

	parsed, err := ParseEncryptedJSON(
		token,
		[]KeyAlgorithm{DIRECT},
		[]ContentEncryption{A128GCM},
	)
	require.NoError(t, err, "ParseEncryptedJSON")

	decrypted, err := parsed.Decrypt(key)
	require.NoError(t, err, "Decrypt")
	require.Equal(t, plaintext, decrypted, "Decrypt plaintext = %q, want %q", decrypted, plaintext)

	index, _, decrypted, err := parsed.DecryptMulti(key)
	require.NoError(t, err, "DecryptMulti")
	require.Equal(t, 0, index, "DecryptMulti index = %d, want 0", index)
	require.Equal(t, plaintext, decrypted, "DecryptMulti plaintext = %q, want %q", decrypted, plaintext)
}

// RFC 7516 Section 5.2 step 3.
func TestParseEncryptedJSONRejectsAProtectedHeaderWhichIsNotAnObject(t *testing.T) {
	for _, protected := range []string{"", "null", " null ", "[]", `"alg"`, "1", "true"} {
		t.Run(protected, func(t *testing.T) {
			b64 := base64.RawURLEncoding.EncodeToString([]byte(protected))
			input := `{"protected":"` + b64 + `","unprotected":{"alg":"dir","enc":"A128GCM"},` +
				`"iv":"AAAAAAAAAAAAAAAA","ciphertext":"AAAA","tag":"AAAAAAAAAAAAAAAAAAAAAA"}`

			_, err := ParseEncryptedJSON(input, []KeyAlgorithm{DIRECT}, []ContentEncryption{A128GCM})
			assert.Error(t, err, "ParseEncryptedJSON accepted a protected header of %s", protected)
		})
	}
}

// RFC 7516 Section 7.2.1.
func TestDecryptMultiReadsEncFromTheRecipientHeader(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 16)

	testCases := map[string][]ContentEncryption{
		"Flattened": {A128GCM},
		"General":   {A128GCM, A128GCM},
	}

	for name, encs := range testCases {
		t.Run(name, func(t *testing.T) {
			input := jweWithEncPerRecipient(t, key, []byte("payload"), encs...)

			obj, err := ParseEncryptedJSON(input, []KeyAlgorithm{A128KW}, []ContentEncryption{A128GCM})
			require.NoError(t, err, "ParseEncryptedJSON")

			index, _, plaintext, err := obj.DecryptMulti(key)
			if err != nil || index != 0 || string(plaintext) != "payload" {
				require.Failf(t, "unexpected result", "DecryptMulti: got %d, %q, %v", index, plaintext, err)
			}
		})
	}
}

func TestParseEncryptedJSONRejectsRecipientsWhichDisagreeOnEnc(t *testing.T) {
	input := jweWithEncPerRecipient(t, bytes.Repeat([]byte{1}, 16), []byte("payload"), A128GCM, A256GCM)

	_, err := ParseEncryptedJSON(input, []KeyAlgorithm{A128KW}, []ContentEncryption{A128GCM, A256GCM})
	assert.Error(t, err, "ParseEncryptedJSON accepted recipients which disagree on enc")
}

// RFC 7516 Section 7.2.1.
func TestParseEncryptedJSONRejectsEmptyRecipients(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 16)

	encrypter, err := NewEncrypter(A128GCM, Recipient{Algorithm: DIRECT, Key: key}, nil)
	require.NoError(t, err)

	obj, err := encrypter.Encrypt([]byte("payload"))
	require.NoError(t, err)

	var members map[string]any

	require.NoError(t, json.Unmarshal([]byte(obj.FullSerialize()), &members))

	for _, recipients := range []any{[]any{}, nil} {
		members["recipients"] = recipients

		input, err := json.Marshal(members)
		require.NoError(t, err)

		_, err = ParseEncryptedJSON(string(input), []KeyAlgorithm{DIRECT}, []ContentEncryption{A128GCM})
		assert.Error(t, err, "ParseEncryptedJSON accepted %s", input)
	}
}

func jweJSONWithoutProtectedHeader(t *testing.T, key []byte, plaintext []byte) string {
	t.Helper()

	cipher := newAESGCM(16)
	parts, err := cipher.encrypt(key, []byte{}, plaintext)
	require.NoError(t, err, "encrypt content")

	unprotected := rawHeader{}
	err = unprotected.set(headerAlgorithm, DIRECT)
	require.NoError(t, err, "set alg")
	err = unprotected.set(headerEncryption, A128GCM)
	require.NoError(t, err, "set enc")

	raw := rawJSONWebEncryption{
		Unprotected: &unprotected,
		Iv:          newBuffer(parts.iv),
		Ciphertext:  newBuffer(parts.ciphertext),
		Tag:         newBuffer(parts.tag),
	}
	out, err := json.Marshal(raw)
	require.NoError(t, err, "marshal JWE")
	return string(out)
}

func TestVectorsJWECorrupt(t *testing.T) {
	priv := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{
			N: fromHexInt(`
				a8b3b284af8eb50b387034a860f146c4919f318763cd6c5598c8
				ae4811a1e0abc4c7e0b082d693a5e7fced675cf4668512772c0c
				bc64a742c6c630f533c8cc72f62ae833c40bf25842e984bb78bd
				bf97c0107d55bdb662f5c4e0fab9845cb5148ef7392dd3aaff93
				ae1e6b667bb3d4247616d4f5ba10d4cfd226de88d39f16fb`),
			E: 65537,
		},
		D: fromHexInt(`
				53339cfdb79fc8466a655c7316aca85c55fd8f6dd898fdaf1195
				17ef4f52e8fd8e258df93fee180fa0e4ab29693cd83b152a553d
				4ac4d1812b8b9fa5af0e7f55fe7304df41570926f3311f15c4d6
				5a732c483116ee3d3d2d0af3549ad9bf7cbfb78ad884f84d5beb
				04724dc7369b31def37d0cf539e9cfcdd3de653729ead5d1`),
		Primes: []*big.Int{
			fromHexInt(`
				d32737e7267ffe1341b2d5c0d150a81b586fb3132bed2f8d5262
				864a9cb9f30af38be448598d413a172efb802c21acf1c11c520c
				2f26a471dcad212eac7ca39d`),
			fromHexInt(`
				cc8853d1d54da630fac004f471f281c7b8982d8224a490edbeb3
				3d3e3d5cc93c4765703d1dd791642f1f116a0dd852be2419b2af
				72bfe9a030e860b0288b5d77`),
		},
	}

	corruptCiphertext := stripWhitespace(`
		eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkExMjhHQ00ifQ.NFl09dehy
		IR2Oh5iSsvEa82Ps7DLjRHeo0RnuTuSR45OsaIP6U8yu7vLlWaZKSZMy
		B2qRBSujf-5XIRoNhtyIyjk81eJRXGa_Bxaor1XBCMyyhGchW2H2P71f
		PhDO6ufSC7kV4bNqgHR-4ziS7KXwzN83_5kogXqxUpymUoJDNc.tk-GT
		W_VVhiTIKFF.D_BE6ImZUl9F.52a-zFnRb3YQwIC7UrhVyQ`)

	corruptAuthtag := stripWhitespace(`
		eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkExMjhHQ00ifQ.NFl09dehy
		IR2Oh5iSsvEa82Ps7DLjRHeo0RnuTuSR45OsaIP6U8yu7vLlWaZKSZMy
		B2qRBSujf-5XIRoNhtyIyjk81eJRXGa_Bxaor1XBCMyyhGchW2H2P71f
		PhDO6ufSC7kV4bNqgHR-4ziS7KNwzN83_5kogXqxUpymUoJDNc.tk-GT
		W_VVhiTIKFF.D_BE6ImZUl9F.52a-zFnRb3YQwiC7UrhVyQ`)

	msg, _ := ParseEncrypted(corruptCiphertext, []KeyAlgorithm{RSA_OAEP}, []ContentEncryption{A128GCM})
	_, err := msg.Decrypt(priv)
	assert.Same(t, ErrCryptoFailure, err, "Decrypt(): got %q, want %q", err, ErrCryptoFailure)

	msg, _ = ParseEncrypted(corruptAuthtag, []KeyAlgorithm{RSA_OAEP}, []ContentEncryption{A128GCM})
	_, err = msg.Decrypt(priv)
	assert.Same(t, ErrCryptoFailure, err, "Decrypt(): got %q, want %q", err, ErrCryptoFailure)
}

// Test vectors generated with nimbus-jose-jwt
func TestSampleNimbusJWEMessagesRSA(t *testing.T) {
	rsaPrivateKey, err := x509.ParsePKCS8PrivateKey(fromBase64Bytes(`
		MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCNRCEmf5PlbXKuT4uwnb
		wGKvFrtpi+bDYxOZxxqxdVkZM/bYATAnD1fg9pNvLMKeF+MWJ9kPIMmDgOh9RdnRdLvQGb
		BzhLmxwhhcua2QYiHEZizXmiaXvNP12bzEBhebdX7ObW8izMVW0p0lqHPNzkK3K75B0Sxo
		FMVKkZ7KtBHgepBT5yPhPPcNe5lXQeTne5bo3I60DRcN9jTBgMJOXdq0I9o4y6ZmoXdNTm
		0EyLzn9/EYiHqBxtKFh791EHR7wYgyi/t+nOKr4sO74NbEByP0mHDil+mPvZSzFW4l7fPx
		OclRZvpRIKIub2TroZA9s2WsshGf79eqqXYbBB9NNRAgMBAAECggEAIExbZ/nzTplfhwsY
		3SCzRJW87OuqsJ79JPQPGM4NX7sQ94eJqM7+FKLl0yCFErjgnYGdCyiArvB+oJPdsimgke
		h83X0hGeg03lVA3/6OsG3WifCAxulnLN44AM8KST8S9D9t5+cm5vEBLHazzAfWWTS13s+g
		9hH8rf8NSqgZ36EutjKlvLdHx1mWcKX7SREFVHT8FWPAbdhTLEHUjoWHrfSektnczaSHnt
		q8fFJy6Ld13QkF1ZJRUhtA24XrD+qLTc+M36IuedjeZaLHFB+KyhYR3YvXEtrbCug7dCRd
		uG6uTlDCSaSy7xHeTPolWtWo9F202jal54otxiAJFGUHgQKBgQDRAT0s6YQZUfwE0wluXV
		k0JdhDdCo8sC1aMmKlRKWUkBAqrDl7BI3MF56VOr4ybr90buuscshFf9TtrtBOjHSGcfDI
		tSKfhhkW5ewQKB0YqyHzoD6UKT0/XAshFY3esc3uCxuJ/6vOiXV0og9o7eFvr51O0TfDFh
		mcTvW4wirKlQKBgQCtB7UAu8I9Nn8czkd6oXLDRyTWYviuiqFmxR+PM9klgZtsumkeSxO1
		lkfFoj9+G8nFaqYEBA9sPeNtJVTSROCvj/iQtoqpV2NiI/wWeVszpBwsswx2mlks4LJa8a
		Yz9xrsfNoroKYVppefc/MCoSx4M+99RSm3FSpLGZQHAUGyzQKBgQDMQmq4JuuMF1y2lk0E
		SESyuz21BqV0tDVOjilsHT+5hmXWXoS6nkO6L2czrrpM7YE82F6JJZBmo7zEIXHBInGLJ3
		XLoYLZ5qNEhqYDUEDHaBCBWZ1vDTKnZlwWFEuXVavNNZvPbUhKTHq25t8qjDki/r09Vykp
		BsM2yNBKpbBOVQKBgCJyUVd3CaFUExQyAMrqD0XPCQdhJq7gzGcAQVsp8EXmOoH3zmuIeM
		ECzQEMXuWFNLMHm0tbX5Kl83vMHcnKioyI9ewhWxOBYTitf0ceG8j5F97SOl32NmCXzwoJ
		55Oa0xJXfLuIvOe8hZzp4WwZmBfKBxiCR166aPQQgIawelrVAoGAEJsHomfCI4epxH4oMw
		qYJMCGy95zloB+2+c86BZCOJAGwnfzbtc2eutWZw61/9sSO8sQCfzA8oX+5HwAgnFVzwW4
		lNMZohppYcpwN9EyjkPaCXuALC7p5rF2o63wY7JLvnjS2aYZliknh2yW6X6fSB0PK0Cpvd
		lAIyRw6Kud0zI=`))
	if err != nil {
		panic(err)
	}

	rsaSampleMessages := []string{
		"eyJlbmMiOiJBMTI4R0NNIiwiYWxnIjoiUlNBMV81In0.EW0KOhHeoAxTBnLjYhh2T6HjwI-srNs6RpcSdZvE-GJ5iww3EYWBCmeGGj1UVz6OcBfwW3wllZ6GPOHU-hxVQH5KYpVOjkmrFIYU6-8BHhxBP_PjSJEBCZzjOgsCm9Th4-zmlO7UWTdK_UtwE7nk4X-kkmEy-aZBCShA8nFe2MVvqD5F7nvEWNFBOHh8ae_juo-kvycoIzvxLV9g1B0Zn8K9FAlu8YF1KiL5NFekn76f3jvAwlExuRbFPUx4gJN6CeBDK_D57ABsY2aBVDSiQceuYZxvCIAajqSS6dMT382FNJzAiQhToOpo_1w5FnnBjzJLLEKDk_I-Eo2YCWxxsQ.5mCMuxJqLRuPXGAr.Ghe4INeBhP3MDWGvyNko7qanKdZIzKjfeiU.ja3UlVWJXKNFJ-rZsJWycw",
		"eyJlbmMiOiJBMTkyR0NNIiwiYWxnIjoiUlNBMV81In0.JsJeYoP0St1bRYNUaAmA34DAA27usE7RNuC2grGikBRmh1xrwUOpnEIXXpwr7fjVmNi52zzWkNHC8JkkRTrLcCh2VXvnOnarpH8DCr9qM6440bSrahzbxIvDds8z8q0wT1W4kjVnq1mGwGxg8RQNBWTV6Sp2FLQkZyjzt_aXsgYzr3zEmLZxB-d41lBS81Mguk_hdFJIg_WO4ao54lozvxkCn_uMiIZ8eLb8qHy0h-N21tiHGCaiC2vV8KXomwoqbJ0SXrEH4r9_R2J844H80TBZdbvNBd8whvoQNHvOX659LNs9EQ9xxvHU2kqGZekXBu7sDXXTjctMkMITobGSzw.1v5govaDvanP3LGp.llwYNBDrD7MwVLaFHesljlratfmndWs4XPQ.ZGT1zk9_yIKi2GzW6CuAyA",
		"eyJlbmMiOiJBMjU2R0NNIiwiYWxnIjoiUlNBMV81In0.fBv3fA3TMS3ML8vlsCuvwdsKvB0ym8R30jJrlOiqkWKk7WVUkjDInFzr1zw3Owla6c5BqOJNoACXt4IWbkLbkoWV3tweXlWwpafuaWPkjLOUH_K31rS2fCX5x-MTj8_hScquVQXpbz3vk2EfulRmGXZc_8JU2NqQCAsYy3a28houqP3rDe5jEAvZS2SOFvJkKW--f5S-z39t1D7fNz1N8Btd9SmXWQzjbul5YNxI9ctqxhJpkKYpxOLlvrzdA6YdJjOlDx3n6S-HnSZGM6kQd_xKtAf8l1EGwhQmhbXhMhjVxMvGwE5BX7PAb8Ccde5bzOCJx-PVbVetuLb169ZYqQ._jiZbOPRR82FEWMZ.88j68LI-K2KT6FMBEdlz6amG5nvaJU8a-90.EnEbUTJsWNqJYKzfO0x4Yw",
		"eyJlbmMiOiJBMTI4Q0JDLUhTMjU2IiwiYWxnIjoiUlNBMV81In0.bN6FN0qmGxhkESiVukrCaDVG3woL0xE-0bHN_Mu0WZXTQWbzzT-7jOvaN1xhGK8nzi8qpCSRgE5onONNB9i8OnJm3MMIxF7bUUEAXO9SUAFn2v--wNc4drPc5OjIu0RiJrDVDkkGjNrBDIuBaEQcke7A0v91PH58dXE7o4TLPzC8UJmRtXWhUSwjXVF3-UmYRMht2rjHJlvRbtm6Tu2LMBIopRL0zj6tlPP4Dm7I7sz9OEB3VahYAhpXnFR7D_f8RjLSXQmBvB1FiI5l_vMz2NFt2hYUmQF3EJMLIEdHvvPp3iHDGiXC1obJrDID_CCf3qs9UY7DMYL622KLvP2NIg.qb72oxECzxd_aNuHVR0aNg.Gwet9Ms8hB8rKEb0h4RGdFNRq97Qs2LQaJM0HWrCqoI.03ljVThOFvgXzMmQJ79VjQ",
		"eyJlbmMiOiJBMTkyQ0JDLUhTMzg0IiwiYWxnIjoiUlNBMV81In0.ZbEOP6rqdiIP4g7Nl1PL5gwhgDwv9RinyiUQxZXPOmD7kwEZrZ093dJnhqI9kEd3QGFlHDpB7HgNz53d27z2zmEj1-27v6miizq6tH4sN2MoeZLwSyk16O1_n3bVdDmROawsTYYFJfHsuLwyVJxPd37duIYnbUCFO9J8lLIv-2VI50KJ1t47YfE4P-Wt9jVzxP2CVUQaJwTlcwfiDLJTagYmfyrDjf525WlQFlgfJGqsJKp8BX9gmKvAo-1iCBAM8VpEjS0u0_hW9VSye36yh8BthVV-VJkhJ-0tMpto3bbBmj7M25Xf4gbTrrVU7Nz6wb18YZuhHZWmj2Y2nHV6Jg.AjnS44blTrIIfFlqVw0_Mg.muCRgaEXNKKpW8rMfW7jf7Zpn3VwSYDz-JTRg16jZxY.qjc9OGlMaaWKDWQSIwVpR4K556Pp6SF9",
		"eyJlbmMiOiJBMjU2Q0JDLUhTNTEyIiwiYWxnIjoiUlNBMV81In0.c7_F1lMlRHQQE3WbKmtHBYTosdZrG9hPfs-F9gNQYet61zKG8NXVkSy0Zf2UFHt0vhcO8hP2qrqOFsy7vmRj20xnGHQ2EE29HH6hwX5bx1Jj3uE5WT9Gvh0OewpvF9VubbwWTIObBpdEG7XdJsMAQlIxtXUmQYAtLTWcy2ZJipyJtVlWQLaPuE8BKfZH-XAsp2CpQNiRPI8Ftza3EAspiyRfVQbjKt7nF8nuZ2sESjt7Y50q4CSiiCuGT28T3diMN0_rWrH-I-xx7OQvJlrQaNGglGtu3jKUcrJDcvxW2e1OxriaTeuQ848ayuRvGUNeSv6WoVYmkiK1x_gNwUAAbw.7XtSqHJA7kjt6JrfxJMwiA.Yvi4qukAbdT-k-Fd2s4G8xzL4VFxaFC0ZIzgFDAI6n0.JSWPJ-HjOE3SK9Lm0yHclmjS7Z1ahtQga9FHGCWVRcc",
		"eyJlbmMiOiJBMTI4R0NNIiwiYWxnIjoiUlNBLU9BRVAifQ.SYVxJbCnJ_tcR13LJpaqHQj-nGNkMxre4A1FmnUdxnvzeJwuvyrLiUdRsZR1IkP4fqLtDON2mumx39QeJQf0WIObPBYlIxycRLkwxDHRVlyTmPvdZHAxN26jPrk09wa5SgK1UF1W1VSQIPm-Tek8jNAmarF1Yxzxl-t54wZFlQiHP4TuaczugO5f-J4nlWenfla2mU1snDgdUMlEZGOAQ_gTEtwSgd1MqXmK_7LZBkoDqqoCujMZhziafJPXPDaUUqBLW3hHkkDA7GpVec3XcTtNUWQJqOpMyQhqo1KQMc8jg3fuirILp-hjvvNVtBnCRBvbrKUCPzu2_yH3HM_agA.2VsdijtonAxShNIW.QzzB3P9CxYP3foNKN0Ma1Z9tMwijAlkWo08.ZdQkIPDY_M-hxqi5fD4NGw",
		"eyJlbmMiOiJBMTkyR0NNIiwiYWxnIjoiUlNBLU9BRVAifQ.Z2oTJXXib1u-S38Vn3DRKE3JnhnwgUa92UhsefzY2Wpdn0dmxMfYt9iRoJGFfSAcA97MOfjyvXVRCKWXGrG5AZCMAXEqU8SNQwKPRjlcqojcVzQyMucXI0ikLC4mUgeRlfKTwsBicq6JZZylzRoLGGSNJQbni3_BLsf7H3Qor0BYg0FPCLG9Z2OVvrFzvjTLmZtV6gFlVrMHBxJub_aUet9gAkxiu1Wx_Kx46TlLX2tkumXIpTGlzX6pef6jLeZ5EIg_K-Uz4tkWgWQIEkLD7qmTyk5pAGmzukHa_08jIh5-U-Sd8XGZdx4J1pVPJ5CPg0qDJGZ_cfgkgpWbP_wB6A.4qgKfokK1EwYxz20._Md82bv_KH2Vru0Ue2Eb6oAqHP2xBBP5jF8.WFRojvQpD5VmZlOr_dN0rQ",
		"eyJlbmMiOiJBMjU2R0NNIiwiYWxnIjoiUlNBLU9BRVAifQ.JzCUgJcBJmBgByp4PBAABUfhezPvndxBIVzaoZ96DAS0HPni0OjMbsOGsz6JwNsiTr1gSn_S6R1WpZM8GJc9R2z0EKKVP67TR62ZSG0MEWyLpHmG_4ug0fAp1HWWMa9bT4ApSaOLgwlpVAb_-BPZZgIu6c8cREuMon6UBHDqW1euTBbzk8zix3-FTZ6p5b_3soDL1wXfRiRBEsxxUGMnpryx1OFb8Od0JdyGF0GgfLt6OoaujDJpo-XtLRawu1Xlg6GqRs0NQwSHZ5jXgQ6-zgCufXonAmYTiIyBXY2no9XmECTexjwrS_05nA7H-UyIZEBOCp3Yhz2zxrt5j_0pvQ.SJR-ghhaUKP4zXtZ.muiuzLfZA0y0BDNsroGTw2r2-l73SLf9lK8.XFMH1oHr1G6ByP3dWSUUPA",
		"eyJlbmMiOiJBMTI4Q0JDLUhTMjU2IiwiYWxnIjoiUlNBLU9BRVAifQ.U946MVfIm4Dpk_86HrnIA-QXyiUu0LZ67PL93CMLmEtJemMNDqmRd9fXyenCIhAC7jPIV1aaqW7gS194xyrrnUpBoJBdbegiPqOfquy493Iq_GQ8OXnFxFibPNQ6rU0l8BwIfh28ei_VIF2jqN6bhxFURCVW7fG6n6zkCCuEyc7IcxWafSHjH2FNttREuVj-jS-4LYDZsFzSKbpqoYF6mHt8H3btNEZDTSmy_6v0fV1foNtUKNfWopCp-iE4hNh4EzJfDuU8eXLhDb03aoOockrUiUCh-E0tQx9su4rOv-mDEOHHAQK7swm5etxoa7__9PC3Hg97_p4GM9gC9ykNgw.pnXwvoSPi0kMQP54of-HGg.RPJt1CMWs1nyotx1fOIfZ8760mYQ69HlyDp3XmdVsZ8.Yxw2iPVWaBROFE_FGbvodA",
		"eyJlbmMiOiJBMTkyQ0JDLUhTMzg0IiwiYWxnIjoiUlNBLU9BRVAifQ.eKEOIJUJpXmO_ghH_nGCJmoEspqKyiy3D5l0P8lKutlo8AuYHPQlgOsaFYnDkypyUVWd9zi-JaQuCeo7dzoBiS1L71nAZo-SUoN0anQBkVuyuRjr-deJMhPPfq1H86tTk-4rKzPr1Ivd2RGXMtWsrUpNGk81r1v8DdMntLE7UxZQqT34ONuZg1IXnD_U6di7k07unI29zuU1ySeUr6w1YPw5aUDErMlpZcEJWrgOEYWaS2nuC8sWGlPGYEjqkACMFGn-y40UoS_JatNZO6gHK3SKZnXD7vN5NAaMo_mFNbh50e1t_zO8DaUdLtXPOBLcx_ULoteNd9H8HyDGWqwAPw.0xmtzJfeVMoIT1Cp68QrXA.841l1aA4c3uvSYfw6l180gn5JZQjL53WQ5fr8ejtvoI.lojzeWql_3gDq-AoaIbl_aGQRH_54w_f",
		"eyJlbmMiOiJBMjU2Q0JDLUhTNTEyIiwiYWxnIjoiUlNBLU9BRVAifQ.D0QkvIXR1TL7dIHWuPNMybmmD8UPyQd1bRKjRDNbA2HmKGpamCtcJmpNB_EetNFe-LDmhe44BYI_XN2wIBbYURKgDK_WG9BH0LQw_nCVqQ-sKqjtj3yQeytXhLHYTDmiF0TO-uW-RFR7GbPAdARBfuf4zj82r_wDD9sD5WSCGx89iPfozDOYQ_OLwdL2WD99VvDyfwS3ZhxA-9IMSYv5pwqPkxj4C0JdjCqrN0YNrZn_1ORgjtsVmcWXsmusObTozUGA7n5GeVepfZdU1vrMulAwdRYqOYtlqKaOpFowe9xFN3ncBG7wb4f9pmzbS_Dgt-1_Ii_4SEB9GQ4NiuBZ0w.N4AZeCxMGUv52A0UVJsaZw.5eHOGbZdtahnp3l_PDY-YojYib4ft4SRmdsQ2kggrTs.WsmGH8ZDv4ctBFs7qsQvw2obe4dVToRcAQaZ3PYL34E",
		"eyJlbmMiOiJBMTI4R0NNIiwiYWxnIjoiUlNBLU9BRVAtMjU2In0.fDTxO_ZzZ3Jdrdw-bxvg7u-xWB2q1tp3kI5zH6JfhLUm4h6rt9qDA_wZlRym8-GzEtkUjkTtQGs6HgQx_qlyy8ylCakY5GHsNhCG4m0UNhRiNfcasAs03JSXfON9-tfTJimWD9n4k5OHHhvcrsCW1G3jYeLsK9WHCGRIhNz5ULbo8HBrCTbmZ6bOEQ9mqhdssLpdV24HDpebotf3bgPJqoaTfWU6Uy7tLmPiNuuNRLQ-iTpLyNMTVvGqqZhpcV3lAEN5l77QabI5xLJYucvYjrXQhAEZ7YXO8oRYhGkdG2XXIRcwr87rBeRH-47HAyhZgF_PBPBhhrJNS9UNMqdfBw.FvU4_s7Md6vxnXWd.fw29Q4_gHt4f026DPPV-CNebQ8plJ6IVLX8._apBZrw7WsT8HOmxgCrTwA",
		"eyJlbmMiOiJBMTkyR0NNIiwiYWxnIjoiUlNBLU9BRVAtMjU2In0.bYuorK-rHMbO4c2CRWtvyOEaM1EN-o-wLRZ0wFWRX9mCXQ-iTNarZn7ksYM1XnGmZ4u3CSowX1Hpca9Rg72_VJCmKapqCT7r3YfasN4_oeLwuSKI_gT-uVOznod97tn3Gf_EDv0y1V4H0k9BEIFGbajAcG1znTD_ODY3j2KZJxisfrsBoslc6N-HI0kKZMC2hSGuHOcOf8HN1sTE-BLqZCtoj-zxQECJK8Wh14Ih4jzzdmmiu_qmSR780K6su-4PRt3j8uY7oCiLBfwpCsCmhJgp8rKd91zoedZmamfvX38mJIfE52j4fG6HmIYw9Ov814fk9OffV6tzixjcg54Q2g.yeVJz4aSh2s-GUr9.TBzzWP5llEiDdugpP2SmPf2U4MEGG9EoPWk.g25UoWpsBaOd45J__FX7mA",
		"eyJlbmMiOiJBMjU2R0NNIiwiYWxnIjoiUlNBLU9BRVAtMjU2In0.h9tFtmh762JuffBxlSQbJujCyI4Zs9yc3IOb1yR8g65W4ZHosIvzVGHWbShj4EY9MNrz-RbKtHfqQGGzDeo3Xb4-HcQ2ZDHyWoUg7VfA8JafJ5zIKL1npz8eUExOVMLsAaRfHg8qNfczodg3egoSmX5Q-nrx4DeidDSXYZaZjV0C72stLTPcuQ7XPV7z1tvERAkqpvcsRmJn_PiRNxIbAgoyHMJ4Gijuzt1bWZwezlxYmw0TEuwCTVC2fl9NJTZyxOntS1Lcm-WQGlPkVYeVgYTOQXLlp7tF9t-aAvYpth2oWGT6Y-hbPrjx_19WaKD0XyWCR46V32DlXEVDP3Xl2A.NUgfnzQyEaJjzt9r.k2To43B2YVWMeR-w3n4Pr2b5wYq2o87giHk.X8_QYCg0IGnn1pJqe8p_KA",
		"eyJlbmMiOiJBMTI4Q0JDLUhTMjU2IiwiYWxnIjoiUlNBLU9BRVAtMjU2In0.EDq6cNP6Yp1sds5HZ4CkXYp7bs9plIYVZScKvuyxUy0H1VyBC_YWg0HvndPNb-vwh1LA6KMxRazlOwJ9iPR9YzHnYmGgPM3Je_ZzBfiPlRfq6hQBpGnNaypBI1XZ2tyFBhulsVLqyJe2SmM2Ud00kasOdMYgcN8FNFzq7IOE7E0FUQkIwLdUL1nrzepiYDp-5bGkxWRcL02cYfdqdm00G4m0GkUxAmdxa3oPNxZlt2NeBI_UVWQSgJE-DJVJQkDcyA0id27TV2RCDnmujYauNT_wYlyb0bFDx3pYzzNXfAXd4wHZxt75QaLZ5APJ0EVfiXJ0qki6kT-GRVmOimUbQA.vTULZL7LvS0WD8kR8ZUtLg.mb2f0StEmmkuuvsyz8UplMvF58FtZzlu8eEwzvPUvN0.hbhveEN40V-pgG2hSVgyKg",
		"eyJlbmMiOiJBMTkyQ0JDLUhTMzg0IiwiYWxnIjoiUlNBLU9BRVAtMjU2In0.DuYk92p7u-YIN-JKn-XThmlVcnhU9x5TieQ2uhsLQVNlo0iWC9JJPP6bT6aI6u_1BIS3yE8_tSGGL7eM-zyEk6LuTqSWFRaZcZC06d0MnS9eYZcw1T2D17fL-ki-NtCaTahJD7jE2s0HevRVW49YtL-_V8whnO_EyVjvXIAQlPYqhH_o-0Nzcpng9ggdAnuF2rY1_6iRPYFJ3BLQvG1oWhyJ9s6SBttlOa0i6mmFCVLHx6sRpdGAB3lbCL3wfmHq4tpIv77gfoYUNP0SNff-zNmBXF_wp3dCntLZFTjbfMpGyHlruF_uoaLqwdjYpUGNUFVUoeSiMnSbMKm9NxiDgQ.6Mdgcqz7bMU1UeoAwFC8pg.W36QWOlBaJezakUX5FMZzbAgeAu_R14AYKZCQmuhguw.5OeyIJ03olxmJft8uBmjuOFQPWNZMYLI",
		"eyJlbmMiOiJBMjU2Q0JDLUhTNTEyIiwiYWxnIjoiUlNBLU9BRVAtMjU2In0.ECulJArWFsPL2FlpCN0W8E7IseSjJg1cZqE3wz5jk9gvwgNForAUEv5KYZqhNI-p5IxkGV0f8K6Y2X8pWzbLwiPIjZe8_dVqHYJoINxqCSgWLBhz0V36qL9Nc_xARTBk4-ZteIu75NoXVeos9gNvFnkOCj4tm-jGo8z8EFO9XfODgjhiR4xv8VqUtvrkjo9GQConaga5zpV-J4JQlXbdqbDjnuwacnJAxYpFyuemqcgqsl6BnFX3tovGkmSUPqcvF1A6tiHqr-TEmcgVqo5C3xswknRBKTQRM00iAmJ92WlVdkoOCx6E6O7cVHFawZ14BLzWzm66Crb4tv0ucYvk_Q.mxolwUaoj5S5kHCfph0w8g.nFpgYdnYg3blHCCEi2XXQGkkKQBXs2OkZaH11m3PRvk.k8BAVT4EcyrUFVIKr-KOSPbF89xyL0Vri2rFTu2iIWM",
	}

	for _, msg := range rsaSampleMessages {
		obj, err := ParseEncrypted(msg,
			[]KeyAlgorithm{
				RSA1_5,
				RSA_OAEP,
				RSA_OAEP_256,
			},
			[]ContentEncryption{
				A256CBC_HS512,
				A256GCM,
				A128CBC_HS256,
				A128GCM,
				A192CBC_HS384,
				A192GCM,
			})
		if !assert.NoError(t, err, "unable to parse message msg=%v", msg) {
			continue
		}
		plaintext, err := obj.Decrypt(rsaPrivateKey)
		if !assert.NoError(t, err, "unable to decrypt message msg=%v", msg) {
			continue
		}
		assert.Equal(t, "Lorem ipsum dolor sit amet", string(plaintext), "plaintext is not what we expected for msg msg=%v", msg)
	}
}

// Test vectors generated with nimbus-jose-jwt
func TestSampleNimbusJWEMessagesAESKW(t *testing.T) {
	aesTestKeys := [][]byte{
		fromHexBytes("DF1FA4F36FFA7FC42C81D4B3C033928D"),
		fromHexBytes("DF1FA4F36FFA7FC42C81D4B3C033928D95EC9CDC2D82233C"),
		fromHexBytes("DF1FA4F36FFA7FC42C81D4B3C033928D95EC9CDC2D82233C333C35BA29044E90"),
	}

	aesSampleMessages := [][]string{
		{
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMTI4R0NNIiwidGFnIjoib2ZMd2Q5NGloVWFRckJ0T1pQUDdjUSIsImFsZyI6IkExMjhHQ01LVyIsIml2IjoiV2Z3TnN5cjEwWUFjY2p2diJ9.9x3RxdqIS6P9xjh93Eu1bQ.6fs3_fSGt2jull_5.YDlzr6sWACkFg_GU5MEc-ZEWxNLwI_JMKe_jFA.f-pq-V7rlSSg_q2e1gDygw",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMTkyR0NNIiwidGFnIjoic2RneXB1ckFjTEFzTmZJU0lkZUNpUSIsImFsZyI6IkExMjhHQ01LVyIsIml2IjoieVFMR0dCdDJFZ0c1THdyViJ9.arslKo4aKlh6f4s0z1_-U-8JbmhAoZHN.Xw2Q-GX98YXwuc4i.halTEWMWAYZbv-qOD52G6bte4x6sxlh1_VpGEA.Z1spn016v58cW6Q2o0Qxag",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMjU2R0NNIiwidGFnIjoicTNzejF5VUlhbVBDYXJfZ05kSVJqQSIsImFsZyI6IkExMjhHQ01LVyIsIml2IjoiM0ZRM0FsLWJWdWhmcEIyQyJ9.dhVipWbzIdsINttuZM4hnjpHvwEHf0VsVrOp4GAg01g.dk7dUyt1Qj13Pipw.5Tt70ONATF0BZAS8dBkYmCV7AQUrfb8qmKNLmw.A6ton9MQjZg0b3C0QcW-hg",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMTI4Q0JDLUhTMjU2IiwidGFnIjoiUHNpTGphZnJZNE16UlRmNlBPLTZfdyIsImFsZyI6IkExMjhHQ01LVyIsIml2IjoiSUFPbnd2ODR5YXFEaUxtbSJ9.swf92_LyCvjsvkynHTuMNXRl_MX2keU-fMDWIMezHG4.LOp9SVIXzs4yTnOtMyXZYQ.HUlXrzqJ1qXYl3vUA-ydezCg77WvJNtKdmZ3FPABoZw.8UYl1LOofQLAxHHvWqoTbg",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMTkyQ0JDLUhTMzg0IiwidGFnIjoiWGRndHQ5dUVEMVlVeU1rVHl6M3lqZyIsImFsZyI6IkExMjhHQ01LVyIsIml2IjoiWF90V2RhSmh6X3J1SHJvQSJ9.JQ3dS1JSgzIFi5M9ig63FoFU1nHBTmPwXY_ovNE2m1JOSUvHtalmihIuraPDloCf.e920JVryUIWt7zJJQM-www.8DUrl4LmsxIEhRr9RLTHG9tBTOcwXqEbQHAJd_qMHzE.wHinoqGUhL4O7lx125kponpwNtlp8VGJ",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMjU2Q0JDLUhTNTEyIiwidGFnIjoicGgyaTdoY0FWNlh3ZkQta1RHYlVXdyIsImFsZyI6IkExMjhHQ01LVyIsIml2IjoiaG41Smk4Wm1rUmRrSUxWVSJ9._bQlJXl22dhsBgYPhkxUyinBNi871teGWbviOueWj2PqG9OPxIc9SDS8a27YLSVDMircd5Q1Df28--vcXIABQA.DssmhrAg6w_f2VDaPpxTbQ.OGclEmqrxwvZqAfn7EgXlIfXgr0wiGvEbZz3zADnqJs.YZeP0uKVEiDl8VyC-s20YN-RbdyGNsbdtoGDP3eMof8",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMTI4R0NNIiwiYWxnIjoiQTEyOEtXIn0.TEMcXEoY8WyqGjYs5GZgS-M_Niwu6wDY.i-26KtTt51Td6Iwd.wvhkagvPsLj3QxhPBbfH_th8OqxisUtme2UadQ.vlfvBPv3bw2Zk2H60JVNLQ",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMTkyR0NNIiwiYWxnIjoiQTEyOEtXIn0.gPaR6mgQ9TUx05V6DRfgTQeZxl0ZSzBa5uQd-qw6yLs.MojplOD77FkMooS-.2yuD7dKR_C3sFbhgwiBccKKOF8DrSvNiwX7wPQ.qDKUbSvMnJv0qifjpWC14g",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMjU2R0NNIiwiYWxnIjoiQTEyOEtXIn0.Fg-dgSkUW1KEaL5YDPoWHNL8fpX1WxWVLA9OOWsjIFhQVDKyUZI7BQ.mjRBpyJTZf7H-quf.YlNHezMadtaSKp23G-ozmYhHOeHwuJnvWGTtGg.YagnR7awBItUlMDo4uklvg",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMTI4Q0JDLUhTMjU2IiwiYWxnIjoiQTEyOEtXIn0.x1vYzUE-E2XBWva9OPuwtqfQaf9rlJCIBAyAe6N2q2kWfJrkxGxFsQ.gAwe78dyODFaoP2IOityAA.Yh5YfovkWxGBNAs1sVhvXow_2izHHsBiYEc9JYD6kVg.mio1p3ncp2wLEaEaRa7P0w",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMTkyQ0JDLUhTMzg0IiwiYWxnIjoiQTEyOEtXIn0.szGrdnmF7D5put2aRBvSSFfp0vRgkRGYaafijJIqAF6PWd1IxsysZRV8aQkQOW1cB6d0fXsTfYM.Ru25LVOOk4xhaK-cIZ0ThA.pF9Ok5zot7elVqXFW5YYHV8MuF9gVGzpQnG1XDs_g_w.-7la0uwcNPpteev185pMHZjbVDXlrec8",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMjU2Q0JDLUhTNTEyIiwiYWxnIjoiQTEyOEtXIn0.cz-hRv0xR5CnOcnoRWNK8Q9poyVYzRCVTjfmEXQN6xPOZUkJ3zKNqb8Pir_FS0o2TVvxmIbuxeISeATTR2Ttx_YGCNgMkc93.SF5rEQT94lZR-UORcMKqGw.xphygoU7zE0ZggOczXCi_ytt-Evln8CL-7WLDlWcUHg.5h99r8xCCwP2PgDbZqzCJ13oFfB2vZWetD5qZjmmVho",
		},
		{
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMTI4R0NNIiwidGFnIjoiVWR5WUVKdEJ5ZTA5dzdjclY0cXI1QSIsImFsZyI6IkExOTJHQ01LVyIsIml2IjoiZlBBV0QwUmdSbHlFdktQcCJ9.P1uTfTuH-imL-NJJMpuTRA.22yqZ1NIfx3KNPgc.hORWZaTSgni1FS-JT90vJly-cU37qTn-tWSqTg.gMN0ufXF92rSXupTtBNkhA",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMTkyR0NNIiwidGFnIjoiOU9qX3B2LTJSNW5lZl9YbWVkUWltUSIsImFsZyI6IkExOTJHQ01LVyIsIml2IjoiY3BybGEwYUYzREVQNmFJTSJ9.6NVpAm_APiC7km2v-oNR8g23K9U_kf1-.jIg-p8tNwSvwxch0.1i-GPaxS4qR6Gy4tzeVtSdRFRSKQSMpmn-VhzA.qhFWPqtA6vVPl7OM3DThsA",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMjU2R0NNIiwidGFnIjoiOVc3THg3MVhGQVJCb3NaLVZ5dXc4ZyIsImFsZyI6IkExOTJHQ01LVyIsIml2IjoiZ1N4ZE5heFdBSVBRR0tHYiJ9.3YjPz6dVQwAtCekvtXiHZrooOUlmCsMSvyfwmGwdrOA.hA_C0IDJmGaRzsB0.W4l7OPqpFxiVOZTGfAlRktquyRTo4cEOk9KurQ.l4bGxOkO_ql_jlPo3Oz3TQ",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMTI4Q0JDLUhTMjU2IiwidGFnIjoiOHJYbWl2WXFWZjNfbHhhd2NUbHJoUSIsImFsZyI6IkExOTJHQ01LVyIsIml2IjoiVXBWeXprVTNKcjEwYXRqYyJ9.8qft-Q_xqUbo5j_aVrVNHchooeLttR4Kb6j01O8k98M.hXO-5IKBYCL9UdwBFVm0tg.EBM4lCZX_K6tfqYmfoDxVPHcf6cT--AegXTTjfSqsIw.Of8xUvEQSh3xgFT3uENnAg",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMTkyQ0JDLUhTMzg0IiwidGFnIjoiVnItSnVaX0tqV2hSWWMzdzFwZ3cwdyIsImFsZyI6IkExOTJHQ01LVyIsIml2IjoiRGg2R3dISVBVS3ljZGNZeCJ9.YSEDjCnGWr_n9H94AvLoRnwm6bdU9w6-Q67k-QQRVcKRd6673pgH9zEF9A9Dt6o1.gcmVN4kxqBuMq6c7GrK3UQ.vWzJb0He6OY1lhYYjYS7CLh55REAAq1O7yNN-ND4R5Q.OD0B6nwyFaDr_92ysDOtlVnJaeoIqhGw",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMjU2Q0JDLUhTNTEyIiwidGFnIjoieEtad1BGYURpQ3NqUnBqZUprZHhmZyIsImFsZyI6IkExOTJHQ01LVyIsIml2IjoieTVHRFdteXdkb2R1SDJlYyJ9.AW0gbhWqlptOQ1y9aoNVwrTIIkBfrp33C2OWJsbrDRk6lhxg_IgFhMDTE37moReySGUtttC4CXQD_7etHmd3Hw.OvKXK-aRKlXHOpJQ9ZY_YQ.Ngv7WarDDvR2uBj_DavPAR3DYuIaygvSSdcHrc8-ZqM.MJ6ElitzFCKf_0h5fIJw8uOLC6ps7dKZPozF8juQmUY",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMTI4R0NNIiwiYWxnIjoiQTE5MktXIn0.8qu63pppcSvp1vv37WrZ44qcCTg7dQMA.cDp-f8dJTrDEpZW4.H6OBJYs4UvFR_IZHLYQZxB6u9a0wOdAif2LNfQ.1dB-id0UIwRSlmwHx5BJCg",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMTkyR0NNIiwiYWxnIjoiQTE5MktXIn0._FdoKQvC8qUs7K0upriEihUwztK8gOwonXpOxdIwrfs.UO38ok8gDdpLVa1T.x1GvHdVCy4fxoQRg-OQK4Ez3jDOvu9gllLPeEA.3dLeZGIprh_nHizOTVi1xw",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMjU2R0NNIiwiYWxnIjoiQTE5MktXIn0.uzCJskgSIK6VkjJIu-dQi18biqaY0INc_A1Ehx0oESafgtR99_n4IA.W2eKK8Y14WwTowI_.J2cJC7R6Bz6maR0s1UBMPyRi5BebNUAmof4pvw.-7w6htAlc4iUsOJ6I04rFg",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMTI4Q0JDLUhTMjU2IiwiYWxnIjoiQTE5MktXIn0.gImQeQETp_6dfJypFDPLlv7c5pCzuq86U16gzrLiCXth6X9XfxJpvQ.YlC4MxjtLWrsyEvlFhvsqw.Vlpvmg9F3gkz4e1xG01Yl2RXx-jG99rF5UvCxOBXSLc.RZUrU_FoR5bG3M-j3GY0Dw",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMTkyQ0JDLUhTMzg0IiwiYWxnIjoiQTE5MktXIn0.T2EfQ6Tu2wJyRMgZzfvBYmQNCCfdMudMrg86ibEMVAOUKJPtR3WMPEb_Syy9p2VjrLKRlv7nebo.GPc8VbarPPRtzIRATB8NsA.ugPCqLvVLwh55bWlwjsFkmWzJ31z5z-wuih2oJqmG_U.m7FY3EjvV6mKosEYJ5cY7ezFoVQoJS8X",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMjU2Q0JDLUhTNTEyIiwiYWxnIjoiQTE5MktXIn0.OgLMhZ-2ZhslQyHfzOfyC-qmT6bNg9AdpP59B4jtyxWkQu3eW475WCdiAjojjeyBtVRGQ5vOomwaOIFejY_IekzH6I_taii3.U9x44MF6Wyz5TIwIzwhoxQ.vK7yvSF2beKdNxNY_7n4XdF7JluCGZoxdFJyTJVkSmI.bXRlI8KL-g7gpprQxGmXjVYjYghhWJq7mlCfWI8q2uA",
		},
		{
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMTI4R0NNIiwidGFnIjoiR3BjX3pfbjduZjJVZlEtWGdsaTBaQSIsImFsZyI6IkEyNTZHQ01LVyIsIml2IjoiUk40eUdhOVlvYlFhUmZ1TCJ9.Q4ukD6_hZpmASAVcqWJ9Wg.Zfhny_1WNdlp4fH-.3sekDCjkExQCcv28ZW4yrcFnz0vma3vgoenSXA.g8_Ird2Y0itTCDP61du-Yg",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMTkyR0NNIiwidGFnIjoiWC05UkNVWVh4U3NRelcwelVJS01VUSIsImFsZyI6IkEyNTZHQ01LVyIsIml2IjoiY3JNMnJfa3RrdWpyQ1h5OSJ9.c0q2jCxxV4y1h9u_Xvn7FqUDnbkmNEG4.S_noOTZKuUo9z1l6.ez0RdA25vXMUGH96iXmj3DEVox0J7TasJMnzgg.RbuSPTte_NzTtEEokbc5Ig",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMjU2R0NNIiwidGFnIjoiWmwyaDFpUW11QWZWd2lJeVp5RHloZyIsImFsZyI6IkEyNTZHQ01LVyIsIml2Ijoib19xZmljb0N0NzNzRWo1QyJ9.NpJxRJ0aqcpekD6HU2u9e6_pL_11JXjWvjfeQnAKkZU.4c5qBcBBrMWi27Lf.NKwNIb4b6cRDJ1TwMKsPrjs7ADn6aNoBdQClVw.yNWmSSRBqQfIQObzj8zDqw",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMTI4Q0JDLUhTMjU2IiwidGFnIjoiMXdwVEI3LWhjdzZUVXhCbVh2UzdhUSIsImFsZyI6IkEyNTZHQ01LVyIsIml2IjoiOUdIVnZJaDZ0a09vX2pHUSJ9.MFgIhp9mzlq9hoPqqKVKHJ3HL79EBYtV4iNhD63yqiU.UzW5iq8ou21VpZYJgKEN8A.1gOEzA4uAPvHP76GMfs9uLloAV10mKaxiZVAeL7iQA0.i1X_2i0bCAz-soXF9bI_zw",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMTkyQ0JDLUhTMzg0IiwidGFnIjoiNThocUtsSk15Y1BFUEFRUlNfSzlNUSIsImFsZyI6IkEyNTZHQ01LVyIsIml2IjoiUDh3aTBWMTluVnZqNXpkOSJ9.FXidOWHNFJODO74Thq3J2cC-Z2B8UZkn7SikeosU0bUK6Jx_lzzmUZ-Lafadpdpj.iLfcDbpuBKFiSfiBzUQc7Q.VZK-aD7BFspqfvbwa0wE2wwWxdomzk2IKMetFe8bI44.7wC6rJRGa4x48xbYMd6NH9VzK8uNn4Cb",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMjU2Q0JDLUhTNTEyIiwidGFnIjoicGcwOEpUcXdzMXdEaXBaRUlpVExoQSIsImFsZyI6IkEyNTZHQ01LVyIsIml2IjoiSlpodk9CdU1RUDFFZTZTNSJ9.wqVgTPm6TcYCTkpbwmn9sW4mgJROH2A3dIdSXo5oKIQUIVbQsmy7KXH8UYO2RS9slMGtb869C8o0My67GKg9dQ.ogrRiLlqjB1S5j-7a05OwA.2Y_LyqhU4S_RXMsB74bxcBacd23J2Sp5Lblw-sOkaUY.XGMiYoU-f3GaEzSvG41vpJP2DMGbeDFoWmkUGLUjc4M",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMTI4R0NNIiwiYWxnIjoiQTI1NktXIn0.QiIZm9NYfahqYFIbiaoUhCCHjotHMkup.EsU0XLn4FjzzCILn.WuCoQkm9vzo95E7hxBtfYpt-Mooc_vmSTyzj6Q.NbeeYVy6gQPlmhoWDrZwaQ",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMTkyR0NNIiwiYWxnIjoiQTI1NktXIn0.1ol3j_Lt0Os3UMe2Gypj0o8b77k0FSmqD7kNRNoMa9U.vZ2HMTgN2dgUd42h.JvNcy8-c8sYzOC089VtFSg2BOQx3YF8CqSTuJw.t03LRioWWKN3d7SjinU6SQ",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMjU2R0NNIiwiYWxnIjoiQTI1NktXIn0.gbkk03l1gyrE9qGEMVtORiyyUqKsgzbqjLd8lw0RQ07WWn--TV4BgA.J8ThH4ac2UhSsMIP.g-W1piEGrdi3tNwQDJXpYm3fQjTf82mtVCrCOg.-vY05P4kiB9FgF2vwrSeXQ",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMTI4Q0JDLUhTMjU2IiwiYWxnIjoiQTI1NktXIn0.k86pQs7gmQIzuIWRFwesF32XY2xi1WbYxi7XUf_CYlOlehwGCTINHg.3NcC9VzfQgsECISKf4xy-g.v2amdo-rgeGsg-II_tvPukX9D-KAP27xxf2uQJ277Ws.E4LIE3fte3glAnPpnd8D9Q",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMTkyQ0JDLUhTMzg0IiwiYWxnIjoiQTI1NktXIn0.b8iN0Am3fCUvj7sBd7Z0lpfzBjh1MOgojV7J5rDfrcTU3b35RGYgEV1RdcrtUTBgUwITDjmU7jM.wsSDBFghDga_ERv36I2AOg.6uJsucCb2YReFOJGBdo4zidTIKLUmZBIXfm_M0AJpKk.YwdAfXI3HHcw2wLSnfCRtw4huZQtSKhz",
			"eyJ6aXAiOiJERUYiLCJlbmMiOiJBMjU2Q0JDLUhTNTEyIiwiYWxnIjoiQTI1NktXIn0.akY9pHCbkHPh5VpXIrX0At41XnJIKBR9iMMkf301vKeJNAZYJTxWzeJhFd-DhQ47tMctc3YYkwZkQ5I_9fGYb_f0oBcw4esh.JNwuuHud78h6S99NO1oBQQ.0RwckPYATBgvw67upkAQ1AezETHc-gh3rryz19i5ryc.3XClRTScgzfMgLCHxHHoRF8mm9VVGXv_Ahtx65PskKQ",
		},
	}

	for i, msgs := range aesSampleMessages {
		for _, msg := range msgs {
			obj, err := ParseEncrypted(msg,
				[]KeyAlgorithm{
					A128GCMKW,
					A128KW,
					A192GCMKW,
					A192KW,
					A256GCMKW,
					A256GCMKW,
					A256KW,
				}, []ContentEncryption{
					A128CBC_HS256,
					A128GCM,
					A192CBC_HS384,
					A192GCM,
					A256CBC_HS512,
					A256GCM,
				})
			if !assert.NoError(t, err, "unable to parse message msg=%v", msg) {
				continue
			}
			plaintext, err := obj.Decrypt(aesTestKeys[i])
			if !assert.NoError(t, err, "unable to decrypt message msg=%v", msg) {
				continue
			}
			assert.Equal(t, "Lorem ipsum dolor sit amet", string(plaintext), "plaintext is not what we expected for msg msg=%v", msg)
		}
	}
}

// Test vectors generated with jose4j
func TestSampleJose4jJWEMessagesECDH(t *testing.T) {
	ecTestKey := &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     fromBase64Int("weNJy2HscCSM6AEDTDg04biOvhFhyyWvOHQfeF_PxMQ"),
			Y:     fromBase64Int("e8lnCO-AlStT-NJVX-crhB7QRYhiix03illJOVAOyck"),
		},
		D: fromBase64Int("VEmDZpDXXK8p8N0Cndsxs924q6nS1RXFASRl6BfUqdw"),
	}

	ecSampleMessages := []string{
		"eyJhbGciOiJFQ0RILUVTIiwiZW5jIjoiQTEyOENCQy1IUzI1NiIsImVwayI6eyJrdHkiOiJFQyIsIngiOiJTQzAtRnJHUkVvVkpKSmg1TGhORmZqZnFXMC1XSUFyd3RZMzJzQmFQVVh3IiwieSI6ImFQMWlPRENveU9laTVyS1l2VENMNlRMZFN5UEdUN0djMnFsRnBwNXdiWFEiLCJjcnYiOiJQLTI1NiJ9fQ..3mifklTnTTGuA_etSUBBCw.dj8KFM8OlrQ3rT35nHcHZ7A5p84VB2OZb054ghSjS-M.KOIgnJjz87LGqMtikXGxXw",
		"eyJhbGciOiJFQ0RILUVTIiwiZW5jIjoiQTE5MkNCQy1IUzM4NCIsImVwayI6eyJrdHkiOiJFQyIsIngiOiJUaHRGc0lRZ1E5MkZOYWFMbUFDQURLbE93dmNGVlRORHc4ampfWlJidUxjIiwieSI6IjJmRDZ3UXc3YmpYTm1nVThXMGpFbnl5ZUZkX3Y4ZmpDa3l1R29vTFhGM0EiLCJjcnYiOiJQLTI1NiJ9fQ..90zFayMkKc-fQC_19f6P3A.P1Y_7lMnfkUQOXW_en31lKZ3zAn1nEYn6fXLjmyVPrQ.hrgwy1cePVfhMWT0h-crKTXldglHZ-4g",
		"eyJhbGciOiJFQ0RILUVTIiwiZW5jIjoiQTI1NkNCQy1IUzUxMiIsImVwayI6eyJrdHkiOiJFQyIsIngiOiI5R1Z6c3VKNWgySl96UURVUFR3WU5zUkFzVzZfY2RzN0pELVQ2RDREQ1ZVIiwieSI6InFZVGl1dVU4aTB1WFpoaS14VGlRNlZJQm5vanFoWENPVnpmWm1pR2lRTEUiLCJjcnYiOiJQLTI1NiJ9fQ..v2reRlDkIsw3eWEsTCc1NA.0qakrFdbhtBCTSl7EREf9sxgHBP9I-Xw29OTJYnrqP8.54ozViEBYYmRkcKp7d2Ztt4hzjQ9Vb5zCeijN_RQrcI",
		"eyJhbGciOiJFQ0RILUVTK0EyNTZLVyIsImVuYyI6IkExMjhDQkMtSFMyNTYiLCJlcGsiOnsia3R5IjoiRUMiLCJ4IjoiOElUemg3VVFaaUthTWtfME9qX1hFaHZENXpUWjE2Ti13WVdjeTJYUC1tdyIsInkiOiJPNUJiVEk0bUFpU005ZmpCejBRU3pXaU5vbnl3cWlQLUN0RGgwdnNGYXNRIiwiY3J2IjoiUC0yNTYifX0.D3DP3wqPvJv4TYYfhnfrOG6nsM-MMH_CqGfnOGjgdXHNF7xRwEJBOA.WL9Kz3gNYA7S5Rs5mKcXmA.EmQkXhO_nFqAwxJWaM0DH4s3pmCscZovB8YWJ3Ru4N8.Bf88uzwfxiyTjpejU5B0Ng",
		"eyJhbGciOiJFQ0RILUVTK0EyNTZLVyIsImVuYyI6IkExOTJDQkMtSFMzODQiLCJlcGsiOnsia3R5IjoiRUMiLCJ4IjoiMjlJMk4zRkF0UlBlNGhzYjRLWlhTbmVyV0wyTVhtSUN1LXJJaXhNSHpJQSIsInkiOiJvMjY1bzFReEdmbDhzMHQ0U1JROS00RGNpc3otbXh4NlJ6WVF4SktyeWpJIiwiY3J2IjoiUC0yNTYifX0.DRmsmXz6fCnLc_njDIKdpM7Oc4jTqd_yd9J94TOUksAstEUkAl9Ie3Wg-Ji_LzbdX2xRLXIimcw.FwJOHPQhnqKJCfxt1_qRnQ.ssx3q1ZYILsMTln5q-K8HVn93BVPI5ViusstKMxZzRs.zzcfzWNYSdNDdQ4CiHfymj0bePaAbVaT",
		"eyJhbGciOiJFQ0RILUVTK0EyNTZLVyIsImVuYyI6IkEyNTZDQkMtSFM1MTIiLCJlcGsiOnsia3R5IjoiRUMiLCJ4IjoiRUp6bTViQnRzVXJNYTl2Y1Q2d1hZRXI3ZjNMcjB0N1V4SDZuZzdGcFF0VSIsInkiOiJRYTNDSDllVTFXYjItdFdVSDN3Sk9fTDVMZXRsRUlMQWNkNE9XR2tFd0hZIiwiY3J2IjoiUC0yNTYifX0.5WxwluZpVWAOJdVrsnDIlEc4_wfRE1gXOaQyx_rKkElNz157Ykf-JsAD7aEvXfx--NKF4js5zYyjeCtxWBhRWPOoNNZJlqV_.Iuo82-qsP2S1SgQQklAnrw.H4wB6XoLKOKWCu6Y3LPAEuHkvyvr-xAh4IBm53uRF8g._fOLKq0bqDZ8KNjni_MJ4olHNaYz376dV9eNmp9O9PU",
		"eyJhbGciOiJFQ0RILUVTK0ExOTJLVyIsImVuYyI6IkExMjhDQkMtSFMyNTYiLCJlcGsiOnsia3R5IjoiRUMiLCJ4IjoiZktNSG5sRkoxajBTSnJ3WGtVWlpaX3BtWHdUQlJtcHhlaTkxdUpaczUycyIsInkiOiJLRkxKaXhEUTJQcjEybWp1aFdYb3pna2U1V3lhWnhmTWlxZkJ0OEJpbkRvIiwiY3J2IjoiUC0yNTYifX0.2LSD2Mw4tyYJyfsmpVmzBtJRd12jMEYGdlhFbaXIbKi5A33CGNQ1tg.s40aAjmZOvK8Us86FCBdHg.jpYSMAKp___oMCoWM495mTfbi_YC80ObeoCmGE3H_gs.A6V-jJJRY1yz24CaXGUbzg",
		"eyJhbGciOiJFQ0RILUVTK0ExOTJLVyIsImVuYyI6IkExOTJDQkMtSFMzODQiLCJlcGsiOnsia3R5IjoiRUMiLCJ4IjoiSDRxcFUzeWtuRktWRnV4SmxLa3NZSE5ieHF3aXM0WWtCVVFHVE1Td05JQSIsInkiOiJHb0lpRUZaUGRRSHJCbVR4ZTA3akJoZmxrdWNqUjVoX1QwNWVXc3Zib0prIiwiY3J2IjoiUC0yNTYifX0.KTrwwV2uzD--gf3PGG-kjEAGgi7u0eMqZPZfa4kpyFGm3x8t2m1NHdz3t9rfiqjuaqsxPKhF4gs.cu16fEOzYaSxhHu_Ht9w4g.BRJdxVBI9spVtY5KQ6gTR4CNcKvmLUMKZap0AO-RF2I.DZyUaa2p6YCIaYtjWOjC9GN_VIYgySlZ",
		"eyJhbGciOiJFQ0RILUVTK0ExOTJLVyIsImVuYyI6IkEyNTZDQkMtSFM1MTIiLCJlcGsiOnsia3R5IjoiRUMiLCJ4IjoieDBYSGRkSGM2Q0ktSnlfbUVMOEZZRExhWnV0UkVFczR4c3BMQmcwZk1jbyIsInkiOiJEa0xzOUJGTlBkTTVTNkpLYVJ3cnV1TWMwcUFzWW9yNW9fZWp6NXBNVXFrIiwiY3J2IjoiUC0yNTYifX0.mfCxJ7JYIqTMqcAh5Vp2USF0eF7OhOeluqda7YagOUJNwxA9wC9o23DSoLUylfrZUfanZrJJJcG69awlv-LY7anOLHlp3Ht5.ec48A_JWb4qa_PVHWZaTfQ.kDAjIDb3LzJpfxNh-DiAmAuaKMYaOGSTb0rkiJLuVeY.oxGCpPlii4pr89XMk4b9s084LucTqPGU6TLbOW2MZoc",
		"eyJhbGciOiJFQ0RILUVTK0ExMjhLVyIsImVuYyI6IkExMjhDQkMtSFMyNTYiLCJlcGsiOnsia3R5IjoiRUMiLCJ4IjoiQXB5TnlqU2d0bmRUcFg0eENYenNDRnZva1l3X18weXg2dGRUYzdPUUhIMCIsInkiOiJYUHdHMDVDaW1vOGlhWmxZbDNsMEp3ZllhY1FZWHFuM2RRZEJUWFpldDZBIiwiY3J2IjoiUC0yNTYifX0.yTA2PwK9IPqkaGPenZ9R-gOn9m9rvcSEfuX_Nm8AkuwHIYLzzYeAEA.ZW1F1iyHYKfo-YoanNaIVg.PouKQD94DlPA5lbpfGJXY-EJhidC7l4vSayVN2vVzvA.MexquqtGaXKUvX7WBmD4bA",
		"eyJhbGciOiJFQ0RILUVTK0ExMjhLVyIsImVuYyI6IkExOTJDQkMtSFMzODQiLCJlcGsiOnsia3R5IjoiRUMiLCJ4IjoiaDRWeGNzNVUzWk1fTlp4WmJxQ3hMTVB5UmEtR2ktSVNZa0xDTzE1RHJkZyIsInkiOiJFeVotS3dWNVE5OXlnWk5zU0lpSldpR3hqbXNLUk1WVE5sTTNSd1VYTFRvIiwiY3J2IjoiUC0yNTYifX0.wo56VISyL1QAbi2HLuVut5NGF2FvxKt7B8zHzJ3FpmavPozfbVZV08-GSYQ6jLQWJ4xsO80I4Kg.3_9Bo5ozvD96WHGhqp_tfQ.48UkJ6jk6WK70QItb2QZr0edKH7O-aMuVahTEeqyfW4.ulMlY2tbC341ct20YSmNdtc84FRz1I4g",
		"eyJhbGciOiJFQ0RILUVTK0ExMjhLVyIsImVuYyI6IkEyNTZDQkMtSFM1MTIiLCJlcGsiOnsia3R5IjoiRUMiLCJ4IjoiN0xZRzZZWTJkel9ZaGNvNnRCcG1IX0tPREQ2X2hwX05tajdEc1c2RXgxcyIsInkiOiI5Y2lPeDcwUkdGT0tpVnBRX0NHQXB5NVlyeThDazBmUkpwNHVrQ2tjNmQ0IiwiY3J2IjoiUC0yNTYifX0.bWwW3J80k46HG1fQAZxUroko2OO8OKkeRavr_o3AnhJDMvp78OR229x-fZUaBm4uWv27_Yjm0X9T2H2lhlIli2Rl9v1PNC77.1NmsJBDGI1fDjRzyc4mtyA.9KfCFynQj7LmJq08qxAG4c-6ZPz1Lh3h3nUbgVwB0TI.cqech0d8XHzWfkWqgKZq1SlAfmO0PUwOsNVkuByVGWk",
	}

	for _, msg := range ecSampleMessages {
		obj, err := ParseEncrypted(msg,
			[]KeyAlgorithm{
				ECDH_ES,
				ECDH_ES_A128KW,
				ECDH_ES_A192KW,
				ECDH_ES_A256KW,
			}, []ContentEncryption{
				A128CBC_HS256,
				A192CBC_HS384,
				A256CBC_HS512,
			})
		if !assert.NoError(t, err, "unable to parse message msg=%v", msg) {
			continue
		}
		plaintext, err := obj.Decrypt(ecTestKey)
		if !assert.NoError(t, err, "unable to decrypt message msg=%v", msg) {
			continue
		}
		assert.Equal(t, "Lorem ipsum dolor sit amet.", string(plaintext), "plaintext is not what we expected for msg msg=%v", msg)
	}
}

func TestPrecomputedECDHMessagesFromJose4j(t *testing.T) {
	data := []struct{ key, message string }{
		{
			`{"kty":"EC","x":"fXx-DfOsmecjKh3VrLZFsF98Z1nutsL4UdFTdgA8S7Y","y":"LGzyJY99aqKk52UIExcNFSTs0S7HnNzQ-DRWBTHDad4","crv":"P-256","d":"OeVCWbXuFuJ9U16q7bhLNoKPLLnK-yTx95grzfvQ2l4"}`,
			`eyJlbmMiOiJBMjU2Q0JDLUhTNTEyIiwiYWxnIjoiRUNESC1FUyIsImVwayI6eyJrdHkiOiJFQyIsIngiOiJ3ZlRHNVFHZkItNHUxanVUUEN1aTNESXhFTV82ZUs5ZEk5TXNZckpxWDRnIiwieSI6Ik8yanlRbHQ2TXFGTGtqMWFCWW1aNXZJWHFVRHh6Ulk3dER0WmdZUUVNa0kiLCJjcnYiOiJQLTI1NiJ9fQ..mk4wQzGSSeZ8uSgEYTIetA.fCw3-TosL4p0D5fEXw0bEA.9mPsdmGTVoVexXqEOdN5VUKk-ZNtfOtUfbdjVHoko_o`,
		},
		{
			`{"kty":"EC","x":"nBr92fh2JsEjIF1LR5PKICBeHNIBe0xb7nlBrrU3WoWgfJYfXve1jxC-5VT5EPLt","y":"sUAxL3L5lJdzFUSR9EHLniuBhEbvXfPa_3OiR6Du0_GOlFXXIi4UmbNpk10_Thfq","crv":"P-384","d":"0f0NnWg__Qgqjj3fl2gAlsID4Ni41FR88cmZPVgb6ch-ZShuVJRjoxymCuzVP7Gi"}`,
			`eyJlbmMiOiJBMTkyQ0JDLUhTMzg0IiwiYWxnIjoiRUNESC1FUyIsImVwayI6eyJrdHkiOiJFQyIsIngiOiJsX3hXdzIyb1NfOWZGbV96amNzYkstd3R3d0RHSlRQLUxnNFVBWDI3WWF1b1YwNml2emwtcm1ra2h6ci11SDBmIiwieSI6IloyYmVnbzBqeE9nY0YtNVp4SFNBOU5jZDVCOW8wUE1pSVlRbm9sWkNQTHA3YndPd1RLUEZaaFZVUlFPSjdoeUciLCJjcnYiOiJQLTM4NCJ9fQ..jSWP7pfa4KcpqKWZ1x8awg.osb-5641Ej1Uon_f3U8bNw.KUQWwb35Gxq3YQ34_AVkebugx4rxq1lO`,
		},
		{
			`{"kty":"EC","x":"AH3rqSYjKue50ThW0qq_qQ76cNtqWrc7hU6kZR6akxy8iTf8ugcpqnbgbi98AgSwIqgJZDBMCk-8eoiGaf3R_kDD","y":"AeafPdJjHLf6pK5V7iyMsL3-6MShpHS6jXQ8m-Bcbp06yxAMn6TJbdkacvj45dy_pdh1s6XZwoxRxNETg_gj-hq9","crv":"P-521","d":"AB2tm9vgGe2BaxZmJQ016GY-U7NV_EWhrPsLDC5l9tAM9DGEwI2cT2HcO20Z6CQndw0ZhqLZ6MEvS8siL-SCxIl2"}`,
			`eyJlbmMiOiJBMjU2Q0JDLUhTNTEyIiwiYWxnIjoiRUNESC1FUyIsImVwayI6eyJrdHkiOiJFQyIsIngiOiJBQ1RLMlVPSjJ6SVk3U1U4T0xkaG1QQmE4ZUVpd2JrX09UMXE0MHBsRlRwQmJKUXg3YWdqWG9LYml2NS1OTXB6eXZySm1rblM3SjNRUWlUeFgwWmtjemhEIiwieSI6IkFXeTZCR1dkZld2ekVNeGIxQklCQnZmRDJ4bEh6Rjk2YzVVRVQ4SFBUS0RSeUJyMnQ4T2dTX1J2MnNoUmxGbXlqUWpyX25uQk94akcxVTZNWDNlZ2VETzciLCJjcnYiOiJQLTUyMSJ9fQ..EWqSGntxbO_Y_6JRjFkCgg.DGjDNjAYdsnYTpUFJi1gEI4YtNd7gBPMjD3CDH047RAwZKTme6Ah_ztzxSfVg5kG.yGm5jn2LtbFXaK_yf0b0932sI2O77j2gwmL1Y09YC_Y`,
		},
	}

	for i, vector := range data {
		var jwk JSONWebKey
		err := jwk.UnmarshalJSON([]byte(vector.key))
		require.NoError(t, err, "i=%v", i)

		parsed, err := ParseEncrypted(vector.message, []KeyAlgorithm{ECDH_ES}, []ContentEncryption{A192CBC_HS384, A256CBC_HS512})
		require.NoError(t, err, "i=%v", i)

		_, err = parsed.Decrypt(jwk)
		require.NoError(t, err, "i=%v", i)
	}
}

func TestSampleAESCBCHMACMessagesFromNodeJose(t *testing.T) {
	samples := []struct {
		key        []byte
		ciphertext string
	}{
		// A256CBC
		{
			fromBase64URLBytes("5SeJepAQ8Hmza4bM_wAQjvW0cFbPo_0TBc-sPblNBKs5SeJepAQ8Hmza4bM_wAQjvW0cFbPo_0TBc-sPblNBKs"),
			`{"protected":"eyJjdHkiOiJKV1QiLCJhbGciOiJkaXIiLCJlbmMiOiJBMjU2Q0JDLUhTNTEyIiwia2lkIjoidGVzdDUxMiJ9","iv":"9Gloee8teNSSjXG_ifPRnA","ciphertext":"x12B46biQ6axL4ee5mHwpA","tag":"ec7qQ4c8Gyx57BelJoULIW6GRW7Bccm44d0iEfU4yIw"}`,
		},
		// A192CBC
		{
			fromBase64URLBytes("b0ha2QPh_1D-wxtRK3jzzg7MEuD1g91zb0ha2QPh_1D-wxtRK3jzzg7MEuD1g91z"),
			`{"protected":"eyJjdHkiOiJKV1QiLCJhbGciOiJkaXIiLCJlbmMiOiJBMTkyQ0JDLUhTMzg0Iiwia2lkIjoidGVzdDM4NCJ9","iv":"zocDwPrIX4PZ7ObdoP3m7A","ciphertext":"kLTpZfiX7Qv3r2TaZzUCFg","tag":"Hxk9xu72WHBos5JWpShFmasiNbVqBQqi"}`,
		},
		// A128CBC
		{
			fromBase64URLBytes("5SeJepAQ8Hmza4bM_wAQjvW0cFbPo_0TBc-sPblNBKs"),
			`{"protected":"eyJjdHkiOiJKV1QiLCJhbGciOiJkaXIiLCJlbmMiOiJBMTI4Q0JDLUhTMjU2Iiwia2lkIjoidGVzdDI1NiJ9","iv":"oDjxSLU4joRZR9YybE83RQ","ciphertext":"y93rgZp209nvmbX8hvN0Zg","tag":"NrivXSKPqzkmcpQTThXpzQ"}`,
		},
	}

	for _, sample := range samples {
		obj, err := ParseEncrypted(sample.ciphertext, []KeyAlgorithm{DIRECT}, []ContentEncryption{A128CBC_HS256, A192CBC_HS384, A256CBC_HS512})
		if !assert.NoError(t, err, "unable to parse message sample.ciphertext=%v", sample.ciphertext) {
			continue
		}
		plaintext, err := obj.Decrypt(sample.key)
		if !assert.NoError(t, err, "unable to decrypt message sample.ciphertext=%v", sample.ciphertext) {
			continue
		}
		assert.Equal(t, "Hello World", string(plaintext), "plaintext is not what we expected for msg sample.ciphertext=%v string(plaintext)=%v", sample.ciphertext, string(plaintext))
	}
}

func TestTamperedJWE(t *testing.T) {
	key := []byte("1234567890123456")

	encrypter, _ := NewEncrypter(A128GCM,
		Recipient{Algorithm: DIRECT, Key: key}, nil)

	var plaintext = []byte("Lorem ipsum dolor sit amet")
	object, _ := encrypter.Encrypt(plaintext)

	serialized := object.FullSerialize()

	// Inject a longer iv. The replacement has to be canonical base64url, otherwise
	// parsing rejects it and the decryption path this test covers is never reached.
	serialized = regexp.MustCompile(`"iv":"[^"]+"`).
		ReplaceAllString(serialized, `"iv":"AAAAAAAAAAAAAAAAAAAAAA"`)

	object, err := ParseEncrypted(serialized, []KeyAlgorithm{DIRECT}, []ContentEncryption{A128GCM})
	require.NoError(t, err, "ParseEncrypted")

	_, err = object.Decrypt(key)
	assert.Error(t, err, "Decrypt() on invalid object should fail")
}

func TestJWEWithNullAlg(t *testing.T) {
	// {"alg":null,"enc":"A128GCM"}
	serialized := `{"protected":"eyJhbGciOm51bGwsImVuYyI6IkExMjhHQ00ifQ"}`
	_, err := ParseEncrypted(serialized, []KeyAlgorithm{KeyAlgorithm("null")}, []ContentEncryption{A128GCM})
	assert.Error(t, err)
}

func TestEmptyEncryptedKey(t *testing.T) {
	// These inputs use key wrapping with an empty wrapped key.
	// All fields except the unprotected header are empty; in particular "JWE Encrypted Key" is empty.
	serializedCompact := `eyJhbGciOiJQQkVTMi1IUzUxMitBMjU2S1ciLCJjdHkiOiJhcHBsaWNhdGlvbi9qd2sranNvbiIsImVuYyI6IkEyNTZHQ00iLCJwMmMiOjIxMDAwMCwicDJzIjoiY000Y20yV2Y3Vy1MblhocVYwbkxtQSJ9....`
	serializedJSON := `{"unprotected":{"alg":"PBES2-HS512+A256KW","cty":"application/jwk+json","enc":"A256GCM","p2c":210000,"p2s":"cM4cm2Wf7W-LnXhqV0nLmA"}}`
	acceptedAlgs := []KeyAlgorithm{PBES2_HS512_A256KW}
	acceptedContentAlgs := []ContentEncryption{A256GCM}
	item, err := ParseEncrypted(serializedCompact, acceptedAlgs, acceptedContentAlgs)
	require.NoError(t, err, "ParseEncrypted(%q)", serializedCompact)

	secret := []byte("valid-key-used-for-decryption")

	// Note: we check this "want" value to distinguish from other error cases, but future refactorings to give
	// a more useful error message would be okay.
	want := "go-jose/go-jose: error in cryptographic primitive"
	_, err = item.Decrypt(secret)
	assert.EqualError(t, err, want)

	item, err = ParseEncryptedCompact(serializedCompact, acceptedAlgs, acceptedContentAlgs)
	require.NoError(t, err, "ParseEncryptedCompact(%q)", serializedCompact)

	_, err = item.Decrypt(secret)
	assert.EqualError(t, err, want)

	item, err = ParseEncryptedJSON(serializedJSON, acceptedAlgs, acceptedContentAlgs)
	require.NoError(t, err, "ParseEncryptedJSON(%q)", serializedJSON)

	_, err = item.Decrypt(secret)
	assert.EqualError(t, err, want)
}

func BenchmarkParseEncryptedCompat(b *testing.B) {
	msg := "eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkExMjhHQ00ifQ.dGVzdA.dGVzdA.dGVzdA.dGVzdA"
	for range b.N {
		if _, err := ParseEncryptedCompact(msg, []KeyAlgorithm{RSA_OAEP}, []ContentEncryption{A128GCM}); err != nil {
			panic(err)
		}
	}
}

// Whitespace within a JSON serialized JWE must be left to the JSON parser rather than removed beforehand, which would
// otherwise repair a document that no conformant consumer would accept, and alter the base64 members while doing so.
func TestParseEncryptedDoesNotStripWhitespace(t *testing.T) {
	key := []byte("0123456789ABCDEF")

	encrypter, err := NewEncrypter(A128GCM, Recipient{Algorithm: DIRECT, Key: key}, nil)
	require.NoError(t, err, "NewEncrypter")

	object, err := encrypter.Encrypt([]byte("Lorem ipsum dolor sit amet"))
	require.NoError(t, err, "Encrypt")

	full := object.FullSerialize()

	index := strings.Index(full, `"ciphertext":"`) + len(`"ciphertext":"`)
	mangled := full[:index+2] + " " + full[index+2:]

	_, err = ParseEncrypted(mangled, []KeyAlgorithm{DIRECT}, []ContentEncryption{A128GCM})
	assert.Error(t, err, "ParseEncrypted accepted a JSON serialization with whitespace within a base64 member")

	compact, err := object.CompactSerialize()
	require.NoError(t, err, "CompactSerialize")

	_, err = ParseEncrypted(strings.Replace(compact, ".", " . ", 1), []KeyAlgorithm{DIRECT}, []ContentEncryption{A128GCM})
	assert.Error(t, err, "ParseEncrypted accepted compact serialization with internal whitespace")

	parsed, err := ParseEncrypted("\n  "+compact+"  \n", []KeyAlgorithm{DIRECT}, []ContentEncryption{A128GCM})
	require.NoError(t, err, "ParseEncrypted rejected compact serialization with outer whitespace")

	plaintext, err := parsed.Decrypt(key)
	require.NoError(t, err, "Decrypt")

	assert.Equal(t, "Lorem ipsum dolor sit amet", string(plaintext), "plaintext = %q", plaintext)
}

func TestDecryptEmptyCiphertextWithValidTag(t *testing.T) {
	testCases := []struct {
		enc     ContentEncryption
		cekSize int
		tagSize int
		hash    func() hash.Hash
	}{
		{A128CBC_HS256, 32, 16, sha256.New},
		{A192CBC_HS384, 48, 24, sha512.New384},
		{A256CBC_HS512, 64, 32, sha512.New},
	}

	for _, tc := range testCases {
		t.Run(string(tc.enc), func(t *testing.T) {
			cek := make([]byte, tc.cekSize)
			_, err := rand.Read(cek)
			require.NoError(t, err)

			encryptedKey, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &rsaTestKey.PublicKey, cek, []byte{})
			require.NoError(t, err)

			protected := base64.RawURLEncoding.EncodeToString(
				[]byte(`{"alg":"RSA-OAEP-256","enc":"` + string(tc.enc) + `"}`))

			iv := make([]byte, 16)
			_, err = rand.Read(iv)
			require.NoError(t, err)

			// RFC 7518 Section 5.2.2.1: MAC_KEY is the leading half of the CEK and
			// the MAC input is AAD || IV || ciphertext || AL, where the ciphertext
			// here is empty and AL is the AAD length in bits.
			al := make([]byte, 8)
			binary.BigEndian.PutUint64(al, uint64(len(protected))*8)

			mac := hmac.New(tc.hash, cek[:tc.cekSize/2])
			mac.Write([]byte(protected))
			mac.Write(iv)
			mac.Write(al)
			tag := mac.Sum(nil)[:tc.tagSize]

			serialized := protected + "." +
				base64.RawURLEncoding.EncodeToString(encryptedKey) + "." +
				base64.RawURLEncoding.EncodeToString(iv) + ".." +
				base64.RawURLEncoding.EncodeToString(tag)

			obj, err := ParseEncryptedCompact(serialized, []KeyAlgorithm{RSA_OAEP_256}, []ContentEncryption{tc.enc})
			require.NoError(t, err, "ParseEncryptedCompact")

			plaintext, err := obj.Decrypt(rsaTestKey)
			require.Error(t, err, "Decrypt accepted an empty ciphertext, returned %q, want an error", plaintext)
			assert.Same(t, ErrCryptoFailure, err, "Decrypt returned %v, want %v", err, ErrCryptoFailure)
		})
	}
}

// RFC 7516 Section 7.2.1 places "encrypted_key" inside each element of the
// "recipients" array. The general serialization also emitted a top level
// member holding the first recipient's wrapped key, which is not valid there
// and duplicated that key in a second location.
func TestJWEFullSerializeOmitsTopLevelEncryptedKey(t *testing.T) {
	first, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	second, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	enc, err := NewMultiEncrypter(A128GCM, []Recipient{
		{Algorithm: ECDH_ES_A128KW, Key: &first.PublicKey, KeyID: "a"},
		{Algorithm: ECDH_ES_A128KW, Key: &second.PublicKey, KeyID: "b"},
	}, nil)
	require.NoError(t, err)

	obj, err := enc.Encrypt([]byte("plaintext"))
	require.NoError(t, err)

	var members map[string]json.RawMessage
	err = json.Unmarshal([]byte(obj.FullSerialize()), &members)
	require.NoError(t, err, "unmarshal")

	_, ok := members["encrypted_key"]
	assert.False(t, ok, "general serialization carries a top level encrypted_key")

	_, ok = members["recipients"]
	assert.True(t, ok, "general serialization is missing the recipients array")

	// Both recipients must still be able to decrypt.
	for i, key := range []*ecdsa.PrivateKey{first, second} {
		parsed, err := ParseEncryptedJSON(obj.FullSerialize(), []KeyAlgorithm{ECDH_ES_A128KW}, []ContentEncryption{A128GCM})
		require.NoError(t, err, "recipient %d: parse", i)

		_, _, plaintext, err := parsed.DecryptMulti(key)
		if !assert.NoError(t, err, "recipient %d: DecryptMulti", i) {
			continue
		}

		assert.Equal(t, "plaintext", string(plaintext), "recipient %d: plaintext = %q", i, plaintext)
	}
}

// RFC 7516 Section 7.2.1 requires the parameter names in the protected, shared
// unprotected and per-recipient headers to be disjoint.
func TestParseEncryptedRejectsDuplicateHeaderParameters(t *testing.T) {
	protected := base64.RawURLEncoding.EncodeToString([]byte(`{"enc":"A128GCM","kid":"real"}`))

	testCases := []struct {
		name       string
		serialized string
		wantErr    bool
	}{
		{
			"SharedUnprotected",
			fmt.Sprintf(`{"protected":%q,"unprotected":{"kid":"attacker"},"header":{"alg":"A128KW"},"encrypted_key":"AA","iv":"AA","ciphertext":"AA","tag":"AA"}`, protected),
			true,
		},
		{
			"PerRecipient",
			fmt.Sprintf(`{"protected":%q,"recipients":[{"header":{"alg":"A128KW","kid":"attacker"},"encrypted_key":"AA"}],"iv":"AA","ciphertext":"AA","tag":"AA"}`, protected),
			true,
		},
		{
			"DisjointHeadersAreFine",
			fmt.Sprintf(`{"protected":%q,"recipients":[{"header":{"alg":"A128KW"},"encrypted_key":"AA"}],"iv":"AA","ciphertext":"AA","tag":"AA"}`, protected),
			false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseEncryptedJSON(tc.serialized, []KeyAlgorithm{A128KW}, []ContentEncryption{A128GCM})

			if tc.wantErr {
				require.ErrorIs(t, err, ErrDuplicateHeaderParameter, "got %v, want %v", err, ErrDuplicateHeaderParameter)

				return
			}

			assert.NoError(t, err, "ParseEncryptedJSON")
		})
	}
}

// The encrypter writes extra headers into the protected header after the
// per-recipient headers are built, so a colliding name would have produced a
// JWE this package can no longer parse. It must fail at encryption instead.
func TestEncryptRejectsHeadersCollidingWithRecipients(t *testing.T) {
	first, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	second, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	recipients := []Recipient{
		{Algorithm: ECDH_ES_A128KW, Key: &first.PublicKey, KeyID: "a"},
		{Algorithm: ECDH_ES_A128KW, Key: &second.PublicKey, KeyID: "b"},
	}

	colliding, err := NewMultiEncrypter(A128GCM, recipients, (&EncrypterOptions{}).WithHeader("kid", "shared"))
	require.NoError(t, err)

	_, err = colliding.Encrypt([]byte("plaintext"))
	assert.ErrorIs(t, err, ErrDuplicateHeaderParameter, "Encrypt with a colliding kid returned %v, want %v", err, ErrDuplicateHeaderParameter)

	// A non-colliding extra header must still work, and round-trip.
	fine, err := NewMultiEncrypter(A128GCM, recipients, (&EncrypterOptions{}).WithContentType("JWT"))
	require.NoError(t, err)

	obj, err := fine.Encrypt([]byte("plaintext"))
	require.NoError(t, err, "Encrypt")

	parsed, err := ParseEncryptedJSON(obj.FullSerialize(), []KeyAlgorithm{ECDH_ES_A128KW}, []ContentEncryption{A128GCM})
	require.NoError(t, err, "ParseEncryptedJSON")

	if _, _, plaintext, err := parsed.DecryptMulti(first); err != nil || string(plaintext) != "plaintext" {
		assert.Failf(t, "unexpected result", "DecryptMulti = %q, %v", plaintext, err)
	}
}

// RFC 7516 Section 7.2.2 defines the flattened members "header" and "encrypted_key" only for a JWE without a
// "recipients" array. A general serialization carrying them as well was previously accepted with them silently
// dropped, so a parser taking the other reading saw a different recipient, and a "crit" there was never checked.
func TestParseEncryptedRejectsMixedJSONSerialization(t *testing.T) {
	keys := [][]byte{make([]byte, 16), bytes.Repeat([]byte{1}, 16)}

	encrypter, err := NewMultiEncrypter(A128GCM, []Recipient{
		{Algorithm: A128KW, Key: keys[0]},
		{Algorithm: A128KW, Key: keys[1]},
	}, nil)
	require.NoError(t, err)

	obj, err := encrypter.Encrypt([]byte("hello world"))
	require.NoError(t, err)

	general := obj.FullSerialize()

	parse := func(serialized string) error {
		_, err := ParseEncrypted(serialized, []KeyAlgorithm{A128KW}, []ContentEncryption{A128GCM})

		return err
	}

	err = parse(general)
	require.NoError(t, err, "failed to parse general serialization")

	testCases := []struct {
		name   string
		member string
	}{
		{"ShouldRejectHeader", `"header":{"crit":["x"],"x":1}`},
		{"ShouldRejectEncryptedKey", `"encrypted_key":"` + base64.RawURLEncoding.EncodeToString(make([]byte, 24)) + `"`},
		{"ShouldRejectNullHeader", `"header":null`},
		{"ShouldRejectNullEncryptedKey", `"encrypted_key":null`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := parse("{" + tc.member + "," + general[1:])
			require.Error(t, err, "parsed a general serialization carrying a flattened member")
		})
	}

	t.Run("ShouldRejectNullRecipients", func(t *testing.T) {
		flattened, err := NewEncrypter(A128GCM, Recipient{Algorithm: A128KW, Key: keys[0]}, nil)
		require.NoError(t, err)

		obj, err := flattened.Encrypt([]byte("hello world"))
		require.NoError(t, err)

		serialized := obj.FullSerialize()

		err = parse(serialized)
		require.NoError(t, err, "failed to parse flattened serialization")

		err = parse(`{"recipients":null,` + serialized[1:])
		require.Error(t, err, "parsed a flattened serialization carrying a null recipients member")
	})
}

// RFC 7516 Section 4.1.3 requires "zip" to be integrity protected, and Section 5.2 requires a recipient to reject a
// message whose "zip" it does not understand. A "zip" that was not a string, or that sat in an unprotected header,
// was previously ignored, so decryption succeeded and returned the still compressed plaintext as though it were the
// message.
func TestParseEncryptedRejectsInvalidCompression(t *testing.T) {
	b64 := base64.RawURLEncoding.EncodeToString

	body := `"iv":"` + b64(make([]byte, 12)) + `","ciphertext":"` + b64([]byte("x")) + `","tag":"` + b64(make([]byte, 16)) + `"`

	compact := func(protected string) string {
		return b64([]byte(protected)) + ".." + b64(make([]byte, 12)) + "." + b64([]byte("x")) + "." + b64(make([]byte, 16))
	}

	protected := b64([]byte(`{"alg":"dir","enc":"A128GCM"}`))

	testCases := []struct {
		name       string
		serialized string
		valid      bool
	}{
		{"ShouldAcceptProtectedDeflate", compact(`{"alg":"dir","enc":"A128GCM","zip":"DEF"}`), true},
		{"ShouldRejectProtectedNonString", compact(`{"alg":"dir","enc":"A128GCM","zip":1}`), false},
		{"ShouldRejectProtectedEmpty", compact(`{"alg":"dir","enc":"A128GCM","zip":""}`), false},
		{"ShouldRejectProtectedUnknown", compact(`{"alg":"dir","enc":"A128GCM","zip":"XYZ"}`), false},
		{"ShouldRejectSharedUnprotected", `{"protected":"` + protected + `","unprotected":{"zip":"DEF"},` + body + `}`, false},
		{"ShouldRejectRecipientHeader", `{"protected":"` + protected + `","header":{"zip":"DEF"},` + body + `}`, false},
		{"ShouldRejectRecipientsHeader", `{"protected":"` + protected + `","recipients":[{"header":{"zip":"DEF"}}],` + body + `}`, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseEncrypted(tc.serialized, []KeyAlgorithm{DIRECT}, []ContentEncryption{A128GCM})

			if tc.valid {
				require.NoError(t, err, "failed to parse %s", tc.serialized)

				return
			}

			require.Error(t, err, "parsed a JWE with an invalid zip header: %s", tc.serialized)
		})
	}
}

func jweWithEncPerRecipient(t *testing.T, key, plaintext []byte, encs ...ContentEncryption) string {
	t.Helper()

	cek := bytes.Repeat([]byte{2}, getContentCipher(encs[0]).keySize())

	block, err := aes.NewCipher(key)
	require.NoError(t, err)

	jek, err := josecipher.KeyWrap(block, cek)
	require.NoError(t, err)

	obj := &JSONWebEncryption{}

	for _, enc := range encs {
		header := &rawHeader{}

		require.NoError(t, header.set(headerAlgorithm, A128KW))

		require.NoError(t, header.set(headerEncryption, enc))

		obj.recipients = append(obj.recipients, recipientInfo{header: header, encryptedKey: jek})
	}

	authData, err := obj.computeAuthData()
	require.NoError(t, err)

	parts, err := getContentCipher(encs[0]).encrypt(cek, authData, plaintext)
	require.NoError(t, err)

	obj.iv, obj.ciphertext, obj.tag = parts.iv, parts.ciphertext, parts.tag

	return obj.FullSerialize()
}

func TestUnexpectedAlgorithmCheckedBeforeHeadersJWE(t *testing.T) {
	// A message with an unexpected algorithm must be rejected as such, before
	// the rest of the header, including any embedded key, is parsed.
	protected := newBuffer([]byte(`{"alg":"RSA1_5","enc":"A128GCM","jwk":"not a key"}`)).base64()

	messages := map[string]string{
		"compact":   protected + ".dGVzdA.dGVzdA.dGVzdA.dGVzdA",
		"flattened": `{"protected":"` + protected + `","encrypted_key":"dGVzdA","iv":"dGVzdA","ciphertext":"dGVzdA","tag":"dGVzdA"}`,
		"general":   `{"protected":"` + protected + `","recipients":[{"encrypted_key":"dGVzdA"}],"iv":"dGVzdA","ciphertext":"dGVzdA","tag":"dGVzdA"}`,
	}
	for name, msg := range messages {
		t.Run(name, func(t *testing.T) {
			_, err := ParseEncrypted(msg, []KeyAlgorithm{RSA_OAEP}, []ContentEncryption{A128GCM})
			if err == nil || !regexp.MustCompile(`unexpected key algorithm`).MatchString(err.Error()) {
				require.Failf(t, "unexpected result", "expected unexpected key algorithm error, got %v", err)
			}
		})
	}
}

func TestFullSerializeNoRecipients(t *testing.T) {
	out := (JSONWebEncryption{}).FullSerialize()
	assert.Equal(t, "", out, "expected empty string, got %q", out)
}

func TestParseEncryptedMaxRecipients(t *testing.T) {
	defer func(old int) { MaxRecipients = old }(MaxRecipients)

	// makeJWE creates a JWE with n recipients.
	makeJWE := func(n int) string {
		recipients := strings.TrimSuffix(strings.Repeat("{},", n), ",")
		return `{"unprotected":{"alg":"RSA-OAEP","enc":"A128GCM"},"recipients":[` + recipients +
			`],"iv":"AAAAAAAAAAAAAAAA","ciphertext":"AA","tag":"AAAAAAAAAAAAAAAAAAAAAA"}`
	}

	testCases := []struct {
		name       string
		recipients int
		limit      int // override for MaxRecipients, 0 for default
		wantErr    bool
	}{
		{name: "at limit", recipients: 32},
		{name: "over limit", recipients: 33, wantErr: true},
		{name: "far over limit", recipients: 10000, wantErr: true},
		{name: "raised limit", recipients: 33, limit: 33},
		{name: "lowered limit", recipients: 2, limit: 1, wantErr: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			MaxRecipients = 32
			if tc.limit != 0 {
				MaxRecipients = tc.limit
			}
			obj, err := ParseEncrypted(makeJWE(tc.recipients), []KeyAlgorithm{RSA_OAEP}, []ContentEncryption{A128GCM})
			if tc.wantErr {
				require.ErrorContains(t, err, "too many recipients", "expected too many recipients error")
				return
			}
			require.NoError(t, err, "unexpected error")
			assert.Len(t, obj.recipients, tc.recipients)
		})
	}
}

func TestParseEncryptedMaxRecipientsCountsSingleRecipient(t *testing.T) {
	defer func(old int) { MaxRecipients = old }(MaxRecipients)

	flattened := `{"unprotected":{"alg":"dir","enc":"A128GCM"},"iv":"AAAAAAAAAAAAAAAA","ciphertext":"AA","tag":"AAAAAAAAAAAAAAAAAAAAAA"}`
	compact := newBuffer([]byte(`{"alg":"dir","enc":"A128GCM"}`)).base64() + "..AAAAAAAAAAAAAAAA.AA.AAAAAAAAAAAAAAAAAAAAAA"

	for name, parse := range map[string]func() (*JSONWebEncryption, error){
		"flattened": func() (*JSONWebEncryption, error) {
			return ParseEncryptedJSON(flattened, []KeyAlgorithm{DIRECT}, []ContentEncryption{A128GCM})
		},
		"compact": func() (*JSONWebEncryption, error) {
			return ParseEncryptedCompact(compact, []KeyAlgorithm{DIRECT}, []ContentEncryption{A128GCM})
		},
	} {
		t.Run(name, func(t *testing.T) {
			MaxRecipients = 0
			_, err := parse()
			assert.ErrorContains(t, err, "too many recipients", "expected too many recipients error")

			MaxRecipients = 1
			_, err = parse()
			assert.NoError(t, err, "unexpected error")
		})
	}
}
