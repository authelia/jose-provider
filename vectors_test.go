// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"crypto"
	"encoding/base64"
	"maps"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose/internal/json"
)

// vectorFile is a set of test vectors which came from a specification, or from another implementation.
type vectorFile struct {
	Source  string   `json:"source"`
	Vectors []vector `json:"vectors"`
}

// vector is a key, or a message with the keys which open it. The same message may be present in several serializations.
type vector struct {
	Name string `json:"name"`
	Kind string `json:"kind"`

	JWK        json.RawMessage `json:"jwk"`
	Thumbprint string          `json:"thumbprint"`

	// Keys has a key for each recipient or signature, and Password is the key of a message using PBES2.
	Keys     []json.RawMessage `json:"keys"`
	Password string            `json:"password"`

	// Payload is the payload or the plaintext, encoded as base64url. PayloadJSON is one which is only specified as JSON.
	Payload     string          `json:"payload"`
	PayloadJSON json.RawMessage `json:"payload_json"`
	AAD         string          `json:"aad"`

	Compact   string          `json:"compact"`
	Detached  string          `json:"detached"`
	Flattened json.RawMessage `json:"flattened"`
	General   json.RawMessage `json:"general"`

	// Invalid is the reason that the message must be rejected.
	Invalid string `json:"invalid"`
}

var vectorSignatureAlgs = []SignatureAlgorithm{
	EdDSA, Ed25519, HS256, HS384, HS512, RS256, RS384, RS512, ES256, ES384, ES512, PS256, PS384, PS512, ML_DSA_44, ML_DSA_65, ML_DSA_87,
}

var vectorKeyAlgs = []KeyAlgorithm{
	RSA1_5, RSA_OAEP, RSA_OAEP_256, RSA_OAEP_384, RSA_OAEP_512, A128KW, A192KW, A256KW, DIRECT, ECDH_ES, ECDH_ES_A128KW,
	ECDH_ES_A192KW, ECDH_ES_A256KW, A128GCMKW, A192GCMKW, A256GCMKW, PBES2_HS256_A128KW, PBES2_HS384_A192KW,
	PBES2_HS512_A256KW, HPKE_0_KE, HPKE_1_KE, HPKE_2_KE, HPKE_3_KE, HPKE_7_KE, HPKE_0, HPKE_1, HPKE_2, HPKE_3, HPKE_4,
	HPKE_7, HPKE_8_KE, HPKE_9_KE, HPKE_10_KE, HPKE_12_KE, HPKE_13_KE,
}

func loadVectors(t *testing.T, name string) vectorFile {
	t.Helper()

	data, err := os.ReadFile("test/fixtures/" + name + ".json")
	require.NoError(t, err)

	var file vectorFile
	require.NoError(t, json.Unmarshal(data, &file))
	require.NotEmpty(t, file.Vectors)

	return file
}

func (v vector) decryptionKeys(t *testing.T) []any {
	t.Helper()

	if v.Password != "" {
		return []any{[]byte(v.Password)}
	}

	require.NotEmpty(t, v.Keys)

	keys := make([]any, len(v.Keys))
	for i, data := range v.Keys {
		var key JSONWebKey
		require.NoError(t, json.Unmarshal(data, &key))

		keys[i] = key
	}

	return keys
}

func (v vector) checkPayload(t *testing.T, actual []byte) {
	t.Helper()

	if v.PayloadJSON != nil {
		assert.JSONEq(t, string(v.PayloadJSON), string(actual))

		return
	}

	expected, err := base64.RawURLEncoding.DecodeString(v.Payload)
	require.NoError(t, err)
	assert.Equal(t, string(expected), string(actual))
}

func TestVectors(t *testing.T) {
	names := []string{
		"rfc7515/vectors", "rfc7516/vectors", "rfc7517/vectors", "rfc7519/vectors", "rfc7520/vectors",
		"rfc7638/vectors", "rfc7797/vectors", "rfc8037/vectors", "rfc9964/vectors", "hpke-jose/vectors",
		"joserfc/vectors", "josekit/vectors", "jwcrypto/vectors", "panva-jose/leading-zeros", "panva-jose/vectors",
	}

	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			for _, v := range loadVectors(t, name).Vectors {
				t.Run(v.Name, func(t *testing.T) {
					if v.Kind == "jwk" {
						testVectorJWK(t, v)

						return
					}

					messages := v.messages()
					require.NotEmpty(t, messages)

					for serialization, message := range messages {
						t.Run(serialization, func(t *testing.T) {
							var err error

							switch v.Kind {
							case "jws":
								err = checkVectorJWS(t, v, serialization, message)
							case "jwe":
								err = checkVectorJWE(t, v, serialization, message)
							default:
								require.Fail(t, "unknown kind", v.Kind)
							}

							if v.Invalid != "" {
								assert.Error(t, err, "accepted %s", v.Invalid)
							} else {
								assert.NoError(t, err)
							}
						})
					}
				})
			}
		})
	}
}

// messages returns the serializations the vector has.
func (v vector) messages() map[string]string {
	messages := map[string]string{
		"compact": v.Compact, "detached": v.Detached, "flattened": string(v.Flattened), "general": string(v.General),
	}

	maps.DeleteFunc(messages, func(_, message string) bool { return message == "" })

	return messages
}

func testVectorJWK(t *testing.T, v vector) {
	var key JSONWebKey
	require.NoError(t, json.Unmarshal(v.JWK, &key))

	// Valid reports every symmetric key as invalid.
	_, symmetric := key.Key.([]byte)
	assert.Equal(t, !symmetric, key.Valid())

	out, err := json.Marshal(key)
	require.NoError(t, err)
	assert.JSONEq(t, string(v.JWK), string(out))

	if v.Thumbprint != "" {
		thumbprint, err := key.Thumbprint(crypto.SHA256)
		require.NoError(t, err)
		assert.Equal(t, v.Thumbprint, base64.RawURLEncoding.EncodeToString(thumbprint))
	}
}

// checkVectorJWS returns the error of parsing or verifying the message, and asserts everything else about it.
func checkVectorJWS(t *testing.T, v vector, serialization, message string) error { //nolint:gocyclo // The checks are easier to audit together.
	payload, err := base64.RawURLEncoding.DecodeString(v.Payload)
	require.NoError(t, err)

	parse := func(message string) (*JSONWebSignature, error) {
		if serialization == "compact" {
			return ParseSignedCompact(message, vectorSignatureAlgs)
		}

		if serialization == "detached" {
			return ParseDetached(message, payload, vectorSignatureAlgs)
		}

		var members map[string]any
		require.NoError(t, json.Unmarshal([]byte(message), &members))

		// An empty "payload" is a detached one, unless the vector has an empty payload.
		if wire, ok := members["payload"]; !ok || wire == "" && len(payload) != 0 {
			return ParseDetachedJSON(message, payload, vectorSignatureAlgs)
		}

		return ParseSignedJSON(message, vectorSignatureAlgs)
	}

	obj, err := parse(message)
	if err != nil {
		return err
	}

	require.Len(t, obj.Signatures, len(v.Keys))

	verify := func(obj *JSONWebSignature) error {
		for i, k := range v.decryptionKeys(t) {
			key := k.(JSONWebKey)

			_, symmetric := key.Key.([]byte)
			if !symmetric {
				key = key.Public()
			}

			index, signature, err := obj.DetachedVerifyMulti(payload, key)
			if err != nil {
				return err
			}

			assert.Equal(t, i, index)

			if serialization != "detached" {
				_, _, actual, err := obj.VerifyMulti(key)
				require.NoError(t, err)
				assert.Equal(t, string(payload), string(actual))
			}

			if key.KeyID != "" && signature.Header.KeyID == key.KeyID {
				_, _, err = obj.DetachedVerifyMulti(payload, JSONWebKeySet{Keys: []JSONWebKey{key}})
				assert.NoError(t, err)
			}
		}

		return nil
	}

	if err = verify(obj); err != nil {
		return err
	}

	// These algorithms are deterministic, so signing the same input must produce the signature of the vector.
	for i, k := range v.decryptionKeys(t) {
		signature := obj.Signatures[i]

		switch alg := SignatureAlgorithm(signature.Header.Algorithm); alg {
		case HS256, HS384, HS512, RS256, RS384, RS512, EdDSA, Ed25519:
			input, err := obj.computeAuthData(payload, &signature)
			require.NoError(t, err)

			recipient, err := makeJWSRecipient(alg, k, Limits{})
			require.NoError(t, err)

			actual, err := recipient.signer.signPayload(input, alg)
			require.NoError(t, err)
			assert.Equal(t, signature.Signature, actual.Signature)
		}
	}

	var out string

	switch serialization {
	case "compact":
		out, err = obj.CompactSerialize()
		assert.Equal(t, message, out)
	case "detached":
		out, err = obj.DetachedCompactSerialize()
		assert.Equal(t, message, out)
	default:
		out = obj.FullSerialize()
	}

	require.NoError(t, err)

	obj, err = parse(out)
	require.NoError(t, err)
	require.NoError(t, verify(obj))

	return nil
}

// checkVectorJWE returns the error of parsing or decrypting the message, and asserts everything else about it.
func checkVectorJWE(t *testing.T, v vector, serialization, message string) error {
	parse := func(message string) (*JSONWebEncryption, error) {
		if serialization == "compact" {
			return ParseEncryptedCompact(message, vectorKeyAlgs, hpkeContentAlgs)
		}

		return ParseEncryptedJSON(message, vectorKeyAlgs, hpkeContentAlgs)
	}

	decrypt := func(obj *JSONWebEncryption) error {
		keys := v.decryptionKeys(t)

		for i, key := range keys {
			index, header, plaintext, err := obj.DecryptMulti(key)
			if err != nil {
				return err
			}

			assert.Equal(t, i, index)
			v.checkPayload(t, plaintext)

			if jwk, ok := key.(JSONWebKey); ok && jwk.KeyID != "" && header.KeyID == jwk.KeyID {
				_, _, plaintext, err = obj.DecryptMulti(JSONWebKeySet{Keys: []JSONWebKey{jwk}})
				require.NoError(t, err)
				v.checkPayload(t, plaintext)
			}

			if len(keys) == 1 {
				plaintext, err = obj.Decrypt(key)
				require.NoError(t, err)
				v.checkPayload(t, plaintext)
			}
		}

		// The compact serialization cannot carry an AAD value.
		if serialization != "compact" {
			assert.Equal(t, v.AAD, base64.RawURLEncoding.EncodeToString(obj.GetAuthData()))
		}

		return nil
	}

	obj, err := parse(message)
	if err != nil {
		return err
	}

	if err = decrypt(obj); err != nil {
		return err
	}

	out := obj.FullSerialize()

	if serialization == "compact" {
		out, err = obj.CompactSerialize()
		require.NoError(t, err)
		assert.Equal(t, message, out)
	}

	obj, err = parse(out)
	require.NoError(t, err)
	require.NoError(t, decrypt(obj))

	return nil
}
