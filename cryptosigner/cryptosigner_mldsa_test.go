//go:build go1.27

/*-
 * Copyright 2026 The Go JOSE Authors.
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

package cryptosigner

import (
	"crypto"
	"crypto/mldsa"
	"errors"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestMLDSAOpaqueRoundtrip(t *testing.T) {
	for _, tc := range []struct {
		alg    jose.SignatureAlgorithm
		params mldsa.Parameters
	}{
		{jose.ML_DSA_44, mldsa.MLDSA44()},
		{jose.ML_DSA_65, mldsa.MLDSA65()},
		{jose.ML_DSA_87, mldsa.MLDSA87()},
	} {
		t.Run(string(tc.alg), func(t *testing.T) {
			key, err := mldsa.GenerateKey(tc.params)
			require.NoError(t, err, "GenerateKey")

			signer := Opaque(key)

			algs := signer.Algs()
			if len(algs) != 1 || algs[0] != tc.alg {
				require.Failf(t, "unexpected result", "Algs() = %v; want [%s]", algs, tc.alg)
			}

			joseSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: tc.alg, Key: signer}, nil)
			require.NoError(t, err, "NewSigner")
			payload := []byte("Lorem ipsum dolor sit amet")
			obj, err := joseSigner.Sign(payload)
			require.NoError(t, err, "Sign")
			msg, err := obj.CompactSerialize()
			require.NoError(t, err, "CompactSerialize")
			parsed, err := jose.ParseSigned(msg, []jose.SignatureAlgorithm{tc.alg})
			require.NoError(t, err, "ParseSigned")
			out, err := parsed.Verify(key.PublicKey())
			require.NoError(t, err, "Verify")
			assert.Equal(t, string(payload), string(out), "payload = %q; want %q", out, payload)
		})
	}
}

func TestMLDSAOpaqueSignerInput(t *testing.T) {
	for _, tc := range []struct {
		signerOptsTestCase
		params mldsa.Parameters
	}{
		{signerOptsTestCase{"ShouldSignMLDSA44", jose.ML_DSA_44, crypto.Hash(0)}, mldsa.MLDSA44()},
		{signerOptsTestCase{"ShouldSignMLDSA65", jose.ML_DSA_65, crypto.Hash(0)}, mldsa.MLDSA65()},
		{signerOptsTestCase{"ShouldSignMLDSA87", jose.ML_DSA_87, crypto.Hash(0)}, mldsa.MLDSA87()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, err := mldsa.GenerateKey(tc.params)
			require.NoError(t, err)

			testMessageSigner(t, tc.signerOptsTestCase, key, key.PublicKey())
			testDigestSigner(t, tc.signerOptsTestCase, key, key.PublicKey())
			testSignerError(t, tc.signerOptsTestCase, key)
		})
	}
}

func TestMLDSAOpaqueRejectsMismatchedAlg(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err, "GenerateKey")
	_, err = Opaque(key).SignPayload([]byte("payload"), jose.ML_DSA_87)
	assert.Error(t, err, "SignPayload accepted ML-DSA-87 for an ML-DSA-44 key")
}

func TestMLDSAOpaqueAlgsDoesNotPanic(t *testing.T) {
	var nilPub *mldsa.PublicKey
	zeroPub := new(mldsa.PublicKey)

	for _, tc := range []struct {
		name string
		pub  *mldsa.PublicKey
	}{
		{"typed-nil", nilPub},
		{"zero-value", zeroPub},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signer := Opaque(fakeMLDSASigner{pub: tc.pub})
			algs := signer.Algs()
			assert.Empty(t, algs, "Algs() = %v; want empty", algs)
		})
	}
}

type fakeMLDSASigner struct {
	pub crypto.PublicKey
}

func (f fakeMLDSASigner) Public() crypto.PublicKey { return f.pub }

func (f fakeMLDSASigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("fakeMLDSASigner: Sign unexpectedly called")
}
