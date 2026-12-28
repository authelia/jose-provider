// SPDX-FileCopyrightText: 2014 Square Inc.
// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose/internal/json"
)

// Test chain of two X.509 certificates.
var testCertificates, _ = x509.ParseCertificates(fromBase64Bytes(`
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`))

func TestCurveSize(t *testing.T) {
	size256 := curveSize(elliptic.P256())
	size384 := curveSize(elliptic.P384())
	size521 := curveSize(elliptic.P521())

	assert.Equal(t, 32, size256, "P-256 have 32 bytes")
	assert.Equal(t, 48, size384, "P-384 have 48 bytes")
	assert.Equal(t, 66, size521, "P-521 have 66 bytes")
}

func TestRoundtripRsaPrivate(t *testing.T) {
	jwk, err := fromRsaPrivateKey(rsaTestKey, Limits{})
	assert.NoError(t, err, "problem constructing JWK from rsa key")

	rsa2, err := jwk.rsaPrivateKey(Limits{})
	assert.NoError(t, err, "problem converting RSA private -> JWK")

	assert.Equal(t, 0, rsa2.N.Cmp(rsaTestKey.N), "RSA private N mismatch")
	assert.Equal(t, rsaTestKey.E, rsa2.E, "RSA private E mismatch")
	assert.Equal(t, 0, rsa2.D.Cmp(rsaTestKey.D), "RSA private D mismatch")
	assert.Len(t, rsa2.Primes, 2, "RSA private roundtrip expected two primes")
	assert.Equal(t, 0, rsa2.Primes[0].Cmp(rsaTestKey.Primes[0]), "RSA private P mismatch")
	assert.Equal(t, 0, rsa2.Primes[1].Cmp(rsaTestKey.Primes[1]), "RSA private Q mismatch")
}

func TestRoundtripRsaPrivatePrecomputed(t *testing.T) {
	// Isolate a shallow copy of the rsaTestKey to avoid polluting it with Precompute.
	localKey := &(*rsaTestKey) //nolint:staticcheck // TODO: This is not a copy, so Precompute changes rsaTestKey.
	localKey.Precompute()

	jwk, err := fromRsaPrivateKey(localKey, Limits{})
	assert.NoError(t, err, "problem constructing JWK from rsa key")

	rsa2, err := jwk.rsaPrivateKey(Limits{})
	assert.NoError(t, err, "problem converting RSA private -> JWK")

	assert.NotNil(t, rsa2.Precomputed.Dp, "RSA private Dp nil")
	assert.NotNil(t, rsa2.Precomputed.Dq, "RSA private Dq nil")
	assert.NotNil(t, rsa2.Precomputed.Qinv, "RSA private Qinv nil")

	assert.Equal(t, 0, rsa2.Precomputed.Dp.Cmp(localKey.Precomputed.Dp), "RSA private Dp mismatch")
	assert.Equal(t, 0, rsa2.Precomputed.Dq.Cmp(localKey.Precomputed.Dq), "RSA private Dq mismatch")
	assert.Equal(t, 0, rsa2.Precomputed.Qinv.Cmp(localKey.Precomputed.Qinv), "RSA private Qinv mismatch")
}

func TestRsaPrivateInsufficientPrimes(t *testing.T) {
	brokenRsaPrivateKey := rsa.PrivateKey{
		PublicKey: rsa.PublicKey{
			N: rsaTestKey.N,
			E: rsaTestKey.E,
		},
		D:      rsaTestKey.D,
		Primes: []*big.Int{rsaTestKey.Primes[0]},
	}

	_, err := fromRsaPrivateKey(&brokenRsaPrivateKey, Limits{})
	assert.Same(t, ErrUnsupportedKeyType, err, "expected unsupported key type error, got err=%v", err)
}

func TestRsaPrivateExcessPrimes(t *testing.T) {
	brokenRsaPrivateKey := rsa.PrivateKey{
		PublicKey: rsa.PublicKey{
			N: rsaTestKey.N,
			E: rsaTestKey.E,
		},
		D: rsaTestKey.D,
		Primes: []*big.Int{
			rsaTestKey.Primes[0],
			rsaTestKey.Primes[1],
			big.NewInt(3),
		},
	}

	_, err := fromRsaPrivateKey(&brokenRsaPrivateKey, Limits{})
	assert.Same(t, ErrUnsupportedKeyType, err, "expected unsupported key type error, got err=%v", err)
}

func TestRoundtripEcPublic(t *testing.T) {
	for i, ecTestKey := range []*ecdsa.PrivateKey{ecTestKey256, ecTestKey384, ecTestKey521} {
		jwk, err := fromEcPublicKey(&ecTestKey.PublicKey)
		require.NoError(t, err)

		ec2, err := jwk.ecPublicKey()
		assert.NoError(t, err, "problem converting ECDSA private -> JWK i=%v", i)

		assert.Equal(t, ecTestKey.Curve, ec2.Curve, "ECDSA private curve mismatch i=%v", i)
		assert.Equal(t, 0, ec2.X.Cmp(ecTestKey.X), "ECDSA X mismatch i=%v", i)
		assert.Equal(t, 0, ec2.Y.Cmp(ecTestKey.Y), "ECDSA Y mismatch i=%v", i)
	}
}

func TestRoundtripEcPrivate(t *testing.T) {
	for i, ecTestKey := range []*ecdsa.PrivateKey{ecTestKey256, ecTestKey384, ecTestKey521} {
		jwk, err := fromEcPrivateKey(ecTestKey)
		require.NoError(t, err)

		ec2, err := jwk.ecPrivateKey()
		require.NoError(t, err, "problem converting ECDSA private -> JWK for %#v", ecTestKey)

		assert.Equal(t, ecTestKey.Curve, ec2.Curve, "ECDSA private curve mismatch i=%v", i)
		assert.Equal(t, 0, ec2.X.Cmp(ecTestKey.X), "ECDSA X mismatch i=%v", i)
		assert.Equal(t, 0, ec2.Y.Cmp(ecTestKey.Y), "ECDSA Y mismatch i=%v", i)
		assert.Equal(t, 0, ec2.D.Cmp(ecTestKey.D), "ECDSA D mismatch i=%v", i)
	}
}

func TestRoundtripX509(t *testing.T) {
	x5tSHA1 := sha1.Sum(testCertificates[0].Raw)
	x5tSHA256 := sha256.Sum256(testCertificates[0].Raw)

	cases := []struct {
		name string
		jwk  JSONWebKey
	}{
		{
			name: "all fields",
			jwk: JSONWebKey{
				Key:                         testCertificates[0].PublicKey,
				KeyID:                       "bar",
				Algorithm:                   "foo",
				Certificates:                testCertificates,
				CertificateThumbprintSHA1:   x5tSHA1[:],
				CertificateThumbprintSHA256: x5tSHA256[:],
			},
		},
		{
			name: "no optional x5ts",
			jwk: JSONWebKey{
				Key:          testCertificates[0].PublicKey,
				KeyID:        "bar",
				Algorithm:    "foo",
				Certificates: testCertificates,
			},
		},
		{
			name: "no x5t",
			jwk: JSONWebKey{
				Key:                         testCertificates[0].PublicKey,
				KeyID:                       "bar",
				Algorithm:                   "foo",
				Certificates:                testCertificates,
				CertificateThumbprintSHA256: x5tSHA256[:],
			},
		},
		{
			name: "no x5t#S256",
			jwk: JSONWebKey{
				Key:                       testCertificates[0].PublicKey,
				KeyID:                     "bar",
				Algorithm:                 "foo",
				Certificates:              testCertificates,
				CertificateThumbprintSHA1: x5tSHA1[:],
			},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			jsonbar, err := c.jwk.MarshalJSON()
			require.NoError(t, err)

			var jwk2 JSONWebKey

			err = jwk2.UnmarshalJSON(jsonbar)
			require.NoError(t, err)

			assert.Equal(t, testCertificates, jwk2.Certificates, "Certificates not equal c.jwk.Certificates=%v jwk2.Certificates=%v", c.jwk.Certificates, jwk2.Certificates)

			jsonbar2, err := jwk2.MarshalJSON()
			require.NoError(t, err)

			if !bytes.Equal(jsonbar, jsonbar2) {
				t.Logf("Original JSON: %s", string(jsonbar))
				t.Logf("New JSON: %s", string(jsonbar2))
				assert.Fail(t, "roundtrip should not lose information")
			}
		})
	}
}

func TestRoundtripX509Hex(t *testing.T) {
	var hexJWK = `{
   "kty":"RSA",
   "kid":"bar",
   "alg":"foo",
   "n":"u7LUr30Mhrh8N79-H4rKiHQ123q6xaBZPYbf1nV4GM19rizSnbEfyebG1kpfCv-XY6c499XiM6lOvcPL-0goTOcfW6Lg7AAR895GbnMeXEmnxICaI8rAZHK6t1WPmiWp82y_qhK2F_pYUaT3GSuiTFiMGq_GNwdpWuMlsInnnMNv1nxFbxtDPwzmCp0fEBxbH5d1EtXZwTPOHMyj8rfa-NIA5Nl4h_5RrbOWveKwBr26_CDAratJgOWh9xcd5g0ot_uDGcMoAgB6xeTuYklfaxCPptvu49kvoxw1J71fp6nKW_ZuhDRAp2F_BQ9inKpTo05sPLJg8tPTdjaeouOuJQ",
   "e":"AQAB",
   "x5c":[
      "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"
	],
	"x5t": "MDYxMjU0ZmRmNzIwZjJjMGU0YmQzZjMzMzlhMmZlNTM1MGExNWRlMQ",
	"x5t#S256": "MjAzMjRhNGI5MmYxMjI2OGVmOWFlMDI1ZmQ1Yzc5ZDE1OGZmNzQ1NzQwMDkyMTk2ZTgzNTNjMDAzMTUxNzUxMQ"
}`

	// json output.
	var output = `{
	"kty":"RSA",
	"kid":"bar",
	"alg":"foo",
	"n":"u7LUr30Mhrh8N79-H4rKiHQ123q6xaBZPYbf1nV4GM19rizSnbEfyebG1kpfCv-XY6c499XiM6lOvcPL-0goTOcfW6Lg7AAR895GbnMeXEmnxICaI8rAZHK6t1WPmiWp82y_qhK2F_pYUaT3GSuiTFiMGq_GNwdpWuMlsInnnMNv1nxFbxtDPwzmCp0fEBxbH5d1EtXZwTPOHMyj8rfa-NIA5Nl4h_5RrbOWveKwBr26_CDAratJgOWh9xcd5g0ot_uDGcMoAgB6xeTuYklfaxCPptvu49kvoxw1J71fp6nKW_ZuhDRAp2F_BQ9inKpTo05sPLJg8tPTdjaeouOuJQ",
	"e":"AQAB",
	"x5c":[
		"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"
	],
	"x5t":"BhJU_fcg8sDkvT8zOaL-U1ChXeE",
	"x5t#S256":"IDJKS5LxImjvmuAl_Vx50Vj_dFdACSGW6DU8ADFRdRE"
	}`

	var jwk2 JSONWebKey

	err := jwk2.UnmarshalJSON([]byte(hexJWK))
	require.NoError(t, err)

	js, err := jwk2.MarshalJSON()
	require.NoError(t, err)

	var j1, j2 map[string]any
	require.NoError(t, json.Unmarshal(js, &j1))
	require.NoError(t, json.Unmarshal([]byte(output), &j2))
	assert.Equal(t, j2, j1, "Not equal after round trip: '%v' '%v'", j1, j2)
}

func TestCertificatesURL(t *testing.T) {
	var (
		urlJWK = `{
   "kty":"RSA",
   "n":"u7LUr30Mhrh8N79-H4rKiHQ123q6xaBZPYbf1nV4GM19rizSnbEfyebG1kpfCv-XY6c499XiM6lOvcPL-0goTOcfW6Lg7AAR895GbnMeXEmnxICaI8rAZHK6t1WPmiWp82y_qhK2F_pYUaT3GSuiTFiMGq_GNwdpWuMlsInnnMNv1nxFbxtDPwzmCp0fEBxbH5d1EtXZwTPOHMyj8rfa-NIA5Nl4h_5RrbOWveKwBr26_CDAratJgOWh9xcd5g0ot_uDGcMoAgB6xeTuYklfaxCPptvu49kvoxw1J71fp6nKW_ZuhDRAp2F_BQ9inKpTo05sPLJg8tPTdjaeouOuJQ",
   "e":"AQAB",
   "x5u": "https://example.com/keys.json"
}`
		jwk2 JSONWebKey
	)

	err := jwk2.UnmarshalJSON([]byte(urlJWK))
	require.NoError(t, err)
	require.Equal(t, "https://example.com/keys.json", jwk2.CertificatesURL.String())

	js, err := jwk2.MarshalJSON()
	require.NoError(t, err)

	var j1, j2 map[string]any
	require.NoError(t, json.Unmarshal(js, &j1))
	require.NoError(t, json.Unmarshal([]byte(urlJWK), &j2))
	assert.Equal(t, j2, j1, "Not equal after round trip: '%v' '%v'", j1, j2)

	var invalidURLJWK = `{
   "kty":"RSA",
   "n":"u7LUr30Mhrh8N79-H4rKiHQ123q6xaBZPYbf1nV4GM19rizSnbEfyebG1kpfCv-XY6c499XiM6lOvcPL-0goTOcfW6Lg7AAR895GbnMeXEmnxICaI8rAZHK6t1WPmiWp82y_qhK2F_pYUaT3GSuiTFiMGq_GNwdpWuMlsInnnMNv1nxFbxtDPwzmCp0fEBxbH5d1EtXZwTPOHMyj8rfa-NIA5Nl4h_5RrbOWveKwBr26_CDAratJgOWh9xcd5g0ot_uDGcMoAgB6xeTuYklfaxCPptvu49kvoxw1J71fp6nKW_ZuhDRAp2F_BQ9inKpTo05sPLJg8tPTdjaeouOuJQ",
   "e":"AQAB",
   "x5u": "://example.com/keys.json"
}`

	err = jwk2.UnmarshalJSON([]byte(invalidURLJWK))
	require.Equal(t, "go-jose/go-jose: invalid JWK, x5u header is invalid URL: parse \"://example.com/keys.json\": missing protocol scheme", err.Error())
}

func TestInvalidThumbprintsX509(t *testing.T) {
	// Too short.
	jwk := JSONWebKey{
		Key:                         rsaTestKey,
		KeyID:                       "bar",
		Algorithm:                   "foo",
		Certificates:                testCertificates,
		CertificateThumbprintSHA1:   []byte{0x01}, // invalid length.
		CertificateThumbprintSHA256: []byte{0x02}, // invalid length.
	}

	_, err := jwk.MarshalJSON()
	assert.Error(t, err, "should not marshal JWK with too short thumbprints")

	// Mismatched (leaf has different sum).
	sha1sum := sha1.Sum(nil)
	jwk.CertificateThumbprintSHA1 = sha1sum[:]
	sha256sum := sha256.Sum256(nil)
	jwk.CertificateThumbprintSHA256 = sha256sum[:]

	_, err = jwk.MarshalJSON()
	assert.Error(t, err, "should not marshal JWK with mismatched thumbprints")

	// Too short.
	shortThumbprints := []byte(`{
  "kty": "RSA",
  "kid": "bar",
  "alg": "foo",
  "n": "wN3v274Fr7grvZdXirEGkHlhYKh72gP-46MxQilMgANi6EaX2m0mYiMC60X1UmOhQNoVW0ItthMME-CGh7haA_Jeou_L6-EVOz-7lGu_J06VRl-mgkQZO0sYSkRY8Rsu7TW-pgnWWwZjSdgxN2gq7DvjjC4RLroV94Lgrb2Qwx6J5bZNOfj3pHmEWZ_eRFEH73Ct5RxwUKtNKx_XAmodZn9oFXBlN7F2Js-4DO-8UgbS7ALkTmhDzClT1GPfdLMusmXw4BXyV72vBOWrbUTdwk4pG8ahPQ0cGQ1ubaAmro_k3Bxg06voWPhXx7ALrpzmZCzr6YY-c5Y5rku4qXh-HQ",
  "e": "AQAB",
  "d": "RRM3xMvZ3YVopQ5_G_0rDLNsXOH6-apUr9LS4Y9JBtAvrGEcIe7VwHApq3ny0v870a5J19Vr6boIqVXQ2Or90kwL-O9JacHDiOTamd29KKbMb9fyGtWo88OBf5fbAv9pXyvQjEcZrqArD1eOyPlV5iXM6XfWT5X2KB-HuLIcFsVJSEb0yw943dEhZKkv2fySlVtKEhji2CfkMWP438G8auxwFPNIXmuvA1xvcAepOiI9I1Wy17txLOQg8MYBl98F7mxPUMpL3jm8-CSuxpknucFuFIrqIsbGmukSNp14APcu7bN0cJW5uVW-XtGbuioJkPjU2YJgfhIeMI8kuny5QQ",
  "p": "yRNzbsreZK9MqJgbVsbl7SX2MyyJW_JnFKGdyrXzMqCtzRS7XJ9L3SwdDG_ERgSCkT9PP2dax9fS7RghHNJIU_NlPnJqzBPvPyzbjho7hcGYGDU2UO8E3SBP1WKm1SnlYhm1uHwrHudAO0D5jhVYQfRwem-zX3QibrsxEyxSELM",
  "q": "9Yx0zzrhSxdE8ubryZfOyOw6cSbUdyCMgY3IFmEdb_UDZOQNMDCFj2RS1g6yFGKuaFqnL9ZRnmprikf20w-mu-LtLU_l0eK4U7pbAoB--pxFP_O6Yk3ZBu_YJ3FpimyX1v4OVZT-JOU_caKiTrPnlw3P7KbEc9iu_bOc8dE-_e8",
  "dp": "GwiFbXDS44B58vS4QDtvcCm5Zvnm4bi-SRTNbRJ3Rug5Vagi5Hn6LhsfMKvaHHvAvhxf4CtaFiIbFos28HQJC1he1T12xEct1DWIsxstw3bapu6IhesMoVoVwZ-IxIHkeALy3oG7HmWCyjSbGJIgEoX1lVBtMjkf4_lAyM4dnmc",
  "dq": "XYtXyMbOo3PG8Z6lfxRVU9gi346CbKu6u3RPIK94rnkyBNKYb55ck2cN47yPfRKnDNxUSvYj--zg8To_PuL8iyGFZ7jDffUYcdVR7J8VQNYdz6JDhEXSA0GGIGilY3XBVsdMoK_1Lgsj41-o48DH3pUFfEuAFf4blE1D4h_sFoM",
  "qi": "CN3q5TMZO06DlK4onrJ687bPp2GE-fynd7ADPdf1ek3cXbeaFApVNp4w-i8zr7IVugQohn01i_jnkymw4UN-acoIzX2sGYhgDm6le1jyfv28bQ_Z5hT0rFNlPfGyK0kkPYUTxZ4ZCKpCYJT9C1nH58Yu4xFk4VR1zhULegjCCd4",
  "x5c": [
    "MIIDfDCCAmSgAwIBAgIJANWAkzF7PA8/MA0GCSqGSIb3DQEBCwUAMFUxCzAJBgNVBAYTAlVTMQswCQYDVQQIEwJDQTEQMA4GA1UEChMHY2VydGlnbzEQMA4GA1UECxMHZXhhbXBsZTEVMBMGA1UEAxMMZXhhbXBsZS1sZWFmMB4XDTE2MDYxMDIyMTQxMVoXDTIzMDQxNTIyMTQxMVowVTELMAkGA1UEBhMCVVMxCzAJBgNVBAgTAkNBMRAwDgYDVQQKEwdjZXJ0aWdvMRAwDgYDVQQLEwdleGFtcGxlMRUwEwYDVQQDEwxleGFtcGxlLWxlYWYwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC7stSvfQyGuHw3v34fisqIdDXberrFoFk9ht/WdXgYzX2uLNKdsR/J5sbWSl8K/5djpzj31eIzqU69w8v7SChM5x9bouDsABHz3kZucx5cSafEgJojysBkcrq3VY+aJanzbL+qErYX+lhRpPcZK6JMWIwar8Y3B2la4yWwieecw2/WfEVvG0M/DOYKnR8QHFsfl3US1dnBM84czKPyt9r40gDk2XiH/lGts5a94rAGvbr8IMCtq0mA5aH3Fx3mDSi3+4MZwygCAHrF5O5iSV9rEI+m2+7j2S+jHDUnvV+nqcpb9m6ENECnYX8FD2KcqlOjTmw8smDy09N2Np6i464lAgMBAAGjTzBNMB0GA1UdJQQWMBQGCCsGAQUFBwMCBggrBgEFBQcDATAsBgNVHREEJTAjhwR/AAABhxAAAAAAAAAAAAAAAAAAAAABgglsb2NhbGhvc3QwDQYJKoZIhvcNAQELBQADggEBAGM4aa/qrURUweZBIwZYv8O9b2+r4l0HjGAh982/B9sMlM05kojyDCUGvj86z18Lm8mKr4/y+i0nJ+vDIksEvfDuzw5ALAXGcBzPJKtICUf7LstA/n9NNpshWz0kld9ylnB5mbUzSFDncVyeXkEf5sGQXdIIZT9ChRBoiloSaa7dvBVCcsX1LGP2LWqKtD+7nUnw5qCwtyAVT8pthEUxFTpywoiJS5ZdzeEx8MNGvUeLFj2kleqPF78EioEQlSOxViCuctEtnQuPcDLHNFr10byTZY9roObiqdsJLMVvb2XliJjAqaPa9AkYwGE6xHw2ispwg64Rse0+AtKups19WIU="
  ],
  "x5t": "BhJU_fcg8sDkvT8zOaL-U1C",
  "x5t#S256": "IDJKS5LxImjvmuAl_Vx50Vj_dFdACSGW6DU8ADF"
}`)

	// Mismatched (leaf has different sum).
	mismatchedThumbprints := []byte(`{
  "kty": "RSA",
  "kid": "bar",
  "alg": "foo",
  "n": "wN3v274Fr7grvZdXirEGkHlhYKh72gP-46MxQilMgANi6EaX2m0mYiMC60X1UmOhQNoVW0ItthMME-CGh7haA_Jeou_L6-EVOz-7lGu_J06VRl-mgkQZO0sYSkRY8Rsu7TW-pgnWWwZjSdgxN2gq7DvjjC4RLroV94Lgrb2Qwx6J5bZNOfj3pHmEWZ_eRFEH73Ct5RxwUKtNKx_XAmodZn9oFXBlN7F2Js-4DO-8UgbS7ALkTmhDzClT1GPfdLMusmXw4BXyV72vBOWrbUTdwk4pG8ahPQ0cGQ1ubaAmro_k3Bxg06voWPhXx7ALrpzmZCzr6YY-c5Y5rku4qXh-HQ",
  "e": "AQAB",
  "d": "RRM3xMvZ3YVopQ5_G_0rDLNsXOH6-apUr9LS4Y9JBtAvrGEcIe7VwHApq3ny0v870a5J19Vr6boIqVXQ2Or90kwL-O9JacHDiOTamd29KKbMb9fyGtWo88OBf5fbAv9pXyvQjEcZrqArD1eOyPlV5iXM6XfWT5X2KB-HuLIcFsVJSEb0yw943dEhZKkv2fySlVtKEhji2CfkMWP438G8auxwFPNIXmuvA1xvcAepOiI9I1Wy17txLOQg8MYBl98F7mxPUMpL3jm8-CSuxpknucFuFIrqIsbGmukSNp14APcu7bN0cJW5uVW-XtGbuioJkPjU2YJgfhIeMI8kuny5QQ",
  "p": "yRNzbsreZK9MqJgbVsbl7SX2MyyJW_JnFKGdyrXzMqCtzRS7XJ9L3SwdDG_ERgSCkT9PP2dax9fS7RghHNJIU_NlPnJqzBPvPyzbjho7hcGYGDU2UO8E3SBP1WKm1SnlYhm1uHwrHudAO0D5jhVYQfRwem-zX3QibrsxEyxSELM",
  "q": "9Yx0zzrhSxdE8ubryZfOyOw6cSbUdyCMgY3IFmEdb_UDZOQNMDCFj2RS1g6yFGKuaFqnL9ZRnmprikf20w-mu-LtLU_l0eK4U7pbAoB--pxFP_O6Yk3ZBu_YJ3FpimyX1v4OVZT-JOU_caKiTrPnlw3P7KbEc9iu_bOc8dE-_e8",
  "dp": "GwiFbXDS44B58vS4QDtvcCm5Zvnm4bi-SRTNbRJ3Rug5Vagi5Hn6LhsfMKvaHHvAvhxf4CtaFiIbFos28HQJC1he1T12xEct1DWIsxstw3bapu6IhesMoVoVwZ-IxIHkeALy3oG7HmWCyjSbGJIgEoX1lVBtMjkf4_lAyM4dnmc",
  "dq": "XYtXyMbOo3PG8Z6lfxRVU9gi346CbKu6u3RPIK94rnkyBNKYb55ck2cN47yPfRKnDNxUSvYj--zg8To_PuL8iyGFZ7jDffUYcdVR7J8VQNYdz6JDhEXSA0GGIGilY3XBVsdMoK_1Lgsj41-o48DH3pUFfEuAFf4blE1D4h_sFoM",
  "qi": "CN3q5TMZO06DlK4onrJ687bPp2GE-fynd7ADPdf1ek3cXbeaFApVNp4w-i8zr7IVugQohn01i_jnkymw4UN-acoIzX2sGYhgDm6le1jyfv28bQ_Z5hT0rFNlPfGyK0kkPYUTxZ4ZCKpCYJT9C1nH58Yu4xFk4VR1zhULegjCCd4",
  "x5c": [
    "MIIDfDCCAmSgAwIBAgIJANWAkzF7PA8/MA0GCSqGSIb3DQEBCwUAMFUxCzAJBgNVBAYTAlVTMQswCQYDVQQIEwJDQTEQMA4GA1UEChMHY2VydGlnbzEQMA4GA1UECxMHZXhhbXBsZTEVMBMGA1UEAxMMZXhhbXBsZS1sZWFmMB4XDTE2MDYxMDIyMTQxMVoXDTIzMDQxNTIyMTQxMVowVTELMAkGA1UEBhMCVVMxCzAJBgNVBAgTAkNBMRAwDgYDVQQKEwdjZXJ0aWdvMRAwDgYDVQQLEwdleGFtcGxlMRUwEwYDVQQDEwxleGFtcGxlLWxlYWYwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC7stSvfQyGuHw3v34fisqIdDXberrFoFk9ht/WdXgYzX2uLNKdsR/J5sbWSl8K/5djpzj31eIzqU69w8v7SChM5x9bouDsABHz3kZucx5cSafEgJojysBkcrq3VY+aJanzbL+qErYX+lhRpPcZK6JMWIwar8Y3B2la4yWwieecw2/WfEVvG0M/DOYKnR8QHFsfl3US1dnBM84czKPyt9r40gDk2XiH/lGts5a94rAGvbr8IMCtq0mA5aH3Fx3mDSi3+4MZwygCAHrF5O5iSV9rEI+m2+7j2S+jHDUnvV+nqcpb9m6ENECnYX8FD2KcqlOjTmw8smDy09N2Np6i464lAgMBAAGjTzBNMB0GA1UdJQQWMBQGCCsGAQUFBwMCBggrBgEFBQcDATAsBgNVHREEJTAjhwR/AAABhxAAAAAAAAAAAAAAAAAAAAABgglsb2NhbGhvc3QwDQYJKoZIhvcNAQELBQADggEBAGM4aa/qrURUweZBIwZYv8O9b2+r4l0HjGAh982/B9sMlM05kojyDCUGvj86z18Lm8mKr4/y+i0nJ+vDIksEvfDuzw5ALAXGcBzPJKtICUf7LstA/n9NNpshWz0kld9ylnB5mbUzSFDncVyeXkEf5sGQXdIIZT9ChRBoiloSaa7dvBVCcsX1LGP2LWqKtD+7nUnw5qCwtyAVT8pthEUxFTpywoiJS5ZdzeEx8MNGvUeLFj2kleqPF78EioEQlSOxViCuctEtnQuPcDLHNFr10byTZY9roObiqdsJLMVvb2XliJjAqaPa9AkYwGE6xHw2ispwg64Rse0+AtKups19WIU="
  ],
  "x5t": "BhJU_fcg8sDkvT8zOaL-U1ChXeX",
  "x5t#S256": "IDJKS5LxImjvmuAl_Vx50Vj_dFdACSGW6DU8ADFRdRX"
}`)

	var jwk2 JSONWebKey

	err = jwk2.UnmarshalJSON(mismatchedThumbprints)
	assert.Error(t, err, "should not unmarshal JWK with mismatched thumbprints")

	err = jwk2.UnmarshalJSON(shortThumbprints)
	assert.Error(t, err, "should not unmarshal JWK with too short thumbprints")
}

func TestKeyMismatchX509(t *testing.T) {
	x5tSHA1 := sha1.Sum(testCertificates[0].Raw)
	x5tSHA256 := sha256.Sum256(testCertificates[0].Raw)

	jwk := JSONWebKey{
		KeyID:                       "bar",
		Algorithm:                   "foo",
		Certificates:                testCertificates,
		CertificateThumbprintSHA1:   x5tSHA1[:],
		CertificateThumbprintSHA256: x5tSHA256[:],
	}

	for _, key := range []any{
		// None of these keys should match what's in the cert, so parsing should always fail.
		ecTestKey256,
		ecTestKey256.Public(),
		ecTestKey384,
		ecTestKey384.Public(),
		ecTestKey521,
		ecTestKey521.Public(),
		rsaTestKey,
		rsaTestKey.Public(),
		ed25519PrivateKey,
		ed25519PrivateKey.Public(),
	} {
		jwk.Key = key
		raw, _ := jwk.MarshalJSON()

		var jwk2 JSONWebKey

		err := jwk2.UnmarshalJSON(raw)
		assert.Error(t, err, "should not unmarshal JWK with key/cert mismatch")
	}
}

func TestMarshalUnmarshal(t *testing.T) {
	kid := "DEADBEEF"

	for i, key := range []any{
		ecTestKey256,
		ecTestKey256.Public(),
		ecTestKey384,
		ecTestKey384.Public(),
		ecTestKey521,
		ecTestKey521.Public(),
		rsaTestKey,
		rsaTestKey.Public(),
		ed25519PrivateKey,
		ed25519PrivateKey.Public(),
	} {
		for _, use := range []string{"", "sig", "enc"} {
			jwk := JSONWebKey{Key: key, KeyID: kid, Algorithm: "foo"}
			if use != "" {
				jwk.Use = use
			}

			jsonbar, err := jwk.MarshalJSON()
			assert.NoError(t, err, "problem marshaling i=%v", i)

			var jwk2 JSONWebKey

			err = jwk2.UnmarshalJSON(jsonbar)
			require.NoError(t, err, "problem unmarshalling i=%v", i)

			jsonbar2, err := jwk2.MarshalJSON()
			require.NoError(t, err, "problem marshaling i=%v", i)

			assert.Equal(t, jsonbar2, jsonbar, "roundtrip should not lose information i=%v", i)
			assert.Equal(t, kid, jwk2.KeyID, "kid did not roundtrip JSON marshalling i=%v", i)

			assert.Equal(t, "foo", jwk2.Algorithm, "alg did not roundtrip JSON marshalling i=%v", i)

			assert.Equal(t, use, jwk2.Use, "use did not roundtrip JSON marshalling i=%v", i)
		}
	}
}

func TestMarshalNonPointer(t *testing.T) {
	type EmbedsKey struct {
		Key JSONWebKey
	}

	n := base64.RawURLEncoding.EncodeToString(rsaTestKey.N.Bytes())
	keyJSON := []byte(`{
		"e": "AQAB",
		"kty": "RSA",
		"n": "` + n + `"
	}`)

	var parsedKey JSONWebKey

	err := json.Unmarshal(keyJSON, &parsedKey)
	if !assert.NoError(t, err, "Error unmarshalling key") {
		return
	}

	ek := EmbedsKey{
		Key: parsedKey,
	}

	out, err := json.Marshal(ek)
	if !assert.NoError(t, err, "Error marshalling JSON") {
		return
	}

	expected := "{\"Key\":{\"kty\":\"RSA\",\"n\":\"" + n + "\",\"e\":\"AQAB\"}}"
	assert.Equal(t, expected, string(out), "Failed to marshal embedded non-pointer JWK properly: %v", string(out))
}

func TestMarshalUnmarshalInvalid(t *testing.T) {
	// Make an invalid curve coordinate by creating a byte array that is one
	// byte too large, and setting the first byte to 1 (otherwise it's just zero).
	invalidCoord := make([]byte, curveSize(ecTestKey256.Curve)+1)
	invalidCoord[0] = 1

	keys := []any{
		// Empty keys.
		&rsa.PrivateKey{},
		&ecdsa.PrivateKey{},
		// Invalid keys.
		&ecdsa.PrivateKey{
			PublicKey: ecdsa.PublicKey{
				// Missing values in pub key.
				Curve: elliptic.P256(),
			},
		},
		&ecdsa.PrivateKey{
			PublicKey: ecdsa.PublicKey{
				// Invalid curve.
				Curve: nil,
				X:     ecTestKey256.X,
				Y:     ecTestKey256.Y,
			},
		},
		&ecdsa.PrivateKey{
			// Valid pub key, but missing priv key values.
			PublicKey: ecTestKey256.PublicKey,
		},
		&ecdsa.PrivateKey{
			// Invalid pub key, values too large.
			PublicKey: ecdsa.PublicKey{
				Curve: ecTestKey256.Curve,
				X:     big.NewInt(0).SetBytes(invalidCoord),
				Y:     big.NewInt(0).SetBytes(invalidCoord),
			},
			D: ecTestKey256.D,
		},
		nil,
	}

	for i, key := range keys {
		jwk := JSONWebKey{Key: key}
		_, err := jwk.MarshalJSON()
		assert.Error(t, err, "managed to serialize invalid key i=%v", i)
	}
}

func TestWebKeyVectorsInvalid(t *testing.T) {
	keys := []string{
		// Invalid JSON.
		"{X",
		// Empty key.
		"{}",
		// Invalid RSA keys.
		`{"kty":"RSA"}`,
		`{"kty":"RSA","e":""}`,
		`{"kty":"RSA","e":"XXXX"}`,
		`{"kty":"RSA","d":"XXXX"}`,
		// Invalid EC keys.
		`{"kty":"EC","crv":"ABC"}`,
		`{"kty":"EC","crv":"P-256"}`,
		`{"kty":"EC","crv":"P-256","d":"XXX"}`,
		`{"kty":"EC","crv":"ABC","d":"dGVzdA","x":"dGVzdA"}`,
		`{"kty":"EC","crv":"P-256","d":"dGVzdA","x":"dGVzdA"}`,
	}

	for _, key := range keys {
		var jwk2 JSONWebKey

		err := jwk2.UnmarshalJSON([]byte(key))
		assert.Error(t, err, "managed to parse invalid key: %v", key)
	}
}

// TestJWKUnsupported checks for an error when parsing a JWK with an unsupported key type.
func TestJWKUnsupported(t *testing.T) {
	var jwk JSONWebKey

	err := jwk.UnmarshalJSON([]byte(`{"kty": "XXX"}`))
	assert.Same(t, ErrUnsupportedKeyType, err, "expected ErrUnsupportedKeyType, got: %v", err)
}

// RFC 7517 Sections 4.2 and 4.4.
func TestSingleJWKUseAndAlgorithmAreEnforced(t *testing.T) {
	macKey := bytes.Repeat([]byte{1}, 32)
	kekKey := bytes.Repeat([]byte{2}, 16)

	signer, err := NewSigner(SigningKey{Algorithm: HS256, Key: macKey}, nil)
	require.NoError(t, err)

	jws, err := signer.Sign([]byte("payload"))
	require.NoError(t, err)

	encrypter, err := NewEncrypter(A128GCM, Recipient{Algorithm: A128KW, Key: kekKey}, nil)
	require.NoError(t, err)

	jwe, err := encrypter.Encrypt([]byte("payload"))
	require.NoError(t, err)

	testCases := []struct {
		name    string
		wantErr bool
	}{
		{"Unrestricted", false},
		{"Matching", false},
		{"WrongUse", true},
		{"WrongAlgorithm", true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sigKey := JSONWebKey{Key: macKey}
			encKey := JSONWebKey{Key: kekKey}

			switch tc.name {
			case "Matching":
				sigKey.Use, sigKey.Algorithm = jwkUseSignature, string(HS256)
				encKey.Use, encKey.Algorithm = jwkUseEncryption, string(A128KW)
			case "WrongUse":
				sigKey.Use, encKey.Use = jwkUseEncryption, jwkUseSignature
			case "WrongAlgorithm":
				sigKey.Algorithm, encKey.Algorithm = string(HS384), string(A256KW)
			}

			check := func(op string, err error) {
				t.Helper()

				if tc.wantErr {
					assert.ErrorIs(t, err, ErrUnsuitableKey, "%s: got %v, want %v", op, err, ErrUnsuitableKey)
				} else if err != nil {
					assert.Failf(t, "unexpected result", "%s: %v", op, err)
				}
			}

			for _, key := range []any{sigKey, &sigKey} {
				_, err := NewSigner(SigningKey{Algorithm: HS256, Key: key}, nil)
				check("NewSigner", err)

				_, err = jws.Verify(key)
				check("Verify", err)
			}

			for _, key := range []any{encKey, &encKey} {
				_, err := NewEncrypter(A128GCM, Recipient{Algorithm: A128KW, Key: key}, nil)
				check("NewEncrypter", err)

				_, err = NewMultiEncrypter(A128GCM, []Recipient{{Algorithm: A128KW, Key: key}}, nil)
				check("NewMultiEncrypter", err)

				_, err = jwe.Decrypt(key)
				check("Decrypt", err)
			}
		})
	}

	dirKey := JSONWebKey{Key: kekKey, Use: jwkUseSignature}

	_, err = NewEncrypter(A128GCM, Recipient{Algorithm: DIRECT, Key: dirKey}, nil)
	assert.ErrorIs(t, err, ErrUnsuitableKey, "NewEncrypter(dir): got %v, want %v", err, ErrUnsuitableKey)
}

// RFC 7517 Section 4.4 and RFC 7518 Section 4.5: a key used with "dir" is the content encryption key, so its "alg" may be
// the "enc" of the message.
func TestDirectKeyWithContentEncryptionAlgorithm(t *testing.T) {
	key := JSONWebKey{Key: bytes.Repeat([]byte{1}, 32), KeyID: "k", Algorithm: string(A256GCM)}

	encrypter, err := NewEncrypter(A256GCM, Recipient{Algorithm: DIRECT, Key: key}, nil)
	require.NoError(t, err)

	obj, err := encrypter.Encrypt([]byte("plaintext"))
	require.NoError(t, err)

	for _, k := range []any{key, &key, JSONWebKeySet{Keys: []JSONWebKey{key}}} {
		plaintext, err := obj.Decrypt(k)
		require.NoError(t, err)
		assert.Equal(t, "plaintext", string(plaintext))

		_, _, plaintext, err = obj.DecryptMulti(k)
		require.NoError(t, err)
		assert.Equal(t, "plaintext", string(plaintext))
	}

	// A128CBC-HS256 has a key of the same size.
	other := key
	other.Algorithm = string(A128CBC_HS256)

	_, err = NewEncrypter(A256GCM, Recipient{Algorithm: DIRECT, Key: other}, nil)
	assert.ErrorIs(t, err, ErrUnsuitableKey)

	_, err = obj.Decrypt(other)
	assert.ErrorIs(t, err, ErrUnsuitableKey)

	_, err = obj.Decrypt(JSONWebKeySet{Keys: []JSONWebKey{other}})
	assert.ErrorIs(t, err, ErrJWKSKidNotFound)

	// Other algorithms do not encrypt the content with the key.
	_, err = NewEncrypter(A256GCM, Recipient{Algorithm: A256KW, Key: key}, nil)
	assert.ErrorIs(t, err, ErrUnsuitableKey)

	encrypter, err = NewEncrypter(A256GCM, Recipient{Algorithm: A256KW, Key: key.Key}, nil)
	require.NoError(t, err)
	obj, err = encrypter.Encrypt([]byte("plaintext"))
	require.NoError(t, err)
	_, err = obj.Decrypt(key)
	assert.ErrorIs(t, err, ErrUnsuitableKey)
}

// RFC 7518 Sections 2, 6.3.1.1 and 6.3.1.2.
func TestUnmarshalRSAJWKRejectsLeadingZeroOctets(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	padded := func(b []byte) string {
		return base64.RawURLEncoding.EncodeToString(append([]byte{0}, b...))
	}

	testCases := []struct {
		name   string
		key    any
		member string
		value  string
	}{
		{"PublicN", &key.PublicKey, "n", padded(key.N.Bytes())},
		{"PublicE", &key.PublicKey, "e", padded(big.NewInt(int64(key.E)).Bytes())},
		{"PrivateN", key, "n", padded(key.N.Bytes())},
		{"PrivateE", key, "e", padded(big.NewInt(int64(key.E)).Bytes())},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := (&JSONWebKey{Key: tc.key}).MarshalJSON()
			require.NoError(t, err)

			var members map[string]any

			require.NoError(t, json.Unmarshal(raw, &members))

			var jwk JSONWebKey

			require.NoError(t, jwk.UnmarshalJSON(raw))

			members[tc.member] = tc.value

			raw, err = json.Marshal(members)
			require.NoError(t, err)

			err = jwk.UnmarshalJSON(raw)
			assert.Error(t, err, "UnmarshalJSON accepted %s with a leading zero octet", tc.member)
		})
	}
}

func TestMarshalECPrivateKeyRejectsDOutOfRange(t *testing.T) {
	testCases := []struct {
		name string
		d    *big.Int
	}{
		{"TooLong", new(big.Int).Lsh(big.NewInt(1), 300)},
		{"Zero", big.NewInt(0)},
		{"Negative", new(big.Int).Neg(ecTestKey256.D)},
		{"Order", elliptic.P256().Params().N},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			key := &ecdsa.PrivateKey{PublicKey: ecTestKey256.PublicKey, D: tc.d}

			_, err := (&JSONWebKey{Key: key}).MarshalJSON()
			assert.Error(t, err, "MarshalJSON accepted an out of range d")
		})
	}
}

// RFC 7517 Section 4.7.
func TestParseCertificateChainRequiresCanonicalBase64(t *testing.T) {
	var der []byte

	for serial := int64(1); len(der)%3 == 0; serial++ {
		template := &x509.Certificate{SerialNumber: big.NewInt(serial)}

		var err error

		der, err = x509.CreateCertificate(rand.Reader, template, template, &ecTestKey256.PublicKey, ecTestKey256)
		require.NoError(t, err)
	}

	encoded := base64.StdEncoding.EncodeToString(der)

	_, err := parseCertificateChain([]string{encoded}, Limits{})
	require.NoError(t, err)

	last := strings.TrimRight(encoded, "=")
	pad := encoded[len(last):]

	var nonCanonical string

	for _, c := range "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" {
		candidate := last[:len(last)-1] + string(c) + pad
		if decoded, err := base64.StdEncoding.DecodeString(candidate); err == nil && candidate != encoded && bytes.Equal(decoded, der) {
			nonCanonical = candidate

			break
		}
	}

	require.NotEqual(t, "", nonCanonical, "no non-canonical encoding of the certificate was found")

	testCases := map[string]string{
		"LineBreak":         encoded[:64] + "\n" + encoded[64:],
		"CarriageReturn":    encoded[:64] + "\r\n" + encoded[64:],
		"NonCanonicalFinal": nonCanonical,
	}

	for name, value := range testCases {
		t.Run(name, func(t *testing.T) {
			_, err := parseCertificateChain([]string{value}, Limits{})
			assert.Error(t, err, "parseCertificateChain accepted a non-canonical encoding")
		})
	}
}

// RFC 7517 Section 4.3.
func TestJWKKeyOps(t *testing.T) {
	raw, err := (&JSONWebKey{Key: &ecTestKey256.PublicKey}).MarshalJSON()
	require.NoError(t, err)

	var members map[string]any

	require.NoError(t, json.Unmarshal(raw, &members))

	testCases := []struct {
		name   string
		use    string
		keyOps []any
		valid  bool
	}{
		{"Signing", "sig", []any{"sign", "verify"}, true},
		{"Encryption", "enc", []any{"encrypt", "decrypt", "wrapKey", "unwrapKey", "deriveKey", "deriveBits"}, true},
		{"WithoutUse", "", []any{"verify"}, true},
		{"Unregistered", "sig", []any{"verify", "attest"}, true},
		{"UnregisteredUse", "attest", []any{"sign"}, true},
		{"SigningKeyForEncryption", "sig", []any{"encrypt"}, false},
		{"EncryptionKeyForSigning", "enc", []any{"sign"}, false},
		{"Duplicate", "", []any{"verify", "verify"}, false},
		{"Empty", "", []any{}, false},
		{"NullValue", "", []any{"verify", nil}, false},
		{"EmptyValue", "", []any{""}, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			delete(members, "use")

			if tc.use != "" {
				members["use"] = tc.use
			}

			members["key_ops"] = tc.keyOps

			input, err := json.Marshal(members)
			require.NoError(t, err)

			var jwk JSONWebKey

			err = jwk.UnmarshalJSON(input)
			if !tc.valid {
				assert.Error(t, err, "UnmarshalJSON accepted key_ops which RFC 7517 Section 4.3 does not permit")

				keyOps := make([]string, len(tc.keyOps))
				for i, op := range tc.keyOps {
					keyOps[i], _ = op.(string)
				}

				_, err = (JSONWebKey{Key: &ecTestKey256.PublicKey, Use: tc.use, KeyOps: keyOps}).MarshalJSON()
				assert.Error(t, err, "MarshalJSON accepted key_ops which RFC 7517 Section 4.3 does not permit")

				return
			}

			require.NoError(t, err)

			output, err := jwk.MarshalJSON()
			require.NoError(t, err)

			var got map[string]any

			require.NoError(t, json.Unmarshal(output, &got))

			assert.Equal(t, tc.keyOps, got["key_ops"])
		})
	}
}

// RFC 7517 Section 4.3.
func TestJWKKeyOpsAreEnforced(t *testing.T) {
	macKey := bytes.Repeat([]byte{1}, 32)
	kekKey := bytes.Repeat([]byte{2}, 16)

	signer, err := NewSigner(SigningKey{Algorithm: HS256, Key: macKey}, nil)
	require.NoError(t, err)

	jws, err := signer.Sign([]byte("payload"))
	require.NoError(t, err)

	encrypter, err := NewEncrypter(A128GCM, Recipient{Algorithm: A128KW, Key: kekKey}, nil)
	require.NoError(t, err)

	jwe, err := encrypter.Encrypt([]byte("payload"))
	require.NoError(t, err)

	testCases := []struct {
		name                           string
		keyOps                         []string
		sign, verify, encrypt, decrypt bool
	}{
		{"Signing", []string{"sign", "verify"}, true, true, false, false},
		{"VerifyOnly", []string{"verify"}, false, true, false, false},
		{"SignOnly", []string{"sign"}, true, false, false, false},
		{"KeyWrapping", []string{"wrapKey", "unwrapKey"}, false, false, true, true},
		{"UnwrapOnly", []string{"unwrapKey"}, false, false, false, true},
		{"Encryption", []string{"encrypt", "decrypt"}, false, false, false, false},
		{"Unregistered", []string{"attest"}, false, false, false, false},
		{"EmptyList", []string{}, false, false, false, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			check := func(op string, want bool, err error) {
				t.Helper()

				if want && err != nil {
					assert.Failf(t, "unexpected result", "%s: %v", op, err)
				} else if !want && !errors.Is(err, ErrUnsuitableKey) {
					assert.Failf(t, "unexpected result", "%s: got %v, want %v", op, err, ErrUnsuitableKey)
				}
			}

			sigKey := JSONWebKey{Key: macKey, KeyOps: tc.keyOps}
			encKey := JSONWebKey{Key: kekKey, KeyOps: tc.keyOps}

			_, err := NewSigner(SigningKey{Algorithm: HS256, Key: sigKey}, nil)
			check("NewSigner", tc.sign, err)

			_, err = jws.Verify(sigKey)
			check("Verify", tc.verify, err)

			_, err = NewEncrypter(A128GCM, Recipient{Algorithm: A128KW, Key: encKey}, nil)
			check("NewEncrypter", tc.encrypt, err)

			_, err = jwe.Decrypt(encKey)
			check("Decrypt", tc.decrypt, err)
		})
	}
}

// RFC 7517 Section 4.3.
func TestJWKKeyOpsFollowTheKeyManagementAlgorithm(t *testing.T) {
	kek := bytes.Repeat([]byte{2}, 16)

	testCases := []struct {
		alg              KeyAlgorithm
		encKey, decKey   any
		encrypt, decrypt string
	}{
		{DIRECT, kek, kek, "encrypt", "decrypt"},
		{A128KW, kek, kek, "wrapKey", "unwrapKey"},
		{A128GCMKW, kek, kek, "wrapKey", "unwrapKey"},
		{RSA_OAEP, &rsaTestKey.PublicKey, rsaTestKey, "wrapKey", "unwrapKey"},
		{RSA_OAEP_384, &rsaTestKey.PublicKey, rsaTestKey, "wrapKey", "unwrapKey"},
		{RSA_OAEP_512, &rsaTestKey.PublicKey, rsaTestKey, "wrapKey", "unwrapKey"},
		{ECDH_ES, &ecTestKey256.PublicKey, ecTestKey256, "deriveKey", "deriveKey"},
		{ECDH_ES_A128KW, &ecTestKey256.PublicKey, ecTestKey256, "deriveKey", "deriveKey"},
		{PBES2_HS256_A128KW, []byte("password"), []byte("password"), "deriveKey", "deriveKey"},
	}

	ops := []string{"encrypt", "decrypt", "wrapKey", "unwrapKey", "deriveKey"}

	for _, tc := range testCases {
		t.Run(string(tc.alg), func(t *testing.T) {
			recipient := Recipient{Algorithm: tc.alg, Key: tc.encKey}
			if tc.alg == PBES2_HS256_A128KW {
				recipient.PBES2Count = 1000
			}

			encrypter, err := NewEncrypter(A128GCM, recipient, nil)
			require.NoError(t, err)

			jwe, err := encrypter.Encrypt([]byte("payload"))
			require.NoError(t, err)

			for _, op := range ops {
				recipient.Key = JSONWebKey{Key: tc.encKey, KeyOps: []string{op}}

				_, err = NewEncrypter(A128GCM, recipient, nil)
				assert.Equal(t, (op == tc.encrypt), (err == nil), "NewEncrypter with key_ops %q: got %v", op, err)

				_, err = jwe.Decrypt(JSONWebKey{Key: tc.decKey, KeyOps: []string{op}})
				assert.Equal(t, (op == tc.decrypt), (err == nil), "Decrypt with key_ops %q: got %v", op, err)
			}
		})
	}
}

// RFC 7517 Section 4.7, RFC 7518 Sections 6.2.1 and 6.3.2, and RFC 8037 Section 2.
func TestMarshalJWKRejectsKeysUnmarshalRejects(t *testing.T) {
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{SerialNumber: big.NewInt(1)}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &otherKey.PublicKey, otherKey)
	require.NoError(t, err)

	otherCert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	_, edOther, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	edMismatched := ed25519.PrivateKey(append(append([]byte{}, ed25519PrivateKey.Seed()...), edOther[32:]...))

	offCurve := &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(2)}

	negativeX := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).Neg(ecTestKey256.X), Y: ecTestKey256.Y}

	partialCRT := &rsa.PrivateKey{
		PublicKey:   rsaTestKey.PublicKey,
		D:           rsaTestKey.D,
		Primes:      rsaTestKey.Primes,
		Precomputed: rsa.PrecomputedValues{Dp: rsaTestKey.Precomputed.Dp},
	}

	negativeD := &rsa.PrivateKey{
		PublicKey: rsaTestKey.PublicKey,
		D:         new(big.Int).Neg(rsaTestKey.D),
		Primes:    rsaTestKey.Primes,
	}

	testCases := map[string]JSONWebKey{
		"CertificateForAnotherKey":        {Key: &ecTestKey256.PublicKey, Certificates: []*x509.Certificate{otherCert}},
		"CertificateForSymmetricKey":      {Key: bytes.Repeat([]byte{1}, 32), Certificates: []*x509.Certificate{otherCert}},
		"EmptySymmetricKey":               {Key: []byte{}},
		"NilSymmetricKey":                 {Key: []byte(nil)},
		"PartialCRTValues":                {Key: partialCRT},
		"NegativeRSAPrivateExponent":      {Key: negativeD},
		"MismatchedEd25519Halves":         {Key: edMismatched},
		"ECPointNotOnCurve":               {Key: offCurve},
		"ECPrivatePointNotOnCurve":        {Key: &ecdsa.PrivateKey{PublicKey: *offCurve, D: big.NewInt(5)}},
		"NegativeECCoordinate":            {Key: negativeX},
		"ECPrivateKeyForAnotherPoint":     {Key: &ecdsa.PrivateKey{PublicKey: otherKey.PublicKey, D: ecTestKey256.D}},
		"RSAPrivateExponentForAnotherKey": {Key: &rsa.PrivateKey{PublicKey: rsaTestKey.PublicKey, D: new(big.Int).Add(rsaTestKey.D, big.NewInt(2)), Primes: rsaTestKey.Primes}},
	}

	for name, jwk := range testCases {
		t.Run(name, func(t *testing.T) {
			out, err := jwk.MarshalJSON()
			assert.Error(t, err, "MarshalJSON wrote %s", out)
		})
	}

	_, err = (JSONWebKey{Key: otherKey, Certificates: []*x509.Certificate{otherCert}}).MarshalJSON()
	assert.NoError(t, err, "MarshalJSON rejected a key with its own certificate")
}

func TestJWKValidRejectsInconsistentKeys(t *testing.T) {
	_, edOther, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	edMismatched := ed25519.PrivateKey(append(append([]byte{}, ed25519PrivateKey.Seed()...), edOther[32:]...))
	offCurve := &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(2)}

	keys := map[string]any{
		"MismatchedEd25519Halves":         edMismatched,
		"ECPointNotOnCurve":               offCurve,
		"ECPrivatePointNotOnCurve":        &ecdsa.PrivateKey{PublicKey: *offCurve, D: big.NewInt(5)},
		"ECPrivateKeyForAnotherPoint":     &ecdsa.PrivateKey{PublicKey: ecTestKey384.PublicKey, D: new(big.Int).Add(ecTestKey384.D, big.NewInt(1))},
		"RSAPrivateExponentForAnotherKey": &rsa.PrivateKey{PublicKey: rsaTestKey.PublicKey, D: new(big.Int).Add(rsaTestKey.D, big.NewInt(2)), Primes: rsaTestKey.Primes},
		"RSAPartialCRTValues":             &rsa.PrivateKey{PublicKey: rsaTestKey.PublicKey, D: rsaTestKey.D, Primes: rsaTestKey.Primes, Precomputed: rsa.PrecomputedValues{Dp: rsaTestKey.Precomputed.Dp}},
	}

	for name, key := range keys {
		t.Run(name, func(t *testing.T) {
			jwk := JSONWebKey{Key: key}

			assert.False(t, jwk.Valid(), "Valid reported an inconsistent key as valid")

			_, err := jwk.Thumbprint(crypto.SHA256)
			assert.Error(t, err, "Thumbprint computed a thumbprint for an inconsistent key")
		})
	}
}

// RFC 7518 Section 6.3.1.2 and RFC 8017 Section 3.1.
func TestRSAJWKRejectsInvalidExponent(t *testing.T) {
	for _, e := range []int{1, 2, 4, 65536} {
		t.Run(fmt.Sprint(e), func(t *testing.T) {
			pub := &rsa.PublicKey{N: rsaTestKey.N, E: e}
			jwk := JSONWebKey{Key: pub}

			assert.False(t, jwk.Valid(), "Valid reported the key as valid")

			_, err := jwk.MarshalJSON()
			assert.Error(t, err, "MarshalJSON accepted the key")

			_, err = jwk.Thumbprint(crypto.SHA256)
			assert.Error(t, err, "Thumbprint accepted the key")

			input := `{"kty":"RSA","n":"` + base64.RawURLEncoding.EncodeToString(rsaTestKey.N.Bytes()) +
				`","e":"` + base64.RawURLEncoding.EncodeToString(big.NewInt(int64(e)).Bytes()) + `"}`

			err = jwk.UnmarshalJSON([]byte(input))
			assert.Error(t, err, "UnmarshalJSON accepted the key")
		})
	}

	input := `{"kty":"RSA","n":"` + base64.RawURLEncoding.EncodeToString(rsaTestKey.N.Bytes()) +
		`","e":"` + base64.RawURLEncoding.EncodeToString(big.NewInt(1<<31).Bytes()) + `"}`

	var jwk JSONWebKey

	err := jwk.UnmarshalJSON([]byte(input))
	assert.Error(t, err, "UnmarshalJSON accepted an exponent of 2^31")
}

// Test vectors from RFC 7520.
var cookbookJWKs = []string{
	// EC Public.
	stripWhitespace(`{
     "kty": "EC",
     "kid": "bilbo.baggins@hobbiton.example",
     "use": "sig",
     "crv": "P-521",
     "x": "AHKZLLOsCOzz5cY97ewNUajB957y-C-U88c3v13nmGZx6sYl_oJXu9
         A5RkTKqjqvjyekWF-7ytDyRXYgCF5cj0Kt",
     "y": "AdymlHvOiLxXkEhayXQnNCvDX4h9htZaCJN34kfmC6pV5OhQHiraVy
         SsUdaQkAgDPrwQrJmbnX9cwlGfP-HqHZR1"
   }`),

	// ED Private.
	stripWhitespace(`{
     "kty": "OKP",
     "crv": "Ed25519",
     "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
     "d": "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"
   }`),

	// EC Private.
	stripWhitespace(`{
     "kty": "EC",
     "kid": "bilbo.baggins@hobbiton.example",
     "use": "sig",
     "crv": "P-521",
     "x": "AHKZLLOsCOzz5cY97ewNUajB957y-C-U88c3v13nmGZx6sYl_oJXu9
           A5RkTKqjqvjyekWF-7ytDyRXYgCF5cj0Kt",
     "y": "AdymlHvOiLxXkEhayXQnNCvDX4h9htZaCJN34kfmC6pV5OhQHiraVy
           SsUdaQkAgDPrwQrJmbnX9cwlGfP-HqHZR1",
     "d": "AAhRON2r9cqXX1hg-RoI6R1tX5p2rUAYdmpHZoC1XNM56KtscrX6zb
           KipQrCW9CGZH3T4ubpnoTKLDYJ_fF3_rJt"
   }`),

	// RSA Public.
	stripWhitespace(`{
     "kty": "RSA",
     "kid": "bilbo.baggins@hobbiton.example",
     "use": "sig",
     "n": "n4EPtAOCc9AlkeQHPzHStgAbgs7bTZLwUBZdR8_KuKPEHLd4rHVTeT
         -O-XV2jRojdNhxJWTDvNd7nqQ0VEiZQHz_AJmSCpMaJMRBSFKrKb2wqV
         wGU_NsYOYL-QtiWN2lbzcEe6XC0dApr5ydQLrHqkHHig3RBordaZ6Aj-
         oBHqFEHYpPe7Tpe-OfVfHd1E6cS6M1FZcD1NNLYD5lFHpPI9bTwJlsde
         3uhGqC0ZCuEHg8lhzwOHrtIQbS0FVbb9k3-tVTU4fg_3L_vniUFAKwuC
         LqKnS2BYwdq_mzSnbLY7h_qixoR7jig3__kRhuaxwUkRz5iaiQkqgc5g
         HdrNP5zw",
     "e": "AQAB"
   }`),

	// RSA Private.
	stripWhitespace(`{"kty":"RSA",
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
           Yu_neotgQ0hzbI5gry7ajdYy9-2lNx_76aBZoOUu9HCJ-UsfSOI8"}`),

	// X.509 Certificate Chain.
	stripWhitespace(`{"kty":"RSA",
      "use":"sig",
      "kid":"1b94c",
      "n":"vrjOfz9Ccdgx5nQudyhdoR17V-IubWMeOZCwX_jj0hgAsz2J_pqYW08
           PLbK_PdiVGKPrqzmDIsLI7sA25VEnHU1uCLNwBuUiCO11_-7dYbsr4iJmG0Q
           u2j8DsVyT1azpJC_NG84Ty5KKthuCaPod7iI7w0LK9orSMhBEwwZDCxTWq4a
           YWAchc8t-emd9qOvWtVMDC2BXksRngh6X5bUYLy6AyHKvj-nUy1wgzjYQDwH
           MTplCoLtU-o-8SNnZ1tmRoGE9uJkBLdh5gFENabWnU5m1ZqZPdwS-qo-meMv
           VfJb6jJVWRpl2SUtCnYG2C32qvbWbjZ_jBPD5eunqsIo1vQ",
      "e":"AQAB",
      "x5c":
           ["MIIDQjCCAiqgAwIBAgIGATz/FuLiMA0GCSqGSIb3DQEBBQUAMGIxCzAJB
           gNVBAYTAlVTMQswCQYDVQQIEwJDTzEPMA0GA1UEBxMGRGVudmVyMRwwGgYD
           VQQKExNQaW5nIElkZW50aXR5IENvcnAuMRcwFQYDVQQDEw5CcmlhbiBDYW1
           wYmVsbDAeFw0xMzAyMjEyMzI5MTVaFw0xODA4MTQyMjI5MTVaMGIxCzAJBg
           NVBAYTAlVTMQswCQYDVQQIEwJDTzEPMA0GA1UEBxMGRGVudmVyMRwwGgYDV
           QQKExNQaW5nIElkZW50aXR5IENvcnAuMRcwFQYDVQQDEw5CcmlhbiBDYW1w
           YmVsbDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAL64zn8/QnH
           YMeZ0LncoXaEde1fiLm1jHjmQsF/449IYALM9if6amFtPDy2yvz3YlRij66
           s5gyLCyO7ANuVRJx1NbgizcAblIgjtdf/u3WG7K+IiZhtELto/A7Fck9Ws6
           SQvzRvOE8uSirYbgmj6He4iO8NCyvaK0jIQRMMGQwsU1quGmFgHIXPLfnpn
           fajr1rVTAwtgV5LEZ4Iel+W1GC8ugMhyr4/p1MtcIM42EA8BzE6ZQqC7VPq
           PvEjZ2dbZkaBhPbiZAS3YeYBRDWm1p1OZtWamT3cEvqqPpnjL1XyW+oyVVk
           aZdklLQp2Btgt9qr21m42f4wTw+Xrp6rCKNb0CAwEAATANBgkqhkiG9w0BA
           QUFAAOCAQEAh8zGlfSlcI0o3rYDPBB07aXNswb4ECNIKG0CETTUxmXl9KUL
           +9gGlqCz5iWLOgWsnrcKcY0vXPG9J1r9AqBNTqNgHq2G03X09266X5CpOe1
           zFo+Owb1zxtp3PehFdfQJ610CDLEaS9V9Rqp17hCyybEpOGVwe8fnk+fbEL
           2Bo3UPGrpsHzUoaGpDftmWssZkhpBJKVMJyf/RuP2SmmaIzmnw9JiSlYhzo
           4tpzd5rFXhjRbg4zW9C+2qok+2+qDM1iJ684gPHMIY8aLWrdgQTxkumGmTq
           gawR+N5MDtdPTEQ0XfIBc2cJEUyMTY5MPvACWpkA6SdS4xSvdXK3IVfOWA=="]}`),
}

// SHA-256 thumbprints of the above keys, hex-encoded.
var cookbookJWKThumbprints = []string{
	"747ae2dd2003664aeeb21e4753fe7402846170a16bc8df8f23a8cf06d3cbe793",
	"90facafea9b1556698540f70c0117a22ea37bd5cf3ed3c47093c1707282b4b89",
	"747ae2dd2003664aeeb21e4753fe7402846170a16bc8df8f23a8cf06d3cbe793",
	"f63838e96077ad1fc01c3f8405774dedc0641f558ebb4b40dccf5f9b6d66a932",
	"0fc478f8579325fcee0d4cbc6d9d1ce21730a6e97e435d6008fb379b0ebe47d4",
	"0ddb05bfedbec2070fa037324ba397396561d3425d6d69245570c261dc49dee3",
}

func TestWebKeyVectorsValid(t *testing.T) {
	for _, key := range cookbookJWKs {
		var jwk2 JSONWebKey

		err := jwk2.UnmarshalJSON([]byte(key))
		assert.NoError(t, err, "unable to parse valid key: %v", key)
	}
}

func TestEd25519Serialization(t *testing.T) {
	jwk := JSONWebKey{
		Key: ed25519PrivateKey,
	}
	serialized, _ := json.Marshal(jwk)

	var jwk2 JSONWebKey
	require.NoError(t, json.Unmarshal(serialized, &jwk2))

	assert.Equal(t,
		jwk2.Key.(ed25519.PrivateKey).Public().(ed25519.PublicKey),
		jwk.Key.(ed25519.PrivateKey).Public().(ed25519.PublicKey))
}

func TestPublicMapsKeyOpsToThePublicOperations(t *testing.T) {
	testCases := []struct {
		name string
		key  any
		have []string
		want []string
	}{
		{"Sign", ecTestKey256, []string{"sign"}, []string{"verify"}},
		{"SignAndVerify", ecTestKey256, []string{"sign", "verify"}, []string{"verify"}},
		{"VerifyAndSign", ed25519PrivateKey, []string{"verify", "sign"}, []string{"verify"}},
		{"Decrypt", rsaTestKey, []string{"decrypt"}, []string{"encrypt"}},
		{"EncryptAndDecrypt", rsaTestKey, []string{"encrypt", "decrypt"}, []string{"encrypt"}},
		{"UnwrapKey", rsaTestKey, []string{"unwrapKey"}, []string{"wrapKey"}},
		{"WrapKeyAndUnwrapKey", rsaTestKey, []string{"wrapKey", "unwrapKey"}, []string{"wrapKey"}},
		{"DeriveKey", ecTestKey256, []string{"deriveKey"}, []string{"deriveKey"}},
		{"DeriveBits", ecTestKey256, []string{"deriveBits"}, []string{"deriveBits"}},
		{"Unregistered", ecTestKey256, []string{"custom"}, []string{"custom"}},
		{"Absent", ecTestKey256, nil, nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			have := append([]string(nil), tc.have...)
			jwk := JSONWebKey{Key: tc.key, KeyOps: have}

			public := jwk.Public()

			assert.Equal(t, tc.want, public.KeyOps, "Public().KeyOps = %#v, want %#v", public.KeyOps, tc.want)

			assert.Equal(t, tc.have, jwk.KeyOps, "KeyOps of the private key changed to %#v", jwk.KeyOps)

			_, err := public.MarshalJSON()
			assert.NoError(t, err, "MarshalJSON")
		})
	}
}

func TestPublicOfAKeyWithKeyOpsCanUndoItsWork(t *testing.T) {
	signing := JSONWebKey{Key: ecTestKey256, Use: "sig", KeyOps: []string{"sign"}}

	signer, err := NewSigner(SigningKey{Algorithm: ES256, Key: signing}, nil)
	require.NoError(t, err)

	obj, err := signer.Sign([]byte("payload"))
	require.NoError(t, err)

	_, err = obj.Verify(signing.Public())
	assert.NoError(t, err, "Verify")

	decrypting := JSONWebKey{Key: rsaTestKey, Use: "enc", KeyOps: []string{"unwrapKey"}}

	encrypter, err := NewEncrypter(A128GCM, Recipient{Algorithm: RSA_OAEP_256, Key: decrypting.Public()}, nil)
	require.NoError(t, err, "NewEncrypter")

	encrypted, err := encrypter.Encrypt([]byte("payload"))
	require.NoError(t, err)

	_, err = encrypted.Decrypt(decrypting)
	assert.NoError(t, err, "Decrypt")
}

type fakeOpaqueSigner struct {
	signer crypto.Signer
}

func (f *fakeOpaqueSigner) Public() *JSONWebKey {
	return &JSONWebKey{
		Key: f.signer.Public(),
	}
}

func (f *fakeOpaqueSigner) Algs() []SignatureAlgorithm {
	panic("unexpected call to Algs")
}

func (f *fakeOpaqueSigner) SignPayload(payload []byte, alg SignatureAlgorithm) ([]byte, error) {
	panic("unexpected call to SignPayload")
}

func TestThumbprint(t *testing.T) {
	for i, key := range cookbookJWKs {
		var jwk2 JSONWebKey

		err := jwk2.UnmarshalJSON([]byte(key))
		assert.NoError(t, err, "unable to parse valid key: %v", key)

		tp, err := jwk2.Thumbprint(crypto.SHA256)
		assert.NoError(t, err, "unable to compute thumbprint: %v", key)

		tpHex := hex.EncodeToString(tp)
		if cookbookJWKThumbprints[i] != tpHex {
			assert.Failf(t, "unexpected result", "incorrect thumbprint: %v cookbookJWKThumbprints[i]=%v tpHex=%v", i, cookbookJWKThumbprints[i], tpHex)
		}

		if signer, ok := jwk2.Key.(crypto.Signer); ok {
			jwk2.Key = &fakeOpaqueSigner{signer}
			otp, err := jwk2.Thumbprint(crypto.SHA256)
			assert.NoError(t, err, "unable to compute thumbprint with an OpaqueSigner: %v", key)

			otpHex := hex.EncodeToString(otp)
			if cookbookJWKThumbprints[i] != otpHex {
				assert.Failf(t, "unexpected result", "incorrect OpaqueSigner thumbprint: %v cookbookJWKThumbprints[i]=%v otpHex=%v", i, cookbookJWKThumbprints[i], otpHex)
			}
		}
	}
}

func TestMarshalUnmarshalJWKSet(t *testing.T) {
	jwk1 := JSONWebKey{Key: rsaTestKey, KeyID: "ABCDEFG", Algorithm: "foo"}
	jwk2 := JSONWebKey{Key: rsaTestKey, KeyID: "GFEDCBA", Algorithm: "foo"}

	var set JSONWebKeySet

	set.Keys = append(set.Keys, jwk1)
	set.Keys = append(set.Keys, jwk2)

	jsonbar, err := json.Marshal(&set)
	assert.NoError(t, err, "problem marshalling set")

	var set2 JSONWebKeySet

	err = json.Unmarshal(jsonbar, &set2)
	require.NoError(t, err, "problem unmarshalling set")
	jsonbar2, err := json.Marshal(&set2)
	require.NoError(t, err, "problem marshalling set")
	assert.Equal(t, jsonbar2, jsonbar, "roundtrip should not lose information")
}

// RFC 7517 Section 5 states that implementations SHOULD ignore JWKs within a JWK Set that use "kty" (key type) values
// that are not understood by them, that are missing required members, or for which values are out of the supported
// ranges. Unusable keys must therefore not prevent the remaining keys in the set from being parsed.
func TestJWKSetUnmarshalIgnoresUnusableKeys(t *testing.T) {
	testCases := []struct {
		name string
		have string
		kids []string
		err  string
	}{
		{
			"ShouldIgnoreUnknownKeyType",
			`{"keys":[{"kty":"oct","k":"AQIDBA","kid":"first"},{"kty":"FUTURE","kid":"unknown"},{"kty":"oct","k":"BQYHCA","kid":"last"}]}`,
			[]string{"first", "last"},
			"",
		},
		{
			"ShouldIgnoreMissingKeyType",
			`{"keys":[{"kid":"absent"},{"kty":"oct","k":"AQIDBA","kid":"first"}]}`,
			[]string{"first"},
			"",
		},
		{
			"ShouldIgnoreUnknownCurve",
			`{"keys":[{"kty":"OKP","crv":"X448","x":"AQIDBA","kid":"unknown"},{"kty":"oct","k":"AQIDBA","kid":"first"}]}`,
			[]string{"first"},
			"",
		},
		{
			"ShouldIgnoreMissingRequiredMembers",
			`{"keys":[{"kty":"EC","crv":"P-256","kid":"incomplete"},{"kty":"oct","k":"AQIDBA","kid":"first"}]}`,
			[]string{"first"},
			"",
		},
		{
			"ShouldIgnoreValuesOutOfSupportedRanges",
			`{"keys":[{"kty":"EC","crv":"P-256","x":"AQIDBA","y":"BQYHCA","kid":"short"},{"kty":"oct","k":"AQIDBA","kid":"first"}]}`,
			[]string{"first"},
			"",
		},
		{
			"ShouldIgnoreElementsWhichAreNotObjects",
			`{"keys":[123,{"kty":"oct","k":"AQIDBA","kid":"first"}]}`,
			[]string{"first"},
			"",
		},
		{
			"ShouldIgnoreAllUnusableKeys",
			`{"keys":[{"kty":"FUTURE","kid":"unknown"}]}`,
			[]string{},
			"",
		},
		{
			"ShouldIgnoreAdditionalMembers",
			`{"keys":[{"kty":"oct","k":"AQIDBA","kid":"first"}],"example.com:extra":{"a":1}}`,
			[]string{"first"},
			"",
		},
		{
			"ShouldParseEmptyKeysMember",
			`{"keys":[]}`,
			[]string{},
			"",
		},
		{
			"ShouldErrorOnAbsentKeysMember",
			`{}`,
			nil,
			"go-jose/go-jose: invalid JWK Set, keys member is required",
		},
		{
			"ShouldErrorOnNullKeysMember",
			`{"keys":null}`,
			nil,
			"go-jose/go-jose: invalid JWK Set, keys member is required",
		},
		{
			"ShouldErrorOnKeysMemberWhichIsNotAnArray",
			`{"keys":{}}`,
			nil,
			"json: cannot unmarshal object into Go struct field rawJSONWebKeySet.keys of type []jsontext.Value",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var set JSONWebKeySet

			err := json.Unmarshal([]byte(tc.have), &set)

			if tc.err != "" {
				if assert.Error(t, err) {
					assert.Equal(t, tc.err, err.Error())
				}

				return
			}

			require.NoError(t, err)

			kids := make([]string, len(set.Keys))

			for i, key := range set.Keys {
				kids[i] = key.KeyID
			}

			assert.Equal(t, tc.kids, kids)
		})
	}
}

// RFC 7517 Section 5.1 states that the value of the "keys" member is an array of JWK values. A JWK Set with no keys
// must therefore be serialized with an empty array rather than a null value.
func TestJWKSetMarshalKeysMemberIsAlwaysAnArray(t *testing.T) {
	testCases := []struct {
		name     string
		have     JSONWebKeySet
		expected string
	}{
		{
			"ShouldMarshalNilKeysAsAnEmptyArray",
			JSONWebKeySet{},
			`{"keys":[]}`,
		},
		{
			"ShouldMarshalEmptyKeysAsAnEmptyArray",
			JSONWebKeySet{Keys: []JSONWebKey{}},
			`{"keys":[]}`,
		},
		{
			"ShouldMarshalKeys",
			JSONWebKeySet{Keys: []JSONWebKey{{Key: []byte{1, 2, 3, 4}, KeyID: "first"}}},
			`{"keys":[{"kty":"oct","kid":"first","k":"AQIDBA"}]}`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			data, err := json.Marshal(tc.have)

			require.NoError(t, err)
			require.Equal(t, tc.expected, string(data))

			data, err = json.Marshal(&tc.have)

			require.NoError(t, err)
			require.Equal(t, tc.expected, string(data))
		})
	}
}

func TestParseJSONWebKeySet(t *testing.T) {
	const (
		x  = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
		ed = `{"kty":"OKP","crv":"Ed25519","kid":"ed","x":"` + x + `"}`

		errPrivate0 = "go-jose/go-jose: invalid JWK Set, key 0: go-jose/go-jose: JWK contains private parameters"
		errPrivate1 = "go-jose/go-jose: invalid JWK Set, key 1: go-jose/go-jose: JWK contains private parameters"
		errMissing  = "go-jose/go-jose: invalid JWK Set, keys member is required"
	)

	marshal := func(key any, kid string) string {
		data, err := json.Marshal(JSONWebKey{Key: key, KeyID: kid})
		require.NoError(t, err)

		return string(data)
	}

	rsaPublic, ecPublic := marshal(&rsaTestKey.PublicKey, "rsa"), marshal(&ecTestKey256.PublicKey, "ec")

	testCases := []struct {
		name string
		have string
		kids []string
		err  string
	}{
		{"ShouldParsePublicKeys", `{"keys":[` + rsaPublic + `,` + ecPublic + `,` + ed + `]}`, []string{"rsa", "ec", "ed"}, ""},
		{"ShouldParseX25519Key", `{"keys":[` + marshal(newX25519TestKey(t).PublicKey(), "x25519") + `]}`, []string{"x25519"}, ""},
		{"ShouldParseEmptyKeysMember", `{"keys":[]}`, []string{}, ""},
		{"ShouldIgnoreAdditionalMembers", `{"keys":[` + ed + `],"other":{"d":"AQ"}}`, []string{"ed"}, ""},
		{"ShouldKeepKeyWithUnknownAlgorithm", `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"a","alg":"FUTURE","x":"` + x + `"}]}`, []string{"a"}, ""},
		{"ShouldTreatNullPrivateMemberAsAbsent", `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"a","x":"` + x + `","d":null}]}`, []string{"a"}, ""},

		{"ShouldSkipUnknownKeyType", `{"keys":[{"kty":"FUTURE"},` + ed + `]}`, []string{"ed"}, ""},
		{"ShouldSkipUnknownKeyTypeWithInvalidMembers", `{"keys":[{"kty":"FUTURE","n":"!!","x5c":["@@"]},` + ed + `]}`, []string{"ed"}, ""},
		{"ShouldSkipUnknownKeyTypeWithPrivateMemberNames", `{"keys":[{"kty":"FUTURE","d":"AQ","k":"AQ"},` + ed + `]}`, []string{"ed"}, ""},
		{"ShouldSkipMissingKeyType", `{"keys":[{"d":"AQ"},` + ed + `]}`, []string{"ed"}, ""},
		{"ShouldSkipKeyTypeWhichIsNotAString", `{"keys":[{"kty":1},` + ed + `]}`, []string{"ed"}, ""},
		{"ShouldSkipUnknownECCurveWithPrivateMemberNames", `{"keys":[{"kty":"EC","crv":"secp256k1","x":"AQ","y":"AQ","d":"AQ"},` + ed + `]}`, []string{"ed"}, ""},
		{"ShouldSkipUnknownOKPCurveWithPrivateMemberNames", `{"keys":[{"kty":"OKP","crv":"X448","x":"AQ","d":"AQ"},` + ed + `]}`, []string{"ed"}, ""},
		{"ShouldSkipMissingCurve", `{"keys":[{"kty":"EC","x":"AQ","y":"AQ"},` + ed + `]}`, []string{"ed"}, ""},
		{"ShouldSkipRSAWithoutRequiredMembers", `{"keys":[{"kty":"RSA","e":"AQAB"},` + ed + `]}`, []string{"ed"}, ""},
		{"ShouldSkipRSAWithInvalidEncoding", `{"keys":[{"kty":"RSA","n":"!!","e":"AQAB"},` + ed + `]}`, []string{"ed"}, ""},
		{"ShouldSkipECWithInvalidCoordinates", `{"keys":[{"kty":"EC","crv":"P-256","x":"AQ","y":"AQ"},` + ed + `]}`, []string{"ed"}, ""},
		{"ShouldSkipOKPWithoutRequiredMembers", `{"keys":[{"kty":"OKP","crv":"Ed25519"},` + ed + `]}`, []string{"ed"}, ""},
		{"ShouldSkipAKPWithInvalidPublicKey", `{"keys":[{"kty":"AKP","alg":"ML-DSA-44","pub":"AQ"},` + ed + `]}`, []string{"ed"}, ""},
		{"ShouldSkipSymmetricKeyWithoutKeyMaterial", `{"keys":[{"kty":"oct"},` + ed + `]}`, []string{"ed"}, ""},
		{"ShouldSkipElementsWhichAreNotObjects", `{"keys":[1,"EC",null,[],` + ed + `]}`, []string{"ed"}, ""},
		{"ShouldSkipUnusableKeyAfterUsableKey", `{"keys":[` + ed + `,{"kty":"FUTURE"}]}`, []string{"ed"}, ""},
		{"ShouldReturnEmptyKeysIfAllAreSkipped", `{"keys":[{"kty":"A"},{"kty":"B"}]}`, []string{}, ""},

		{"ShouldErrorOnPrivateRSAKey", `{"keys":[` + marshal(rsaTestKey, "") + `]}`, nil, errPrivate0},
		{"ShouldErrorOnPrivateECKey", `{"keys":[` + marshal(ecTestKey256, "") + `]}`, nil, errPrivate0},
		{"ShouldErrorOnPrivateOKPKey", `{"keys":[` + marshal(ed25519PrivateKey, "") + `]}`, nil, errPrivate0},
		{"ShouldErrorOnPrivateX25519Key", `{"keys":[{"kty":"OKP","crv":"X25519","x":"AQ","d":"AQ"}]}`, nil, errPrivate0},
		{"ShouldErrorOnPrivateAKPKey", `{"keys":[{"kty":"AKP","alg":"ML-DSA-44","pub":"AQ","priv":"AQ"}]}`, nil, errPrivate0},
		{"ShouldErrorOnSymmetricKey", `{"keys":[{"kty":"oct","k":"AQIDBA"}]}`, nil, errPrivate0},
		{"ShouldErrorOnMalformedSymmetricKey", `{"keys":[{"kty":"oct","k":1}]}`, nil, errPrivate0},
		{"ShouldErrorOnPrivateKeyWithMalformedPublicMember", `{"keys":[{"kty":"RSA","n":"!!","e":"AQAB","d":"AQ"}]}`, nil, errPrivate0},
		{"ShouldErrorOnPrivateKeyWithMalformedOtherMember", `{"keys":[{"kty":"RSA","crv":1,"kid":1,"d":"AQ"}]}`, nil, errPrivate0},
		{"ShouldErrorOnAdditionalRSAPrimes", `{"keys":[{"kty":"RSA","oth":[]}]}`, nil, errPrivate0},
		{"ShouldErrorOnPrivateKeyAfterOtherKeys", `{"keys":[{"kty":"FUTURE"},{"kty":"oct","k":"AQ"}]}`, nil, errPrivate1},

		{"ShouldErrorOnAbsentKeysMember", `{}`, nil, errMissing},
		{"ShouldErrorOnNullKeysMember", `{"keys":null}`, nil, errMissing},
		{"ShouldErrorOnNull", `null`, nil, errMissing},
		{"ShouldErrorOnKeysMemberWhichIsNotAnArray", `{"keys":{}}`, nil, "go-jose/go-jose: invalid JWK Set: "},
		{"ShouldErrorOnArray", `[]`, nil, "go-jose/go-jose: invalid JWK Set: "},
		{"ShouldErrorOnInvalidJSON", `{"keys":`, nil, "go-jose/go-jose: invalid JWK Set: "},
		{"ShouldErrorOnTrailingData", `{"keys":[]} {}`, nil, "go-jose/go-jose: invalid JWK Set: "},
		{"ShouldErrorOnDuplicateKeysMember", `{"keys":[],"keys":[]}`, nil, "duplicate"},
		{"ShouldErrorOnDuplicateMemberInSet", `{"keys":[],"other":1,"other":2}`, nil, "duplicate"},
		{"ShouldErrorOnDuplicateMemberInKey", `{"keys":[{"kty":"OKP","kid":"a","kid":"b"}]}`, nil, "duplicate"},
		{"ShouldErrorOnDuplicateMemberInUnknownKey", `{"keys":[{"kty":"FUTURE","a":1,"a":2}]}`, nil, "duplicate"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for _, opts := range []*JSONWebKeySetOptions{nil, {}} {
				set, err := ParseJSONWebKeySet([]byte(tc.have), opts)

				if tc.err != "" {
					assert.Nil(t, set)
					assert.ErrorContains(t, err, tc.err)

					continue
				}

				require.NoError(t, err)
				require.NotNil(t, set.Keys)

				kids := make([]string, len(set.Keys))

				for i, key := range set.Keys {
					kids[i] = key.KeyID

					assert.True(t, key.IsPublic())
				}

				assert.Equal(t, tc.kids, kids)
			}
		})
	}
}

func TestNewJSONWebKeySet(t *testing.T) {
	t.Run("ShouldCopyKeys", func(t *testing.T) {
		keys := []JSONWebKey{{KeyID: "a"}, {KeyID: "b"}}
		set := NewJSONWebKeySet(keys...)
		keys[0].KeyID = "changed"

		assert.Equal(t, []JSONWebKey{{KeyID: "a"}, {KeyID: "b"}}, set.Keys)
	})

	t.Run("ShouldReturnEmptyKeysWithoutArguments", func(t *testing.T) {
		assert.Equal(t, []JSONWebKey{}, NewJSONWebKeySet().Keys)
	})
}

func TestJWKSetKey(t *testing.T) {
	jwk1 := JSONWebKey{Key: rsaTestKey, KeyID: "ABCDEFG", Algorithm: "foo"}
	jwk2 := JSONWebKey{Key: rsaTestKey, KeyID: "GFEDCBA", Algorithm: "foo"}

	var set JSONWebKeySet

	set.Keys = append(set.Keys, jwk1)
	set.Keys = append(set.Keys, jwk2)
	k := set.Key("ABCDEFG")
	assert.Len(t, k, 1, "method should return slice with one key not %d", len(k))
	assert.Equal(t, "ABCDEFG", k[0].KeyID, "method should return key with ID ABCDEFG")
}

func TestJWKSymmetricKey(t *testing.T) {
	sample1 := `{"kty":"oct","alg":"A128KW","k":"GawgguFyGrWKav7AX4VKUg"}`
	sample2 := `{"kty":"oct","k":"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow","kid":"HMAC key used in JWS spec Appendix A.1 example"}`

	var jwk1 JSONWebKey
	require.NoError(t, json.Unmarshal([]byte(sample1), &jwk1))

	assert.Equal(t, "A128KW", jwk1.Algorithm, "expected Algorithm to be A128KW, but was '%s'", jwk1.Algorithm)

	expected1 := fromHexBytes("19ac2082e1721ab58a6afec05f854a52")
	assert.Equal(t, expected1, jwk1.Key.([]byte))

	var jwk2 JSONWebKey
	require.NoError(t, json.Unmarshal([]byte(sample2), &jwk2))

	assert.Equal(t, "HMAC key used in JWS spec Appendix A.1 example", jwk2.KeyID, "expected KeyID to be 'HMAC key used in JWS spec Appendix A.1 example', but was '%s'", jwk2.KeyID)

	expected2 := fromHexBytes(`
    0323354b2b0fa5bc837e0665777ba68f5ab328e6f054c928a90f84b2d2502ebf
    d3fb5a92d20647ef968ab4c377623d223d2e2172052e4f08c0cd9af567d080a3`)
	assert.Equal(t, expected2, jwk2.Key.([]byte))
}

func TestJWKSymmetricRoundtrip(t *testing.T) {
	jwk1 := JSONWebKey{Key: []byte{1, 2, 3, 4}}
	marshaled, err := jwk1.MarshalJSON()
	assert.NoError(t, err, "failed to marshal valid JWK object")

	var jwk2 JSONWebKey

	err = jwk2.UnmarshalJSON(marshaled)
	assert.NoError(t, err, "failed to unmarshal valid JWK object")

	assert.Equal(t, jwk2.Key.([]byte), jwk1.Key.([]byte), "round-trip of symmetric JWK gave different raw keys")
}

func TestJWKSymmetricInvalid(t *testing.T) {
	invalid := JSONWebKey{}
	_, err := invalid.MarshalJSON()
	assert.Error(t, err, "excepted error on marshaling invalid symmetric JWK object")

	var jwk JSONWebKey

	err = jwk.UnmarshalJSON([]byte(`{"kty":"oct"}`))
	assert.Error(t, err, "excepted error on unmarshaling invalid symmetric JWK object")
}

func TestJWKIsPublic(t *testing.T) {
	bigInt := big.NewInt(0)
	eccPub := ecdsa.PublicKey{Curve: elliptic.P256(), X: bigInt, Y: bigInt}
	rsaPub := rsa.PublicKey{N: bigInt, E: 1}

	cases := []struct {
		key              any
		expectedIsPublic bool
	}{
		{&eccPub, true},
		{&ecdsa.PrivateKey{PublicKey: eccPub, D: bigInt}, false},
		{&rsaPub, true},
		{&rsa.PrivateKey{PublicKey: rsaPub, D: bigInt, Primes: []*big.Int{bigInt, bigInt}}, false},
		{ed25519PublicKey, true},
		{ed25519PrivateKey, false},
	}

	for _, tc := range cases {
		k := &JSONWebKey{Key: tc.key}
		public := k.IsPublic()
		assert.Equal(t, tc.expectedIsPublic, public, "expected IsPublic to return %t, got %t", tc.expectedIsPublic, public)
	}
}

func TestJWKValid(t *testing.T) {
	bigInt := big.NewInt(0)
	eccPub := ecTestKey256.PublicKey
	eccOffCurve := ecdsa.PublicKey{Curve: elliptic.P256(), X: bigInt, Y: bigInt}
	rsaPubZero := rsa.PublicKey{N: bigInt, E: 1}
	rsaPub := rsa.PublicKey{N: rsaTestKey.N, E: 65537}
	edPubEmpty := ed25519.PublicKey([]byte{})
	edPrivEmpty := ed25519.PublicKey([]byte{})

	cases := []struct {
		key              any
		expectedValidity bool
	}{
		{nil, false},
		{&ecdsa.PublicKey{}, false},
		{&eccPub, true},
		{&eccOffCurve, false},
		{&ecdsa.PrivateKey{}, false},
		{&ecdsa.PrivateKey{PublicKey: eccPub, D: ecTestKey256.D}, true},
		{&ecdsa.PrivateKey{PublicKey: eccOffCurve, D: bigInt}, false},
		{&rsa.PublicKey{}, false},
		{&rsaPub, true},
		{&rsa.PublicKey{N: big.NewInt(1), E: 65537}, false},
		{&rsa.PublicKey{N: big.NewInt(1), E: 1}, false},
		{&rsaPubZero, false},
		{&rsa.PublicKey{N: big.NewInt(-1), E: 1}, false},
		{&rsa.PublicKey{N: big.NewInt(1), E: -1}, false},
		{&rsa.PrivateKey{}, false},
		{rsaTestKey, true},
		{&rsa.PrivateKey{PublicKey: rsaPub, D: bigInt, Primes: []*big.Int{bigInt, bigInt}}, false},
		{&rsa.PrivateKey{PublicKey: rsaPubZero, D: bigInt, Primes: []*big.Int{bigInt, bigInt}}, false},
		{&rsa.PrivateKey{PublicKey: rsa.PublicKey{N: big.NewInt(-1), E: 1}, D: bigInt, Primes: []*big.Int{bigInt, bigInt}}, false},
		{&rsa.PrivateKey{PublicKey: rsa.PublicKey{N: big.NewInt(1), E: -1}, D: bigInt, Primes: []*big.Int{bigInt, bigInt}}, false},
		{ed25519PublicKey, true},
		{ed25519PrivateKey, true},
		{edPubEmpty, false},
		{edPrivEmpty, false},
	}

	for _, tc := range cases {
		k := &JSONWebKey{Key: tc.key}
		valid := k.Valid()
		assert.Equal(t, tc.expectedValidity, valid, "expected Valid to return %t, got %t", tc.expectedValidity, valid)

		if valid {
			wasPublic := k.IsPublic()
			p := k.Public() // all aforemention keys are asymmetric.
			assert.True(t, p.Valid(), "unable to derive public key from valid asymmetric key")
			assert.Equal(t, k.IsPublic(), wasPublic, "original key was touched during public key derivation")
		}
	}
}

func TestJWKPublicTypedNil(t *testing.T) {
	for _, key := range []any{(*ecdsa.PublicKey)(nil), (*rsa.PublicKey)(nil), (*ecdsa.PrivateKey)(nil), (*rsa.PrivateKey)(nil)} {
		k := &JSONWebKey{Key: key, KeyID: "kid"}
		p := k.Public()
		assert.Equal(t, JSONWebKey{}, p, "expected an empty key from Public for %T, got %+v", key, p)
	}

	k := &JSONWebKey{Key: &ecTestKey256.PublicKey, KeyID: "kid"}
	p := k.Public()
	assert.Equal(t, *k, p, "expected Public to return a public key unchanged, got %+v", p)
}

func TestJWKBufferSizeCheck(t *testing.T) {
	key := `{
		"kty":"EC",
		"crv":"P-256",
		"x":"m9GSmJ5iGmAYlMlaOJGSFN_CjN9cIn8GGYExP-C0FBiIXlWTNvGN38R9WdrHcppfsKF0FXMOMyutpHIRaiMxYSA",
		"y":"ZaPcRZ3q_7T3h-Gwz2i-T2JjJXfj6YVGgKHcFz5zqmg"}`

	var jwk JSONWebKey

	err := jwk.UnmarshalJSON([]byte(key))
	require.Error(t, err, "key should be invalid")

	jwk.Valid() // true.
	jwk.Thumbprint(crypto.SHA256)
}

func TestJWKPaddingPrivateX(t *testing.T) {
	key := `{
    "kty": "EC",
    "crv": "P-256",
    "x": "nPTIABcDASY6FNGSNfHCB51tY7qChtgzeVazOtLrwQ",
    "y": "vEEs4V0egJkNyM2Q4pp001zu14VcpQ0_Ei8xOOPxKZs",
    "d": "nIVCvMR2wkLmeGJErOpI23VDHl2s3JwGdbzKy0odirw"
  }`

	var jwk JSONWebKey

	err := jwk.UnmarshalJSON([]byte(key))
	assert.Error(t, err, "Expected key with short x to fail unmarshalling")
	assert.Contains(t, err.Error(), "wrong length for x", "Wrong error for short x, got %q", err)
	assert.False(t, jwk.Valid(), "Expected key to be invalid, but it was valid.")
}

func TestJWKPaddingPrivateY(t *testing.T) {
	key := `{
    "kty": "EC",
    "crv": "P-256",
    "x": "vEEs4V0egJkNyM2Q4pp001zu14VcpQ0_Ei8xOOPxKZs",
    "y": "nPTIABcDASY6FNGSNfHCB51tY7qChtgzeVazOtLrwQ",
    "d": "nIVCvMR2wkLmeGJErOpI23VDHl2s3JwGdbzKy0odirw"
  }`

	var jwk JSONWebKey

	err := jwk.UnmarshalJSON([]byte(key))
	assert.Error(t, err, "Expected key with short x to fail unmarshalling")
	assert.Contains(t, err.Error(), "wrong length for y", "Wrong error for short y, got %q", err)
	assert.False(t, jwk.Valid(), "Expected key to be invalid, but it was valid.")
}

func TestJWKPaddingPrivateD(t *testing.T) {
	key := `{
    "kty": "EC",
    "crv": "P-256",
    "x": "vEEs4V0egJkNyM2Q4pp001zu14VcpQ0_Ei8xOOPxKZs",
    "y": "qnPTIABcDASY6FNGSNfHCB51tY7qChtgzeVazOtLrwQ",
    "d": "IVCvMR2wkLmeGJErOpI23VDHl2s3JwGdbzKy0odirw"
  }`

	var jwk JSONWebKey

	err := jwk.UnmarshalJSON([]byte(key))
	assert.Error(t, err, "Expected key with short x to fail unmarshalling")
	assert.Contains(t, err.Error(), "wrong length for d", "Wrong error for short d, got %q", err)
	assert.False(t, jwk.Valid(), "Expected key to be invalid, but it was valid.")
}

func TestJWKPaddingX(t *testing.T) {
	key := `{
    "kty": "EC",
    "crv": "P-256",
    "x": "nPTIABcDASY6FNGSNfHCB51tY7qChtgzeVazOtLrwQ",
    "y": "vEEs4V0egJkNyM2Q4pp001zu14VcpQ0_Ei8xOOPxKZs"
  }`

	var jwk JSONWebKey

	err := jwk.UnmarshalJSON([]byte(key))
	assert.Error(t, err, "Expected key with short x to fail unmarshalling")
	assert.Contains(t, err.Error(), "wrong length for x", "Wrong error for short x, got %q", err)
	assert.False(t, jwk.Valid(), "Expected key to be invalid, but it was valid.")
}

func TestJWKPaddingY(t *testing.T) {
	key := `{
    "kty": "EC",
    "crv": "P-256",
    "x": "vEEs4V0egJkNyM2Q4pp001zu14VcpQ0_Ei8xOOPxKZs",
    "y": "nPTIABcDASY6FNGSNfHCB51tY7qChtgzeVazOtLrwQ"
  }`

	var jwk JSONWebKey

	err := jwk.UnmarshalJSON([]byte(key))
	assert.Error(t, err, "Expected key with short y to fail unmarshalling")
	assert.Contains(t, err.Error(), "wrong length for y", "Wrong error for short y, got %q", err)
	assert.False(t, jwk.Valid(), "Expected key to be invalid, but it was valid.")
}

// RFC 7518 Section 6.2.2.1 defines "d" as the private key scalar for the curve. A scalar of zero, or one at or beyond
// the group order, is not a usable key, and carrying it as far as a signing or key agreement operation produces
// nonsense rather than an error at the point the key was read.
func TestECRejectsPrivateKeyScalarOutOfRange(t *testing.T) {
	size := curveSize(ecTestKey256.Curve)

	x := base64.RawURLEncoding.EncodeToString(ecTestKey256.X.FillBytes(make([]byte, size)))
	y := base64.RawURLEncoding.EncodeToString(ecTestKey256.Y.FillBytes(make([]byte, size)))

	order := ecTestKey256.Curve.Params().N

	testCases := []struct {
		name  string
		d     []byte
		valid bool
	}{
		{"ShouldAcceptScalarWithinRange", ecTestKey256.D.FillBytes(make([]byte, size)), true},
		{"ShouldRejectZeroScalar", make([]byte, size), false},
		{"ShouldRejectScalarAtOrder", order.FillBytes(make([]byte, size)), false},
		{"ShouldRejectScalarBeyondOrder", bytes.Repeat([]byte{0xff}, size), false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(`{"kty":"EC","crv":"P-256","x":"` + x + `","y":"` + y + `","d":"` +
				base64.RawURLEncoding.EncodeToString(tc.d) + `"}`)

			var jwk JSONWebKey

			err := json.Unmarshal(raw, &jwk)

			if tc.valid {
				require.NoError(t, err)

				return
			}

			require.Error(t, err, "accepted EC private JWK with out of range d %s", raw)
		})
	}
}

// RFC 7518 Section 6.2.2.1 defines "d" as the private key for the public point in "x" and "y". A "d" belonging to a
// different key was previously accepted, so the key advertised (and certified by "x5c") one public key while signing
// with another.
func TestECRejectsPrivateKeyNotMatchingPublicKey(t *testing.T) {
	testCases := []struct {
		name  string
		curve elliptic.Curve
		crv   string
	}{
		{"ShouldRejectMismatchedP256", elliptic.P256(), "P-256"},
		{"ShouldRejectMismatchedP384", elliptic.P384(), "P-384"},
		{"ShouldRejectMismatchedP521", elliptic.P521(), "P-521"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			advertised, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			require.NoError(t, err)

			other, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			require.NoError(t, err)

			size := curveSize(tc.curve)
			encode := func(v *big.Int, n int) string {
				return base64.RawURLEncoding.EncodeToString(v.FillBytes(make([]byte, n)))
			}

			build := func(d *big.Int) []byte {
				return []byte(`{"kty":"EC","crv":"` + tc.crv + `","x":"` + encode(advertised.X, size) +
					`","y":"` + encode(advertised.Y, size) + `","d":"` + encode(d, dSize(tc.curve)) + `"}`)
			}

			var jwk JSONWebKey

			require.NoError(t, json.Unmarshal(build(advertised.D), &jwk))

			err = json.Unmarshal(build(other.D), &jwk)
			require.Error(t, err, "accepted EC private JWK whose d does not match x and y")
		})
	}
}

// RFC 8037 Section 2 requires the Ed25519 "x" parameter to be the 32 octet public key. Anything else was previously
// copied into a 32 byte buffer, so a short value was silently zero padded into a different key entirely, and an "x" of
// a single 0x01 octet became the identity point. See go-jose/go-jose#249.
func TestEd25519RejectsMalformedPublicJWK(t *testing.T) {
	overlongX := append(ed25519.PublicKey(nil), ed25519PublicKey...)
	overlongX = append(overlongX, 0x42)

	testCases := []struct {
		name string
		x    []byte
	}{
		{"ShouldRejectShortX", []byte{0x01}},
		{"ShouldRejectEmptyX", []byte{}},
		{"ShouldRejectOverlongX", overlongX},
		{
			"ShouldRejectIdentityPoint",
			fromHexBytes(`0100000000000000000000000000000000000000000000000000000000000000`),
		},
		{
			"ShouldRejectIdentityPointSignBitAlias",
			fromHexBytes(`0100000000000000000000000000000000000000000000000000000000000080`),
		},
		{
			"ShouldRejectOrderFourPoint",
			fromHexBytes(`0000000000000000000000000000000000000000000000000000000000000000`),
		},
		{
			"ShouldRejectOrderFourPointSignBitVariant",
			fromHexBytes(`0000000000000000000000000000000000000000000000000000000000000080`),
		},
		{
			"ShouldRejectOrderEightPointA",
			fromHexBytes(`26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05`),
		},
		{
			"ShouldRejectOrderEightPointASignBitVariant",
			fromHexBytes(`26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85`),
		},
		{
			"ShouldRejectOrderEightPointB",
			fromHexBytes(`c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a`),
		},
		{
			"ShouldRejectOrderEightPointBSignBitVariant",
			fromHexBytes(`c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa`),
		},
		{
			"ShouldRejectOrderTwoPoint",
			fromHexBytes(`ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f`),
		},
		{
			"ShouldRejectOrderTwoPointSignBitVariant",
			fromHexBytes(`ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff`),
		},
		{
			"ShouldRejectNonCanonicalIdentity",
			fromHexBytes(`edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f`),
		},
		{
			"ShouldRejectNonCanonicalIdentitySignBitVariant",
			fromHexBytes(`edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff`),
		},
		{
			"ShouldRejectNonCanonicalOrderFourPoint",
			fromHexBytes(`eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f`),
		},
		{
			"ShouldRejectNonCanonicalOrderFourPointSignBitVariant",
			fromHexBytes(`eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff`),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			raw := rawEd25519JWK(t, tc.x, nil)

			var jwk JSONWebKey

			err := json.Unmarshal(raw, &jwk)
			require.Error(t, err, "accepted malformed Ed25519 public JWK %s", raw)
		})
	}
}

func TestEd25519RejectsMalformedPrivateJWK(t *testing.T) {
	_, otherPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	testCases := []struct {
		name string
		x    []byte
		d    []byte
	}{
		{"ShouldRejectShortD", ed25519PublicKey, ed25519PrivateKey.Seed()[:ed25519.SeedSize-1]},
		{"ShouldRejectShortX", []byte{0x01}, ed25519PrivateKey.Seed()},
		{"ShouldRejectMismatchedX", otherPrivateKey.Public().(ed25519.PublicKey), ed25519PrivateKey.Seed()},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			raw := rawEd25519JWK(t, tc.x, tc.d)

			var jwk JSONWebKey

			err := json.Unmarshal(raw, &jwk)
			require.Error(t, err, "accepted malformed Ed25519 private JWK %s", raw)
		})
	}
}

func TestEd25519RoundTripsValidJWK(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  interface{}
	}{
		{"ShouldRoundTripPublicKey", ed25519PublicKey},
		{"ShouldRoundTripPrivateKey", ed25519PrivateKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := json.Marshal(JSONWebKey{Key: tc.key})
			require.NoError(t, err)

			var jwk JSONWebKey

			require.NoError(t, json.Unmarshal(data, &jwk))

			assert.Equal(t, tc.key, jwk.Key, "round trip produced %v, want %v", jwk.Key, tc.key)
		})
	}
}

func rawEd25519JWK(t *testing.T, x, d []byte) []byte {
	t.Helper()

	raw := map[string]string{
		"kty": "OKP",
		"crv": "Ed25519",
		"x":   base64.RawURLEncoding.EncodeToString(x),
	}

	if d != nil {
		raw["d"] = base64.RawURLEncoding.EncodeToString(d)
	}

	out, err := json.Marshal(raw)
	require.NoError(t, err)

	return out
}

// ErrUnsupportedEllipticCurve is exported and documented, but the JWK parse
// path returned a bare fmt.Errorf, so callers could not tell an unsupported
// curve from a malformed key.
func TestJWKUnsupportedCurveIsMatchable(t *testing.T) {
	testCases := []struct {
		name string
		raw  string
	}{
		{"Public", `{"kty":"EC","crv":"secp256k1","x":"AA","y":"AA"}`},
		{"Private", `{"kty":"EC","crv":"secp256k1","x":"AA","y":"AA","d":"AA"}`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var jwk JSONWebKey

			err := jwk.UnmarshalJSON([]byte(tc.raw))
			require.Error(t, err, "UnmarshalJSON accepted an unsupported curve")

			assert.ErrorIs(t, err, ErrUnsupportedEllipticCurve, "error %v does not match ErrUnsupportedEllipticCurve", err)
			assert.ErrorIs(t, err, ErrUnsupportedKeyType, "error %v does not match ErrUnsupportedKeyType", err)
			assert.ErrorContains(t, err, "secp256k1")
		})
	}
}

// A consumer of a JWK Set needs to tell a key it cannot use, which RFC 7517 Section 5 says to skip, from a broken one.
func TestJWKUnsupportedIsDistinctFromMalformed(t *testing.T) {
	v := new(big.Int).Lsh(big.NewInt(1), uint(DefaultMaxRSAModulusBits))
	largeN := base64.RawURLEncoding.EncodeToString(v.SetBit(v, 0, 1).Bytes())

	const private = "JWK contains private parameters"

	testCases := []struct {
		name        string
		raw         string
		unsupported bool
		err         string // expected when private keys are allowed.
		publicErr   string // expected when they are not, if different.
	}{
		{"ShouldReportUnknownKeyType", `{"kty":"FUTURE"}`, true, "unsupported key type", ""},
		{"ShouldReportUnknownKeyTypeWithD", `{"kty":"FUTURE","d":"AA"}`, true, "unsupported key type", ""},
		{"ShouldReportUnknownKeyTypeWithBadX5C", `{"kty":"FUTURE","x5c":["AA=="]}`, true, "unsupported key type", ""},
		{"ShouldReportUnknownKeyTypeWithBadKeyOps", `{"kty":"FUTURE","key_ops":["sign","sign"]}`, true, "unsupported key type", ""},
		{"ShouldReportUnknownECCurve", `{"kty":"EC","crv":"secp256k1"}`, true, "secp256k1", ""},
		{"ShouldReportUnknownECCurveWithD", `{"kty":"EC","crv":"secp256k1","d":"AA"}`, true, "secp256k1", ""},
		{"ShouldReportUnknownECCurveWithBadX5C", `{"kty":"EC","crv":"secp256k1","x5c":["AA=="]}`, true, "secp256k1", ""},
		{"ShouldReportUnknownOKPCurve", `{"kty":"OKP","crv":"X448","x":"AA"}`, true, "unsupported key type", ""},
		{"ShouldReportUnknownOKPCurveWithBadX5C", `{"kty":"OKP","crv":"X448","x5c":["AA=="]}`, true, "unsupported key type", ""},
		{"ShouldReportLargeRSAModulus", `{"kty":"RSA","e":"AQAB","n":"` + largeN + `"}`, true, "modulus too large", ""},
		{"ShouldReportLargeRSAModulusWithD", `{"kty":"RSA","e":"AQAB","d":"AQ","p":"AQ","q":"AQ","n":"` + largeN + `"}`, true, "modulus too large", private},
		{"ShouldNotMatchMissingKeyType", `{}`, false, "missing json web key type", ""},
		{"ShouldNotMatchMissingKeyTypeWithD", `{"d":"AA"}`, false, "missing json web key type", private},
		{"ShouldNotMatchMissingECCurve", `{"kty":"EC","x":"AA","y":"AA"}`, false, "missing crv", ""},
		{"ShouldNotMatchMissingECCurveWithD", `{"kty":"EC","x":"AA","y":"AA","d":"AA"}`, false, "missing crv", private},
		{"ShouldNotMatchMalformedEC", `{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}`, false, "wrong length for x", ""},
		{"ShouldNotMatchMalformedECWithD", `{"kty":"EC","crv":"P-256","d":"AA"}`, false, "missing", private},
		{"ShouldNotMatchMissingOKPCurve", `{"kty":"OKP","x":"AA"}`, false, "missing crv", ""},
		{"ShouldNotMatchMissingOKPCurveWithD", `{"kty":"OKP","x":"AA","d":"AA"}`, false, "missing crv", private},
		{"ShouldNotMatchMalformedOKP", `{"kty":"OKP","crv":"Ed25519"}`, false, "missing x", ""},
		{"ShouldNotMatchMalformedOKPWithD", `{"kty":"OKP","crv":"Ed25519","d":"AA"}`, false, "missing X", private},
		{"ShouldNotMatchMalformedRSA", `{"kty":"RSA"}`, false, "missing n/e", ""},
		{"ShouldNotMatchMalformedRSAWithP", `{"kty":"RSA","p":"AQ"}`, false, "missing n/e", private},
		{"ShouldNotMatchMalformedOct", `{"kty":"oct"}`, false, "go-jose", ""},
		{"ShouldNotMatchOctWithEmptyK", `{"kty":"oct","k":""}`, false, "go-jose", private},
		{"ShouldNotMatchBadX5C", `{"kty":"RSA","x5c":["AA=="]}`, false, "x5c", ""},
		{"ShouldNotMatchBadKeyOps", `{"kty":"RSA","key_ops":["sign","sign"]}`, false, "key_ops", ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for _, allowPrivate := range []bool{true, false} {
				want, unsupported := tc.err, tc.unsupported

				if !allowPrivate && tc.publicErr != "" {
					want, unsupported = tc.publicErr, false
				}

				var jwk JSONWebKey

				err := jwk.unmarshalJSON([]byte(tc.raw), allowPrivate, Limits{})
				require.ErrorContains(t, err, want, "allowPrivate=%t", allowPrivate)
				assert.Equal(t, unsupported, errors.Is(err, ErrUnsupportedKeyType), "allowPrivate=%t: %v", allowPrivate, err)
				assert.Nil(t, jwk.Key)
			}
		})
	}
}

func TestJWKPrivateKeyRejectedWhenNotAllowed(t *testing.T) {
	for _, key := range []any{ecTestKey256, rsaTestKey, ed25519PrivateKey, []byte("symmetric")} {
		t.Run(fmt.Sprintf("ShouldReject%T", key), func(t *testing.T) {
			raw, err := (JSONWebKey{Key: key}).MarshalJSON()
			require.NoError(t, err)

			var jwk JSONWebKey

			err = jwk.unmarshalJSON(raw, false, Limits{})
			require.ErrorContains(t, err, "JWK contains private parameters")
			assert.NotErrorIs(t, err, ErrUnsupportedKeyType)
			assert.Nil(t, jwk.Key)
		})
	}
}

func TestMarshalUnsupportedCurveIsMatchable(t *testing.T) {
	_, err := (JSONWebKey{Key: &ecdsa.PublicKey{Curve: elliptic.P224(), X: big.NewInt(1), Y: big.NewInt(1)}}).MarshalJSON()
	assert.ErrorIs(t, err, ErrUnsupportedEllipticCurve)
	assert.ErrorIs(t, err, ErrUnsupportedKeyType)
}

// A JWK with empty "n" and "e" members parses into a zero modulus and a zero
// exponent. Thumbprint then reached newBufferFromInt(0), which is nil because
// bytes.TrimLeft reports a fully trimmed slice as nil, and dereferenced it.
func TestJWKThumbprintRejectsDegenerateRSAKey(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			assert.Failf(t, "unexpected result", "Thumbprint panicked: %v", r)
		}
	}()

	var key JSONWebKey

	if err := key.UnmarshalJSON([]byte(`{"kty":"RSA","n":"","e":""}`)); err != nil {
		t.Skipf("key no longer parses, which is also an acceptable outcome: %v", err)
	}

	assert.False(t, key.Valid(), "Valid reports a zero RSA key as usable")

	_, err := key.Thumbprint(crypto.SHA256)
	assert.Error(t, err, "Thumbprint accepted a zero RSA key, want an error")
}

func TestTryJWKSCandidateSelection(t *testing.T) {
	sig := &rsaTestKey.PublicKey
	enc := &rsaTestKey.PublicKey

	testCases := []struct {
		name      string
		keys      []JSONWebKey
		header    Header
		use       string
		expected  int
		expectErr error
	}{
		{
			"ShouldReturnEveryKeySharingTheKeyID",
			[]JSONWebKey{
				{KeyID: "shared", Key: sig},
				{KeyID: "shared", Key: enc},
				{KeyID: "other", Key: sig},
			},
			Header{KeyID: "shared"},
			jwkUseSignature,
			2,
			nil,
		},
		{
			"ShouldDropKeysReservedForTheOtherUse",
			[]JSONWebKey{
				{KeyID: "shared", Key: enc, Use: "enc"},
				{KeyID: "shared", Key: sig, Use: "sig"},
			},
			Header{KeyID: "shared"},
			jwkUseSignature,
			1,
			nil,
		},
		{
			"ShouldTreatAnAbsentUseAsAWildcard",
			[]JSONWebKey{
				{KeyID: "shared", Key: enc, Use: "enc"},
				{KeyID: "shared", Key: sig},
			},
			Header{KeyID: "shared"},
			jwkUseSignature,
			1,
			nil,
		},
		{
			"ShouldDropKeysDeclaringADifferentAlgorithm",
			[]JSONWebKey{
				{KeyID: "shared", Key: sig, Algorithm: "RS512"},
				{KeyID: "shared", Key: sig, Algorithm: "RS256"},
			},
			Header{KeyID: "shared", Algorithm: "RS256"},
			jwkUseSignature,
			1,
			nil,
		},
		{
			"ShouldTreatAnAbsentAlgorithmAsAWildcard",
			[]JSONWebKey{
				{KeyID: "shared", Key: sig, Algorithm: "RS512"},
				{KeyID: "shared", Key: sig},
			},
			Header{KeyID: "shared", Algorithm: "RS256"},
			jwkUseSignature,
			1,
			nil,
		},
		{
			// RFC 9864 Section 4.1.1 registers "Ed25519" as a fully specified alternative to "EdDSA"; the
			// two name one operation, so neither may exclude the other.
			"ShouldMatchTheDeprecatedAndFullySpecifiedEdDSAIdentifiers",
			[]JSONWebKey{
				{KeyID: "shared", Key: ed25519PublicKey, Algorithm: "EdDSA"},
				{KeyID: "shared", Key: ed25519PublicKey, Algorithm: "Ed25519"},
				{KeyID: "shared", Key: &rsaTestKey.PublicKey, Algorithm: "RS256"},
			},
			Header{KeyID: "shared", Algorithm: "Ed25519"},
			jwkUseSignature,
			2,
			nil,
		},
		{
			"ShouldRejectWhenEveryMatchingKeyIsFilteredOut",
			[]JSONWebKey{
				{KeyID: "shared", Key: enc, Use: "enc"},
			},
			Header{KeyID: "shared"},
			jwkUseSignature,
			0,
			ErrJWKSKidNotFound,
		},
		{
			"ShouldRejectAMessageWithoutAKeyID",
			[]JSONWebKey{{KeyID: "shared", Key: sig}},
			Header{},
			jwkUseSignature,
			0,
			ErrJWKSKidNotFound,
		},
		{
			"ShouldRejectAnUnknownKeyID",
			[]JSONWebKey{{KeyID: "shared", Key: sig}},
			Header{KeyID: "absent"},
			jwkUseSignature,
			0,
			ErrJWKSKidNotFound,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			keys, err := tryJWKS(&JSONWebKeySet{Keys: tc.keys}, tc.header, "", tc.use, nil)

			if tc.expectErr != nil {
				assert.ErrorIs(t, err, tc.expectErr)

				assert.Empty(t, keys, "expected no candidate keys, got %d", len(keys))

				return
			}

			require.NoError(t, err)

			assert.Len(t, keys, tc.expected, "candidate keys = %d, want %d", len(keys), tc.expected)
		})
	}
}

func TestTryJWKSPassesThroughNonSetKeys(t *testing.T) {
	keys, err := tryJWKS(&rsaTestKey.PublicKey, Header{}, "", jwkUseSignature, jwkOpsVerify)

	require.NoError(t, err)

	require.Len(t, keys, 1, "candidate keys = %d, want 1", len(keys))

	assert.Equal(t, any(&rsaTestKey.PublicKey), keys[0])
}

func TestParseRSAKeyRejectsOversizedExponent(t *testing.T) {
	const modulus = `pjdss8ZaDfEH6K6U7GeW2nxDqR4IP049fk1fK0lndimbMMVBdPv_hSpm8T8EtBDxrUdi1OHZfMhUixGaut-3nQ4GG9nM249oxhCtxqqNvEXrmQRGqczyLxuh-fKn9Fg--hS9UpwXhguvHXfLQu7XLevaEvDR-tG_lqNBQZ4ScuVKbRc1v3IlvTZmMwscLohxTQe_ki0j0OgyJRqLYSpLnG1H_5UpXK3sqeE8vLnCVjR6M7ykYFHFvS-VMKGnHOgQzZClcyfKQVCTvfxIeXwXKzuMPYQqbLjPvnKlLGtjTDU1_MJyGyeHXKX5Nq2p1zNvGgcVKAasEUL7GhE9CDGWQ3lE1w`

	key := func(exponent string) string {
		return `{"kty":"RSA","n":"` + modulus + `","e":"` + exponent + `"}`
	}

	var canonical JSONWebKey

	err := json.Unmarshal([]byte(key("AQAB")), &canonical)
	require.NoError(t, err, "the ordinary exponent must still parse")

	_, err = canonical.Thumbprint(crypto.SHA256)
	require.NoError(t, err, "the ordinary key must still thumbprint")

	for _, exponent := range []string{"AQAAAAAAAQAB", "AQAAAAAAAAAAAQAB"} {
		var oversized JSONWebKey

		err := json.Unmarshal([]byte(key(exponent)), &oversized)
		assert.Error(t, err)
	}
}

// Thumbprint reads key material before anything has checked that the key is well formed, so a key the caller
// built by hand rather than parsed took the process down: an *ecdsa.PublicKey with no Curve dereferenced nil in
// curveSize, and an ed25519.PrivateKey shorter than the seed was sliced out of range. Neither is reachable from
// parsed input, since the parsers validate, but a library owes its callers an error rather than a panic.
func TestThumbprintRejectsMalformedKeys(t *testing.T) {
	valid, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	testCases := []struct {
		name    string
		key     any
		wantErr bool
	}{
		{"ECDSAPublicKeyWithoutCurve", &ecdsa.PublicKey{}, true},
		{"ECDSAPrivateKeyWithoutCurve", &ecdsa.PrivateKey{}, true},
		// A typed nil satisfies the type switch and is dereferenced by the case arm before any field is read.
		{"NilECDSAPublicKey", (*ecdsa.PublicKey)(nil), true},
		{"NilECDSAPrivateKey", (*ecdsa.PrivateKey)(nil), true},
		{"NilRSAPublicKey", (*rsa.PublicKey)(nil), true},
		{"NilRSAPrivateKey", (*rsa.PrivateKey)(nil), true},
		{"Ed25519PrivateKeyTooShort", ed25519.PrivateKey([]byte("shorter than a seed")), true},
		{"ValidKey", &valid.PublicKey, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			key := &JSONWebKey{Key: tc.key}

			thumbprint, err := key.Thumbprint(crypto.SHA256)

			if tc.wantErr {
				require.Error(t, err, "Thumbprint returned %x, want an error", thumbprint)

				return
			}

			require.NoError(t, err, "Thumbprint")

			assert.Len(t, thumbprint, crypto.SHA256.Size())
		})
	}
}

func TestThumbprintDeclinesSymmetricKeys(t *testing.T) {
	var parsed JSONWebKey

	err := json.Unmarshal([]byte(`{"kty":"oct","kid":"k1","k":"c3ltbWV0cmljLWtleQ"}`), &parsed)
	require.NoError(t, err, "an oct key must still parse")

	for name, key := range map[string]JSONWebKey{
		"constructed": {Key: []byte("symmetric-key")},
		"parsed":      parsed,
	} {
		t.Run(name, func(t *testing.T) {
			thumbprint, err := key.Thumbprint(crypto.SHA256)
			require.ErrorIs(t, err, ErrSymmetricThumbprint, "Thumbprint returned %x, %v; want %v", thumbprint, err, ErrSymmetricThumbprint)
		})
	}
}

// RFC 7518 Section 6.2.2.1 sizes the private key octet string as ceiling(log2(n)/8), where n is the order of the
// group. dSize derived it from P, the prime of the underlying field. For every curve this package supports the
// two have the same bit length, so nothing observable changed, which is exactly why the derivation is pinned
// here against a curve where they differ.
func TestDSizeUsesTheGroupOrder(t *testing.T) {
	skewed := &elliptic.CurveParams{
		P:       new(big.Int).Lsh(big.NewInt(1), 264),
		N:       new(big.Int).Lsh(big.NewInt(1), 255),
		BitSize: 256,
		Name:    "skewed",
	}

	got, want := dSize(skewed), 32
	assert.Equal(t, want, got)

	for curve, want := range map[elliptic.Curve]int{
		elliptic.P256(): 32,
		elliptic.P384(): 48,
		elliptic.P521(): 66,
	} {
		if got := dSize(curve); got != want {
			assert.Failf(t, "unexpected result", "dSize(%s) = %d, want %d", curve.Params().Name, got, want)
		}
	}
}

func TestParseCertificateChainIsBounded(t *testing.T) {
	oversized := make([]string, DefaultMaxCertificateChainDepth+1)
	for i := range oversized {
		oversized[i] = "Zm9v"
	}

	_, err := parseCertificateChain(oversized, Limits{})
	assert.ErrorContains(t, err, "too many certificates", "got %v, want the chain length to be what was rejected", err)

	chain, err := json.Marshal(oversized)
	require.NoError(t, err)

	var key JSONWebKey

	err = json.Unmarshal([]byte(`{"kty":"oct","k":"c3ltbWV0cmljLWtleQ","x5c":`+string(chain)+`}`), &key)
	assert.Error(t, err, "a JWK with an unbounded x5c chain was accepted")
}

// RFC 7518 Section 6.3.2 requires that if any of the RSA private key parameters beyond "d" is present, all of them
// are. A key carrying only some of "dp", "dq" and "qi" was previously accepted without the ones it had being checked,
// since crypto/rsa only validates them as a complete set, and they were then written back out as given.
func TestRSARejectsPartialCRTParameters(t *testing.T) {
	full, err := json.Marshal(JSONWebKey{Key: rsaTestKey})
	require.NoError(t, err)

	var members map[string]any
	require.NoError(t, json.Unmarshal(full, &members))

	testCases := []struct {
		name    string
		present []string
		valid   bool
	}{
		{"ShouldAcceptAll", []string{"dp", "dq", "qi"}, true},
		{"ShouldAcceptNone", nil, true},
		{"ShouldRejectOnlyDp", []string{"dp"}, false},
		{"ShouldRejectOnlyQi", []string{"qi"}, false},
		{"ShouldRejectMissingQi", []string{"dp", "dq"}, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			key := map[string]any{}
			for k, v := range members {
				key[k] = v
			}

			for _, k := range []string{"dp", "dq", "qi"} {
				delete(key, k)
			}

			for _, k := range tc.present {
				key[k] = members[k]
			}

			raw, err := json.Marshal(key)
			require.NoError(t, err)

			var jwk JSONWebKey

			err = json.Unmarshal(raw, &jwk)

			if tc.valid {
				require.NoError(t, err)

				return
			}

			require.Error(t, err, "accepted RSA private JWK carrying only %v of dp, dq and qi", tc.present)
		})
	}
}

// RFC 7518 Sections 6.3.1 and 6.4.1 define "n", "e" and "k" as the key itself, so an empty value is no key at all.
// One was previously accepted as a key with no material, which marshaled without the member and so could not be
// read back, and survived JWK Set filtering to fail only when first used.
func TestJWKRejectsEmptyKeyMaterial(t *testing.T) {
	b64 := base64.RawURLEncoding.EncodeToString

	n := b64(rsaTestKey.N.Bytes())
	e := b64(big.NewInt(int64(rsaTestKey.E)).Bytes())

	testCases := []struct {
		name string
		raw  string
	}{
		{"ShouldRejectEmptyK", `{"kty":"oct","k":""}`},
		{"ShouldRejectEmptyNAndE", `{"kty":"RSA","n":"","e":""}`},
		{"ShouldRejectEmptyN", `{"kty":"RSA","n":"","e":"` + e + `"}`},
		{"ShouldRejectEmptyE", `{"kty":"RSA","n":"` + n + `","e":""}`},
		{"ShouldRejectZeroN", `{"kty":"RSA","n":"AA","e":"` + e + `"}`},
		{"ShouldRejectZeroE", `{"kty":"RSA","n":"` + n + `","e":"AA"}`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var jwk JSONWebKey

			err := json.Unmarshal([]byte(tc.raw), &jwk)
			require.Error(t, err, "accepted JWK without key material %s", tc.raw)
		})
	}

	t.Run("ShouldAcceptPopulatedKeys", func(t *testing.T) {
		var jwk JSONWebKey

		require.NoError(t, json.Unmarshal([]byte(`{"kty":"oct","k":"`+b64([]byte("key"))+`"}`), &jwk))
		require.NoError(t, json.Unmarshal([]byte(`{"kty":"RSA","n":"`+n+`","e":"`+e+`"}`), &jwk))
	})
}

func TestJWKMethodsRejectMalformedInMemoryKeys(t *testing.T) {
	testCases := []struct {
		name        string
		key         any
		publicValid bool
	}{
		{"ShouldRejectNilRSAPublicKey", (*rsa.PublicKey)(nil), false},
		{"ShouldRejectRSAPublicKeyWithoutModulus", &rsa.PublicKey{E: 65537}, false},
		{"ShouldRejectNilRSAPrivateKey", (*rsa.PrivateKey)(nil), false},
		{"ShouldRejectRSAPrivateKeyWithoutPrivateExponent", &rsa.PrivateKey{PublicKey: rsaTestKey.PublicKey, Primes: rsaTestKey.Primes}, true},
		{"ShouldRejectRSAPrivateKeyWithoutPrime", &rsa.PrivateKey{PublicKey: rsaTestKey.PublicKey, D: rsaTestKey.D, Primes: []*big.Int{rsaTestKey.Primes[0], nil}}, true},
		{"ShouldRejectNilECDSAPublicKey", (*ecdsa.PublicKey)(nil), false},
		{"ShouldRejectNilECDSAPrivateKey", (*ecdsa.PrivateKey)(nil), false},
		{"ShouldRejectShortEd25519PrivateKey", ed25519.PrivateKey(make([]byte, 10)), false},
	}

	noPanic := func(t *testing.T, name string, fn func()) {
		t.Helper()

		defer func() {
			if r := recover(); r != nil {
				require.Failf(t, "unexpected result", "%s panicked: %v", name, r)
			}
		}()

		fn()
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			jwk := JSONWebKey{Key: tc.key}

			noPanic(t, "MarshalJSON", func() {
				_, err := jwk.MarshalJSON()
				assert.Error(t, err, "marshaled a malformed key")
			})

			noPanic(t, "Valid", func() {
				assert.False(t, jwk.Valid(), "reported a malformed key as valid")
			})

			noPanic(t, "Public", func() {
				public := jwk.Public()

				assert.Equal(t, tc.publicValid, public.Valid())
			})
		})
	}
}

func TestRSAMarshalRespectsMaxRSAModulusBits(t *testing.T) {
	bits := rsaTestKey.N.BitLen()

	for _, key := range []any{rsaTestKey, &rsaTestKey.PublicKey} {
		_, err := MarshalJSONWebKey(JSONWebKey{Key: key}, WithLimits(Limits{MinRSAModulusBits: 1024, MaxRSAModulusBits: bits - 1}))
		assert.ErrorContains(t, err, "modulus too large", "MarshalJSONWebKey(%T) error = %v, want modulus too large", key, err)

		_, err = MarshalJSONWebKey(JSONWebKey{Key: key}, WithLimits(Limits{MaxRSAModulusBits: bits}))
		assert.NoError(t, err, "MarshalJSONWebKey(%T) error = %v, want nil", key, err)
	}
}

func TestRsaKeyChecks(t *testing.T) {
	// oddOfBits returns an odd integer of exactly the given bit length.
	oddOfBits := func(bits int) *byteBuffer {
		n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
		return newBuffer(n.SetBit(n, 0, 1).Bytes())
	}

	testCases := []struct {
		name    string
		public  bool                 // parse as a public key (n and e only).
		limit   int                  // Limits.MaxRSAModulusBits.
		mutate  func(*rawJSONWebKey) // applied to a valid JWK of rsaTestKey.
		wantErr string               // substring of the expected error, empty for success.
	}{
		{
			name:   "public key, modulus one under limit",
			public: true,
			mutate: func(jwk *rawJSONWebKey) { jwk.N = oddOfBits(DefaultMaxRSAModulusBits - 1) },
		},
		{
			name:   "public key, modulus at limit",
			public: true,
			mutate: func(jwk *rawJSONWebKey) { jwk.N = oddOfBits(DefaultMaxRSAModulusBits) },
		},
		{
			name:    "public key, modulus over limit",
			public:  true,
			mutate:  func(jwk *rawJSONWebKey) { jwk.N = oddOfBits(DefaultMaxRSAModulusBits + 1) },
			wantErr: "modulus too large",
		},
		{
			name:    "private key, modulus over limit",
			mutate:  func(jwk *rawJSONWebKey) { jwk.N = oddOfBits(DefaultMaxRSAModulusBits + 1) },
			wantErr: "modulus too large",
		},
		{
			name:    "public key, limit lowered below key",
			public:  true,
			limit:   rsaTestKey.N.BitLen() - 1,
			wantErr: "modulus too large",
		},
		{
			name:    "private key, limit lowered below key",
			limit:   rsaTestKey.N.BitLen() - 1,
			wantErr: "modulus too large",
		},
		{
			name:   "public key, limit raised to key",
			public: true,
			limit:  rsaTestKey.N.BitLen(),
		},
		{
			name:  "private key, limit raised to key",
			limit: rsaTestKey.N.BitLen(),
		},
		{
			name: "p nudged",
			mutate: func(jwk *rawJSONWebKey) {
				jwk.P = newBuffer(new(big.Int).Add(rsaTestKey.Primes[0], big.NewInt(2)).Bytes())
			},
			wantErr: "p * q != n",
		},
		{
			name:    "p = q",
			mutate:  func(jwk *rawJSONWebKey) { jwk.Q = jwk.P },
			wantErr: "p * q != n",
		},
		{
			name:    "p = 1",
			mutate:  func(jwk *rawJSONWebKey) { jwk.P = newBufferFromInt(1) },
			wantErr: "p * q != n",
		},
		{
			name:    "p = 0",
			mutate:  func(jwk *rawJSONWebKey) { jwk.P = newBuffer([]byte{}) },
			wantErr: "p * q != n",
		},
		{
			name:    "enormous p",
			mutate:  func(jwk *rawJSONWebKey) { jwk.P = oddOfBits(1 << 20) },
			wantErr: "p * q != n",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			limits := Limits{MaxRSAModulusBits: tc.limit}
			if tc.limit != 0 {
				limits.MinRSAModulusBits = 1024
			}

			jwk, err := fromRsaPrivateKey(rsaTestKey, Limits{})
			require.NoError(t, err)

			if tc.mutate != nil {
				tc.mutate(jwk)
			}

			if tc.public {
				_, err = rawJSONWebKey{N: jwk.N, E: jwk.E}.rsaPublicKey(limits)
			} else {
				_, err = jwk.rsaPrivateKey(limits)
			}

			if tc.wantErr == "" {
				assert.NoError(t, err)
			} else if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				assert.Failf(t, "unexpected result", "expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestUnmarshalPrivateJWKAllowed(t *testing.T) {
	raw, err := json.Marshal(JSONWebKey{Key: rsaTestKey})
	require.NoError(t, err)

	var jwk JSONWebKey
	require.NoError(t, json.Unmarshal(raw, &jwk))
	_, ok := jwk.Key.(*rsa.PrivateKey)
	assert.True(t, ok, "expected *rsa.PrivateKey, got %T", jwk.Key)

	var jwks JSONWebKeySet
	require.NoError(t, json.Unmarshal([]byte(`{"keys":[`+string(raw)+`]}`), &jwks))
	require.Len(t, jwks.Keys, 1, "expected 1 key, got %d", len(jwks.Keys))

	if _, ok := jwks.Keys[0].Key.(*rsa.PrivateKey); !ok {
		assert.Failf(t, "unexpected result", "expected *rsa.PrivateKey, got %T", jwks.Keys[0].Key)
	}
}

// Self-signed X.509 certificate with an Ed448 public key, which crypto/x509
// parses without decoding the key (Certificate.PublicKey is nil).
var ed448TestCertificate, _ = x509.ParseCertificate(fromBase64Bytes(`
MIIBjDCCAQygAwIBAgIUYbZ8tOQ70wkS5YqrwQZtOhHAtoEwBQYDK2VxMBUx
EzARBgNVBAMMCmVkNDQ4LWxlYWYwIBcNMjYxMDIzMjA1MzQ0WhgPMjEyNjA5
MjkyMDUzNDRaMBUxEzARBgNVBAMMCmVkNDQ4LWxlYWYwQzAFBgMrZXEDOgAY
lq96ZZnyu80i9JJwqWLQRoLlpvSTHDeLphyk03iuccOi0TpKkDo7WCdULSTK
t0z2P7+Vj/MCIQCjUzBRMB0GA1UdDgQWBBS3yuvgfRwqEbB//H6+xCRwF6pv
qTAfBgNVHSMEGDAWgBS3yuvgfRwqEbB//H6+xCRwF6pvqTAPBgNVHRMBAf8E
BTADAQH/MAUGAytlcQNzAEXCdeNtZKQ7fZZuUsZ29Rb57I4y+PL1/bBtvtCU
yg70Dqg+eRFqjGfnIpOIaCuIG8pzdHjyGGIqAAfqCVBSodW5DTSi/uX1Q6dZ
IuHN0usihPOasHDj3tIIYDT66ltQibpAJucDHQPHBKlv0AyUdlAsAA==`))

func TestKeyMismatchX509UnsupportedCertKey(t *testing.T) {
	require.NotNil(t, ed448TestCertificate, "failed to parse Ed448 test certificate")

	if ed448TestCertificate.PublicKey != nil {
		require.Fail(t, "crypto/x509 decodes Ed448 public keys, test needs a certificate with an unsupported key type")
	}

	x5c := base64.StdEncoding.EncodeToString(ed448TestCertificate.Raw)

	for _, key := range []any{
		// The leaf's public key can't be compared to any of these keys, so
		// parsing should always fail.
		ecTestKey256.Public(),
		rsaTestKey.Public(),
		ed25519PrivateKey.Public(),
		[]byte{1, 2, 3, 4},
	} {
		// MarshalJSON refuses to write a chain it cannot match, so the member is added afterwards.
		raw, err := (JSONWebKey{Key: key}).MarshalJSON()
		require.NoError(t, err)

		var members map[string]any
		require.NoError(t, json.Unmarshal(raw, &members))

		members["x5c"] = []string{x5c}

		raw, err = json.Marshal(members)
		require.NoError(t, err)

		var jwk JSONWebKey

		err = jwk.UnmarshalJSON(raw)
		assert.Error(t, err, "should not unmarshal JWK with %T key and unsupported x5c key", key)
	}
}

func TestRSAPrivateKeyAppliesPublicKeyChecks(t *testing.T) {
	testCases := []struct {
		name    string
		mutate  func(*rawJSONWebKey)
		wantErr string
	}{
		{"empty n", func(jwk *rawJSONWebKey) { jwk.N = &byteBuffer{} }, "n and e must be positive"},
		{"empty e", func(jwk *rawJSONWebKey) { jwk.E = &byteBuffer{} }, "n and e must be positive"},
		{"n with a leading zero", func(jwk *rawJSONWebKey) { jwk.N = newBuffer(append([]byte{0}, jwk.N.bytes()...)) }, "minimum number of octets"},
		{"even e", func(jwk *rawJSONWebKey) { jwk.E = newBuffer([]byte{4}) }, "e must be odd"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			jwk, err := fromRsaPrivateKey(rsaTestKey, Limits{})
			require.NoError(t, err)

			tc.mutate(jwk)

			_, err = jwk.rsaPrivateKey(Limits{})
			assert.ErrorContains(t, err, tc.wantErr, "expected error containing %q, got", tc.wantErr)
		})
	}
}
