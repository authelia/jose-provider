// SPDX-FileCopyrightText: 2014 Square Inc.
// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hpke"
	"crypto/rsa"
	"errors"
	"fmt"

	"authelia.com/provider/jose/internal/json"
)

// Encrypter represents an encrypter which produces an encrypted JWE object.
type Encrypter interface {
	Encrypt(plaintext []byte) (*JSONWebEncryption, error)
	// EncryptWithAuthData encrypts plaintext and authenticates aad along with it. An empty aad is the same as none. Any
	// other makes CompactSerialize return ErrNotSupported, as only the JSON serialization can carry it (RFC 7516
	// Section 7).
	EncryptWithAuthData(plaintext []byte, aad []byte) (*JSONWebEncryption, error)
	Options() EncrypterOptions
}

// A generic content cipher.
type contentCipher interface {
	keySize() int
	encrypt(cek []byte, aad, plaintext []byte) (*aeadParts, error)
	decrypt(cek []byte, aad []byte, parts *aeadParts) ([]byte, error)
}

// A key generator (for generating/getting a CEK).
type keyGenerator interface {
	keySize() int
	genKey() ([]byte, rawHeader, error)
}

// partyInfoSetter is a key encrypter which derives its key with ECDH-ES, and so takes the "apu" and "apv" inputs.
type partyInfoSetter interface {
	setPartyInfo(apuData, apvData []byte)
}

// A generic key encrypter.
type keyEncrypter interface {
	encryptKey(cek []byte, alg KeyAlgorithm) (recipientInfo, error) // Encrypt a key.
}

// A generic key decrypter.
type keyDecrypter interface {
	decryptKey(headers rawHeader, recipient *recipientInfo, generator keyGenerator) ([]byte, error) // Decrypt a key.
}

// A generic encrypter based on the given key encrypter and content cipher.
type genericEncrypter struct {
	contentAlg     ContentEncryption
	compressionAlg CompressionAlgorithm
	cipher         contentCipher
	recipients     []recipientKeyInfo
	keyGenerator   keyGenerator
	extraHeaders   map[HeaderKey]any
	apuData        []byte
	apvData        []byte
	limits         Limits
}

// ecdhPartyInfo extracts the ECDH-ES PartyUInfo and PartyVInfo values from the
// caller's extra headers.
//
// RFC 7518 Section 4.6.2 makes "apu" and "apv" inputs to the Concat KDF, so
// they have to be known before the key is derived, whereas extra headers are
// otherwise only written to the protected header afterwards. Decoding reuses
// the byteBuffer the decrypter applies to the parsed header, so the two sides
// cannot disagree about how a value is interpreted.
func ecdhPartyInfo(extraHeaders map[HeaderKey]any) (apuData, apvData []byte, err error) {
	if apuData, err = extraHeaderBytes(extraHeaders, headerAPU); err != nil {
		return nil, nil, err
	}

	if apvData, err = extraHeaderBytes(extraHeaders, headerAPV); err != nil {
		return nil, nil, err
	}

	return apuData, apvData, nil
}

// extraHeaderBytes decodes a base64url header value supplied through extra headers.
func extraHeaderBytes(extraHeaders map[HeaderKey]any, k HeaderKey) ([]byte, error) {
	value, ok := extraHeaders[k]
	if !ok || value == nil {
		return nil, nil
	}

	raw, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("go-jose/go-jose: invalid %q header: %w", string(k), err)
	}

	var buffer *byteBuffer

	if err = json.Unmarshal(raw, &buffer); err != nil {
		return nil, fmt.Errorf("go-jose/go-jose: invalid %q header, must be a base64url encoded string: %w", string(k), err)
	}

	return buffer.bytes(), nil
}

type recipientKeyInfo struct {
	keyID        string
	keyAlg       KeyAlgorithm
	keyEncrypter keyEncrypter
}

// EncrypterOptions represents options that can be set on new encrypters.
type EncrypterOptions struct {
	Compression CompressionAlgorithm

	// Optional map of name/value pairs to be inserted into the protected
	// header of a JWS object. Some specifications which make use of
	// JWS require additional values here.
	//
	// Values will be serialized by [json.Marshal] and must be valid inputs to
	// that function.
	//
	// These are written over the protected header the encrypter assembles, so
	// "enc", "zip" and "alg" are rejected by [NewEncrypter] and
	// [NewMultiEncrypter]: the first two come from the arguments to those calls
	// and the third from the recipient, and a value supplied here would describe
	// an operation other than the one performed. Use the Compression field for
	// "zip". "cty", "typ", "kid" and any extension parameter are the caller's to
	// set, as are "apu" and "apv", which ECDH-ES reads from this map.
	//
	// "crit" is rejected as well, as no critical extension is supported when
	// decrypting. Encrypt returns an error when a value here would produce a
	// protected header that ParseEncrypted rejects, such as a "kid" which is
	// not a string.
	//
	// [json.Marshal]: https://pkg.go.dev/encoding/json#Marshal
	ExtraHeaders map[HeaderKey]any

	// Limits bounds the recipients' keys and the number of recipients. The zero
	// value is the default limits.
	Limits Limits
}

// WithHeader adds an arbitrary value to the ExtraHeaders map, initializing it
// if necessary, and returns the updated EncrypterOptions.
//
// The v parameter will be serialized by [json.Marshal] and must be a valid
// input to that function.
//
// [json.Marshal]: https://pkg.go.dev/encoding/json#Marshal
func (eo *EncrypterOptions) WithHeader(k HeaderKey, v any) *EncrypterOptions {
	if eo.ExtraHeaders == nil {
		eo.ExtraHeaders = map[HeaderKey]any{}
	}

	eo.ExtraHeaders[k] = v

	return eo
}

// WithContentType adds a content type ("cty") header and returns the updated
// EncrypterOptions.
func (eo *EncrypterOptions) WithContentType(contentType ContentType) *EncrypterOptions {
	return eo.WithHeader(HeaderContentType, contentType)
}

// WithType adds a type ("typ") header and returns the updated EncrypterOptions.
func (eo *EncrypterOptions) WithType(typ ContentType) *EncrypterOptions {
	return eo.WithHeader(HeaderType, typ)
}

// Recipient represents an algorithm/key to encrypt messages to.
//
// PBES2Count and PBES2Salt correspond with the  "p2c" and "p2s" headers used
// on the password-based encryption algorithms PBES2-HS256+A128KW,
// PBES2-HS384+A192KW, and PBES2-HS512+A256KW. If they are not provided a safe
// default of 600000 will be used for the count and a 128-bit random salt will
// be generated. When provided, the count must be at least 1000 and the salt at
// least 8 bytes, as RFC 7518 Section 4.8.1 sets out, and the count at most
// 1000000, the most this package will derive when decrypting. An [OpaqueKeyEncrypter] derives the key itself and cannot apply
// either, so supplying them alongside one is an error rather than a request
// this package can meet.
type Recipient struct {
	Algorithm KeyAlgorithm
	// Key must have one of these types:
	//  - ed25519.PublicKey
	//  - *ecdsa.PublicKey
	//  - *ecdh.PublicKey (X25519 only)
	//  - *rsa.PublicKey
	//  - hpke.PublicKey (experimental)
	//  - *JSONWebKey
	//  - JSONWebKey
	//  - []byte (a symmetric key)
	//  - Any type that satisfies the OpaqueKeyEncrypter interface
	//
	// The type of Key must match the value of Algorithm.
	Key        any
	KeyID      string
	PBES2Count int
	PBES2Salt  []byte
}

// NewEncrypter creates an appropriate encrypter based on the key type
//
// The HPKE integrated encryption algorithms, such as [HPKE_0], encrypt the plaintext themselves, so enc has to be empty for
// them. An OpaqueKeyEncrypter cannot be used with them.
func NewEncrypter(enc ContentEncryption, rcpt Recipient, opts *EncrypterOptions) (Encrypter, error) { //nolint:gocyclo // One case for each type of key or algorithm.
	if isIntegratedEncryption(rcpt.Algorithm) {
		return newIntegratedEncrypter(enc, rcpt, opts)
	}

	encrypter := &genericEncrypter{
		contentAlg: enc,
		recipients: []recipientKeyInfo{},
		cipher:     getContentCipher(enc),
	}
	if opts != nil {
		encrypter.compressionAlg = opts.Compression
		encrypter.extraHeaders = opts.ExtraHeaders
		encrypter.limits = opts.Limits

		// "enc" and "zip" are written into the protected header from the arguments to this call, and "alg" into
		// each recipient header from the recipient itself.
		if err := checkExtraHeaders(encrypter.extraHeaders, headerAlgorithm, headerEncryption, headerCompression, headerCritical); err != nil {
			return nil, err
		}
	}

	if encrypter.cipher == nil {
		return nil, ErrUnsupportedAlgorithm
	}

	var err error

	if encrypter.apuData, encrypter.apvData, err = ecdhPartyInfo(encrypter.extraHeaders); err != nil {
		return nil, err
	}

	if err := checkSuitableJWK(rcpt.Key, jwkUseEncryption, string(rcpt.Algorithm), enc, jweKeyOps(rcpt.Algorithm, true)); err != nil {
		return nil, err
	}

	var (
		keyID  string
		rawKey any
	)

	switch encryptionKey := rcpt.Key.(type) {
	case JSONWebKey:
		keyID, rawKey = encryptionKey.KeyID, encryptionKey.Key
	case *JSONWebKey:
		if encryptionKey == nil {
			return nil, ErrUnsupportedKeyType
		}

		keyID, rawKey = encryptionKey.KeyID, encryptionKey.Key
	case OpaqueKeyEncrypter:
		keyID, rawKey = encryptionKey.KeyID(), encryptionKey
	default:
		rawKey = encryptionKey
	}

	switch rcpt.Algorithm {
	case DIRECT:
		// Direct encryption mode must be treated differently.
		keyBytes, ok := rawKey.([]byte)
		if !ok {
			return nil, ErrUnsupportedKeyType
		}

		if encrypter.cipher.keySize() != len(keyBytes) {
			return nil, ErrInvalidKeySize
		}

		encrypter.keyGenerator = staticKeyGenerator{
			key: keyBytes,
		}
		recipientInfo, _ := newSymmetricRecipient(rcpt.Algorithm, keyBytes)

		recipientInfo.keyID = keyID
		if rcpt.KeyID != "" {
			recipientInfo.keyID = rcpt.KeyID
		}

		encrypter.recipients = []recipientKeyInfo{recipientInfo}

		return encrypter, nil
	case ECDH_ES:
		// ECDH-ES (w/o key wrapping) is similar to DIRECT mode.
		var recipientInfo recipientKeyInfo

		switch publicKey := rawKey.(type) {
		case *ecdsa.PublicKey:
			encrypter.keyGenerator = ecKeyGenerator{
				size:      encrypter.cipher.keySize(),
				algID:     string(enc),
				apuData:   encrypter.apuData,
				apvData:   encrypter.apvData,
				publicKey: publicKey,
			}
			recipientInfo, err = newECDHRecipient(rcpt.Algorithm, publicKey)
		case *ecdh.PublicKey:
			encrypter.keyGenerator = x25519KeyGenerator{
				size:      encrypter.cipher.keySize(),
				algID:     string(enc),
				apuData:   encrypter.apuData,
				apvData:   encrypter.apvData,
				publicKey: publicKey,
			}
			recipientInfo, err = newX25519Recipient(rcpt.Algorithm, publicKey)
		default:
			return nil, ErrUnsupportedKeyType
		}

		if err != nil {
			return nil, err
		}

		recipientInfo.keyID = keyID
		if rcpt.KeyID != "" {
			recipientInfo.keyID = rcpt.KeyID
		}

		encrypter.recipients = []recipientKeyInfo{recipientInfo}

		return encrypter, nil
	default:
		// Can just add a standard recipient.
		encrypter.keyGenerator = randomKeyGenerator{
			size: encrypter.cipher.keySize(),
		}
		err = encrypter.addRecipient(rcpt)

		return encrypter, err
	}
}

// NewMultiEncrypter creates a multi-encrypter based on the given parameters
//
// If any recipient uses a post-quantum algorithm then every recipient has to use a quantum-resistant one, which rules
// out the RSA and ECDH-ES algorithms.
func NewMultiEncrypter(enc ContentEncryption, rcpts []Recipient, opts *EncrypterOptions) (Encrypter, error) {
	cipher := getContentCipher(enc)

	if cipher == nil {
		return nil, ErrUnsupportedAlgorithm
	}

	if len(rcpts) == 0 {
		return nil, fmt.Errorf("go-jose/go-jose: recipients is nil or empty")
	}

	var limits Limits

	if opts != nil {
		limits = opts.Limits
	}

	if err := limits.checkRecipients(len(rcpts)); err != nil {
		return nil, err
	}

	encrypter := &genericEncrypter{
		contentAlg: enc,
		recipients: []recipientKeyInfo{},
		cipher:     cipher,
		keyGenerator: randomKeyGenerator{
			size: cipher.keySize(),
		},
	}

	if opts != nil {
		encrypter.compressionAlg = opts.Compression
		encrypter.extraHeaders = opts.ExtraHeaders
		encrypter.limits = opts.Limits

		// "enc" and "zip" are written into the protected header from the arguments to this call, and "alg" into
		// each recipient header from the recipient itself.
		if err := checkExtraHeaders(encrypter.extraHeaders, headerAlgorithm, headerEncryption, headerCompression, headerCritical); err != nil {
			return nil, err
		}
	}

	var err error

	if encrypter.apuData, encrypter.apvData, err = ecdhPartyInfo(encrypter.extraHeaders); err != nil {
		return nil, err
	}

	if err = checkQuantumResistantRecipients(rcpts); err != nil {
		return nil, err
	}

	for _, recipient := range rcpts {
		if err = encrypter.addRecipient(recipient); err != nil {
			return nil, err
		}
	}

	return encrypter, nil
}

func (ctx *genericEncrypter) addRecipient(recipient Recipient) (err error) { //nolint:gocyclo // The checks are easier to audit together.
	var recipientInfo recipientKeyInfo

	switch recipient.Algorithm {
	case DIRECT, ECDH_ES, HPKE_0, HPKE_1, HPKE_2, HPKE_3, HPKE_4, HPKE_7:
		return fmt.Errorf("go-jose/go-jose: key algorithm '%s' not supported in multi-recipient mode", recipient.Algorithm)
	}

	recipientInfo, err = makeJWERecipient(recipient.Algorithm, recipient.Key, ctx.limits)
	if err != nil {
		return err
	}

	if recipient.KeyID != "" {
		recipientInfo.keyID = recipient.KeyID
	}

	// These parameters reach the key encrypter by type assertion, and an OpaqueKeyEncrypter satisfies neither
	// assertion: it derives or wraps the key itself. Supplying them anyway used to discard them without a word,
	// leaving a message encrypted under defaults, or a header advertising party information the key derivation
	// never saw. A caller which supplied nothing is unaffected, since there is then nothing to discard.
	switch recipient.Algorithm {
	case PBES2_HS256_A128KW, PBES2_HS384_A192KW, PBES2_HS512_A256KW:
		sr, ok := recipientInfo.keyEncrypter.(*symmetricKeyCipher)
		if !ok {
			if recipient.PBES2Count != 0 || len(recipient.PBES2Salt) != 0 {
				return fmt.Errorf("%w: %T cannot apply PBES2Count or PBES2Salt", ErrUnsupportedRecipientParameter, recipientInfo.keyEncrypter)
			}

			break
		}

		// Zero values select the defaults; anything else has to meet the minimums a recipient will hold it to.
		if recipient.PBES2Count != 0 && recipient.PBES2Count < minP2C {
			return fmt.Errorf("go-jose/go-jose: invalid PBES2Count: must be at least %d", minP2C)
		}

		if recipient.PBES2Count > maxP2C {
			return fmt.Errorf("go-jose/go-jose: invalid PBES2Count: must be at most %d", maxP2C)
		}

		if len(recipient.PBES2Salt) != 0 && len(recipient.PBES2Salt) < minP2SSize {
			return fmt.Errorf("go-jose/go-jose: invalid PBES2Salt: must be at least %d octets", minP2SSize)
		}

		sr.p2c = recipient.PBES2Count
		sr.p2s = recipient.PBES2Salt
	case ECDH_ES_A128KW, ECDH_ES_A192KW, ECDH_ES_A256KW:
		er, ok := recipientInfo.keyEncrypter.(partyInfoSetter)
		if !ok {
			if len(ctx.apuData) != 0 || len(ctx.apvData) != 0 {
				return fmt.Errorf("%w: %T cannot apply the apu or apv header parameter", ErrUnsupportedRecipientParameter, recipientInfo.keyEncrypter)
			}

			break
		}

		er.setPartyInfo(ctx.apuData, ctx.apvData)
	case HPKE_0_KE, HPKE_1_KE, HPKE_2_KE, HPKE_3_KE, HPKE_7_KE, HPKE_8_KE, HPKE_9_KE, HPKE_10_KE, HPKE_12_KE, HPKE_13_KE:
		// "ek" is an output of the encryption, and "psk_id" would claim a mode which is not implemented.
		if err = checkExtraHeaders(ctx.extraHeaders, headerEK, headerPSKID); err != nil {
			return err
		}

		if he, ok := recipientInfo.keyEncrypter.(*hpkeKeyEncrypter); ok {
			he.contentAlg = ctx.contentAlg
		}
	}

	ctx.recipients = append(ctx.recipients, recipientInfo)

	return nil
}

func makeJWERecipient(alg KeyAlgorithm, encryptionKey any, limits Limits) (recipientKeyInfo, error) {
	if err := checkSuitableJWK(encryptionKey, jwkUseEncryption, string(alg), "", jweKeyOps(alg, true)); err != nil {
		return recipientKeyInfo{}, err
	}

	switch encryptionKey := encryptionKey.(type) {
	case *rsa.PublicKey:
		return newRSARecipient(alg, encryptionKey, limits)
	case *ecdsa.PublicKey:
		if isHPKE(alg) {
			return newHPKERecipientFromEC(alg, encryptionKey)
		}

		return newECDHRecipient(alg, encryptionKey)
	case *ecdh.PublicKey:
		if isHPKE(alg) {
			return newHPKERecipientFromX25519(alg, encryptionKey)
		}

		return newX25519Recipient(alg, encryptionKey)
	case hpke.PublicKey:
		return newHPKERecipient(alg, encryptionKey)
	case []byte:
		return newSymmetricRecipient(alg, encryptionKey)
	case string:
		return newSymmetricRecipient(alg, []byte(encryptionKey))
	case JSONWebKey:
		recipient, err := makeJWERecipient(alg, encryptionKey.Key, limits)
		recipient.keyID = encryptionKey.KeyID

		return recipient, err
	case *JSONWebKey:
		if encryptionKey == nil {
			return recipientKeyInfo{}, ErrUnsupportedKeyType
		}

		recipient, err := makeJWERecipient(alg, encryptionKey.Key, limits)
		recipient.keyID = encryptionKey.KeyID

		return recipient, err
	case OpaqueKeyEncrypter:
		return newOpaqueKeyEncrypter(alg, encryptionKey)
	}

	return recipientKeyInfo{}, ErrUnsupportedKeyType
}

// newDecrypter creates an appropriate decrypter based on the key type.
func newDecrypter(decryptionKey any, limits Limits) (keyDecrypter, error) {
	switch decryptionKey := decryptionKey.(type) {
	case *rsa.PrivateKey:
		return &rsaDecrypterSigner{
			privateKey: decryptionKey,
			limits:     limits,
		}, nil
	case *ecdsa.PrivateKey:
		return &ecDecrypterSigner{
			privateKey: decryptionKey,
		}, nil
	case *ecdh.PrivateKey:
		return &x25519KeyDecrypter{
			privateKey: decryptionKey,
		}, nil
	case hpke.PrivateKey:
		return &hpkeKeyDecrypter{
			privateKey: decryptionKey,
		}, nil
	case []byte:
		return &symmetricKeyCipher{
			key: decryptionKey,
		}, nil
	case string:
		return &symmetricKeyCipher{
			key: []byte(decryptionKey),
		}, nil
	case JSONWebKey:
		return newDecrypter(decryptionKey.Key, limits)
	case *JSONWebKey:
		if decryptionKey == nil {
			return nil, ErrUnsupportedKeyType
		}

		return newDecrypter(decryptionKey.Key, limits)
	case OpaqueKeyDecrypter:
		return &opaqueKeyDecrypter{decrypter: decryptionKey, limits: limits}, nil
	default:
		return nil, ErrUnsupportedKeyType
	}
}

// Implementation of encrypt method producing a JWE object.
func (ctx *genericEncrypter) Encrypt(plaintext []byte) (*JSONWebEncryption, error) {
	return ctx.EncryptWithAuthData(plaintext, nil)
}

// Implementation of encrypt method producing a JWE object.
func (ctx *genericEncrypter) EncryptWithAuthData(plaintext, aad []byte) (*JSONWebEncryption, error) { //nolint:gocyclo // The steps are easier to audit together.
	obj := &JSONWebEncryption{limits: ctx.limits}

	// RFC 7516 Section 7.2.1: the "aad" member MUST be absent when the value is empty. Keeping an empty value would
	// authenticate it differently from an absent one, and it can't be recovered from the serialized object.
	if len(aad) != 0 {
		obj.aad = aad
	}

	obj.protected = &rawHeader{}

	err := obj.protected.set(headerEncryption, ctx.contentAlg)
	if err != nil {
		return nil, err
	}

	obj.recipients = make([]recipientInfo, len(ctx.recipients))

	if len(ctx.recipients) == 0 {
		return nil, fmt.Errorf("go-jose/go-jose: no recipients to encrypt to")
	}

	cek, headers, err := ctx.keyGenerator.genKey()
	if err != nil {
		return nil, err
	}

	obj.protected.merge(&headers)

	for i, info := range ctx.recipients {
		// The caller may have changed the extra headers since the recipient was added.
		if isHPKE(info.keyAlg) {
			if err = checkExtraHeaders(ctx.extraHeaders, headerEK, headerPSKID); err != nil {
				return nil, err
			}
		}

		recipient, err := info.keyEncrypter.encryptKey(cek, info.keyAlg)
		if err != nil {
			return nil, err
		}

		err = recipient.header.set(headerAlgorithm, info.keyAlg)
		if err != nil {
			return nil, err
		}

		if info.keyID != "" {
			err = recipient.header.set(headerKeyID, info.keyID)
			if err != nil {
				return nil, err
			}
		}

		obj.recipients[i] = recipient
	}

	if len(ctx.recipients) == 1 {
		// Move per-recipient headers into main protected header if there's
		// only a single recipient.
		obj.protected.merge(obj.recipients[0].header)
		obj.recipients[0].header = nil
	}

	if plaintext, err = obj.completeProtected(ctx.compressionAlg, ctx.extraHeaders, plaintext); err != nil {
		return nil, err
	}

	authData, err := obj.computeAuthData()
	if err != nil {
		return nil, err
	}

	parts, err := ctx.cipher.encrypt(cek, authData, plaintext)
	if err != nil {
		return nil, err
	}

	obj.iv = parts.iv
	obj.ciphertext = parts.ciphertext
	obj.tag = parts.tag

	return obj, nil
}

// completeProtected adds the "zip" parameter and the caller's headers to the protected header, which is final once it
// returns, and compresses the plaintext.
func (obj *JSONWebEncryption) completeProtected(compressionAlg CompressionAlgorithm, extraHeaders map[HeaderKey]any, plaintext []byte) ([]byte, error) {
	var err error

	if compressionAlg != NONE {
		plaintext, err = compress(compressionAlg, plaintext)
		if err != nil {
			return nil, err
		}

		err = obj.protected.set(headerCompression, compressionAlg)
		if err != nil {
			return nil, err
		}
	}

	for k, v := range extraHeaders {
		if _, ok := (*obj.protected)[k]; ok {
			return nil, fmt.Errorf("%w: %q is determined by the operation and cannot be supplied", ErrReservedHeaderParameter, k)
		}

		b, err := marshalHeaderValue(v, obj.limits)
		if err != nil {
			return nil, err
		}

		(*obj.protected)[k] = makeRawMessage(b)
	}

	if err = obj.protected.checkParses(obj.limits); err != nil {
		return nil, err
	}

	// Extra headers land in the protected header after the per-recipient headers
	// are built, so a caller setting one that a recipient also carries would
	// otherwise emit a JWE whose header names are not disjoint. RFC 7516 Section
	// 7.2.1 forbids that, and this package now rejects it on the way back in, so
	// fail here rather than produce something nothing can read.
	for i := range obj.recipients {
		if err = checkDisjoint(obj.protected, obj.recipients[i].header); err != nil {
			return nil, fmt.Errorf("go-jose/go-jose: recipient %d: %w", i, err)
		}
	}

	return plaintext, nil
}

func (ctx *genericEncrypter) Options() EncrypterOptions {
	return EncrypterOptions{
		Compression:  ctx.compressionAlg,
		ExtraHeaders: ctx.extraHeaders,
		Limits:       ctx.limits,
	}
}

// Decrypt and validate the object and return the plaintext. This
// function does not support multi-recipient. If you desire multi-recipient
// decryption use DecryptMulti instead.
//
// The decryptionKey argument must contain a private or symmetric key
// and must have one of these types:
//   - *[ecdsa.PrivateKey]
//   - *[ecdh.PrivateKey] (X25519 only)
//   - *[rsa.PrivateKey]
//   - [hpke.PrivateKey] (experimental)
//   - *JSONWebKey
//   - JSONWebKey
//   - *JSONWebKeySet
//   - JSONWebKeySet
//   - []byte (a symmetric key)
//   - string (a symmetric key)
//   - Any type that satisfies the OpaqueKeyDecrypter interface.
//
// Note that ed25519 is only available for signatures, not encryption, so is
// not an option here.
//
// Automatically decompresses plaintext, but returns an error if the decompressed
// data would be >250kB or >10x the size of the compressed data, whichever is larger.
func (obj JSONWebEncryption) Decrypt(decryptionKey any) ([]byte, error) { //nolint:gocyclo // The steps are easier to audit together.
	if len(obj.recipients) == 0 {
		return nil, errors.New("go-jose/go-jose: no recipients")
	}

	if len(obj.recipients) > 1 {
		return nil, errors.New("go-jose/go-jose: too many recipients in payload; expecting only one")
	}

	recipient := obj.recipients[0]

	// The flattened JSON serialization may carry "kid" and "alg" in the recipient's own header, so the key is
	// selected from every header the recipient is subject to, as DecryptMulti does.
	recipientHeaders := obj.mergedHeaders(&recipient)

	err := obj.checkNoCritical()
	if err != nil {
		return nil, err
	}

	keys, err := tryJWKS(decryptionKey, Header{
		KeyID:     recipientHeaders.getString(headerKeyID),
		Algorithm: recipientHeaders.getString(headerAlgorithm),
	}, recipientHeaders.getEncryption(), jwkUseEncryption, jweKeyOps(KeyAlgorithm(recipientHeaders.getString(headerAlgorithm)), false))
	if err != nil {
		return nil, err
	}

	if isIntegratedEncryption(recipientHeaders.getAlgorithm()) {
		return obj.decryptIntegrated(recipientHeaders, keys)
	}

	cipher := getContentCipher(recipientHeaders.getEncryption())
	if cipher == nil {
		return nil, fmt.Errorf("go-jose/go-jose: unsupported enc value '%s'", string(recipientHeaders.getEncryption()))
	}

	generator := randomKeyGenerator{
		size: cipher.keySize(),
	}

	parts := &aeadParts{
		iv:         obj.iv,
		ciphertext: obj.ciphertext,
		tag:        obj.tag,
	}

	authData, err := obj.computeAuthData()
	if err != nil {
		return nil, err
	}

	var (
		plaintext []byte
		usable    bool
		decrypted bool
		errKey    error
	)

	budget := newDecryptBudget(obj.limits)

	// A JWK Set may hold several keys under one "kid", so each candidate is tried before the message is
	// rejected. Which candidate failed is not reported: that would disclose how the set was searched.
	for _, key := range keys {
		decrypter, err := newDecrypter(key, obj.limits)
		if err != nil {
			if errKey == nil {
				errKey = err
			}

			continue
		}

		usable = true

		if err = budget.spend(decrypter, recipientHeaders, &recipient); err != nil {
			return nil, err
		}

		cek, err := decrypter.decryptKey(recipientHeaders, &recipient, generator)
		if err != nil {
			continue
		}

		if err = validateCEKSize(cek, cipher); err != nil {
			continue
		}

		// Found a valid CEK; let's try to decrypt. An empty plaintext is a valid result, so success is
		// tracked separately rather than inferred from the plaintext being non-empty.
		if plaintext, err = cipher.decrypt(cek, authData, parts); err == nil {
			decrypted = true

			break
		}
	}

	// No candidate was a key this package can decrypt with, which is a caller error worth reporting as itself.
	if !usable {
		return nil, errKey
	}

	if !decrypted {
		return nil, ErrCryptoFailure
	}

	plaintext, err = obj.decompress(plaintext)
	if err != nil {
		return nil, err
	}

	return plaintext, nil
}

// DecryptMulti decrypts and validates the object and returns the plaintexts,
// with support for multiple recipients. It returns the index of the recipient
// for which the decryption was successful, the caller-visible headers for that
// recipient, and the plaintext.
//
// The decryptionKey argument must have one of the types allowed for the
// decryptionKey argument of Decrypt().
//
// Automatically decompresses plaintext, but returns an error if the decompressed
// data would be >250kB or >10x the size of the compressed data, whichever is larger.
//
// Calling DecryptMulti() with PBES2 enabled can do far more CPU work than Decrypt(). The PBES2 key unwrapping
// algorithms are intentionally expensive and run for each recipient, up to the limit reported as ErrPBES2WorkLimit.
// If your application does not require PBES2, leave those algorithms out of calls to ParseEncrypted,
// ParseEncryptedJSON and ParseEncryptedCompact. If it does, use Decrypt() rather than DecryptMulti(), as Decrypt()
// only processes single-recipient messages.
//
// RSA private key operations are bounded in the same way, by the MaxRSADecryptions field of [Limits], and exceeding it is
// reported as ErrRSAWorkLimit.
func (obj JSONWebEncryption) DecryptMulti(decryptionKey any) (int, Header, []byte, error) { //nolint:gocyclo // The steps are easier to audit together.
	err := obj.checkNoCritical()
	if err != nil {
		return -1, Header{}, nil, err
	}

	if len(obj.recipients) == 0 {
		return -1, Header{}, nil, errors.New("go-jose/go-jose: no recipients")
	}

	// An Integrated Encryption algorithm only allows one recipient, and a message with more has been refused.
	if isIntegratedEncryption(obj.mergedHeaders(&obj.recipients[0]).getAlgorithm()) {
		plaintext, err := obj.Decrypt(decryptionKey)
		if err != nil {
			return -1, Header{}, nil, err
		}

		header, err := obj.publicHeaders(&obj.recipients[0]).sanitized(obj.limits)
		if err != nil {
			return -1, Header{}, nil, fmt.Errorf("go-jose/go-jose: failed to sanitize header: %v", err)
		}

		return 0, header, plaintext, nil
	}

	encryption := obj.mergedHeaders(&obj.recipients[0]).getEncryption()

	cipher := getContentCipher(encryption)
	if cipher == nil {
		return -1, Header{}, nil, fmt.Errorf("go-jose/go-jose: unsupported enc value '%s'", string(encryption))
	}

	generator := randomKeyGenerator{
		size: cipher.keySize(),
	}

	parts := &aeadParts{
		iv:         obj.iv,
		ciphertext: obj.ciphertext,
		tag:        obj.tag,
	}

	authData, err := obj.computeAuthData()
	if err != nil {
		return -1, Header{}, nil, err
	}

	index := -1

	var (
		plaintext []byte
		headers   rawHeader
	)

	var (
		usable  bool
		errKey  error
		errJWKS error
	)

	// "kid" and "alg" are written into each recipient's own header, so the key is selected per recipient rather
	// than once for the message: a multi-recipient JWE carries neither globally. A JWK Set may then hold several
	// keys under one "kid", so each candidate is tried before the recipient is given up on.
	budget := newDecryptBudget(obj.limits)

	for i := range obj.recipients {
		recipient := obj.recipients[i]
		recipientHeaders := obj.mergedHeaders(&recipient)

		keys, err := tryJWKS(decryptionKey, Header{
			KeyID:     recipientHeaders.getString(headerKeyID),
			Algorithm: recipientHeaders.getString(headerAlgorithm),
		}, recipientHeaders.getEncryption(), jwkUseEncryption, jweKeyOps(KeyAlgorithm(recipientHeaders.getString(headerAlgorithm)), false))
		if err != nil {
			// The set holds nothing for this recipient. Another recipient may still be ours.
			if errJWKS == nil {
				errJWKS = err
			}

			continue
		}

		for _, key := range keys {
			decrypter, err := newDecrypter(key, obj.limits)
			if err != nil {
				if errKey == nil {
					errKey = err
				}

				continue
			}

			usable = true

			if err = budget.spend(decrypter, recipientHeaders, &recipient); err != nil {
				return -1, Header{}, nil, err
			}

			cek, err := decrypter.decryptKey(recipientHeaders, &recipient, generator)
			if err != nil {
				continue
			}

			if err = validateCEKSize(cek, cipher); err != nil {
				continue
			}

			// Found a valid CEK; let's try to decrypt. An empty plaintext is a valid result, so the recipient
			// index tracks success rather than the plaintext being non-empty.
			decrypted, err := cipher.decrypt(cek, authData, parts)
			if err != nil {
				continue
			}

			plaintext = decrypted
			index = i
			headers = obj.publicHeaders(&obj.recipients[i])

			break
		}

		if index >= 0 {
			break
		}
	}

	if index < 0 {
		// No candidate was a key this package can decrypt with, which is a caller error worth reporting as
		// itself. Failing that, no recipient named a key the set holds, which is a fact about the set rather
		// than about the message and is reported the same way Decrypt reports it.
		switch {
		case usable:
			// Something was tried against the message and did not work; which candidate got furthest is not
			// reported, as that would disclose how the set was searched.
			return -1, Header{}, nil, ErrCryptoFailure
		case errKey != nil:
			return -1, Header{}, nil, errKey
		case errJWKS != nil:
			return -1, Header{}, nil, errJWKS
		default:
			return -1, Header{}, nil, ErrCryptoFailure
		}
	}

	plaintext, err = obj.decompress(plaintext)
	if err != nil {
		return -1, Header{}, nil, err
	}

	sanitized, err := headers.sanitized(obj.limits)
	if err != nil {
		return -1, Header{}, nil, fmt.Errorf("go-jose/go-jose: failed to sanitize header: %v", err)
	}

	return index, sanitized, plaintext, nil
}

// decompress decompresses plaintext using the protected "zip" header, if present.
// It returns plaintext unchanged when there is no protected header or "zip" value.
func (obj JSONWebEncryption) decompress(plaintext []byte) ([]byte, error) {
	if obj.protected == nil {
		return plaintext, nil
	}

	comp := obj.protected.getCompression()
	if comp == "" {
		return plaintext, nil
	}

	plaintext, err := decompress(comp, plaintext)
	if err != nil {
		return nil, fmt.Errorf("go-jose/go-jose: failed to decompress plaintext: %v", err)
	}

	return plaintext, nil
}

func validateCEKSize(cek []byte, cipher contentCipher) (err error) {
	if len(cek) != cipher.keySize() {
		return ErrInvalidKeySize
	}

	return nil
}
