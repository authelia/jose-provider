// SPDX-FileCopyrightText: 2014 Square Inc.
// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"

	josecipher "authelia.com/provider/jose/cipher"
)

// randReader is a cryptographically secure random number generator (stubbed out in tests).
var randReader = rand.Reader

const (
	// RFC7518 recommends a minimum of 1,000 iterations:
	// 	- https://tools.ietf.org/html/rfc7518#section-4.8.1.2
	//
	// NIST recommends a minimum of 10,000:
	// 	- https://pages.nist.gov/800-63-3/sp800-63b.html
	//
	// 1Password increased in 2023 from 100,000 to 650,000:
	//  - https://support.1password.com/pbkdf2/
	//
	// OWASP recommended 600,000 in Dec 2022:
	//	- https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#pbkdf2
	defaultP2C = 600000
	// Default salt size: 128 bits.
	defaultP2SSize = 16

	// RFC 7518 Section 4.8.1.2 recommends a count of at least 1000.
	minP2C = 1000

	// An unauthenticated attacker can set a high P2C value. Set an upper limit to avoid DoS attacks.
	maxP2C = 1000000

	// RFC 7518 Section 4.8.1.1 requires a salt input of at least 8 octets.
	minP2SSize = 8

	// A message can carry many PBES2 recipients, and a JWK Set many keys under one "kid", each costing a
	// derivation. Bound the total, leaving room for a few recipients at the default count.
	maxP2CPerMessage = 2 * maxP2C
)

// decryptBudget is the work one decryption may still spend on operations which the sender can have repeated.
type decryptBudget struct {
	p2c    int
	rsa    int64
	limits Limits
}

func newDecryptBudget(limits Limits) *decryptBudget {
	return &decryptBudget{p2c: maxP2CPerMessage, rsa: int64(limits.maxRSADecryptions()), limits: limits}
}

// spend accounts for the decrypter being used for the recipient, and returns an error if that would exceed the budget.
func (b *decryptBudget) spend(decrypter keyDecrypter, headers rawHeader, recipient *recipientInfo) error {
	switch decrypter := decrypter.(type) {
	case *symmetricKeyCipher:
		return b.spendPBES2(headers)
	case *rsaDecrypterSigner:
		return b.spendRSA(decrypter, headers, recipient)
	default:
		return nil
	}
}

// rsaDecryptionBits is the largest modulus with which a decryption counts as one.
const rsaDecryptionBits = 4096

// spendRSA only counts a decryption which reaches the private key operation, so that a recipient which is refused before
// that does not use up the budget of one which is not.
func (b *decryptBudget) spendRSA(decrypter *rsaDecrypterSigner, headers rawHeader, recipient *recipientInfo) error {
	if checkRSAPrivateKey(decrypter.privateKey, b.limits) != nil {
		return nil
	}

	size := decrypter.privateKey.Size()

	switch headers.getAlgorithm() {
	case RSA1_5:
		if len(recipient.encryptedKey) != size {
			return nil
		}
	case RSA_OAEP, RSA_OAEP_256, RSA_OAEP_384, RSA_OAEP_512:
		if len(recipient.encryptedKey) > size {
			return nil
		}
	default:
		return nil
	}

	cost := int64(1)

	// The cost of the operation grows with the cube of the size.
	if ratio := float64(decrypter.privateKey.N.BitLen()) / rsaDecryptionBits; ratio > 1 {
		cost = int64(math.Ceil(ratio * ratio * ratio))
	}

	if cost > b.rsa {
		return ErrRSAWorkLimit
	}

	b.rsa -= cost

	return nil
}

func (b *decryptBudget) spendPBES2(headers rawHeader) error {
	switch headers.getAlgorithm() {
	case PBES2_HS256_A128KW, PBES2_HS384_A192KW, PBES2_HS512_A256KW:
	default:
		return nil
	}

	p2c, err := headers.getP2C()
	if err != nil || p2c <= 0 || p2c > maxP2C {
		return nil
	}

	if p2c > b.p2c {
		return ErrPBES2WorkLimit
	}

	b.p2c -= p2c

	return nil
}

type symmetricKeyCipher struct {
	key []byte // Pre-shared content-encryption key.
	p2c int    // PBES2 Count.
	p2s []byte // PBES2 Salt Input.
}

type symmetricMac struct {
	key []byte
}

type aeadParts struct {
	iv, ciphertext, tag []byte
}

type aeadContentCipher struct {
	keyBytes     int
	authtagBytes int
	getAead      func(key []byte) (cipher.AEAD, error)
}

type randomKeyGenerator struct {
	size int
}

type staticKeyGenerator struct {
	key []byte
}

func newAESGCM(keySize int) contentCipher {
	return &aeadContentCipher{
		keyBytes:     keySize,
		authtagBytes: 16,
		getAead: func(key []byte) (cipher.AEAD, error) {
			aes, err := aes.NewCipher(key)
			if err != nil {
				return nil, err
			}

			return cipher.NewGCM(aes)
		},
	}
}

func newAESCBC(keySize int) contentCipher {
	return &aeadContentCipher{
		keyBytes:     keySize * 2,
		authtagBytes: keySize,
		getAead: func(key []byte) (cipher.AEAD, error) {
			return josecipher.NewCBCHMAC(key, aes.NewCipher)
		},
	}
}

func getContentCipher(alg ContentEncryption) contentCipher {
	switch alg {
	case A128GCM:
		return newAESGCM(16)
	case A192GCM:
		return newAESGCM(24)
	case A256GCM:
		return newAESGCM(32)
	case A128CBC_HS256:
		return newAESCBC(16)
	case A192CBC_HS384:
		return newAESCBC(24)
	case A256CBC_HS512:
		return newAESCBC(32)
	default:
		return nil
	}
}

func getPbkdf2Params(alg KeyAlgorithm) (int, func() hash.Hash) {
	switch alg {
	case PBES2_HS256_A128KW:
		return 16, sha256.New
	case PBES2_HS384_A192KW:
		return 24, sha512.New384
	case PBES2_HS512_A256KW:
		return 32, sha512.New
	default:
		panic("invalid algorithm")
	}
}

func symmetricKeySize(alg KeyAlgorithm) (int, bool) {
	switch alg {
	case A128KW, A128GCMKW:
		return 16, true
	case A192KW, A192GCMKW:
		return 24, true
	case A256KW, A256GCMKW:
		return 32, true
	default:
		return 0, false
	}
}

func (ctx *symmetricKeyCipher) checkKeySize(alg KeyAlgorithm) error {
	size, ok := symmetricKeySize(alg)
	if !ok {
		return nil
	}

	if len(ctx.key) != size {
		return ErrInvalidKeySize
	}

	return nil
}

func getRandomSalt(size int) ([]byte, error) {
	salt := make([]byte, size)

	_, err := io.ReadFull(randReader, salt)
	if err != nil {
		return nil, err
	}

	return salt, nil
}

func newSymmetricRecipient(keyAlg KeyAlgorithm, key []byte) (recipientKeyInfo, error) {
	switch keyAlg {
	case DIRECT, A128GCMKW, A192GCMKW, A256GCMKW, A128KW, A192KW, A256KW:
	case PBES2_HS256_A128KW, PBES2_HS384_A192KW, PBES2_HS512_A256KW:
	default:
		return recipientKeyInfo{}, ErrUnsupportedAlgorithm
	}

	cipher := &symmetricKeyCipher{
		key: key,
	}

	if err := cipher.checkKeySize(keyAlg); err != nil {
		return recipientKeyInfo{}, err
	}

	return recipientKeyInfo{
		keyAlg:       keyAlg,
		keyEncrypter: cipher,
	}, nil
}

func newSymmetricSigner(sigAlg SignatureAlgorithm, key []byte) (recipientSigInfo, error) {
	// Verify that key management algorithm is supported by this encrypter.
	switch sigAlg {
	case HS256, HS384, HS512:
	default:
		return recipientSigInfo{}, ErrUnsupportedAlgorithm
	}

	return recipientSigInfo{
		sigAlg: sigAlg,
		signer: &symmetricMac{
			key: key,
		},
	}, nil
}

func (ctx randomKeyGenerator) genKey() ([]byte, rawHeader, error) {
	key := make([]byte, ctx.size)

	_, err := io.ReadFull(randReader, key)
	if err != nil {
		return nil, rawHeader{}, err
	}

	return key, rawHeader{}, nil
}

func (ctx randomKeyGenerator) keySize() int {
	return ctx.size
}

func (ctx staticKeyGenerator) genKey() ([]byte, rawHeader, error) {
	cek := make([]byte, len(ctx.key))
	copy(cek, ctx.key)

	return cek, rawHeader{}, nil
}

func (ctx staticKeyGenerator) keySize() int {
	return len(ctx.key)
}

// Get key size for this cipher.
func (ctx aeadContentCipher) keySize() int {
	return ctx.keyBytes
}

func (ctx aeadContentCipher) encrypt(key, aad, pt []byte) (*aeadParts, error) {
	aead, err := ctx.getAead(key)
	if err != nil {
		return nil, err
	}

	iv := make([]byte, aead.NonceSize())

	_, err = io.ReadFull(randReader, iv)
	if err != nil {
		return nil, err
	}

	ciphertextAndTag := aead.Seal(nil, iv, pt, aad)
	offset := len(ciphertextAndTag) - ctx.authtagBytes

	return &aeadParts{
		iv:         iv,
		ciphertext: ciphertextAndTag[:offset],
		tag:        ciphertextAndTag[offset:],
	}, nil
}

func (ctx aeadContentCipher) decrypt(key, aad []byte, parts *aeadParts) ([]byte, error) {
	aead, err := ctx.getAead(key)
	if err != nil {
		return nil, err
	}

	if len(parts.iv) != aead.NonceSize() || len(parts.tag) != ctx.authtagBytes {
		return nil, ErrCryptoFailure
	}

	return aead.Open(nil, parts.iv, append(parts.ciphertext, parts.tag...), aad)
}

func (ctx *symmetricKeyCipher) encryptKey(cek []byte, alg KeyAlgorithm) (recipientInfo, error) { //nolint:gocyclo // One case for each type of key or algorithm.
	switch alg {
	case DIRECT:
		return recipientInfo{
			header: &rawHeader{},
		}, nil
	case A128GCMKW, A192GCMKW, A256GCMKW:
		size, _ := symmetricKeySize(alg)
		aead := newAESGCM(size)

		parts, err := aead.encrypt(ctx.key, []byte{}, cek)
		if err != nil {
			return recipientInfo{}, err
		}

		header := &rawHeader{}

		if err = header.set(headerIV, newBuffer(parts.iv)); err != nil {
			return recipientInfo{}, err
		}

		if err = header.set(headerTag, newBuffer(parts.tag)); err != nil {
			return recipientInfo{}, err
		}

		return recipientInfo{
			header:       header,
			encryptedKey: parts.ciphertext,
		}, nil
	case A128KW, A192KW, A256KW:
		block, err := aes.NewCipher(ctx.key)
		if err != nil {
			return recipientInfo{}, err
		}

		jek, err := josecipher.KeyWrap(block, cek)
		if err != nil {
			return recipientInfo{}, err
		}

		return recipientInfo{
			encryptedKey: jek,
			header:       &rawHeader{},
		}, nil
	case PBES2_HS256_A128KW, PBES2_HS384_A192KW, PBES2_HS512_A256KW:
		// The encrypter is shared by every message it encrypts, so the defaults are resolved per message rather
		// than stored on it: a generated salt must not be reused, and storing it races with concurrent calls.
		p2s, p2c := ctx.p2s, ctx.p2c

		if len(p2s) == 0 {
			var err error
			if p2s, err = getRandomSalt(defaultP2SSize); err != nil {
				return recipientInfo{}, err
			}
		}

		if p2c <= 0 {
			p2c = defaultP2C
		}

		salt := bytes.Join([][]byte{[]byte(alg), p2s}, []byte{0x00})

		keyLen, h := getPbkdf2Params(alg)

		key, err := pbkdf2.Key(h, string(ctx.key), salt, p2c, keyLen)
		if err != nil {
			return recipientInfo{}, err
		}

		block, err := aes.NewCipher(key)
		if err != nil {
			return recipientInfo{}, err
		}

		jek, err := josecipher.KeyWrap(block, cek)
		if err != nil {
			return recipientInfo{}, err
		}

		header := &rawHeader{}

		if err = header.set(headerP2C, p2c); err != nil {
			return recipientInfo{}, err
		}

		if err = header.set(headerP2S, newBuffer(p2s)); err != nil {
			return recipientInfo{}, err
		}

		return recipientInfo{
			encryptedKey: jek,
			header:       header,
		}, nil
	}

	return recipientInfo{}, ErrUnsupportedAlgorithm
}

func (ctx *symmetricKeyCipher) decryptKey(headers rawHeader, recipient *recipientInfo, generator keyGenerator) ([]byte, error) { //nolint:gocyclo // One case for each type of key or algorithm.
	if recipient == nil {
		return nil, fmt.Errorf("go-jose/go-jose: missing recipient")
	}

	alg := headers.getAlgorithm()
	if alg == DIRECT {
		// RFC 7516 Section 5.2: the encrypted key is not authenticated, so one that is present would let other
		// strings decrypt to the same message.
		if len(recipient.encryptedKey) != 0 {
			return nil, errors.New("go-jose/go-jose: invalid encrypted key: must be empty for dir")
		}

		return bytes.Clone(ctx.key), nil
	}

	if err := ctx.checkKeySize(alg); err != nil {
		return nil, err
	}

	encryptedKey := recipient.encryptedKey
	if len(encryptedKey) == 0 {
		return nil, fmt.Errorf("go-jose/go-jose: missing JWE Encrypted Key")
	}

	switch alg {
	case A128GCMKW, A192GCMKW, A256GCMKW:
		size, _ := symmetricKeySize(alg)
		aead := newAESGCM(size)

		iv, err := headers.getIV()
		if err != nil {
			return nil, fmt.Errorf("go-jose/go-jose: invalid IV: %v", err)
		}

		tag, err := headers.getTag()
		if err != nil {
			return nil, fmt.Errorf("go-jose/go-jose: invalid tag: %v", err)
		}

		parts := &aeadParts{
			iv:         iv.bytes(),
			ciphertext: encryptedKey,
			tag:        tag.bytes(),
		}

		cek, err := aead.decrypt(ctx.key, []byte{}, parts)
		if err != nil {
			return nil, err
		}

		return cek, nil
	case A128KW, A192KW, A256KW:
		block, err := aes.NewCipher(ctx.key)
		if err != nil {
			return nil, err
		}

		cek, err := josecipher.KeyUnwrap(block, encryptedKey)
		if err != nil {
			return nil, err
		}

		return cek, nil
	case PBES2_HS256_A128KW, PBES2_HS384_A192KW, PBES2_HS512_A256KW:
		p2s, err := headers.getP2S()
		if err != nil {
			return nil, fmt.Errorf("go-jose/go-jose: invalid P2S: %v", err)
		}

		if p2s == nil || len(p2s.bytes()) == 0 {
			return nil, fmt.Errorf("go-jose/go-jose: invalid P2S: must be present")
		}

		if len(p2s.bytes()) < minP2SSize {
			return nil, fmt.Errorf("go-jose/go-jose: invalid P2S: must be at least %d octets", minP2SSize)
		}

		p2c, err := headers.getP2C()
		if err != nil {
			return nil, fmt.Errorf("go-jose/go-jose: invalid P2C: %v", err)
		}

		if p2c <= 0 {
			return nil, fmt.Errorf("go-jose/go-jose: invalid P2C: must be a positive integer")
		}

		if p2c < minP2C {
			return nil, fmt.Errorf("go-jose/go-jose: invalid P2C: must be at least %d", minP2C)
		}

		if p2c > maxP2C {
			return nil, fmt.Errorf("go-jose/go-jose: invalid P2C: too high")
		}

		alg := headers.getAlgorithm()
		salt := bytes.Join([][]byte{[]byte(alg), p2s.bytes()}, []byte{0x00})

		keyLen, h := getPbkdf2Params(alg)

		key, err := pbkdf2.Key(h, string(ctx.key), salt, p2c, keyLen)
		if err != nil {
			return nil, err
		}

		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}

		cek, err := josecipher.KeyUnwrap(block, encryptedKey)
		if err != nil {
			return nil, err
		}

		return cek, nil
	}

	return nil, ErrUnsupportedAlgorithm
}

func (ctx symmetricMac) signPayload(payload []byte, alg SignatureAlgorithm) (Signature, error) {
	mac, err := ctx.hmac(payload, alg)
	if err != nil {
		return Signature{}, err
	}

	return Signature{
		Signature: mac,
		protected: &rawHeader{},
	}, nil
}

func (ctx symmetricMac) verifyPayload(payload []byte, mac []byte, alg SignatureAlgorithm) error {
	expected, err := ctx.hmac(payload, alg)
	if err != nil {
		return errors.New("go-jose/go-jose: failed to compute hmac")
	}

	if len(mac) != len(expected) {
		return errors.New("go-jose/go-jose: invalid hmac")
	}

	match := subtle.ConstantTimeCompare(mac, expected)
	if match != 1 {
		return errors.New("go-jose/go-jose: invalid hmac")
	}

	return nil
}

func (ctx symmetricMac) hmac(payload []byte, alg SignatureAlgorithm) ([]byte, error) {
	var hash func() hash.Hash

	switch alg {
	case HS256:
		if len(ctx.key)*8 < 256 {
			return nil, ErrInvalidKeySize
		}

		hash = sha256.New
	case HS384:
		if len(ctx.key)*8 < 384 {
			return nil, ErrInvalidKeySize
		}

		hash = sha512.New384
	case HS512:
		if len(ctx.key)*8 < 512 {
			return nil, ErrInvalidKeySize
		}

		hash = sha512.New
	default:
		return nil, ErrUnsupportedAlgorithm
	}

	hmac := hmac.New(hash, ctx.key)

	_, _ = hmac.Write(payload)

	return hmac.Sum(nil), nil
}
