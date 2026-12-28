// SPDX-FileCopyrightText: 2014 Square Inc.
// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"authelia.com/provider/jose/internal/json"
)

// rawJSONWebEncryption represents a raw JWE JSON object. Used for parsing/serializing.
type rawJSONWebEncryption struct {
	Protected    *byteBuffer        `json:"protected,omitempty"`
	Unprotected  *rawHeader         `json:"unprotected,omitempty"`
	Header       *rawHeader         `json:"header,omitempty"`
	Recipients   []rawRecipientInfo `json:"recipients,omitempty"`
	Aad          *byteBuffer        `json:"aad,omitempty"`
	EncryptedKey *byteBuffer        `json:"encrypted_key,omitempty"`
	Iv           *byteBuffer        `json:"iv,omitempty"`
	Ciphertext   *byteBuffer        `json:"ciphertext,omitempty"`
	Tag          *byteBuffer        `json:"tag,omitempty"`
}

// rawRecipientInfo represents a raw JWE Per-Recipient header JSON object. Used for parsing/serializing.
type rawRecipientInfo struct {
	Header       *rawHeader `json:"header,omitempty"`
	EncryptedKey string     `json:"encrypted_key,omitempty"`
}

// JSONWebEncryption represents an encrypted JWE object after parsing.
type JSONWebEncryption struct {
	Header                   Header
	protected, unprotected   *rawHeader
	recipients               []recipientInfo
	aad, iv, ciphertext, tag []byte
	original                 *rawJSONWebEncryption

	// The limits the object was parsed or created with.
	limits Limits
}

// recipientInfo represents a raw JWE Per-Recipient header JSON object after parsing.
type recipientInfo struct {
	header       *rawHeader
	encryptedKey []byte
}

// GetAuthData retrieves the (optional) authenticated data attached to the object.
func (obj JSONWebEncryption) GetAuthData() []byte {
	if obj.aad != nil {
		out := make([]byte, len(obj.aad))
		copy(out, obj.aad)

		return out
	}

	return nil
}

// Get the merged header values.
func (obj JSONWebEncryption) mergedHeaders(recipient *recipientInfo) rawHeader {
	out := rawHeader{}
	out.merge(obj.protected)
	out.merge(obj.unprotected)

	if recipient != nil {
		out.merge(recipient.header)
	}

	return out
}

// checkNoCritical rejects a "crit" in any of this object's headers. RFC 7515 Section 4.1.11 requires "crit" to be
// integrity protected, so an unprotected one is invalid wherever it sits, and this package implements no JWE
// extension, so a protected one names something it cannot honour either. Each recipient carries an unprotected
// header of its own, and the flattened serialization's "header" member becomes one of those, so checking only the
// merged global headers left the commonest place for it unexamined.
func (obj JSONWebEncryption) checkNoCritical() error {
	if err := obj.mergedHeaders(nil).checkNoCritical(); err != nil {
		return err
	}

	for i := range obj.recipients {
		header := obj.recipients[i].header
		if header == nil {
			continue
		}

		if err := header.checkNoCritical(); err != nil {
			return err
		}
	}

	return nil
}

func (obj JSONWebEncryption) checkCompression() error {
	unprotected := make([]*rawHeader, 0, 1+len(obj.recipients))
	unprotected = append(unprotected, obj.unprotected)

	for i := range obj.recipients {
		unprotected = append(unprotected, obj.recipients[i].header)
	}

	for _, header := range unprotected {
		if header == nil {
			continue
		}

		if _, ok := (*header)[headerCompression]; ok {
			return errors.New(`go-jose/go-jose: "zip" header parameter must be integrity protected`)
		}
	}

	if obj.protected == nil {
		return nil
	}

	raw, ok := (*obj.protected)[headerCompression]
	if !ok {
		return nil
	}

	if raw == nil {
		return errors.New(`go-jose/go-jose: invalid "zip" header parameter`)
	}

	var zip string
	if err := json.Unmarshal(*raw, &zip); err != nil {
		return fmt.Errorf(`go-jose/go-jose: invalid "zip" header parameter: %w`, err)
	}

	if CompressionAlgorithm(zip) != DEFLATE {
		return fmt.Errorf(`%w: "zip" header parameter %q`, ErrUnsupportedAlgorithm, zip)
	}

	return nil
}

func (obj JSONWebEncryption) publicHeaders(recipient *recipientInfo) rawHeader {
	out := rawHeader{}
	out.merge(obj.protected)
	mergePublicJWEHeaders(out, obj.unprotected)

	if recipient != nil {
		mergePublicJWEHeaders(out, recipient.header)
	}

	return out
}

func mergePublicJWEHeaders(dst rawHeader, src *rawHeader) {
	if src == nil {
		return
	}

	for k, v := range *src {
		if isJWEIdentityHeader(k) || dst.isSet(k) {
			continue
		}

		dst[k] = v
	}
}

func isJWEIdentityHeader(k HeaderKey) bool {
	switch k {
	case headerKeyID, headerJWK, headerX5c:
		return true
	default:
		return false
	}
}

// serializedProtected returns the bytes of the protected header, or nil if there is none.
//
// The header is authenticated as it was encoded, so that of a parsed object is always its original bytes. Marshaling it
// again could change the order of its members or their whitespace, and the result could then not be decrypted.
func (obj JSONWebEncryption) serializedProtected() ([]byte, error) {
	if obj.original != nil && obj.original.Protected != nil {
		return obj.original.Protected.bytes(), nil
	}

	if obj.protected == nil {
		return nil, nil
	}

	return json.Marshal(obj.protected)
}

// Get the additional authenticated data from a JWE object.
func (obj JSONWebEncryption) computeAuthData() ([]byte, error) {
	serializedProtected, err := obj.serializedProtected()
	if err != nil {
		return nil, err
	}

	output := []byte(base64.RawURLEncoding.EncodeToString(serializedProtected))
	if obj.aad != nil {
		output = append(output, '.')
		output = append(output, []byte(base64.RawURLEncoding.EncodeToString(obj.aad))...)
	}

	return output, nil
}

func containsKeyAlgorithm(haystack []KeyAlgorithm, needle KeyAlgorithm) bool {
	for _, algorithm := range haystack {
		if algorithm == needle {
			return true
		}
	}

	return false
}

func containsContentEncryption(haystack []ContentEncryption, needle ContentEncryption) bool {
	for _, algorithm := range haystack {
		if algorithm == needle {
			return true
		}
	}

	return false
}

// ParseEncrypted parses an encrypted message in JWE Compact or JWE JSON Serialization.
//
// https://datatracker.ietf.org/doc/html/rfc7516#section-3.1
// https://datatracker.ietf.org/doc/html/rfc7516#section-3.2
//
// The keyAlgorithms and contentEncryption parameters contain the allowable algorithms in the "alg" and "enc"
// header parameters respectively. They must be non-empty. Non-matching algorithms cause a parse error.
//
// The contentEncryption parameter may only be empty if every key algorithm is an HPKE integrated encryption algorithm, such
// as [HPKE_0], as a message using one of those has no "enc" header parameter.
//
// The opts can be used to change the [Limits] of the message, which also apply when it is decrypted.
//
// Deprecated: use ParseEncryptedJSON or ParseEncryptedCompact depending on which serialization you expect.
func ParseEncrypted(input string,
	keyEncryptionAlgorithms []KeyAlgorithm,
	contentEncryption []ContentEncryption,
	opts ...Option,
) (*JSONWebEncryption, error) {
	trimmed := strings.TrimSpace(input)
	if strings.HasPrefix(trimmed, "{") {
		return ParseEncryptedJSON(trimmed, keyEncryptionAlgorithms, contentEncryption, opts...)
	}

	return ParseEncryptedCompact(trimmed, keyEncryptionAlgorithms, contentEncryption, opts...)
}

// ParseEncryptedJSON parses a message in JWE JSON Serialization. Messages with
// more recipients than [Limits] permits are rejected.
//
// https://datatracker.ietf.org/doc/html/rfc7516#section-3.2
//
// The keyAlgorithms and contentEncryption parameters contain the allowable algorithms in the "alg" and "enc"
// header parameters respectively. They must be non-empty. Non-matching algorithms cause a parse error.
//
// The contentEncryption parameter may only be empty if every key algorithm is an HPKE integrated encryption algorithm, such
// as [HPKE_0], as a message using one of those has no "enc" header parameter.
//
// The opts can be used to change the [Limits] of the message, which also apply when it is decrypted.
func ParseEncryptedJSON(
	input string,
	keyEncryptionAlgorithms []KeyAlgorithm,
	contentEncryption []ContentEncryption,
	opts ...Option,
) (*JSONWebEncryption, error) {
	if len(input) == 0 {
		return nil, errEmptyInput
	}

	var parsed rawJSONWebEncryption

	err := json.Unmarshal([]byte(input), &parsed)
	if err != nil {
		return nil, err
	}

	// RFC 7516 Section 7.2.2: "header" and "encrypted_key" belong to the flattened serialization, which has no
	// "recipients". Accepting both would drop one reading of the recipient in favour of the other. Presence is checked
	// on the members themselves, as a null value decodes to the same nil as an absent one.
	if mixed, err := hasMixedJSONSerialization(input, "recipients", "header", "encrypted_key"); err != nil {
		return nil, err
	} else if mixed {
		return nil, errors.New("go-jose/go-jose: JWE carries both recipients and flattened recipient members")
	}

	if len(parsed.Recipients) == 0 {
		if present, err := hasJSONMember(input, "recipients"); err != nil {
			return nil, err
		} else if present {
			return nil, errors.New("go-jose/go-jose: JWE recipients must be a non-empty array")
		}
	}

	return parsed.sanitized(keyEncryptionAlgorithms, contentEncryption, limitsFrom(opts))
}

// sanitized produces a cleaned-up JWE object from the raw JSON.
func (parsed *rawJSONWebEncryption) sanitized( //nolint:gocyclo // The checks are easier to audit together.
	keyEncryptionAlgorithms []KeyAlgorithm,
	contentEncryption []ContentEncryption,
	limits Limits,
) (*JSONWebEncryption, error) {
	if len(keyEncryptionAlgorithms) == 0 {
		return nil, errors.New("go-jose/go-jose: no key algorithms provided")
	}

	if err := checkContentEncryptionAllowlist(keyEncryptionAlgorithms, contentEncryption); err != nil {
		return nil, err
	}

	if err := limits.checkRecipients(len(parsed.Recipients)); err != nil {
		return nil, err
	}

	obj := &JSONWebEncryption{
		original:    parsed,
		unprotected: parsed.Unprotected,
		limits:      limits,
	}

	// Check that there is not a nonce in the unprotected headers.
	if parsed.Unprotected != nil {
		if nonce := parsed.Unprotected.getNonce(); nonce != "" {
			return nil, ErrUnprotectedNonce
		}
	}

	if parsed.Header != nil {
		if nonce := parsed.Header.getNonce(); nonce != "" {
			return nil, ErrUnprotectedNonce
		}
	}

	protected, err := parseProtectedHeader(parsed.Protected)
	if err != nil {
		return nil, err
	}

	obj.protected = protected

	if len(parsed.Recipients) == 0 {
		obj.recipients = []recipientInfo{
			{
				header:       parsed.Header,
				encryptedKey: parsed.EncryptedKey.bytes(),
			},
		}
	} else {
		obj.recipients = make([]recipientInfo, len(parsed.Recipients))
		for r := range parsed.Recipients {
			encryptedKey, err := base64URLDecode(parsed.Recipients[r].EncryptedKey)
			if err != nil {
				return nil, err
			}

			// Check that there is not a nonce in the unprotected header.
			if parsed.Recipients[r].Header != nil && parsed.Recipients[r].Header.getNonce() != "" {
				return nil, ErrUnprotectedNonce
			}

			obj.recipients[r].header = parsed.Recipients[r].Header
			obj.recipients[r].encryptedKey = encryptedKey
		}
	}

	var encryption ContentEncryption

	for i, recipient := range obj.recipients {
		if err := checkDisjoint(obj.protected, obj.unprotected, recipient.header); err != nil {
			return nil, fmt.Errorf("go-jose/go-jose: recipient %d: %w", i, err)
		}

		headers := obj.mergedHeaders(&recipient)
		if headers.getAlgorithm() == "" {
			return nil, fmt.Errorf(`go-jose/go-jose: recipient %d: missing header "alg"`, i)
		}

		integrated := isIntegratedEncryption(headers.getAlgorithm())
		if integrated {
			if err := obj.checkIntegratedEncryption(headers, parsed); err != nil {
				return nil, fmt.Errorf("go-jose/go-jose: recipient %d: %w", i, err)
			}
		}

		enc := headers.getEncryption()
		if enc == "" && !integrated {
			return nil, fmt.Errorf(`go-jose/go-jose: recipient %d: missing header "enc"`, i)
		}

		if i == 0 {
			encryption = enc
		} else if enc != encryption {
			return nil, fmt.Errorf(`go-jose/go-jose: recipient %d: header "enc" differs from recipient 0`, i)
		}

		err := validateAlgEnc(headers, keyEncryptionAlgorithms, contentEncryption)
		if err != nil {
			return nil, fmt.Errorf("go-jose/go-jose: recipient %d: %s", i, err)
		}
	}

	if err := obj.checkCompression(); err != nil {
		return nil, err
	}

	if obj.protected != nil {
		err := validateAlgEnc(*obj.protected, keyEncryptionAlgorithms, contentEncryption)
		if err != nil {
			return nil, fmt.Errorf("go-jose/go-jose: protected header: %s", err)
		}
	}

	if obj.unprotected != nil {
		err := validateAlgEnc(*obj.unprotected, keyEncryptionAlgorithms, contentEncryption)
		if err != nil {
			return nil, fmt.Errorf("go-jose/go-jose: unprotected header: %s", err)
		}
	}

	// Note: this must be called _after_ we parse the protected header,
	// otherwise fields from the protected header will not get picked up.
	obj.Header, err = obj.publicHeaders(nil).sanitized(limits)
	if err != nil {
		return nil, fmt.Errorf("go-jose/go-jose: cannot sanitize headers: %w", err)
	}

	obj.iv = parsed.Iv.bytes()
	obj.ciphertext = parsed.Ciphertext.bytes()
	obj.tag = parsed.Tag.bytes()
	obj.aad = parsed.Aad.bytes()

	return obj, nil
}

func validateAlgEnc(headers rawHeader, keyAlgorithms []KeyAlgorithm, contentEncryption []ContentEncryption) error {
	alg := headers.getAlgorithm()
	enc := headers.getEncryption()

	if alg != "" && !containsKeyAlgorithm(keyAlgorithms, alg) {
		return fmt.Errorf("unexpected key algorithm %q; expected %q", alg, keyAlgorithms)
	}

	if enc != "" && !containsContentEncryption(contentEncryption, enc) {
		return fmt.Errorf("unexpected content encryption algorithm %q; expected %q", enc, contentEncryption)
	}

	return nil
}

// ParseEncryptedCompact parses a message in JWE Compact Serialization.
//
// https://datatracker.ietf.org/doc/html/rfc7516#section-3.1
//
// The keyAlgorithms and contentEncryption parameters contain the allowable algorithms in the "alg" and "enc"
// header parameters respectively. They must be non-empty. Non-matching algorithms cause a parse error.
//
// The contentEncryption parameter may only be empty if every key algorithm is an HPKE integrated encryption algorithm, such
// as [HPKE_0], as a message using one of those has no "enc" header parameter.
//
// The opts can be used to change the [Limits] of the message, which also apply when it is decrypted.
func ParseEncryptedCompact(
	input string,
	keyAlgorithms []KeyAlgorithm,
	contentEncryption []ContentEncryption,
	opts ...Option,
) (*JSONWebEncryption, error) {
	var (
		parts [5]string
		ok    bool
	)

	if len(input) == 0 {
		return nil, errEmptyInput
	}

	if containsWhitespace(input) {
		return nil, errors.New("go-jose/go-jose: compact JWE format must not contain whitespace")
	}

	for i := range 4 {
		parts[i], input, ok = strings.Cut(input, ".")
		if !ok {
			return nil, errors.New("go-jose/go-jose: compact JWE format must have five parts")
		}
	}
	// Validate that the last part does not contain more dots.
	if strings.ContainsRune(input, '.') {
		return nil, errors.New("go-jose/go-jose: compact JWE format must have five parts")
	}

	parts[4] = input

	rawProtected, err := base64URLDecode(parts[0])
	if err != nil {
		return nil, err
	}

	encryptedKey, err := base64URLDecode(parts[1])
	if err != nil {
		return nil, err
	}

	iv, err := base64URLDecode(parts[2])
	if err != nil {
		return nil, err
	}

	ciphertext, err := base64URLDecode(parts[3])
	if err != nil {
		return nil, err
	}

	tag, err := base64URLDecode(parts[4])
	if err != nil {
		return nil, err
	}

	raw := &rawJSONWebEncryption{
		Protected:    newBuffer(rawProtected),
		EncryptedKey: newBuffer(encryptedKey),
		Iv:           newBuffer(iv),
		Ciphertext:   newBuffer(ciphertext),
		Tag:          newBuffer(tag),
	}

	return raw.sanitized(keyAlgorithms, contentEncryption, limitsFrom(opts))
}

// CompactSerialize serializes an object using the compact serialization format.
//
// It returns ErrNotSupported if obj cannot be represented in that format, which has room for a single recipient and a
// protected header but not for unprotected headers or additional authenticated data (RFC 7516 Sections 3.1 and 7.1).
// Use FullSerialize for an object carrying any of those.
func (obj JSONWebEncryption) CompactSerialize() (string, error) {
	if len(obj.recipients) != 1 || obj.unprotected != nil ||
		obj.protected == nil || obj.recipients[0].header != nil {
		return "", ErrNotSupported
	}

	// RFC 7516 Section 7.1: the compact serialization has no "aad" member, so dropping the value would produce a token
	// which can never be decrypted. An empty value is never kept, whether the object was encrypted or parsed.
	if obj.aad != nil {
		return "", ErrNotSupported
	}

	serializedProtected, err := obj.serializedProtected()
	if err != nil {
		return "", err
	}

	return base64JoinWithDots(
		serializedProtected,
		obj.recipients[0].encryptedKey,
		obj.iv,
		obj.ciphertext,
		obj.tag,
	), nil
}

// FullSerialize serializes an object using the full JSON serialization format.
//
// It returns "" if obj cannot be serialized, for example if it has no recipients.
func (obj JSONWebEncryption) FullSerialize() string {
	if len(obj.recipients) == 0 {
		return ""
	}

	raw := rawJSONWebEncryption{
		Unprotected: obj.unprotected,
		Iv:          newBuffer(obj.iv),
		Ciphertext:  newBuffer(obj.ciphertext),
		Tag:         newBuffer(obj.tag),
		Aad:         newBuffer(obj.aad),
		Recipients:  []rawRecipientInfo{},
	}

	// RFC 7516 Section 7.2.1 places "encrypted_key" inside each element of the
	// "recipients" array for the general serialization; the top level member
	// belongs to the flattened syntax alone.
	if len(obj.recipients) > 1 {
		for _, recipient := range obj.recipients {
			info := rawRecipientInfo{
				Header:       recipient.header,
				EncryptedKey: base64.RawURLEncoding.EncodeToString(recipient.encryptedKey),
			}
			raw.Recipients = append(raw.Recipients, info)
		}
	} else {
		// Use flattened serialization.
		raw.Header = obj.recipients[0].header
		raw.EncryptedKey = newBuffer(obj.recipients[0].encryptedKey)
	}

	if obj.protected != nil {
		serializedProtected, err := obj.serializedProtected()
		if err != nil {
			return ""
		}

		raw.Protected = newBuffer(serializedProtected)
	}

	out, err := json.Marshal(raw)
	if err != nil {
		return ""
	}

	return string(out)
}
