package kivoseal

import (
	"encoding/base64"
	"strings"
)

const MaxWrappedKeyBytes = 8192

// KeyWrapper wraps data keys and authenticates the supplied context.
// Implementations can use an external key management service.
type KeyWrapper interface {
	WrapKey(key, context []byte) ([]byte, error)
	UnwrapKey(wrapped, context []byte) ([]byte, error)
}

// LocalKeyWrapper wraps keys using a local AES-256 key.
type LocalKeyWrapper struct{ key []byte }

func NewLocalKeyWrapper(key []byte) (*LocalKeyWrapper, error) {
	if len(key) != 32 {
		return nil, ErrInvalidKey
	}
	return &LocalKeyWrapper{key: append([]byte(nil), key...)}, nil
}

func (w *LocalKeyWrapper) WrapKey(key, context []byte) ([]byte, error) {
	if w == nil {
		return nil, ErrInvalidKey
	}
	token, err := EncryptWithAAD(key, w.key, context)
	return []byte(token), err
}

func (w *LocalKeyWrapper) UnwrapKey(wrapped, context []byte) ([]byte, error) {
	if w == nil {
		return nil, ErrInvalidKey
	}
	return DecryptWithAAD(string(wrapped), w.key, context)
}

func envelopeContext(kind string, aad []byte) ([]byte, error) {
	prefix := "KivoSeal/envelope/v1\x00" + kind + "\x00"
	if len(aad) > MaxAADBytes-len(prefix) {
		return nil, ErrAADTooLarge
	}
	return append([]byte(prefix), aad...), nil
}

func packEnvelope(wrapped []byte, payload string) (string, error) {
	if len(wrapped) == 0 || len(wrapped) > MaxWrappedKeyBytes {
		return "", ErrInvalidToken
	}
	return "KSE1." + base64.URLEncoding.EncodeToString(wrapped) + "." + payload, nil
}

func splitEnvelope(token string) ([]byte, string, error) {
	if len(token) > maxTokenChars+10930 {
		return nil, "", ErrInvalidToken
	}
	p := strings.SplitN(token, ".", 3)
	if len(p) != 3 || p[0] != "KSE1" || len(p[1]) > 10924 {
		return nil, "", ErrInvalidToken
	}
	wrapped, err := base64.URLEncoding.Strict().DecodeString(p[1])
	if err != nil || len(wrapped) == 0 || len(wrapped) > MaxWrappedKeyBytes ||
		base64.URLEncoding.EncodeToString(wrapped) != p[1] {
		return nil, "", ErrInvalidToken
	}
	return wrapped, p[2], nil
}

// EncryptEnvelope generates a fresh data key and wraps it using the supplied wrapper.
func EncryptEnvelope(data []byte, wrapper KeyWrapper, aad []byte) (string, error) {
	if wrapper == nil {
		return "", ErrInvalidKey
	}
	wrapContext, err := envelopeContext("wrap", aad)
	if err != nil {
		return "", err
	}
	dataContext, err := envelopeContext("data", aad)
	if err != nil {
		return "", err
	}
	key, err := GenerateKey()
	if err != nil {
		return "", err
	}
	defer clear(key)
	payload, err := EncryptWithAAD(data, key, dataContext)
	if err != nil {
		return "", err
	}
	wrapped, err := wrapper.WrapKey(key, wrapContext)
	if err != nil {
		return "", err
	}
	return packEnvelope(wrapped, payload)
}

// DecryptEnvelope unwraps the data key and authenticates the payload.
func DecryptEnvelope(token string, wrapper KeyWrapper, aad []byte) ([]byte, error) {
	if wrapper == nil {
		return nil, ErrInvalidKey
	}
	wrapped, payload, err := splitEnvelope(token)
	if err != nil {
		return nil, err
	}
	raw, err := decodeAADToken(payload)
	if err != nil {
		return nil, err
	}
	wrapContext, err := envelopeContext("wrap", aad)
	if err != nil {
		return nil, err
	}
	dataContext, err := envelopeContext("data", aad)
	if err != nil {
		return nil, err
	}
	key, err := wrapper.UnwrapKey(wrapped, wrapContext)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	if len(key) != 32 {
		return nil, ErrInvalidToken
	}
	return openAAD(raw, key, dataContext)
}

// RewrapEnvelope verifies the payload and wraps its data key with a new wrapper.
func RewrapEnvelope(token string, oldWrapper, newWrapper KeyWrapper, aad []byte) (string, error) {
	if oldWrapper == nil || newWrapper == nil {
		return "", ErrInvalidKey
	}
	wrapped, payload, err := splitEnvelope(token)
	if err != nil {
		return "", err
	}
	raw, err := decodeAADToken(payload)
	if err != nil {
		return "", err
	}
	wrapContext, err := envelopeContext("wrap", aad)
	if err != nil {
		return "", err
	}
	dataContext, err := envelopeContext("data", aad)
	if err != nil {
		return "", err
	}
	key, err := oldWrapper.UnwrapKey(wrapped, wrapContext)
	if err != nil {
		return "", err
	}
	defer clear(key)
	if len(key) != 32 {
		return "", ErrInvalidToken
	}
	plain, err := openAAD(raw, key, dataContext)
	if err != nil {
		return "", err
	}
	clear(plain)
	updated, err := newWrapper.WrapKey(key, wrapContext)
	if err != nil {
		return "", err
	}
	return packEnvelope(updated, payload)
}
