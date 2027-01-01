package kivoseal

import (
	"errors"
	"strings"
)

var ErrInvalidKeyring = errors.New("invalid keyring or key ID")

// Keyring holds a snapshot of named keys and one active encryption key.
// Create a new keyring when the set of keys changes.
type Keyring struct {
	keys   map[string][]byte
	active string
}

func validKeyID(id string) bool {
	if len(id) < 1 || len(id) > 64 {
		return false
	}
	for _, c := range []byte(id) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// NewKeyring copies the supplied keys. The active ID must exist in keys.
func NewKeyring(keys map[string][]byte, activeID string) (*Keyring, error) {
	if !validKeyID(activeID) {
		return nil, ErrInvalidKeyring
	}
	if _, ok := keys[activeID]; !ok {
		return nil, ErrInvalidKeyring
	}
	k := &Keyring{keys: make(map[string][]byte, len(keys)), active: activeID}
	for id, key := range keys {
		if !validKeyID(id) || len(key) != 32 {
			return nil, ErrInvalidKeyring
		}
		k.keys[id] = append([]byte(nil), key...)
	}
	return k, nil
}

func keyringContext(id string, aad []byte) ([]byte, error) {
	const domain = "KivoSeal/keyring/v1\x00"
	if len(aad) > MaxAADBytes-len(domain)-1-len(id) {
		return nil, ErrAADTooLarge
	}
	context := make([]byte, 0, len(domain)+1+len(id)+len(aad))
	context = append(context, domain...)
	context = append(context, byte(len(id)))
	context = append(context, id...)
	return append(context, aad...), nil
}

// Encrypt uses the active key and authenticates its ID and the supplied context.
func (k *Keyring) Encrypt(data, aad []byte) (string, error) {
	if k == nil || !validKeyID(k.active) {
		return "", ErrInvalidKeyring
	}
	context, err := keyringContext(k.active, aad)
	if err != nil {
		return "", err
	}
	token, err := EncryptWithAAD(data, k.keys[k.active], context)
	if err != nil {
		return "", err
	}
	return "KSK1." + k.active + "." + token, nil
}

// Decrypt selects the named key and authenticates the ID and context.
func (k *Keyring) Decrypt(token string, aad []byte) ([]byte, error) {
	if k == nil || len(token) > maxTokenChars+70 {
		return nil, ErrInvalidToken
	}
	parts := strings.SplitN(token, ".", 3)
	if len(parts) != 3 || parts[0] != "KSK1" || !validKeyID(parts[1]) {
		return nil, ErrInvalidToken
	}
	key, ok := k.keys[parts[1]]
	if !ok {
		return nil, ErrInvalidToken
	}
	context, err := keyringContext(parts[1], aad)
	if err != nil {
		return nil, err
	}
	return DecryptWithAAD(parts[2], key, context)
}

// Rotate authenticates and re-encrypts a token with the active key.
func (k *Keyring) Rotate(token string, aad []byte) (string, error) {
	data, err := k.Decrypt(token, aad)
	if err != nil {
		return "", err
	}
	defer clear(data)
	return k.Encrypt(data, aad)
}
