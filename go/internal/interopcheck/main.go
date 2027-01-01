// Command interopcheck is a test harness for cross-language compatibility.
package main

import (
	"bytes"
	"encoding/json"
	"os"

	kivo "github.com/MohanDholu/kivoseal/go"
)

type request struct {
	Op                           string
	Data, Key, NewKey, AAD, File []byte
	Password, Token              string
}
type response struct {
	Data  []byte `json:"data,omitempty"`
	Token string `json:"token,omitempty"`
	Error bool   `json:"error,omitempty"`
}

func execute(r request) (out response, err error) {
	switch r.Op {
	case "encrypt":
		out.Token, err = kivo.Encrypt(r.Data, r.Key)
	case "decrypt":
		out.Data, err = kivo.Decrypt(r.Token, r.Key)
	case "encrypt_aad":
		out.Token, err = kivo.EncryptWithAAD(r.Data, r.Key, r.AAD)
	case "decrypt_aad":
		out.Data, err = kivo.DecryptWithAAD(r.Token, r.Key, r.AAD)
	case "rotate_aad":
		out.Token, err = kivo.RotateKeyWithAAD(r.Token, r.Key, r.NewKey, r.AAD)
	case "encrypt_password":
		out.Token, err = kivo.EncryptWithPassword(r.Data, r.Password)
	case "decrypt_password":
		out.Data, err = kivo.DecryptWithPassword(r.Token, r.Password)
	case "protect":
		out.Data, err = kivo.ProtectKey(r.Key, r.Password)
	case "unprotect":
		out.Data, err = kivo.UnprotectKey(r.File, r.Password)
	case "ring_encrypt", "ring_decrypt", "ring_rotate":
		var ring *kivo.Keyring
		ring, err = kivo.NewKeyring(map[string][]byte{"old": r.Key, "new": r.NewKey}, "new")
		if err != nil {
			return
		}
		if r.Op == "ring_encrypt" {
			out.Token, err = ring.Encrypt(r.Data, r.AAD)
		}
		if r.Op == "ring_decrypt" {
			out.Data, err = ring.Decrypt(r.Token, r.AAD)
		}
		if r.Op == "ring_rotate" {
			out.Token, err = ring.Rotate(r.Token, r.AAD)
		}
	case "envelope_encrypt", "envelope_decrypt", "envelope_rewrap":
		var old, next *kivo.LocalKeyWrapper
		old, err = kivo.NewLocalKeyWrapper(r.Key)
		if err != nil {
			return
		}
		if r.Op == "envelope_encrypt" {
			out.Token, err = kivo.EncryptEnvelope(r.Data, old, r.AAD)
		}
		if r.Op == "envelope_decrypt" {
			out.Data, err = kivo.DecryptEnvelope(r.Token, old, r.AAD)
		}
		if r.Op == "envelope_rewrap" {
			next, err = kivo.NewLocalKeyWrapper(r.NewKey)
			if err != nil {
				return
			}
			out.Token, err = kivo.RewrapEnvelope(r.Token, old, next, r.AAD)
		}
	case "stream_encrypt", "stream_decrypt", "stream_encrypt_aad", "stream_decrypt_aad":
		var buf bytes.Buffer
		switch r.Op {
		case "stream_encrypt":
			err = kivo.EncryptStream(bytes.NewReader(r.Data), &buf, r.Key)
		case "stream_decrypt":
			err = kivo.DecryptStream(bytes.NewReader(r.File), &buf, r.Key)
		case "stream_encrypt_aad":
			err = kivo.EncryptStreamWithAAD(bytes.NewReader(r.Data), &buf, r.Key, r.AAD)
		case "stream_decrypt_aad":
			err = kivo.DecryptStreamWithAAD(bytes.NewReader(r.File), &buf, r.Key, r.AAD)
		}
		out.Data = buf.Bytes()
	default:
		out.Error = true
	}
	return
}

func main() {
	var req request
	if err := json.NewDecoder(os.Stdin).Decode(&req); err != nil {
		json.NewEncoder(os.Stdout).Encode(response{Error: true})
		return
	}
	out, err := execute(req)
	if err != nil {
		out = response{Error: true}
	}
	json.NewEncoder(os.Stdout).Encode(out)
}
