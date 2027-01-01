package kms

import (
	"bytes"
	"context"
	"testing"

	gcpkms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/googleapis/gax-go/v2"

	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	awskms "github.com/aws/aws-sdk-go-v2/service/kms"
)

type fakeAWS struct {
	input   *awskms.EncryptInput
	decrypt *awskms.DecryptInput
}

func (f *fakeAWS) Encrypt(_ context.Context, in *awskms.EncryptInput, _ ...func(*awskms.Options)) (*awskms.EncryptOutput, error) {
	f.input = in
	return &awskms.EncryptOutput{CiphertextBlob: []byte("sealed")}, nil
}
func (f *fakeAWS) Decrypt(_ context.Context, in *awskms.DecryptInput, _ ...func(*awskms.Options)) (*awskms.DecryptOutput, error) {
	f.decrypt = in
	return &awskms.DecryptOutput{Plaintext: append([]byte(nil), f.input.Plaintext...)}, nil
}

type fakeAzure struct{ block []byte }

func (f *fakeAzure) Encrypt(_ context.Context, _, _ string, p azkeys.KeyOperationParameters, _ *azkeys.EncryptOptions) (azkeys.EncryptResponse, error) {
	f.block = append([]byte(nil), p.Value...)
	return azkeys.EncryptResponse{KeyOperationResult: azkeys.KeyOperationResult{Result: []byte("sealed")}}, nil
}
func (f *fakeAzure) Decrypt(_ context.Context, _, _ string, _ azkeys.KeyOperationParameters, _ *azkeys.DecryptOptions) (azkeys.DecryptResponse, error) {
	return azkeys.DecryptResponse{KeyOperationResult: azkeys.KeyOperationResult{Result: append([]byte(nil), f.block...)}}, nil
}

func TestAWS(t *testing.T) {
	client := &fakeAWS{}
	w := &AWS{Context: context.Background(), Client: client, KeyID: "arn:key"}
	key := bytes.Repeat([]byte{1}, 32)
	blob, err := w.WrapKey(key, []byte("context"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := w.UnwrapKey(blob, []byte("context"))
	if err != nil || !bytes.Equal(got, key) {
		t.Fatal(err)
	}
	if client.input.EncryptionContext["KivoSealContextSHA256"] != client.decrypt.EncryptionContext["KivoSealContextSHA256"] {
		t.Fatal("context mismatch")
	}
}
func TestAzure(t *testing.T) {
	w := &Azure{Context: context.Background(), Client: &fakeAzure{}, KeyName: "key", KeyVersion: "version"}
	key := bytes.Repeat([]byte{1}, 32)
	blob, err := w.WrapKey(key, []byte("context"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := w.UnwrapKey(blob, []byte("context"))
	if err != nil || !bytes.Equal(got, key) {
		t.Fatal(err)
	}
	if _, err = w.UnwrapKey(blob, []byte("other")); err == nil {
		t.Fatal("wrong context accepted")
	}
}

type fakeGoogle struct {
	key []byte
	bad bool
}

func (f *fakeGoogle) Encrypt(_ context.Context, r *kmspb.EncryptRequest, _ ...gax.CallOption) (*kmspb.EncryptResponse, error) {
	f.key = append([]byte(nil), r.Plaintext...)
	return &kmspb.EncryptResponse{Ciphertext: []byte("sealed"), CiphertextCrc32C: checksum([]byte("sealed")),
		VerifiedPlaintextCrc32C: true, VerifiedAdditionalAuthenticatedDataCrc32C: true}, nil
}
func (f *fakeGoogle) Decrypt(_ context.Context, _ *kmspb.DecryptRequest, _ ...gax.CallOption) (*kmspb.DecryptResponse, error) {
	sum := checksum(f.key)
	if f.bad {
		sum = checksum([]byte("wrong"))
	}
	return &kmspb.DecryptResponse{Plaintext: append([]byte(nil), f.key...), PlaintextCrc32C: sum}, nil
}

var _ GoogleClient = (*fakeGoogle)(nil)
var _ GoogleClient = (*gcpkms.KeyManagementClient)(nil)

func TestGoogle(t *testing.T) {
	client := &fakeGoogle{}
	w := &Google{Context: context.Background(), Client: client, KeyName: "key"}
	key := bytes.Repeat([]byte{1}, 32)
	blob, err := w.WrapKey(key, []byte("context"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := w.UnwrapKey(blob, []byte("context"))
	if err != nil || !bytes.Equal(got, key) {
		t.Fatal(err)
	}
	client.bad = true
	if _, err = w.UnwrapKey(blob, []byte("context")); err != ErrIntegrity {
		t.Fatal("checksum not checked")
	}
}
