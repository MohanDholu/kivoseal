// Package kms provides optional cloud key wrappers for KivoSeal envelopes.
package kms

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"hash/crc32"

	gcpkms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	awskms "github.com/aws/aws-sdk-go-v2/service/kms"
	awstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

var ErrInvalid = errors.New("invalid KMS configuration or response")
var ErrIntegrity = errors.New("KMS integrity check failed")

type AWSClient interface {
	Encrypt(context.Context, *awskms.EncryptInput, ...func(*awskms.Options)) (*awskms.EncryptOutput, error)
	Decrypt(context.Context, *awskms.DecryptInput, ...func(*awskms.Options)) (*awskms.DecryptOutput, error)
}

// AWS wraps keys with a symmetric AWS KMS key. Use a pinned key ARN.
type AWS struct {
	Context context.Context
	Client  AWSClient
	KeyID   string
}

func awsContext(aad []byte) map[string]string {
	sum := sha256.Sum256(aad)
	return map[string]string{"KivoSealContextSHA256": hex.EncodeToString(sum[:])}
}

func (w *AWS) WrapKey(key, aad []byte) ([]byte, error) {
	if w == nil || w.Context == nil || w.Client == nil || w.KeyID == "" || len(key) != 32 {
		return nil, ErrInvalid
	}
	out, err := w.Client.Encrypt(w.Context, &awskms.EncryptInput{KeyId: &w.KeyID, Plaintext: key,
		EncryptionContext: awsContext(aad), EncryptionAlgorithm: awstypes.EncryptionAlgorithmSpecSymmetricDefault})
	if err != nil {
		return nil, err
	}
	if out == nil {
		return nil, ErrInvalid
	}
	return out.CiphertextBlob, nil
}

func (w *AWS) UnwrapKey(wrapped, aad []byte) ([]byte, error) {
	if w == nil || w.Context == nil || w.Client == nil || w.KeyID == "" {
		return nil, ErrInvalid
	}
	out, err := w.Client.Decrypt(w.Context, &awskms.DecryptInput{KeyId: &w.KeyID, CiphertextBlob: wrapped,
		EncryptionContext: awsContext(aad), EncryptionAlgorithm: awstypes.EncryptionAlgorithmSpecSymmetricDefault})
	if err != nil {
		return nil, err
	}
	if out == nil {
		return nil, ErrInvalid
	}
	return out.Plaintext, nil
}

type GoogleClient interface {
	Encrypt(context.Context, *kmspb.EncryptRequest, ...gax.CallOption) (*kmspb.EncryptResponse, error)
	Decrypt(context.Context, *kmspb.DecryptRequest, ...gax.CallOption) (*kmspb.DecryptResponse, error)
}

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

func checksum(data []byte) *wrapperspb.Int64Value {
	return wrapperspb.Int64(int64(crc32.Checksum(data, castagnoli)))
}

// Google wraps keys with a Google Cloud KMS symmetric CryptoKey.
type Google struct {
	Context context.Context
	Client  GoogleClient
	KeyName string
}

func (w *Google) WrapKey(key, aad []byte) ([]byte, error) {
	if w == nil || w.Context == nil || w.Client == nil || w.KeyName == "" || len(key) != 32 {
		return nil, ErrInvalid
	}
	out, err := w.Client.Encrypt(w.Context, &kmspb.EncryptRequest{Name: w.KeyName, Plaintext: key,
		AdditionalAuthenticatedData: aad, PlaintextCrc32C: checksum(key), AdditionalAuthenticatedDataCrc32C: checksum(aad)})
	if err != nil {
		return nil, err
	}
	if out == nil || !out.VerifiedPlaintextCrc32C || !out.VerifiedAdditionalAuthenticatedDataCrc32C ||
		out.CiphertextCrc32C == nil || out.CiphertextCrc32C.Value != checksum(out.Ciphertext).Value {
		return nil, ErrIntegrity
	}
	return out.Ciphertext, nil
}

func (w *Google) UnwrapKey(wrapped, aad []byte) ([]byte, error) {
	if w == nil || w.Context == nil || w.Client == nil || w.KeyName == "" {
		return nil, ErrInvalid
	}
	out, err := w.Client.Decrypt(w.Context, &kmspb.DecryptRequest{Name: w.KeyName, Ciphertext: wrapped,
		AdditionalAuthenticatedData: aad, CiphertextCrc32C: checksum(wrapped), AdditionalAuthenticatedDataCrc32C: checksum(aad)})
	if err != nil {
		return nil, err
	}
	if out == nil || out.PlaintextCrc32C == nil || out.PlaintextCrc32C.Value != checksum(out.Plaintext).Value {
		if out != nil {
			clear(out.Plaintext)
		}
		return nil, ErrIntegrity
	}
	return out.Plaintext, nil
}

type AzureClient interface {
	Encrypt(context.Context, string, string, azkeys.KeyOperationParameters, *azkeys.EncryptOptions) (azkeys.EncryptResponse, error)
	Decrypt(context.Context, string, string, azkeys.KeyOperationParameters, *azkeys.DecryptOptions) (azkeys.DecryptResponse, error)
}

// Azure wraps keys with a versioned RSA key in Azure Key Vault.
type Azure struct {
	Context             context.Context
	Client              AzureClient
	KeyName, KeyVersion string
}

func (w *Azure) WrapKey(key, aad []byte) ([]byte, error) {
	if w == nil || w.Context == nil || w.Client == nil || w.KeyName == "" || w.KeyVersion == "" || len(key) != 32 {
		return nil, ErrInvalid
	}
	sum := sha256.Sum256(aad)
	block := append(append([]byte(nil), key...), sum[:]...)
	defer clear(block)
	alg := azkeys.EncryptionAlgorithmRSAOAEP256
	out, err := w.Client.Encrypt(w.Context, w.KeyName, w.KeyVersion, azkeys.KeyOperationParameters{Algorithm: &alg, Value: block}, nil)
	if err != nil {
		return nil, err
	}
	return out.Result, nil
}

func (w *Azure) UnwrapKey(wrapped, aad []byte) ([]byte, error) {
	if w == nil || w.Context == nil || w.Client == nil || w.KeyName == "" || w.KeyVersion == "" {
		return nil, ErrInvalid
	}
	alg := azkeys.EncryptionAlgorithmRSAOAEP256
	out, err := w.Client.Decrypt(w.Context, w.KeyName, w.KeyVersion, azkeys.KeyOperationParameters{Algorithm: &alg, Value: wrapped}, nil)
	if err != nil {
		return nil, err
	}
	defer clear(out.Result)
	sum := sha256.Sum256(aad)
	if len(out.Result) != 64 || subtle.ConstantTimeCompare(out.Result[32:], sum[:]) != 1 {
		return nil, ErrIntegrity
	}
	return append([]byte(nil), out.Result[:32]...), nil
}

// Ensure the SDK clients satisfy the narrow interfaces.
var _ AWSClient = (*awskms.Client)(nil)
var _ GoogleClient = (*gcpkms.KeyManagementClient)(nil)
var _ AzureClient = (*azkeys.Client)(nil)
