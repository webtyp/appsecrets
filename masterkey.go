package appsecrets

import "webtyp.com/crypto/aesgcm"

// MasterKey wraps and unwraps per-secret data encryption keys (DEKs).
// In production an app may back this with AESMasterKey (from a deployment secret) or a KMS.
type MasterKey interface {
	Wrap(dek []byte) ([]byte, error)
	Unwrap(wrapped []byte) ([]byte, error)
}

type aesMasterKey struct {
	key []byte
}

// AESMasterKey returns a MasterKey backed by AES-256-GCM using a 32-byte deployment secret.
func AESMasterKey(key []byte) (MasterKey, error) {
	if len(key) != 32 {
		return nil, ErrInvalidMasterKey
	}
	cp := make([]byte, 32)
	copy(cp, key)
	return &aesMasterKey{key: cp}, nil
}

func (k *aesMasterKey) Wrap(dek []byte) ([]byte, error) {
	return aesgcm.Encrypt(dek, k.key)
}

func (k *aesMasterKey) Unwrap(wrapped []byte) ([]byte, error) {
	return aesgcm.Decrypt(wrapped, k.key)
}
