package server

import (
	"errors"
	"maps"

	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/secrets"
)

func (s *Service) encryptConnectionSecrets(record *db.ServerRecord, values map[string]string) error {
	encrypted := maps.Clone(record.EncryptedSecrets)
	if encrypted == nil {
		encrypted = make(map[string]db.ServerSecret, len(values))
	}
	for field, value := range values {
		if value == "" {
			delete(encrypted, field)
			continue
		}
		plaintext := []byte(value)
		envelope, err := s.masterKey.Encrypt(plaintext, secrets.ConnectionFieldAAD(record.ID.String(), record.ProviderID, field))
		clear(plaintext)
		if err != nil {
			return errors.Join(ErrServerCredential, err)
		}
		encrypted[field] = db.ServerSecret{Version: envelope.Version, Nonce: envelope.Nonce, Ciphertext: envelope.Ciphertext}
	}
	record.EncryptedSecrets = encrypted
	return nil
}

func (s *Service) decryptConnectionSecrets(record db.ServerRecord) (map[string]string, error) {
	values := make(map[string]string, len(record.EncryptedSecrets))
	for field, envelope := range record.EncryptedSecrets {
		plaintext, err := s.masterKey.Decrypt(secrets.Envelope(envelope), secrets.ConnectionFieldAAD(record.ID.String(), record.ProviderID, field))
		if err != nil {
			return nil, errors.Join(ErrServerCredential, err)
		}
		values[field] = string(plaintext)
		clear(plaintext)
	}
	return values, nil
}
