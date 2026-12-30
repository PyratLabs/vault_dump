package core

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/gopenpgp/v2/constants"
	"github.com/ProtonMail/gopenpgp/v2/crypto"
)

// IsAgeFile reports whether data is encrypted with age, as text or binary.
func IsAgeFile(data []byte) bool {
	return isArmored(data) || bytes.HasPrefix(data, []byte("age-encryption.org/v1\n"))
}

func isArmored(data []byte) bool {
	return bytes.HasPrefix(bytes.TrimSpace(data), []byte(armor.Header))
}

// hasLine reports whether a line of an age key file starts with prefix.
func hasLine(data []byte, prefix string) bool {
	for line := range strings.Lines(string(data)) {
		if strings.HasPrefix(strings.TrimSpace(line), prefix) {
			return true
		}
	}
	return false
}

// UsesAgeKeys reports whether the --key files are age keys rather than GPG keys.
func UsesAgeKeys() (bool, error) {
	ageKeys := 0
	for _, keyfile := range KeyFile {
		data, err := os.ReadFile(keyfile)
		if err != nil {
			return false, err
		}
		// a passphrase-protected age key is itself an age file
		if IsAgeFile(data) || hasLine(data, "age1") || hasLine(data, "AGE-SECRET-KEY-") {
			ageKeys++
		}
	}
	if ageKeys > 0 && ageKeys < len(KeyFile) {
		return false, errors.New("cannot mix GPG and age keys in one dump")
	}
	return ageKeys > 0, nil
}

// LoadAgeRecipients loads the --key files to encrypt to. Like with GPG, a
// private key works too: its public key is used.
func LoadAgeRecipients() ([]age.Recipient, error) {
	var to []age.Recipient
	for _, keyfile := range KeyFile {
		data, err := readAgeKey(keyfile)
		if err != nil {
			return nil, err
		}
		if !hasLine(data, "AGE-SECRET-KEY-") {
			recipients, err := age.ParseRecipients(bytes.NewReader(data))
			if err != nil {
				return nil, fmt.Errorf("%s: %w", keyfile, err)
			}
			to = append(to, recipients...)
			continue
		}
		ids, err := age.ParseIdentities(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", keyfile, err)
		}
		for _, id := range ids {
			switch id := id.(type) {
			case *age.X25519Identity:
				to = append(to, id.Recipient())
			case *age.HybridIdentity:
				to = append(to, id.Recipient())
			default:
				return nil, fmt.Errorf("%s: unsupported age key type %T", keyfile, id)
			}
		}
	}

	// age refuses some mixes of keys: find out now, not after reading all of Vault
	if _, err := age.Encrypt(io.Discard, to...); err != nil {
		return nil, err
	}
	// that check also refuses a mix with post-quantum keys, so the first tells for all
	if _, ok := to[0].(*age.X25519Recipient); ok {
		Logger.Warn("age keys are not post-quantum: a quantum computer may one day decrypt this dump, "+
			"create new keys with age-keygen -pq", "keys", KeyFile)
	}
	return to, nil
}

// LoadAgeIdentities loads the --key files to decrypt with.
func LoadAgeIdentities() ([]age.Identity, error) {
	var ids []age.Identity
	for _, keyfile := range KeyFile {
		data, err := readAgeKey(keyfile)
		if err != nil {
			return nil, err
		}
		if !hasLine(data, "AGE-SECRET-KEY-") {
			return nil, fmt.Errorf("%s is a public key, cannot decrypt vault dump", keyfile)
		}
		parsed, err := age.ParseIdentities(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", keyfile, err)
		}
		ids = append(ids, parsed...)
	}
	return ids, nil
}

// readAgeKey reads a key file and unlocks it if it is passphrase-protected.
func readAgeKey(keyfile string) ([]byte, error) {
	data, err := os.ReadFile(keyfile)
	if err != nil || !IsAgeFile(data) {
		return data, err
	}

	pass, err := passphrase(keyfile)
	if err != nil {
		return nil, fmt.Errorf("cannot unlock key %s: %w", keyfile, err)
	}
	id, err := age.NewScryptIdentity(pass)
	if err != nil {
		return nil, err
	}
	if data, err = readAge(data, id); err != nil {
		return nil, fmt.Errorf("unable to unlock key %s: %w", keyfile, err)
	}
	return data, nil
}

// readAge decrypts a whole age file; age detects changed or missing data.
func readAge(data []byte, ids ...age.Identity) ([]byte, error) {
	var src io.Reader = bytes.NewReader(data)
	if isArmored(data) {
		src = armor.NewReader(src)
	}
	r, err := age.Decrypt(src, ids...)
	if err != nil {
		return nil, err
	}
	out, err := io.ReadAll(r)
	if err != nil {
		return nil, err // not the part read so far
	}
	return out, nil
}

// EncryptAge encrypts a dump as text. age cannot sign, so with a signer the
// dump is first signed with GPG: `age -d` gives a file `gpg --verify` can check.
func EncryptAge(json []byte, to []age.Recipient, signer *crypto.KeyRing) (string, error) {
	content := json
	if signer != nil {
		var err error
		if content, err = signGPG(json, signer); err != nil {
			return "", err
		}
	}

	var out strings.Builder
	text := armor.NewWriter(&out)
	w, err := age.Encrypt(text, to...)
	if err != nil {
		return "", err
	}
	if _, err := w.Write(content); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	if err := text.Close(); err != nil {
		return "", err
	}
	return out.String(), nil
}

// signGPG makes the message `gpg --sign` would. Not signed text (--clearsign):
// gpg cuts its lines at 20000 characters, and a dump is one long line.
func signGPG(content []byte, signer *crypto.KeyRing) ([]byte, error) {
	key, err := signer.GetKey(0)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	w, err := openpgp.Sign(&out, key.GetEntity(), &openpgp.FileHints{IsBinary: true}, nil)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(content); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// DecryptAge decrypts a dump and checks its GPG signature. A failed check is a
// crypto.SignatureVerificationError, as with GPG dumps. Without a verifier there
// is nothing to check with: the content comes with that error, to warn about.
func DecryptAge(dump []byte, ids []age.Identity, verifier *crypto.KeyRing) ([]byte, error) {
	if !IsAgeFile(dump) {
		return nil, errors.New("--key is an age key but the dump is not encrypted with age")
	}
	content, err := readAge(dump, ids...)
	if err != nil {
		return nil, err
	}

	if bytes.HasPrefix(content, []byte("{")) { // the JSON itself, not a signed message
		sigErr := crypto.SignatureVerificationError{
			Status: constants.SIGNATURE_NOT_SIGNED, Message: "Missing signature"}
		if verifier != nil {
			return nil, sigErr
		}
		return content, sigErr
	}
	// only signed, not encrypted, so there is no key to decrypt it with
	msg, err := (&crypto.KeyRing{}).Decrypt(crypto.NewPGPMessage(content), verifier, crypto.GetUnixTime())
	if err != nil {
		return nil, err
	}
	if verifier == nil {
		err = crypto.SignatureVerificationError{
			Status: constants.SIGNATURE_NO_VERIFIER, Message: "Signed, but there is no --verify-key to check it"}
	}
	return msg.GetBinary(), err
}
