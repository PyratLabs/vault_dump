package core

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/ProtonMail/gopenpgp/v2/crypto"
	"github.com/hashicorp/go-hclog"
)

const ageDump = `{"address":"a<b","n":12345678901234567890,"s":"- x \r\n-----BEGIN PGP SIGNATURE-----é "}`

// useKeys writes each content to a file and passes them as --key, with pass as --passphrase.
func useKeys(t *testing.T, pass string, contents ...string) {
	t.Helper()
	oldFiles, oldPass := KeyFile, KeyPass
	t.Cleanup(func() { KeyFile, KeyPass = oldFiles, oldPass })
	KeyFile, KeyPass = nil, pass
	for _, c := range contents {
		f := filepath.Join(t.TempDir(), "key")
		if err := os.WriteFile(f, []byte(c), 0600); err != nil {
			t.Fatal(err)
		}
		KeyFile = append(KeyFile, f)
	}
}

func signingRing(t *testing.T) *crypto.KeyRing {
	t.Helper()
	key, err := crypto.GenerateKey("a", "a@example.com", "x25519", 0)
	if err != nil {
		t.Fatal(err)
	}
	return newKeyRing(key)
}

// ageKeys returns an ordinary and a post-quantum key pair as age-keygen writes them.
func ageKeys(t *testing.T) (secret, public, pqSecret, pqPublic string) {
	t.Helper()
	x, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	pq, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	file := func(public, secret string) string {
		return "# created: 2026-12-23T00:00:00Z\n# public key: " + public + "\n" + secret + "\n"
	}
	return file(x.Recipient().String(), x.String()), x.Recipient().String() + "\n",
		file(pq.Recipient().String(), pq.String()), pq.Recipient().String() + "\n"
}

// lock protects a key file with a passphrase, as `age -p -a` does.
func lock(t *testing.T, keyFile, pass string) string {
	t.Helper()
	r, err := age.NewScryptRecipient(pass)
	if err != nil {
		t.Fatal(err)
	}
	r.SetWorkFactor(10) // fast; the default takes a second
	out, err := EncryptAge([]byte(keyFile), []age.Recipient{r}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func encryptTo(t *testing.T, signer *crypto.KeyRing, keys ...string) string {
	t.Helper()
	useKeys(t, "", keys...)
	to, err := LoadAgeRecipients()
	if err != nil {
		t.Fatal(err)
	}
	out, err := EncryptAge([]byte(ageDump), to, signer)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func identities(t *testing.T, pass, key string) []age.Identity {
	t.Helper()
	useKeys(t, pass, key)
	ids, err := LoadAgeIdentities()
	if err != nil {
		t.Fatal(err)
	}
	return ids
}

func TestAgeRoundTrip(t *testing.T) {
	secret, public, pqSecret, pqPublic := ageKeys(t)
	secret2, public2, _, _ := ageKeys(t)
	tests := []struct {
		name       string
		to         []string
		from, pass string
	}{
		{"ordinary key", []string{public}, secret, ""},
		{"second of two recipients", []string{public, public2}, secret2, ""},
		{"post-quantum key", []string{pqPublic}, pqSecret, ""},
		{"private key file used to encrypt", []string{pqSecret}, pqSecret, ""},
		{"passphrase-protected key", []string{pqPublic}, lock(t, pqSecret, "pw"), "pw"},
		{"windows line endings", []string{strings.ReplaceAll(public, "\n", "\r\n")}, strings.ReplaceAll(secret, "\n", "\r\n"), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signer := signingRing(t)
			out := encryptTo(t, signer, tt.to...)
			if !IsAgeFile([]byte(out)) {
				t.Errorf("dump is not recognised as age: %.40q", out)
			}
			got, err := DecryptAge([]byte(out), identities(t, tt.pass, tt.from), signer)
			if err != nil || string(got) != ageDump {
				t.Errorf("got %q, %v\nwant %q", got, err, ageDump)
			}
		})
	}
}

func TestDecryptAgeSignatures(t *testing.T) {
	secret, public, _, _ := ageKeys(t)
	signer, other := signingRing(t), signingRing(t)
	signed, unsigned := encryptTo(t, signer, public), encryptTo(t, nil, public)

	// a signed dump changed by someone who has the public key
	ids := identities(t, "", secret)
	inner, err := readAge([]byte(signed), ids...)
	if err != nil {
		t.Fatal(err)
	}
	useKeys(t, "", public)
	to, _ := LoadAgeRecipients()
	tampered, err := EncryptAge([]byte(strings.Replace(string(inner), "address", "addresz", 1)), to, nil)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		dump     string
		verifier *crypto.KeyRing
		content  bool // the dump is still returned, for restore to warn about
	}{
		{"unsigned, verify", unsigned, signer, false},
		{"wrong signer", signed, other, false},
		{"tampered", tampered, signer, false},
		{"unsigned, no verify key", unsigned, nil, true},
		{"signed, no verify key", signed, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := DecryptAge([]byte(tt.dump), ids, tt.verifier)
			var sigErr crypto.SignatureVerificationError
			if !errors.As(err, &sigErr) {
				t.Errorf("want a signature error, got %v", err)
			}
			want := ""
			if tt.content {
				want = ageDump
			}
			if string(got) != want {
				t.Errorf("content: got %q, want %q", got, want)
			}
		})
	}
}

func TestDecryptAgeRejectsBadInput(t *testing.T) {
	secret, public, _, _ := ageKeys(t)
	wrong, _, _, _ := ageKeys(t)
	dump := encryptTo(t, nil, public)
	lines := strings.SplitAfter(dump, "\n")
	truncated := strings.Join(append(lines[:len(lines)-3:len(lines)-3], lines[len(lines)-2:]...), "")

	for name, in := range map[string]struct{ dump, key string }{
		"wrong key": {dump, wrong},
		"truncated": {truncated, secret},
		"GPG dump":  {"-----BEGIN PGP MESSAGE-----\n", secret},
	} {
		got, err := DecryptAge([]byte(in.dump), identities(t, "", in.key), nil)
		var sigErr crypto.SignatureVerificationError
		if err == nil || errors.As(err, &sigErr) || got != nil {
			t.Errorf("%s: want a decryption error and no content, got %q, %v", name, got, err)
		}
	}
}

func TestAgeKeyErrors(t *testing.T) {
	secret, public, pqSecret, pqPublic := ageKeys(t)
	gpg, err := os.ReadFile("../test/jsmith.pub")
	if err != nil {
		t.Fatal(err)
	}
	recipients := func() error { _, err := LoadAgeRecipients(); return err }
	ids := func() error { _, err := LoadAgeIdentities(); return err }
	uses := func() error { _, err := UsesAgeKeys(); return err }

	tests := []struct {
		name, pass string
		keys       []string
		load       func() error
		want       string
	}{
		{"GPG and age keys", "", []string{string(gpg), public}, uses, "cannot mix GPG and age"},
		{"post-quantum and ordinary keys", "", []string{pqPublic, public}, recipients, "post-quantum"},
		{"public key for restore", "", []string{public}, ids, "public key"},
		{"no passphrase", "", []string{lock(t, pqSecret, "pw")}, ids, "no passphrase specified"},
		{"wrong passphrase", "no", []string{lock(t, secret, "pw")}, ids, "incorrect passphrase"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			useKeys(t, tt.pass, tt.keys...)
			if err := tt.load(); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got %v, want an error with %q", err, tt.want)
			}
		})
	}
}

func TestUsesAgeKeys(t *testing.T) {
	secret, public, pqSecret, pqPublic := ageKeys(t)
	gpg, err := os.ReadFile("../test/jsmith.asc")
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]bool{
		secret: true, public: true, pqSecret: true, pqPublic: true,
		lock(t, secret, "pw"): true, string(gpg): false,
	} {
		useKeys(t, "", key)
		if got, err := UsesAgeKeys(); got != want || err != nil {
			t.Errorf("%.40q: got %v, %v, want %v", key, got, err, want)
		}
	}
}

// The README says gpg can check the signature after `age -d`, so ask the real one.
func TestGpgVerifiesSignedDump(t *testing.T) {
	if _, err := exec.LookPath("gpg"); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("CI must have gpg for this test")
		}
		t.Skip("gpg is not installed")
	}
	// gpg cuts lines of signed text at 20000 characters, and a dump is one line
	dump := `{"s":"` + strings.Repeat("x", 50000) + `"}`

	signer := signingRing(t)
	key, err := signer.GetKey(0)
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.GetArmoredPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	out, err := EncryptAge([]byte(dump), []age.Recipient{id.Recipient()}, signer)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := readAge([]byte(out), id) // age -d
	if err != nil {
		t.Fatal(err)
	}

	home := t.TempDir()
	gpg := func(stdin string, args ...string) (string, string, error) {
		var stdout, stderr strings.Builder
		cmd := exec.Command("gpg", append([]string{"--homedir", home, "--batch", "--no-autostart"}, args...)...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(stdin), &stdout, &stderr
		err := cmd.Run()
		return stdout.String(), stderr.String(), err
	}
	if _, msg, err := gpg(public, "--import"); err != nil {
		t.Fatalf("import: %v\n%s", err, msg)
	}
	if _, msg, err := gpg(string(signed), "--verify"); err != nil || !strings.Contains(msg, "Good signature") {
		t.Errorf("gpg --verify: %v\n%s", err, msg)
	}
	if got, msg, err := gpg(string(signed), "--decrypt"); err != nil || got != dump {
		t.Errorf("gpg --decrypt does not give the dump back: %v\n%s", err, msg)
	}
}

func TestAgeWarnsAboutOldKeys(t *testing.T) {
	secret, public, pqSecret, pqPublic := ageKeys(t)
	old := Logger
	t.Cleanup(func() { Logger = old })
	for _, tt := range []struct {
		name, key string
		want      bool
	}{
		{"ordinary public key", public, true},
		{"ordinary private key", secret, true},
		{"post-quantum public key", pqPublic, false},
		{"post-quantum private key", pqSecret, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var log strings.Builder
			Logger = hclog.New(&hclog.LoggerOptions{Output: &log})
			useKeys(t, "", tt.key)
			if _, err := LoadAgeRecipients(); err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(log.String(), "not post-quantum"); got != tt.want {
				t.Errorf("warned: %v, want %v; log: %q", got, tt.want, log.String())
			}
		})
	}
}
