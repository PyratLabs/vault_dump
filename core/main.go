package core

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ProtonMail/gopenpgp/v2/crypto"
	hclog "github.com/hashicorp/go-hclog"

	vault "github.com/hashicorp/vault/api"
)

var (
	// from the environment, see env.go
	EPassPhrase string
	EVaultAddr  string
	EVaultToken string

	Debug  bool
	DryRun bool
	// apply a dump's KV v2 settings to mounts and secrets that already exist
	OverwriteSettings bool
	IgnoreAddress     bool
	InFile            string
	IsRestore         bool = false
	KeyFile           []string
	KeyRing           crypto.KeyRing
	KeyPass           string
	LogFmt            bool
	Logger            hclog.Logger
	OutFile           string
	OverwritePolicies bool
	PassFile          string
	Paths             []string // --path, empty means everything
	RecreateMount     bool
	RestoreAuth       bool
	RestorePolicies   bool
	SignKey           string
	VaultAddr         string
	VerifyKey         string
	VaultToken        string
)

// Stdio as --file means stdout for dump, and stdin for restore and inspect.
const Stdio = "-"

type PathDump struct {
	Path     string        `json:"path"`
	Secrets  []interface{} `json:"secrets"`
	Settings *KvSettings   `json:"settings,omitempty"`
}

// KvSettings are the settings of a KV v2 mount or secret. Empty means Vault's
// defaults; a nil pointer means not known, as in dumps made up to v0.5.0.
type KvSettings struct {
	MaxVersions        int               `json:"max_versions,omitempty"`
	CasRequired        bool              `json:"cas_required,omitempty"`
	DeleteVersionAfter string            `json:"delete_version_after,omitempty"`
	CustomMetadata     map[string]string `json:"custom_metadata,omitempty"` // secrets only
	// OpenBao only
	MetadataCasRequired bool `json:"metadata_cas_required,omitempty"`
}

type MountDump struct {
	Mount       string                  `json:"mount"`
	Type        string                  `json:"type"`
	Version     int                     `json:"version"`
	Description string                  `json:"description"`
	Options     map[string]string       `json:"options"`
	Config      vault.MountConfigOutput `json:"config"`
	// absent in dumps made before these were added, which reads as false
	Local                 bool        `json:"local"`
	SealWrap              bool        `json:"seal_wrap"`
	ExternalEntropyAccess bool        `json:"external_entropy_access"`
	KvConfig              *KvSettings `json:"kv_config,omitempty"` // KV v2 only
	Paths                 []PathDump  `json:"paths"`
	// what could not be dumped; the file has it for all mounts, in VaultDump
	Skipped []string `json:"-"`
	// only some of its paths are selected or in the dump, set by FilterDump
	Partial bool `json:"-"`
}

// NewMountDump starts the dump of a mount with what sys/mounts reports about it.
func NewMountDump(mount string, out *vault.MountOutput) MountDump {
	return MountDump{
		Mount:                 mount,
		Type:                  out.Type,
		Description:           out.Description,
		Options:               out.Options,
		Config:                out.Config,
		Local:                 out.Local,
		SealWrap:              out.SealWrap,
		ExternalEntropyAccess: out.ExternalEntropyAccess,
	}
}

// Plan counts what a restore --dry-run finds. The restore functions take one to
// check the secrets and transit keys instead of writing them; nil means write.
type Plan struct {
	Create, Overwrite, Unchanged int
	NewMount                     bool // the mount does not exist yet: nothing to compare with
}

// PolicyPath is where Vault has its ACL policies, also for --path.
const PolicyPath = "sys/policies/acl/"

// AuthPath is where Vault has its login methods, also for --path. No secrets
// mount can be below it.
const AuthPath = "auth/"

type Policy struct {
	Name   string `json:"name"`
	Policy string `json:"policy"`
}

type VaultDump struct {
	Timestamp int64       `json:"timestamp"`
	Address   string      `json:"address"`
	Mounts    []MountDump `json:"mounts"`
	Policies  []Policy    `json:"policies,omitempty"` // absent up to v0.8.0
	// login methods, with full paths and as data what Vault returned; nil means
	// not recorded, as up to v0.11.1
	Auth []MountDump `json:"auth"`
	// the path of every login method by its accessor, which policies can contain
	Accessors map[string]string `json:"accessors,omitempty"`
	// paths that could not be dumped; nil means not recorded, as up to v0.6.0
	Skipped []string `json:"skipped"`
	// the --path filter of a partial dump
	Only []string `json:"only,omitempty"`
}

// MarshalUnmarshal copies data into structure, which must be a pointer, via JSON.
func MarshalUnmarshal(data interface{}, structure interface{}) error {
	Logger.Debug("marshalUnmarshal() called")

	jsonOut, err := json.Marshal(data)
	if err != nil {
		return err
	}
	return json.Unmarshal(jsonOut, structure)
}

// CreateMount recreates a dumped mount.
func CreateMount(client *vault.Client, m MountDump) error {
	return client.Sys().Mount(m.Mount, MountInput(m))
}

// MountInput is the request that recreates a mount or login method with its type,
// options, description, config and flags.
func MountInput(m MountDump) *vault.MountInput {
	c := m.Config
	config := vault.MountConfigInput{
		DefaultLeaseTTL:           ttl(c.DefaultLeaseTTL),
		MaxLeaseTTL:               ttl(c.MaxLeaseTTL),
		ForceNoCache:              c.ForceNoCache,
		AuditNonHMACRequestKeys:   c.AuditNonHMACRequestKeys,
		AuditNonHMACResponseKeys:  c.AuditNonHMACResponseKeys,
		ListingVisibility:         c.ListingVisibility,
		PassthroughRequestHeaders: c.PassthroughRequestHeaders,
		AllowedResponseHeaders:    c.AllowedResponseHeaders,
		TokenType:                 c.TokenType,
		AllowedManagedKeys:        c.AllowedManagedKeys,
		DelegatedAuthAccessors:    c.DelegatedAuthAccessors,
		IdentityTokenKey:          c.IdentityTokenKey,
	}
	if c.TrimRequestTrailingSlashes {
		config.TrimRequestTrailingSlashes = &c.TrimRequestTrailingSlashes
	}

	return &vault.MountInput{
		Type:                  m.Type,
		Description:           m.Description,
		Options:               m.Options,
		Config:                config,
		Local:                 m.Local,
		SealWrap:              m.SealWrap,
		ExternalEntropyAccess: m.ExternalEntropyAccess,
	}
}

// ttl turns the seconds sys/mounts reports into what a mount request takes;
// 0 means the system default, so it is left unset.
func ttl(seconds int) string {
	if seconds == 0 {
		return ""
	}
	return strconv.Itoa(seconds)
}

func LoadKey() crypto.KeyRing {
	Logger.Debug("loadKey() called")
	Logger.Debug("loading key file")

	KeyRing, err := crypto.NewKeyRing(nil)
	if err != nil {
		Logger.Error("cannot create key ring", "err", err)
		os.Exit(1)
	}

	for _, keyfile := range KeyFile {
		key := readKey(keyfile)
		if !key.IsPrivate() {
			Logger.Debug("public key loaded: can encrypt only")
			Logger.Debug("is this a restore?", "IsRestore", IsRestore)
			if IsRestore {
				Logger.Error("key file is a public key, cannot decrypt vault dump",
					"KeyFile", KeyFile)
				os.Exit(1)
			}
		}
		KeyRing.AddKey(key)
	}

	return *KeyRing
}

// LoadSigningKey loads --sign-key, which must be a private key.
func LoadSigningKey() *crypto.KeyRing {
	key := readKey(SignKey)
	if !key.IsPrivate() {
		Logger.Error("--sign-key must be a private key", "key", SignKey)
		os.Exit(1)
	}
	return newKeyRing(key)
}

// LoadVerifyKey loads --verify-key, the public key of whoever signed the dump.
func LoadVerifyKey() *crypto.KeyRing {
	return newKeyRing(readKey(VerifyKey))
}

func newKeyRing(key *crypto.Key) *crypto.KeyRing {
	ring, err := crypto.NewKeyRing(key)
	if err != nil {
		Logger.Error("cannot create key ring", "err", err)
		os.Exit(1)
	}
	return ring
}

// readKey reads an armored key file and unlocks it if it is a locked private key.
func readKey(keyfile string) *crypto.Key {
	raw_key, err := os.ReadFile(keyfile)
	if err != nil {
		Logger.Error("unable to read file", "key", keyfile, "err", err)
		os.Exit(1)
	}

	key, err := crypto.NewKeyFromArmored(string(raw_key))
	if err != nil {
		Logger.Error("unable to read key", "key", keyfile, "err", err)
		os.Exit(1)
	}

	if key.IsPrivate() {
		Logger.Debug("private key loaded: can encrypt and decrypt")
		isLocked, err := key.IsLocked()
		if err != nil {
			Logger.Error("unable to determine if key is locked",
				"err", err)
			os.Exit(1)
		}

		if isLocked {
			Logger.Debug("key information", "locked", "true")

			pass, err := passphrase(keyfile)
			if err != nil {
				Logger.Error("cannot unlock key", "key", keyfile, "err", err)
				os.Exit(1)
			}

			key, err = key.Unlock([]byte(pass))
			if err != nil {
				Logger.Error("unable to unlock key", "key", keyfile, "err", err)
				os.Exit(1)
			}

			Logger.Debug("key unlocked")
		}
	}

	if key.IsExpired() {
		Logger.Warn("key has expired", "key", keyfile)
	}

	Logger.Debug("key information", "fingerprint", key.GetFingerprint())
	Logger.Debug("key information", "id", key.GetKeyID())
	Logger.Debug("key information", "hex", key.GetHexKeyID())

	return key
}

func Authenticate() (*vault.Client, error) {
	Logger.Debug("authenticate() called")

	if EVaultAddr != "" {
		VaultAddr = EVaultAddr
		Logger.Debug("VAULT_ADDR defined", "VaultAddr", VaultAddr)
	} else {
		VaultAddr = "http://localhost:8200"
		Logger.Debug("VAULT_ADDR undefined, using default",
			"VaultAddr", VaultAddr)
	}

	if EVaultToken != "" {
		VaultToken = EVaultToken
		Logger.Debug("VAULT_TOKEN defined")
	} else {
		home, err := os.UserHomeDir()

		if err != nil {
			Logger.Warn("cannot determine home directory")
		}

		fileToken, err := os.ReadFile(
			fmt.Sprintf("%s/.vault-token", home))

		if err != nil {
			Logger.Warn("failed to open token file", "err", err)
		} else {
			VaultToken = strings.TrimSpace(string(fileToken))
		}
	}

	Logger.Debug("creating vault client", "VaultAddr", VaultAddr)

	// DefaultConfig brings retries on 5xx/429 and the VAULT_* TLS settings
	config := vault.DefaultConfig()
	config.Address = VaultAddr
	if os.Getenv(vault.EnvVaultClientTimeout) == "" { // DefaultConfig has read it
		config.Timeout = 10 * time.Second
	}
	client, err := vault.NewClient(config)
	if err != nil {
		return nil, err
	}

	client.SetToken(VaultToken)

	return client, nil
}

func CreateLogger(name string, debug bool, json bool) hclog.Logger {
	var logLevel string

	if debug {
		logLevel = "DEBUG"
	} else {
		logLevel = "INFO"
	}

	return hclog.New(&hclog.LoggerOptions{
		Name:       name,
		Level:      hclog.LevelFromString(logLevel),
		JSONFormat: json,
		Color:      hclog.AutoColor,
	})
}
