# Vault Dump

## Description

Dumps and restores secrets from Hashicorp Vault into GPG2 or [age](https://age-encryption.org) encrypted JSON files.

### Disclaimer

:warning: This is a personal project and my first real venture into Golang, I
cannot guarantee that a restore will be consistent with what was previously
backed up. Use this code at your own risk!

### Supported secret mount types

  - KV (v1)
  - KV (v2)
  - Transit

## Usage

For help, run `./vault_dump --help`

```text
Dump and restore secrets from Hashicorp Vault

Usage:
  vault_dump [flags]
  vault_dump [command]

Available Commands:
  completion  generate the autocompletion script for the specified shell
  dump        Dump Vault to an encrypted JSON file
  help        Help about any command
  restore     Restore an encrypted JSON dump to Vault

Flags:
  -x, --debug     enable debug output
  -h, --help      help for vault_dump
  -j, --json      print logs in JSON format
  -v, --version   show vault_dump version

Use "vault_dump [command] --help" for more information about a command.
```

### Dump prerequisites

To dump, you need to ensure you have the following:

  - Network access to your Vault instance, with the `VAULT_ADDR` environment
    variable defined.
  - To be authenticated with Vault (uses `VAULT_TOKEN` environment variable
    or `.vault-token` file in your home directory).
  - A GPG2 or age key that you have the private key for, you only need the public key
    to encrypt, however to decrypt you will need the corresponding private key.
  - Permission to list and read secrets, sample policy below:

    ```hcl
    path "*" {
        capabilities = ["read", "list"]
    }
    ```

Example dump command using multiple public keys, one `--key` for each:

```bash
./vault_dump \
    dump \
    --file="$(date +%s).json.asc" \
    --key=me.at.email.com.pub \
    --key=you.at.email.com.pub
```

Example dump command using a private key (not recommended). The passphrase can
also be specified with the `VAULT_DUMP_PASSPHRASE` environment variable:

```bash
./vault_dump \
    dump \
    --file="$(date +%s).json.asc" \
    --passphrase="yo_r-Str0ng-Pa55-phRaSe" \
    --key=me.at.email.com.asc
```

Example dump command that also signs the dump, so a restore can check who made
it (anyone with your public key can create a dump encrypted to you).
`--sign-key` is a private key, e.g. one kept only for signing, and
`--passphrase` is the passphrase of that key:

```bash
./vault_dump \
    dump \
    --file="$(date +%s).json.asc" \
    --key=me.at.email.com.pub \
    --sign-key=backup-host.asc \
    --passphrase="yo_r-Str0ng-Pa55-phRaSe"
```

### Restore prerequisites

To restore a dump, you will need the following:

  - Network access to your Vault instance, with the `VAULT_ADDR` environment
    variable defined.
  - To be authenticated with Vault (uses `VAULT_TOKEN` environment variable
    or `.vault-token` file in your home directory).
  - The secret portion of the GPG or age key used to encrypt the dump.
  - The passphrase for that key, if it has one.
  - Mount points to already be present in Vault (`vault_dump` will attempt to
    re-create mounts if you specify the `--recreate-mounts` flag, however this
    is not default behavior).
  - Write access to each mount.

Example command, where:

  - `--key` is a private key.
  - `--passphrase` can also be specified with the `VAULT_DUMP_PASSPHRASE`
    environment variable.
  - `--verify-key` is optional: it refuses dumps not signed by this key.
  - `--recreate-mounts` is optional: it attempts to re-create mounts from a dump.

```bash
./vault_dump \
    restore \
    --file="somedump.json.asc" \
    --passphrase="yo_r-Str0ng-Pa55-phRaSe" \
    --key=me@email.com.asc \
    --verify-key=backup-host.pub \
    --recreate-mounts
```

Without `--verify-key`, a dump that is not signed (or signed by a key you did
not pass) still restores, with a warning.

`--verify-key` also checks that the signing key has not expired at the time of
the restore, so a dump signed by a key that has expired since is refused. Use a
signing key that does not expire, or extend it (`gpg --quick-set-expire`) and
export its public key again before you restore.

### Using age keys

`--key` also takes [age](https://age-encryption.org) key files, for `dump` and
`restore`. The key type is detected from the file. Post-quantum keys need age
v1.3.0 or later to create. Here `backup.key` is the private key, protected by a
passphrase:

```bash
age-keygen -pq | age -p > backup.key
age -d backup.key | age-keygen -y > backup.pub
```

age cannot sign, so `--sign-key` and `--verify-key` take GPG keys here too.
`--passphrase` unlocks the GPG signing key for `dump`, and the age key for
`restore`:

```bash
./vault_dump dump --file=dump.json.age --key=backup.pub \
    --sign-key=backup-host.asc --passphrase="passphrase of backup-host.asc"

./vault_dump restore --file=dump.json.age --key=backup.key \
    --verify-key=backup-host.pub --passphrase="passphrase of backup.key"
```

The signature is inside the encrypted file. To check it without `vault_dump`:

```bash
age -d -i backup.key dump.json.age | gpg --verify
```

  - One dump cannot mix GPG and age keys, or post-quantum and other age keys.
  - The post-quantum protection covers the encryption, not the GPG signature.
  - SSH keys and age plugins are not supported.

### Container image

You can download the container image from hub.docker.com:

```bash
docker pull pyratlabs/vault-dump:latest
podman pull docker.io/pyratlabs/vault-dump:latest
```

## License

[BSD 3-Clause](LICENSE)
