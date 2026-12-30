# Vault Dump

## Description

Dumps and restores secrets from Hashicorp Vault or [OpenBao](https://openbao.org) into GPG2 or [age](https://age-encryption.org) encrypted JSON files.

### Disclaimer

:warning: This is a personal project and my first real venture into Golang, I
cannot guarantee that a restore will be consistent with what was previously
backed up. Use this code at your own risk!

### Supported secret mount types

  - KV (v1)
  - KV (v2)
  - Transit

ACL policies are dumped too, see [Policies](#policies), and so are the AppRole and
Kubernetes login methods, see [Logins](#logins).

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
  inspect     Check a dump and list what is in it, without using Vault
  restore     Restore an encrypted JSON dump to Vault

Flags:
  -x, --debug     enable debug output
  -h, --help      help for vault_dump
  -j, --json      print logs in JSON format
  -v, --version   show vault_dump version

Use "vault_dump [command] --help" for more information about a command.
```

A request to Vault times out after 10 seconds. For a slow Vault, set the
`VAULT_CLIENT_TIMEOUT` environment variable, for example to `60s`.

### Dump prerequisites

To dump, you need to ensure you have the following:

  - Network access to your Vault instance, with the `VAULT_ADDR` environment
    variable defined.
  - To be authenticated with Vault (uses `VAULT_TOKEN` environment variable
    or `.vault-token` file in your home directory).
  - A GPG2 or age key that you have the private key for, you only need the public key
    to encrypt, however to decrypt you will need the corresponding private key.
  - Permission to list and read secrets, policies and login methods, sample policy below:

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

Example dump command using a private key (not recommended). If the key has a
passphrase, you are [asked for it](#passphrases):

```bash
./vault_dump \
    dump \
    --file="$(date +%s).json.asc" \
    --key=me.at.email.com.asc
```

Example dump command that also signs the dump, so a restore can check who made
it (anyone with your public key can create a dump encrypted to you).
`--sign-key` is a private key, e.g. one kept only for signing:

```bash
./vault_dump \
    dump \
    --file="$(date +%s).json.asc" \
    --key=me.at.email.com.pub \
    --sign-key=backup-host.asc
```

The dump ends with a summary: how many mounts, secrets, transit keys, policies
and logins (roles) are in the file, and a `skipped` list of what is not. Check that list: it has
mounts of unsupported types, KV v2 secrets whose latest version is deleted,
transit keys that do not have `allow_plaintext_backup` set, login methods
of other types, and policies and login methods the token cannot read. Skipped items do not change the exit code.

For KV v2 the dump has the latest version of each secret, not older ones, and
the settings of the mount and of each secret: `max_versions`, `cas_required`,
`delete_version_after`, `custom_metadata` and, with OpenBao,
`metadata_cas_required`. This needs read access to
`<mount>/config` and `<mount>/metadata/*`. Without it the secrets are still
dumped, and what is missing is in the `skipped` list as `<path> (settings)`.

`--file` is only replaced once the new dump is completely written, so you need
write access to its directory.

### Checking a dump

`inspect` decrypts a dump and lists what is in it. It does not use Vault, and
shows paths only, never the content of a secret:

```bash
./vault_dump inspect --file="somedump.json.asc" --key=me@email.com.asc \
    --verify-key=backup-host.pub
```

```text
Created:    2026-12-23 16:09:06 UTC
Vault:      https://vault.example.com:8200
Signature:  valid
Contents:   2 mounts, 2 secrets, 1 transit key, 2 policies

apps/ (kv v2, 2 secrets)
  apps/db
  apps/team/api
transit/ (transit, 1 transit key)
  transit/k1
policies (2)
  sys/policies/acl/default
  sys/policies/acl/team-app

Not in this dump:
  transit/nobackup
```

  - The exit code is 1 if the dump cannot be decrypted or read, or if
    `--verify-key` is used and the signature is missing or wrong.
  - The report goes to stdout and the logs to stderr, so you can use `grep` on it.
  - `Not in this dump` is what `dump` skipped. Dumps made with v0.6.0 or older do
    not have this list.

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
  - `--verify-key` is optional: it refuses dumps not signed by this key.
  - `--recreate-mounts` is optional: it attempts to re-create mounts from a dump.

```bash
./vault_dump \
    restore \
    --file="somedump.json.asc" \
    --key=me@email.com.asc \
    --verify-key=backup-host.pub \
    --recreate-mounts
```

To see what a restore would do first, add `--dry-run`. It decrypts the dump,
compares it with Vault and writes nothing:

```text
[INFO]  would create secret: path=team/api
[WARN]  would overwrite secret with a different value: path=apps/db
[ERROR] transit key already exists, restore would fail: path=transit/k1
[ERROR] dry run summary, nothing was written: mounts=3 create=14 overwrite=1 unchanged=27 failed=["transit/k1"]
```

  - Paths are shown, values never are. `create`, `overwrite` and `unchanged`
    count secrets, transit keys, policies, and the roles and settings of logins.
  - The exit code is 1 if it finds something a restore would fail on.
    Overwriting a secret is not a failure.
  - The token needs read access to the secrets and transit keys. What it cannot
    read is in the `failed` list, because it cannot be compared.
  - It does not check write permissions, and Vault can change between the dry run
    and the restore.

The restore ends with a summary too. If a mount, secret or transit key could not
be restored it is in the `failed` list and the exit code is 1. This includes
mounts that do not exist when `--recreate-mounts` is not used, and mounts that
have another type than in the dump; the other mounts are still restored.

Mounts and secrets that the restore creates get the KV v2 settings in the dump.
Those that already exist keep their own, with a warning if the dump has other
settings than Vault's defaults and they differ. Use `--overwrite-settings` to
replace them:

  - :warning: If this lowers `max_versions`, Vault deletes the older versions of
    a secret on the next write, which the restore itself does.
  - Dumps made up to v0.5.0 have no settings, so nothing is changed for them.

With `delete_version_after`, the time starts again at the restore.

KV v2 secrets with `cas_required` (set on the mount or the secret) are restored
too, but the token then also needs read access to them.

Without `--verify-key`, a dump that is not signed (or signed by a key you did
not pass) still restores, with a warning.

`--verify-key` also checks that the signing key has not expired at the time of
the restore, so a dump signed by a key that has expired since is refused. Use a
signing key that does not expire, or extend it (`gpg --quick-set-expire`) and
export its public key again before you restore.

### Policies

`dump` includes all ACL policies except `root`. `restore` leaves policies alone
unless you ask for them, because they decide who can access what:

  - `--restore-policies` creates policies that do not exist. Existing ones that
    differ are kept, with a warning.
  - `--overwrite-policies` also replaces those that differ. You need it for a
    `default` policy that you changed, because every new Vault has one.

```bash
./vault_dump restore --file="somedump.json.asc" --key=me@email.com.asc \
    --verify-key=backup-host.pub --recreate-mounts --restore-policies --dry-run
```

  - :warning: Both need a dump with a verified signature. A changed policy applies
    at once to every token that has it, and anyone with your public key can make a
    dump, so a forged one could give away admin access.
  - The token needs read, create and update access to `sys/policies/acl/*`.
  - Password policies and the policy types of Vault Enterprise are not in the dump.
  - A policy can contain the ID ("accessor") of a login method, as in
    `{{identity.entity.aliases.auth_kubernetes_1a2b3c4d.name}}`. Every server makes its
    own IDs, so `restore` replaces it with the ID that the login method at the same path
    has there, and logs that. Otherwise policies are restored exactly as written.
  - Dumps made with v0.8.0 or older have no policies.

### Logins

`dump` includes the AppRole and Kubernetes login methods with their settings and
roles, so that apps can log in again on another server. `restore --restore-auth`
creates those that do not exist:

```bash
./vault_dump restore --file="somedump.json.asc" --key=me@email.com.asc \
    --verify-key=backup-host.pub --recreate-mounts --restore-policies --restore-auth --dry-run
```

  - :warning: It needs a dump with a verified signature, because a forged role is a way
    into your Vault.
  - Restore the policies too: a role only has their names.
  - Login methods, settings and roles that exist are kept, with a warning if they differ.
    So if the new server must use another address for Kubernetes, set that up first.
  - Every role is read again after it is written. If the server did not take over a
    setting, such as a restriction it does not know, the role is listed as failed and
    the exit code is 1. The role is there, so check who can log in with it.
  - The token needs create, read and update access to `auth/*`, and also `sudo` on
    `sys/auth/*` to create a login method.
  - Other login methods are listed as skipped. Identity groups and tokens are not in the
    dump either. Dumps made with v0.11.1 or older have no logins.

Vault does not give out everything. `restore` lists what you still have to do:

  - **`secret_id` of an AppRole role.** The `role_id` stays the same. Register the
    `secret_id` that an app already has (`-` reads it from stdin), or issue a new one:

    ```bash
    vault write auth/approle/role/app/custom-secret-id secret_id=-
    vault write -f auth/approle/role/app/secret-id
    ```

  - **`token_reviewer_jwt` of Kubernetes**, if there was one. Writing the settings
    replaces them all, so give the other ones again too. Without it, the server checks
    logins with the account of its own pod or with the token of the app.

OpenBao needs a `kubernetes_ca_cert` if `disable_local_ca_jwt` is on, and Vault does not.
If that fails, set up `auth/kubernetes/config` yourself and restore again.

### Selecting secrets

`--path` limits `dump`, `restore` and `inspect` to some secrets, transit keys,
policies or login methods.
Use the paths that `inspect` shows, as often as you need:

```bash
./vault_dump restore --file="somedump.json.asc" --key=me@email.com.asc \
    --path=apps/db --path=apps/team/ --dry-run
```

  - `apps/db` is one secret and `transit/k1` one transit key. With a `/` at the
    end it is everything in a folder (`apps/team/`) or mount (`apps/`).
  - `sys/policies/acl/team-app` is one policy, and `sys/policies/acl/` all of them.
  - `auth/approle/role/app` is one role, `auth/approle/` one login method, and `auth/`
    all of them.
  - If a `--path` matches nothing, the exit code is 1 and nothing is written.
  - `restore` ignores all other mounts. It changes the settings of a mount that
    already exists only if the whole mount is selected and in the dump.
  - `dump` reads only what is selected, so the token needs no access to the rest,
    except for `sys/mounts`. The dump records the `--path` values, and `inspect`
    shows them as `Only`, so that it is not taken for a full backup.

### OpenBao

`vault_dump` works the same with OpenBao, and is tested with it. It also reads
OpenBao's `BAO_*` environment variables, such as `BAO_ADDR` and `BAO_TOKEN`. As
with the `bao` command, they win over the `VAULT_*` variable of the same name.

To move from Vault to OpenBao, or back, dump one and restore into the other:

```bash
VAULT_ADDR=https://vault.example.com:8200 ./vault_dump dump --file=move.json.asc \
    --key=me.at.email.com.pub --sign-key=backup-host.asc
```

```bash
BAO_ADDR=https://openbao.example.com:8200 ./vault_dump restore --file=move.json.asc \
    --key=me@email.com.asc --verify-key=backup-host.pub \
    --ignore-address --recreate-mounts --restore-policies --restore-auth --dry-run
```

Each needs a token for that server, for example in `VAULT_TOKEN` and `BAO_TOKEN`.
Unset the `BAO_*` variables before you dump from Vault. If all looks right, run
the restore again without `--dry-run`. What is not in a dump, such as other login
methods and older versions of secrets, does not move, and apps may need a
[last step](#logins) before they can log in. Vault does not have
`metadata_cas_required` and ignores it.

### Using pipes

`--file=-` writes the dump to stdout, or reads it from stdin for `restore` and
`inspect`. Logs go to stderr. For example with S3:

```bash
set -o pipefail
./vault_dump dump --file=- --key=me.at.email.com.pub \
    | aws s3 cp - "s3://my-backups/vault-$(date +%s).json.asc"
```

```bash
aws s3 cp s3://my-backups/vault-1798042146.json.asc - \
    | ./vault_dump inspect --file=- --key=me@email.com.asc
```

:warning: If the dump fails, the next command in the pipe still runs, with empty
input, and can replace a good backup with an empty file:

  - Use a new name for every backup, as above.
  - Use `set -o pipefail`, so that your script sees that the dump failed.
  - If the name has to stay the same, dump to a file first and copy it only if
    that worked.

### Passphrases

If a private key has a passphrase, `vault_dump` takes it from the first of these
that is used:

  1. `--passphrase`. Avoid it: other users can see it in the process list while
     `vault_dump` runs, and it ends up in your shell history.
  2. `--passphrase-file`, e.g. for cron jobs. Make the file readable only by you
     (`chmod 600`). One line break at the end is ignored.
  3. The `VAULT_DUMP_PASSPHRASE` environment variable.
  4. A prompt, if you are at a terminal, also with `--file=-`. In a container
     this needs `docker run -it`.

The first three are used for every key that needs a passphrase. The prompt asks
for each key, so `--key` and `--sign-key` can have different ones.

In bash and zsh the passphrase can also come from a password manager:

```bash
./vault_dump inspect --file="somedump.json.asc" --key=me@email.com.asc \
    --passphrase-file <(pass show backup-key)
```

### Using age keys

`--key` also takes [age](https://age-encryption.org) key files, for `dump` and
`restore`. The key type is detected from the file. Post-quantum keys need age
v1.3.0 or later to create. Here `backup.key` is the private key, protected by a
passphrase:

```bash
age-keygen -pq | age -p > backup.key
age -d backup.key | age-keygen -y > backup.pub
```

age cannot sign, so `--sign-key` and `--verify-key` take GPG keys here too:

```bash
./vault_dump dump --file=dump.json.age --key=backup.pub \
    --sign-key=backup-host.asc

./vault_dump restore --file=dump.json.age --key=backup.key \
    --verify-key=backup-host.pub
```

The signature is inside the encrypted file. To check it without `vault_dump`:

```bash
age -d -i backup.key dump.json.age | gpg --verify
```

  - One dump cannot mix GPG and age keys, or post-quantum and other age keys.
  - `dump` warns if the age keys are not post-quantum. The dump is still made.
  - The post-quantum protection covers the encryption, not the GPG signature.
  - SSH keys and age plugins are not supported.

### Container image

You can download the container image, for x86-64 and arm64, from hub.docker.com:

```bash
docker pull pyratlabs/vault-dump:latest
podman pull docker.io/pyratlabs/vault-dump:latest
```

Mount the files it needs. `--file -` writes the dump to stdout, so the container needs no
writable directory. For example, for a Vault with a private CA:

```bash
docker run --rm -e VAULT_ADDR -e VAULT_TOKEN -e VAULT_CACERT=/ca.pem \
    -v "$PWD/ca.pem:/ca.pem:ro" -v "$PWD/key.pub:/key.pub:ro" \
    pyratlabs/vault-dump:latest dump -k /key.pub -f - > dump.json.asc
```

## License

[BSD 3-Clause](LICENSE)
