binary := "vault_dump"
out_dir := "build"

version := `git describe --tags --always --dirty`
commit := `git rev-parse HEAD`
build_date := `date -u "+%FT%T.%N"` + "Z"
pkg := "github.com/PyratLabs/vault_dump/cmd"
ldflags := "-X " + pkg + ".version=" + version + " -X " + pkg + ".gitHash=" + commit + " -X " + pkg + ".buildDate=" + build_date

engine := env("CONTAINER_ENGINE", `command -v podman >/dev/null 2>&1 && echo podman || echo docker`)
# tag for readers, digest of the multi-arch index (amd64, arm64, 386) is what gets pulled
vault_image := "docker.io/hashicorp/vault:2.2.3@sha256:df86384e9c87a4b5fdabfd7440a2f00ca5689cbc78742278d53900dec781bf0f"
bao_image := "docker.io/openbao/openbao:2.7.4@sha256:6e7c059d654591ae0bc342e9d86d7f8e8c63ecc3353d1b7ea9087da302969908"
# what the e2e test runs against: `just server=openbao e2e`
server := "vault"
server_image := if server == "vault" { vault_image } else if server == "openbao" { bao_image } else { error("server must be vault or openbao") }
vault_container := "vault-dump-e2e"
vault_addr := "http://127.0.0.1:18200"
# what the image test builds and runs: `just platform=linux/arm64 image-e2e`
platform := "linux/amd64"

# Show the available recipes
[private]
default:
    @"{{ just_executable() }}" --justfile "{{ justfile() }}" --list

# Build release binaries for every platform
all: clean linux windows darwin

# Remove built binaries
clean:
    rm -f {{ out_dir }}/{{ binary }}-*

# Build the container image
docker:
    docker build -t pyratlabs/vault-dump:{{ version }} .

linux:
    for arch in 386 arm amd64 arm64; do GOOS=linux GOARCH=$arch go build -ldflags "{{ ldflags }}" -o {{ out_dir }}/{{ binary }}-linux-$arch . || exit 1; done

linux-amd64:
    GOOS=linux GOARCH=amd64 go build -ldflags "{{ ldflags }}" -o {{ out_dir }}/{{ binary }}-linux-amd64 .

linux-arm64:
    GOOS=linux GOARCH=arm64 go build -ldflags "{{ ldflags }}" -o {{ out_dir }}/{{ binary }}-linux-arm64 .

windows:
    for arch in 386 amd64; do GOOS=windows GOARCH=$arch go build -ldflags "{{ ldflags }}" -o {{ out_dir }}/{{ binary }}-windows-$arch.exe . || exit 1; done

darwin:
    for arch in amd64 arm64; do GOOS=darwin GOARCH=$arch go build -ldflags "{{ ldflags }}" -o {{ out_dir }}/{{ binary }}-darwin-$arch . || exit 1; done

# Vet and run the unit tests
test:
    go vet ./...
    go test ./...

# Run the dump/restore e2e test against a throwaway Vault or OpenBao (podman, else docker)
e2e: vault-up
    #!/bin/sh
    trap '"{{ just_executable() }}" --justfile "{{ justfile() }}" vault-down' EXIT
    VAULT_ADDR={{ vault_addr }} VAULT_TOKEN=root go test -tags e2e -count=1 -v ./e2e/

# Build the container image, then dump and restore with it over TLS with a private CA
image-e2e: vault-down
    #!/bin/sh
    set -eu
    image=vault-dump-e2e:local
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"; "{{ just_executable() }}" --justfile "{{ justfile() }}" vault-down' EXIT
    {{ engine }} build --platform {{ platform }} -t "$image" .

    # -dev-tls makes a CA and a certificate for 127.0.0.1; the variables are for `vault kv` below
    {{ engine }} run -d --name {{ vault_container }} -e VAULT_DEV_ROOT_TOKEN_ID=root -e SKIP_SETCAP=true \
        -e VAULT_ADDR=https://127.0.0.1:8200 -e VAULT_CACERT=/tmp/vault-ca.pem -e VAULT_TOKEN=root \
        {{ vault_image }} server -dev-tls -dev-tls-cert-dir=/tmp
    kv() { {{ engine }} exec {{ vault_container }} vault kv "$@"; }
    i=0
    until kv put secret/image-e2e value=from-the-dump >/dev/null 2>&1; do
        i=$((i + 1))
        if [ $i -ge 30 ]; then {{ engine }} logs {{ vault_container }}; echo "vault did not start with TLS" >&2; exit 1; fi
        sleep 1
    done
    {{ engine }} exec {{ vault_container }} cat /tmp/vault-ca.pem > "$tmp/ca.pem"

    # in Vault's network, so the certificate's 127.0.0.1 is right; label=disable is for SELinux hosts
    vault_dump() {
        {{ engine }} run --rm -i --platform {{ platform }} --network container:{{ vault_container }} \
            --security-opt label=disable -v "$PWD/test:/keys:ro" -v "$tmp/ca.pem:/ca.pem:ro" \
            -e VAULT_ADDR=https://127.0.0.1:8200 -e VAULT_TOKEN=root -e VAULT_CACERT="$ca" \
            -e VAULT_DUMP_PASSPHRASE=vault_dump-e2e "$image" "$@"
    }
    ca=
    if vault_dump dump -k /keys/jsmith.pub -f - > "$tmp/untrusted" 2> "$tmp/untrusted.log"; then
        echo "a dump without the CA should fail" >&2; exit 1
    fi
    grep "certificate signed by unknown authority" "$tmp/untrusted.log" || { cat "$tmp/untrusted.log" >&2; exit 1; }
    ca=/ca.pem
    vault_dump dump -k /keys/jsmith.pub -f - > "$tmp/dump"
    kv metadata delete secret/image-e2e
    vault_dump restore -k /keys/jsmith.asc -f - < "$tmp/dump"
    test "$(kv get -field=value secret/image-e2e)" = from-the-dump
    echo "image test passed on {{ platform }}"

# Unit and e2e coverage combined, written to build/coverage/coverage.md
coverage:
    #!/bin/sh
    set -eu
    dir="$PWD/build/coverage"
    rm -rf "$dir" && mkdir -p "$dir/unit" "$dir/e2e"
    go test -cover -coverpkg=./... ./... -args -test.gocoverdir="$dir/unit"
    GOCOVERDIR="$dir/e2e" "{{ just_executable() }}" --justfile "{{ justfile() }}" e2e
    go tool covdata textfmt -i="$dir/unit,$dir/e2e" -o "$dir/coverage.out"
    total=$(go tool cover -func="$dir/coverage.out" | awk 'END { print $NF }')
    sha=$(echo "${COVERAGE_SHA:-$(git rev-parse HEAD)}" | cut -c1-7)
    {
        echo '<!-- vault_dump-coverage -->'
        echo "### Test coverage: $total"
        echo
        echo "Unit and e2e tests combined, at $sha."
        echo
        echo '| Package | Coverage |'
        echo '| --- | --- |'
        go tool covdata percent -i="$dir/unit,$dir/e2e" |
            awk '{ p = $1; sub("^github.com/PyratLabs/vault_dump/?", "", p); print "| " (p == "" ? "main" : p) " | " $3 " |" }'
    } > "$dir/coverage.md"
    cat "$dir/coverage.md"

# Create or update the PR's coverage comment (needs GH_TOKEN and GITHUB_REPOSITORY)
coverage-comment pr:
    #!/bin/sh
    set -eu
    marker='<!-- vault_dump-coverage -->'
    api="repos/$GITHUB_REPOSITORY/issues"
    id=$(gh api --paginate "$api/{{ pr }}/comments" \
        --jq ".[] | select(.user.login == \"github-actions[bot]\" and (.body | startswith(\"$marker\"))) | .id" | head -n 1)
    if [ -n "$id" ]; then
        gh api --method PATCH "$api/comments/$id" -F body=@build/coverage/coverage.md > /dev/null
        echo "updated coverage comment $id"
    else
        gh api --method POST "$api/{{ pr }}/comments" -F body=@build/coverage/coverage.md > /dev/null
        echo "created coverage comment"
    fi

# Start a Vault or OpenBao dev server in a container on 127.0.0.1:18200
vault-up: vault-down
    {{ engine }} run -d --name {{ vault_container }} -p 127.0.0.1:18200:8200 -e VAULT_DEV_ROOT_TOKEN_ID=root -e VAULT_DEV_LISTEN_ADDRESS=0.0.0.0:8200 -e BAO_DEV_ROOT_TOKEN_ID=root -e BAO_DEV_LISTEN_ADDRESS=0.0.0.0:8200 -e SKIP_SETCAP=true {{ server_image }}
    for i in $(seq 30); do curl -fs {{ vault_addr }}/v1/sys/health >/dev/null && exit 0; sleep 1; done; {{ engine }} logs {{ vault_container }}; echo "{{ server }} did not start on {{ vault_addr }}" >&2; exit 1

# Remove the Vault container
vault-down:
    -{{ engine }} rm -f {{ vault_container }} >/dev/null 2>&1
