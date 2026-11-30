#!/bin/sh
set -eu

# bpf2go v0.20.0 uses x86_bpfel/arm64_bpfel suffixes. Stage complete
# replacements in the package directory so every final rename is atomic.
tmp=$(mktemp -d "./.bpf2go-normalize.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

stage_pair() {
    source=$1
    destination=$2

    test -s "./${source}.go"
    test -s "./${source}.o"
    cp "./${source}.go" "$tmp/${destination}.go.input"
    cp "./${source}.o" "$tmp/${destination}.o"
    sed "s|^//go:embed ${source}\.o\$|//go:embed ${destination}.o|" \
        "$tmp/${destination}.go.input" > "$tmp/${destination}.go"
    grep -q "^//go:embed ${destination}\.o\$" "$tmp/${destination}.go"
    rm "$tmp/${destination}.go.input"
}

stage_pair bpf_x86_bpfel bpf_amd64
stage_pair bpf_arm64_bpfel bpf_arm64

for destination in bpf_amd64 bpf_arm64; do
    mv -f "$tmp/${destination}.go" "./${destination}.go"
    mv -f "$tmp/${destination}.o" "./${destination}.o"
done

# Do not leave a second set of bindings that would redeclare every Go symbol.
rm -f bpf_x86_bpfel.go bpf_x86_bpfel.o bpf_arm64_bpfel.go bpf_arm64_bpfel.o

trap - EXIT HUP INT TERM
rmdir "$tmp"
