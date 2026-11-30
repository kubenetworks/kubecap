package ebpf

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go@v0.20.0 -go-package ebpf -target amd64,arm64 -output-dir . bpf bpf/capture.c -- -Ibpf
//go:generate sh normalize_generated.sh
