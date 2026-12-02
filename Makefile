.PHONY: test test-integration build-cli build-images generate-bpf helm-test e2e

test:
	go test ./...

test-integration:
	go test -tags=integration ./...

build-cli:
	mkdir -p bin
	CGO_ENABLED=0 go build -o bin/kubecap ./cmd/kubecap
	CGO_ENABLED=0 go build -o bin/kubectl-cap ./cmd/kubectl-cap

build-images:
	docker build -f build/Dockerfile.server -t kubecap-server:test .
	docker build -f build/Dockerfile.agent -t kubecap-agent:test .

generate-bpf:
	go generate ./internal/agent/ebpf

helm-test:
	helm lint charts/kubecap --set clickhouse.dsn=tcp://clickhouse.database.svc:9000
	bash charts/kubecap/tests/render_test.sh

e2e:
	test -x tests/e2e/run.sh
	bash tests/e2e/run.sh
