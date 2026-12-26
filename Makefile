.PHONY: tools check lint test secrets verify qualify hooks backlog research-tools research product server-contracts

PRODUCT_CHECK_ARGS ?=

tools:
	python3 tools/bootstrap-tools.py

check:
	sh tools/check-repo.sh
	python3 tools/check-backlog.py
	python3 tools/check-production-research.py --check

lint:
	.tools/bin/shellcheck tools/check-repo.sh .githooks/pre-commit .githooks/commit-msg
	.tools/bin/actionlint

test:
	python3 -B tools/run_retained.py core-tools -- .tools/venv/bin/python3 -m unittest discover -s tools/tests -v

secrets:
	.tools/bin/gitleaks dir --redact --no-banner --config .gitleaks.toml .

verify: check lint test secrets research product
	python3 -B tools/run_retained.py core-server-contracts -- python3 tools/server-contracts.py

qualify: verify
	python3 -B tools/run_retained.py core-qualification-audit -- python3 tools/qualification-audit.py --report .tools/product-results.json --require-complete

research-tools:
	python3 tools/bootstrap-go.py
	python3 tools/bootstrap-admission.py

research: research-tools
	python3 -B tools/run_retained.py core-research-check -- python3 tools/research-check.py
	python3 -B tools/run_retained.py core-research-check-state-composition -- python3 tools/research-check.py --batch state-composition
	python3 -B tools/run_retained.py core-research-check-admission -- python3 tools/research-check.py --batch admission

hooks:
	git config core.hooksPath .githooks

backlog:
	python3 tools/sync-backlog.py --apply

product: research-tools
	python3 -B tools/run_retained.py core-product-check -- python3 tools/product-check.py $(PRODUCT_CHECK_ARGS)

server-contracts: research-tools
	python3 -B tools/run_retained.py core-server-contracts -- python3 tools/server-contracts.py

.PHONY: local-build local-vm
GO ?= go
LOCAL_BIN ?= $(CURDIR)/.tools/local-bin
LOCAL_VM ?= $(CURDIR)/.tools/local-vm

local-build:
	mkdir -p "$(LOCAL_BIN)"
	$(GO) build -trimpath -o "$(LOCAL_BIN)/" ./cmd/codevium-install ./cmd/codevium-server ./cmd/codevium-client

local-vm:
	test -n "$(GO_LINUX_ARM64_ARCHIVE)"
	mkdir -m 700 "$(LOCAL_VM)"
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 $(GO) build -trimpath -ldflags='-s -w' -o "$(LOCAL_VM)/init" ./cmd/codevium-local-vm-init
	python3 tools/local-vm-image.py "$(LOCAL_VM)/init" "$(GO_LINUX_ARM64_ARCHIVE)" "$(LOCAL_VM)" "$(GO_MODULE_PROXY)"
