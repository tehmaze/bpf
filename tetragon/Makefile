# The Makefile of the Tetragon module. Run it with make -C tetragon TARGET.
# The library's own targets are in the root Makefile.
#
# GOWORK=off builds against go.mod and its replace of the root module, the way
# CI does.

export GOWORK := off

# The floor applies to the published packages, tetragon and tetragon/lint,
# not the bpf-tracing command. The module sits a little below the core
# library's 90% because the evaluator and parser carry more branches.
COVER_FLOOR ?= 85.0
TESTFLAGS   ?=
RACE        ?= -race

.PHONY: ci build vet lint test cover-check cross vuln

ci: build vet lint test cover-check cross vuln

build:
	@go build ./... && go list ./... | sed 's/^/build ok  /'

vet:
	@set -e; for p in $$(go list ./...); do go vet "$$p"; echo "vet ok  $$p"; done

lint:
	golangci-lint run --config ../.golangci.yml

test:
	go test $(TESTFLAGS) $(RACE) -shuffle=on -timeout=20m ./...

cover-check:
	go test $(TESTFLAGS) -shuffle=on -coverprofile=coverage.out ./...
	@grep -vE '/internal/|/cmd/' coverage.out > coverage.lib.out; \
	total=$$(go tool cover -func=coverage.lib.out | awk '/^total:/ { sub(/%/, "", $$3); print $$3 }'); \
	echo "coverage $$total% (floor $(COVER_FLOOR)%)"; \
	awk -v t="$$total" -v f="$(COVER_FLOOR)" 'BEGIN { exit !(t + 0 >= f + 0) }' || { echo "coverage below the floor"; exit 1; }

# Vet everything for other targets: s390x is the big-endian check, darwin
# covers the non-Linux stubs.
CROSS_TARGETS = linux/s390x darwin/arm64

cross:
	@set -e; for t in $(CROSS_TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; \
		GOOS=$$os GOARCH=$$arch go vet ./...; \
		echo "vet ok  $$t ($$(GOOS=$$os GOARCH=$$arch go list ./... | wc -l | tr -d ' ') packages)"; \
	done

# govulncheck is pinned by the harness module, which both Makefiles use.
vuln:
	cd ../internal/harness && go tool govulncheck -C $(CURDIR) ./...
