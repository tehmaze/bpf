# Local mirror of .github/workflows/ci.yml: CI runs these targets, so
# "make ci" reproduces the pipeline.

COVER_FLOOR ?= 90.0
FUZZTIME    ?= 30s

.PHONY: ci deps build vet lint test cover cover-check test-32bit cross vuln fuzz fixtures bench

ci: build vet lint test cover-check test-32bit cross vuln

deps:
	go version # switches to go.mod's toolchain line first, if needed
	go mod download
	cd tools && go mod download

build:
	go build ./...

vet:
	go vet ./...

lint:
	golangci-lint run

# The race detector and coverage instrumentation are run separately: together
# they are several times slower than both runs combined.
test:
	go test -race -shuffle=on -timeout=20m ./...

cover:
	go test -shuffle=on -coverprofile=coverage.out ./...

# The floor applies to library code: code generators (internal/mk*) are
# filtered out of the profile.
cover-check: coverage.out
	@grep -v '/internal/mk[a-z]*/' coverage.out > coverage.lib.out; \
	total=$$(go tool cover -func=coverage.lib.out | awk '/^total:/ {sub(/%/, "", $$3); print $$3}'); \
	echo "coverage: $${total}% (floor $(COVER_FLOOR)%)"; \
	awk -v t="$$total" -v f="$(COVER_FLOOR)" 'BEGIN { exit (t + 0 < f + 0) }'

coverage.out:
	$(MAKE) cover

# int is 32 bits on 386; amd64 runners execute these tests natively.
test-32bit:
	GOARCH=386 go test -shuffle=on ./...

# Compile everything, tests included, for big-endian and 32-bit ARM targets.
cross:
	GOOS=linux GOARCH=s390x go vet ./...
	GOOS=linux GOARCH=arm go vet ./...

vuln:
	cd tools && go tool govulncheck -C .. ./...

# Run every fuzz target in the module for FUZZTIME each.
fuzz:
	@set -e; for pkg in $$(go list ./...); do \
		dir=$$(go list -f '{{.Dir}}' $$pkg); \
		for f in $$(grep -ho '^func Fuzz[A-Za-z0-9_]*' $$dir/*_test.go 2>/dev/null | sed 's/^func //' | sort -u); do \
			echo "== $$pkg $$f"; \
			go test -run='^$$' -fuzz="^$$f\$$" -fuzztime=$(FUZZTIME) $$pkg; \
		done; \
	done

# Regenerate every fixture (needs docker, LLVM with the BPF target, tcpdump,
# text2pcap and tshark; see README). The tree must be unchanged afterwards.
fixtures:
	go generate -tags fixtures ./...
	git diff --exit-code -- testdata ebpf/testdata seccomp/testdata

bench:
	go test -run='^$$' -bench=. -benchmem -count=6 ./... | tee bench.txt
	cd tools && go tool benchstat ../testdata/bench/baseline.txt ../bench.txt
