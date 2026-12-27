# Local mirror of .github/workflows/ci.yml: CI runs these targets, so
# "make ci" reproduces the pipeline. The targets cover the library module only;
# the test harness (loadcheck, kernels, distro profiles) has its own Makefile in
# internal/harness.
#
# GOWORK=off: the module builds the way its users get it, without the go.work
# that joins it to the harness module for editors.
export GOWORK := off

COVER_FLOOR ?= 90.0
FUZZTIME    ?= 30s

.PHONY: ci hooks binary-check docs-version release-check dist deps deps-check build vet lint test cover cover-check test-32bit cross vuln fuzz fixtures bench schema-test grouptests k8stests \
	docs docs-serve

ci: build vet deps-check binary-check lint test cover-check test-32bit cross vuln schema-test

# hooks makes git run .githooks, whose pre-commit refuses binary files that
# .binary-allowlist does not name. Run it once per clone.
hooks:
	git config core.hooksPath .githooks

binary-check:
	@scripts/check-binaries.sh --all

deps:
	go version # switches to go.mod's toolchain line first, if needed
	go mod download
	cd internal/harness && go mod download
	cd seccomp/policy/schematest && go mod download

# deps-check keeps the low-level packages free of the heavier ones: seccomp
# and cbpf must not import ebpf, features, the policy language or a YAML
# module, directly or through another package. cbpf must not import seccomp
# either. No package of the module, tests included, may import the test
# harness module.
DEPS_FORBIDDEN = github.com/tehmaze/bpf/ebpf github.com/tehmaze/bpf/kernel \
	github.com/tehmaze/bpf/seccomp/policy \
	github.com/tehmaze/bpf/seccomp/yamlprofile go.yaml.in gopkg.in/yaml
HARNESS = github.com/tehmaze/bpf/internal/harness

deps-check:
	@set -e; \
	check() { \
		pkg=$$1; shift; \
		deps=$$(go list -deps -f '{{.ImportPath}}' "$$pkg"); \
		bad=$$(echo "$$deps" | awk -v forbidden="$$*" ' \
			BEGIN { n = split(forbidden, f, " ") } \
			{ for (i = 1; i <= n; i++) if ($$0 == f[i] || index($$0, f[i] "/") == 1) print "  " $$0 }'); \
		if [ -n "$$bad" ]; then \
			echo "deps-check: $$pkg must not depend on:"; echo "$$bad"; \
			return 1; \
		fi; \
		echo "deps ok  $$pkg"; \
	}; \
	check ./seccomp $(DEPS_FORBIDDEN); \
	check ./cbpf $(DEPS_FORBIDDEN) github.com/tehmaze/bpf/seccomp; \
	bad=$$(go list -e -test -f '{{.ImportPath}}: {{join .Imports " "}} {{join .TestImports " "}} {{join .XTestImports " "}}' ./... | \
		awk '{ sub(/:$$/, "", $$1); for (i = 2; i <= NF; i++) if ($$i == "$(HARNESS)" || index($$i, "$(HARNESS)/") == 1) print "  " $$1 " imports " $$i }' | sort -u); \
	if [ -n "$$bad" ]; then echo "deps-check: the module must not import the test harness:"; echo "$$bad"; exit 1; fi; \
	echo "deps ok  ./... (no $(HARNESS))"

# TESTFLAGS is passed to every go test run below; CI sets it to -v so the
# logs show each test as it runs. Locally the default stays quiet.
TESTFLAGS ?=
# RACE is the race detector flag of make test; RACE= turns it off.
RACE      ?= -race

# build lists the packages it built: go build -v prints nothing when the
# build cache is warm.
build:
	@go build ./... && go list ./... | sed 's/^/build ok  /'

# vet runs once per package so every package shows up in the output, also
# when the build cache is warm (go vet -v then prints nothing).
vet:
	@set -e; for p in $$(go list ./...); do go vet "$$p"; echo "vet ok  $$p"; done

lint:
	golangci-lint run

# The race detector and coverage instrumentation are run separately: together
# they are several times slower than both runs combined.
test:
	go test $(TESTFLAGS) $(RACE) -shuffle=on -timeout=20m ./...

cover:
	go test $(TESTFLAGS) -shuffle=on -coverprofile=coverage.out ./...

# The floor applies to the published packages: bpf, cbpf, ebpf, ebpf/maps
# and seccomp. Filtered out of the profile: everything under internal/ (test
# helpers and generators) and commands (cmd/).
cover-check: coverage.out
	@grep -vE '/internal/|/cmd/' coverage.out > coverage.lib.out; \
	total=$$(go tool cover -func=coverage.lib.out | awk '/^total:/ {sub(/%/, "", $$3); print $$3}'); \
	echo "coverage: $${total}% (floor $(COVER_FLOOR)%)"; \
	awk -v t="$$total" -v f="$(COVER_FLOOR)" 'BEGIN { exit (t + 0 < f + 0) }'

coverage.out:
	$(MAKE) cover

# The JSON Schemas of the policy language and of Tetragon policies are checked with a third-party
# validator that lives in a module of its own, so the library has no such
# dependency.
schema-test:
	cd seccomp/policy/schematest && go test $(TESTFLAGS) -shuffle=on ./...
	cd tetragon/schematest && go test $(TESTFLAGS) -shuffle=on ./...

# The real-command tests of the built-in groups and baselines: containers and
# systemd containers with ordinary seccomp profiles (see
# seccomp/policy/testdata/grouptests.yaml). They need Docker and the network
# and are not part of "make ci"; the CI job runs them when a builtin changes.
grouptests:
	go test $(TESTFLAGS) -tags docker -timeout=30m -run 'TestDockerGroups|TestDockerWorkloads|TestSystemdWorkloads' ./seccomp/policy

# A compiled Localhost profile in a k3s cluster that runs in a privileged
# Docker container. It needs Docker and the network and is not part of
# "make ci"; .github/workflows/kubernetes.yml runs it.
k8stests:
	go test $(TESTFLAGS) -count=1 -tags kubernetes -timeout=20m -run TestKubernetes ./seccomp/policy

# int is 32 bits on 386; amd64 runners execute these tests natively.
test-32bit:
	GOARCH=386 go test $(TESTFLAGS) -shuffle=on ./...

# Vet everything for other targets, and compile darwin's tests.
# s390x is the big-endian check; darwin covers the non-Linux stubs. 32-bit
# is covered by test-32bit, which runs the tests on 386.
CROSS_TARGETS = linux/s390x darwin/arm64

cross:
	@set -e; for t in $(CROSS_TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; \
		GOOS=$$os GOARCH=$$arch go vet ./...; \
		echo "vet ok  $$t ($$(GOOS=$$os GOARCH=$$arch go list ./... | wc -l | tr -d ' ') packages)"; \
	done
	GOOS=darwin GOARCH=arm64 go test -c -o build/cross-darwin/ ./...

vuln:
	cd internal/harness && go tool govulncheck -C $(CURDIR) ./...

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
	git diff --exit-code -- testdata cbpf/testdata ebpf/testdata seccomp/testdata seccomp/policy/testdata seccomp/policy/zerrno.go seccomp/policy/zconsts.go seccomp/policy/zwidths.go

bench:
	go test -run='^$$' -bench=. -benchmem -count=6 ./... | tee bench.txt
	cd internal/harness && go tool benchstat $(CURDIR)/testdata/bench/baseline.txt $(CURDIR)/bench.txt

# --- Documentation site -----------------------------------------------------
#
#   make docs        check the examples of the site, then build it into docs/pages/build
#   make docs-serve  preview the site at http://localhost:3000/bpf/ with live reload
#
# The site is Docusaurus in docs/pages/ and needs Node.js (the version in
# docs/pages/.nvmrc). Its pages show the policies, command transcripts and Go
# programs that these tests check, so the build fails on a broken link and the
# tests fail when an example drifts from the code.

docs: docs/pages/node_modules
	go test $(TESTFLAGS) -run 'TestWebsite' ./cmd/bpf-seccomp ./cmd/bpf-verify
	cd tetragon && go test $(TESTFLAGS) -run 'TestWebsite' ./cmd/bpf-tracing
	go test $(TESTFLAGS) ./internal/docexamples
	cd docs/pages && npm run build

docs-serve: docs/pages/node_modules
	cd docs/pages && npm run start

# MODULE selects the module that release-check and dist work on: empty for the
# library, tetragon for the Tetragon module and its bpf-tracing command.
MODULE =
RELEASE_TAG = $(if $(MODULE),$(MODULE)/)v$(VERSION)

# release-check fails unless the tree is ready to be tagged RELEASE_TAG and
# prints the release notes; the release workflow runs it again on the tag.
release-check:
	@test -n "$(VERSION)" || { echo "usage: make release-check VERSION=x.y.z [MODULE=tetragon]"; exit 2; }
	@scripts/release-check.sh $(RELEASE_TAG)

# dist builds the release binaries of the module's command, SHA256SUMS and
# SHA3-256SUMS into dist/.
dist:
	@test -n "$(VERSION)" || { echo "usage: make dist VERSION=x.y.z [MODULE=tetragon]"; exit 2; }
	scripts/dist.sh $(RELEASE_TAG)

# docs-version freezes the documentation of REF (default: the working tree)
# as site version VERSION, before the release is tagged:
# make docs-version VERSION=0.2.0.
docs-version:
	@test -n "$(VERSION)" || { echo "usage: make docs-version VERSION=x.y.z [REF=ref]"; exit 2; }
	docs/pages/scripts/snapshot-version.sh $(VERSION) $(REF)

docs/pages/node_modules: docs/pages/package.json docs/pages/package-lock.json
	cd docs/pages && npm ci --no-audit --no-fund
	@touch $@
