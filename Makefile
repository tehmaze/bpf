# Local mirror of .github/workflows/ci.yml: CI runs these targets, so
# "make ci" reproduces the pipeline.

COVER_FLOOR ?= 90.0
FUZZTIME    ?= 30s

.PHONY: ci docs-version release-check dist deps deps-check build vet lint test cover cover-check loadcheck-host test-32bit cross vuln fuzz fixtures bench schema-test grouptests \
	loadcheck loadcheck-matrix loadcheck-refresh loadcheck-clean corpus corpus-test \
	profiles profiles-refresh profiles-docs docs docs-serve tetragonvm-smoke tetragonvm-smoke-arm64

ci: build vet deps-check lint test cover-check test-32bit cross vuln schema-test

deps:
	go version # switches to go.mod's toolchain line first, if needed
	go mod download
	cd tools && go mod download
	cd seccomp/policy/schematest && go mod download

# deps-check keeps the low-level packages free of the heavier ones: seccomp
# and cbpf must not import ebpf, features, loadcheck, the policy language or
# a YAML module, directly or through another package. cbpf must not import
# seccomp either.
DEPS_FORBIDDEN = github.com/tehmaze/bpf/ebpf github.com/tehmaze/bpf/features \
	github.com/tehmaze/bpf/loadcheck github.com/tehmaze/bpf/seccomp/policy \
	github.com/tehmaze/bpf/seccomp/yamlprofile go.yaml.in gopkg.in/yaml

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
	check ./cbpf $(DEPS_FORBIDDEN) github.com/tehmaze/bpf/seccomp

# TESTFLAGS is passed to every go test run below; CI sets it to -v so the
# logs show each test as it runs. Locally the default stays quiet.
TESTFLAGS ?=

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
	go test $(TESTFLAGS) -race -shuffle=on -timeout=20m ./...

cover:
	go test $(TESTFLAGS) -shuffle=on -coverprofile=coverage.out ./...

# The floor applies to the published packages: bpf, cbpf, ebpf, ebpf/maps
# and seccomp. Filtered out of the profile: everything under internal/ (test
# harnesses, tools and generators, some of which only run against the
# selftest corpus or the network), commands (cmd/), and package loadcheck,
# whose tests need privileges and a real kernel (see loadcheck-host and the
# loadcheck workflow).
cover-check: coverage.out
	@grep -vE '/internal/|/cmd/|/loadcheck/' coverage.out > coverage.lib.out; \
	total=$$(go tool cover -func=coverage.lib.out | awk '/^total:/ {sub(/%/, "", $$3); print $$3}'); \
	echo "coverage: $${total}% (floor $(COVER_FLOOR)%)"; \
	awk -v t="$$total" -v f="$(COVER_FLOOR)" 'BEGIN { exit (t + 0 < f + 0) }'

coverage.out:
	$(MAKE) cover

# The JSON Schema of the policy language is checked with a third-party
# validator that lives in a module of its own, so the library has no such
# dependency.
schema-test:
	cd seccomp/policy/schematest && go test $(TESTFLAGS) -shuffle=on ./...

# The real-command tests of the built-in groups and baselines: containers and
# systemd containers with ordinary seccomp profiles (see
# seccomp/policy/testdata/grouptests.yaml). They need Docker and the network
# and are not part of "make ci"; the CI job runs them when a builtin changes.
grouptests:
	go test $(TESTFLAGS) -tags docker -timeout=30m -run 'TestDockerGroups|TestDockerWorkloads|TestSystemdWorkloads' ./seccomp/policy

# Run the loadcheck tests against the host kernel. They need root (or
# CAP_BPF/CAP_SYS_ADMIN); without it they skip.
loadcheck-host: build/loadcheck.test
	sudo env LOADCHECK_ROOT="$(CURDIR)" ./build/loadcheck.test -test.v -test.short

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
	git diff --exit-code -- testdata cbpf/testdata ebpf/testdata seccomp/testdata seccomp/policy/testdata seccomp/policy/zerrno.go seccomp/policy/zconsts.go seccomp/policy/zwidths.go

bench:
	go test -run='^$$' -bench=. -benchmem -count=6 ./... | tee bench.txt
	cd tools && go tool benchstat ../testdata/bench/baseline.txt ../bench.txt

# --- Real kernels -----------------------------------------------------------
#
#   make loadcheck KERNEL=6.1     run the loadcheck tests in one kernel (KERNEL=4.19,6.1 for several)
#   make loadcheck-matrix         run them in every pinned kernel, then aggregate
#   make loadcheck-refresh        re-pin the kernel images (needs network)
#   make corpus                   build the Linux verifier selftests into build/selftests (needs docker and network)
#   make corpus-test              compare the pure-Go verifiers and interpreter with that corpus
#
# When build/selftests exists, the loadcheck targets also mount it in the guest
# (at /src/build/selftests), where the loadcheck tests pick it up.
#
# On Linux qemu runs directly (KVM if /dev/kvm is usable, else software
# emulation); on macOS it runs in a docker container, without KVM, so
# everything is emulated and slow. LOADCHECK_DOCKER=0|1 overrides the choice,
# LOADCHECK_ARGS is passed to the test binary.

KERNEL           ?= 6.1
LOADCHECK_OUT    ?= build/loadcheck
LOADCHECK_ARGS   ?= -test.v -test.short
LOADCHECK_DOCKER ?= $(if $(filter Darwin,$(shell uname -s)),1,0)
LOADCHECK_IMAGE  ?= bpf-loadcheck-qemu
LOADCHECK_CACHE  ?= $(HOME)/.cache/bpf-loadcheck
LOADCHECK_TEST   ?= build/loadcheck.test

# The Docker host's architecture as GOARCH, so the container runs natively.
DOCKER_GOARCH = $(if $(filter aarch64 arm64,$(shell docker info --format '{{.Architecture}}' 2>/dev/null)),arm64,amd64)

ifeq ($(LOADCHECK_DOCKER),1)
LOADCHECK_RUN = docker run --rm -v "$(CURDIR)":/src -w /src \
	-v "$(LOADCHECK_CACHE)":/cache $(LOADCHECK_IMAGE) \
	build/bpf-loadcheck-linux run -cache /cache
loadcheck-tools: build/bpf-loadcheck-linux
	docker build -q -t $(LOADCHECK_IMAGE) -f cmd/bpf-loadcheck/Dockerfile cmd/bpf-loadcheck
	mkdir -p "$(LOADCHECK_CACHE)"
else
LOADCHECK_RUN = build/bpf-loadcheck run -cache "$(LOADCHECK_CACHE)"
loadcheck-tools:
endif

.PHONY: loadcheck-tools build/bpf-loadcheck build/bpf-loadcheck-linux build/bpf-loadcheck-init build/loadcheck.test

build/bpf-loadcheck:
	go build -o $@ ./cmd/bpf-loadcheck

build/bpf-loadcheck-linux:
	GOOS=linux GOARCH=$(DOCKER_GOARCH) CGO_ENABLED=0 go build -o $@ ./cmd/bpf-loadcheck

build/bpf-loadcheck-init:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o $@ ./cmd/bpf-loadcheck-init

build/loadcheck.test:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c -o $@ ./loadcheck

# The loadcheck tests read fixtures from the repository (LOADCHECK_ROOT).
LOADCHECK_FLAGS = -test-binary $(LOADCHECK_TEST) -init-binary build/bpf-loadcheck-init -out $(LOADCHECK_OUT) \
	-data cbpf/testdata -data seccomp/testdata/libseccomp -data seccomp/testdata/kernel -data seccomp/testdata/docker-default.json -data loadcheck/testdata/logs -data features/testdata -data seccomp/policy/testdata/examples -data seccomp/policy/testdata/layers \
	$(if $(wildcard build/selftests),-data build/selftests) \
	-workdir /src/loadcheck -env LOADCHECK_ROOT=/src -env LOADCHECK_DISPOSABLE_KERNEL=1

loadcheck: build/bpf-loadcheck build/bpf-loadcheck-init $(LOADCHECK_TEST) loadcheck-tools
	rc=0; $(LOADCHECK_RUN) -kernel $(KERNEL) $(LOADCHECK_FLAGS) -- $(LOADCHECK_ARGS) || rc=1; \
	build/bpf-loadcheck matrix -results $(LOADCHECK_OUT) || rc=1; exit $$rc

# Every kernel runs even if one fails; the matrix then reports on all of them.
loadcheck-matrix: build/bpf-loadcheck build/bpf-loadcheck-init $(LOADCHECK_TEST) loadcheck-tools
	rm -rf $(LOADCHECK_OUT)
	rc=0; $(LOADCHECK_RUN) -all $(LOADCHECK_FLAGS) -- $(LOADCHECK_ARGS) || rc=1; \
	build/bpf-loadcheck matrix -results $(LOADCHECK_OUT) || rc=1; exit $$rc

loadcheck-refresh:
	go run ./cmd/bpf-loadcheck refresh

loadcheck-clean:
	rm -rf build

# --- Tetragon oracle ---------------------------------------------------------
#
# Runs the real Tetragon agent in a qemu guest on the smoke policy and checks
# its verdicts. The Tetragon release tarball (it holds GPL BPF objects) and the
# kernel are fetched into the user cache, never into the repository.
# TETRAGONVM_ACCEL picks kvm, hvf or tcg (default: kvm when usable, else tcg).
# TETRAGONVM_ARCH=arm64 boots an arm64 guest (hvf on an arm64 Mac).

tetragonvm-smoke:
	TETRAGONVM=1 go test -count=1 -timeout 15m -run TestRecordSmoke ./internal/tetragonvm/

tetragonvm-smoke-arm64:
	TETRAGONVM=1 TETRAGONVM_ARCH=arm64 go test -count=1 -timeout 15m -run TestRecordSmoke ./internal/tetragonvm/

# --- Verifier selftest corpus ------------------------------------------------
#
# The selftests are GPL-2.0, so they are compiled on demand and never committed.
# The build (sources, headers, vmlinux.h) is cached in SELFTESTS_CACHE, outside
# build/, so loadcheck-clean does not force a refetch; only the objects and the
# BUILD.txt and SOURCES.txt records are staged into build/selftests.

SELFTESTS_CACHE ?= $(HOME)/.cache/bpf-selftests/v7.3

corpus:
	sh internal/selftests/build.sh "$(SELFTESTS_CACHE)"
	rm -rf build/selftests
	mkdir -p build/selftests
	cp "$(SELFTESTS_CACHE)"/*.bpf.o "$(SELFTESTS_CACHE)"/BUILD.txt "$(SELFTESTS_CACHE)"/SOURCES.txt build/selftests/

# go test runs in the package directory, hence the absolute path. Set
# SELFTESTS_RESULTS=/abs/file to also write one JSON line per case.
corpus-test:
	BPF_SELFTESTS_DIR="$(CURDIR)/build/selftests" go test -run TestCorpus -v ./internal/selftests/
	BPF_SELFTESTS_DIR="$(CURDIR)/build/selftests" go test -run TestAgreement -timeout 60m -v ./ebpf/verifier/

# --- Feature profiles --------------------------------------------------------
#
#   make profiles                      probe every distro kernel and every pinned mainline kernel
#   make profiles PROFILE_NAMES="rhel-9.4 debian-12"   only those (no mainline kernels)
#   make profiles-refresh              resolve the newest kernel of each profile, then probe what changed
#   make profiles-docs                 rewrite features/testdata/backports.txt and docs/profiles.md
#
# The kernels come from "bpf-distro fetch" into LOADCHECK_CACHE, and are booted
# by qemu-system-x86_64 from PATH (KVM when /dev/kvm is usable, else slow
# emulation): the probe never runs on this machine's own kernel. The tests of
# package features check the result (oracles 5 to 7).

PROFILE_NAMES ?=

.PHONY: build/bpf-distro build/profiles-bot

build/bpf-distro:
	go build -C tools -o $(CURDIR)/$@ ./cmd/bpf-distro

build/profiles-bot:
	go build -o $@ ./internal/profilesbot/cmd/profiles-bot

profiles: build/bpf-distro build/bpf-loadcheck
	LOADCHECK_CACHE="$(LOADCHECK_CACHE)" build/bpf-distro fetch $(PROFILE_NAMES)
	LOADCHECK_CACHE="$(LOADCHECK_CACHE)" build/bpf-distro userspace $(PROFILE_NAMES) > build/userspace.json
	build/bpf-loadcheck profile generate -cache "$(LOADCHECK_CACHE)" -userspace build/userspace.json -work build/profiles $(PROFILE_NAMES)
	$(if $(PROFILE_NAMES),,build/bpf-loadcheck profile generate -mainline -cache "$(LOADCHECK_CACHE)" -work build/profiles)
	$(MAKE) profiles-docs

profiles-refresh: build/bpf-distro build/profiles-bot
	cp internal/distro/kernels.txt build/kernels.old
	LOADCHECK_CACHE="$(LOADCHECK_CACHE)" build/bpf-distro refresh
	changed="$$(build/profiles-bot changed -names -old build/kernels.old -new internal/distro/kernels.txt | tr '\n' ' ')"; \
	if [ -z "$$changed" ]; then echo "the manifest is up to date"; else $(MAKE) profiles PROFILE_NAMES="$$changed"; fi

profiles-docs:
	go test ./features -run TestBackports -update
	go run ./cmd/bpf-loadcheck profile table -write docs/profiles.md

# --- Documentation site -----------------------------------------------------
#
#   make docs        check the examples of the site, then build it into website/build
#   make docs-serve  preview the site at http://localhost:3000/bpf/ with live reload
#
# The site is Docusaurus in website/ and needs Node.js (the version in
# website/.nvmrc). Its pages show the policies, command transcripts and Go
# programs that these tests check, so the build fails on a broken link and the
# tests fail when an example drifts from the code.

docs: website/node_modules
	go test $(TESTFLAGS) -run 'TestWebsite' ./cmd/bpf-seccomp
	go test $(TESTFLAGS) ./internal/docexamples
	cd website && npm run build

docs-serve: website/node_modules
	cd website && npm run start

# release-check fails unless the tree is ready to be tagged vVERSION and
# prints the release notes; the release workflow runs it again on the tag.
release-check:
	@test -n "$(VERSION)" || { echo "usage: make release-check VERSION=x.y.z"; exit 2; }
	@scripts/release-check.sh $(VERSION)

# dist builds the bpf-seccomp release binaries and SHA256SUMS into dist/.
dist:
	@test -n "$(VERSION)" || { echo "usage: make dist VERSION=x.y.z"; exit 2; }
	scripts/dist.sh $(VERSION)

# docs-version freezes the documentation of REF (default: the working tree)
# as site version VERSION, before the release is tagged:
# make docs-version VERSION=0.2.0.
docs-version:
	@test -n "$(VERSION)" || { echo "usage: make docs-version VERSION=x.y.z [REF=ref]"; exit 2; }
	website/scripts/snapshot-version.sh $(VERSION) $(REF)

website/node_modules: website/package.json website/package-lock.json
	cd website && npm ci --no-audit --no-fund
	@touch $@
