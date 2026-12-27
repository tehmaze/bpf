# The Makefile of the test harness module: loadcheck in real kernels, the
# verifier selftest corpus and the feature profiles. Run it with
# make -C internal/harness TARGET. The library's own targets are in the root
# Makefile.
#
# The tools run from the repository root (ROOT): the VM mounts the root at
# /src, and build/, the -data paths and the files the refresh targets rewrite
# are all relative to it. GOWORK=off builds against go.mod and its replace of
# the root module, the way CI does.

export GOWORK := off

ROOT      := $(abspath ../..)
BUILD     := $(ROOT)/build
TESTFLAGS ?=

.PHONY: ci build vet lint test vuln loadcheck-host loadcheck loadcheck-matrix loadcheck-refresh loadcheck-clean check-vm \
	corpus kernel-btf corpus-test profiles profiles-refresh profiles-docs refresh-replay tetragonvm-smoke tetragonvm-smoke-arm64

ci: build vet lint test vuln

build:
	@go build ./... && go list ./... | sed 's/^/build ok  /'

vet:
	@set -e; for p in $$(go list ./...); do go vet "$$p"; echo "vet ok  $$p"; done
	GOOS=linux go vet ./...

lint:
	golangci-lint run --config $(ROOT)/.golangci.yml

test:
	go test $(TESTFLAGS) -race -shuffle=on -timeout=20m ./...

vuln:
	go tool govulncheck ./...

# Run the loadcheck tests against the host kernel. They need root (or
# CAP_BPF/CAP_SYS_ADMIN); without it they skip.
loadcheck-host: $(BUILD)/loadcheck.test
	cd loadcheck && sudo env LOADCHECK_ROOT="$(ROOT)" $(BUILD)/loadcheck.test -test.v -test.short

# --- Real kernels -----------------------------------------------------------
#
#   make loadcheck KERNEL=6.1     run the loadcheck tests in one kernel (KERNEL=4.19,6.1 for several)
#   make loadcheck-matrix         run them in every pinned kernel, then aggregate
#   make loadcheck-refresh        re-pin the kernel images (needs network)
#   make corpus                   build the Linux verifier selftests into build/selftests (needs docker and network)
#   make kernel-btf               extract the BTF of every pinned kernel (needs network)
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
LOADCHECK_RUN = docker run --rm -v "$(ROOT)":/src -w /src \
	-v "$(LOADCHECK_CACHE)":/cache $(LOADCHECK_IMAGE) \
	build/bpf-loadcheck-linux run -cache /cache
loadcheck-tools: $(BUILD)/bpf-loadcheck-linux
	docker build -q -t $(LOADCHECK_IMAGE) -f cmd/bpf-loadcheck/Dockerfile cmd/bpf-loadcheck
	mkdir -p "$(LOADCHECK_CACHE)"
else
LOADCHECK_RUN = build/bpf-loadcheck run -cache "$(LOADCHECK_CACHE)"
loadcheck-tools:
endif

.PHONY: loadcheck-tools $(BUILD)/bpf-loadcheck $(BUILD)/bpf-loadcheck-linux $(BUILD)/bpf-loadcheck-init \
	$(BUILD)/loadcheck.test $(BUILD)/bpf-distro $(BUILD)/profiles-bot

$(BUILD)/bpf-loadcheck:
	go build -o $@ ./cmd/bpf-loadcheck

$(BUILD)/bpf-loadcheck-linux:
	GOOS=linux GOARCH=$(DOCKER_GOARCH) CGO_ENABLED=0 go build -o $@ ./cmd/bpf-loadcheck

$(BUILD)/bpf-loadcheck-init:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o $@ ./cmd/bpf-loadcheck-init

$(BUILD)/loadcheck.test:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c -o $@ ./loadcheck

$(BUILD)/bpf-distro:
	go build -o $@ ./cmd/bpf-distro

$(BUILD)/profiles-bot:
	go build -o $@ ./profilesbot/cmd/profiles-bot

# The binaries by their path from the root, for the workflows:
# make -C internal/harness build/bpf-loadcheck.
.PHONY: build/bpf-loadcheck build/bpf-loadcheck-linux build/bpf-loadcheck-init build/loadcheck.test \
	build/bpf-distro build/profiles-bot
build/bpf-loadcheck: $(BUILD)/bpf-loadcheck
build/bpf-loadcheck-linux: $(BUILD)/bpf-loadcheck-linux
build/bpf-loadcheck-init: $(BUILD)/bpf-loadcheck-init
build/loadcheck.test: $(BUILD)/loadcheck.test
build/bpf-distro: $(BUILD)/bpf-distro
build/profiles-bot: $(BUILD)/profiles-bot

# The loadcheck tests read fixtures from the repository (LOADCHECK_ROOT).
LOADCHECK_FLAGS = -test-binary $(LOADCHECK_TEST) -init-binary build/bpf-loadcheck-init -out $(LOADCHECK_OUT) \
	-data cbpf/testdata -data seccomp/testdata/libseccomp -data seccomp/testdata/kernel -data seccomp/testdata/docker-default.json \
	-data internal/harness/loadcheck/testdata/logs -data kernel/testdata -data seccomp/policy/testdata/examples -data seccomp/policy/testdata/layers \
	$(if $(wildcard $(BUILD)/selftests),-data build/selftests) \
	$(if $(filter 1,$(BPF_TESTMOD)),-data build/testmod -env BPF_TESTMOD_DIR=/src/build/testmod) \
	-workdir /src/internal/harness/loadcheck -env LOADCHECK_ROOT=/src -env LOADCHECK_DISPOSABLE_KERNEL=1

loadcheck: $(BUILD)/bpf-loadcheck $(BUILD)/bpf-loadcheck-init $(BUILD)/loadcheck.test loadcheck-tools
	cd $(ROOT) && rc=0; $(LOADCHECK_RUN) -kernel $(KERNEL) $(LOADCHECK_FLAGS) -- $(LOADCHECK_ARGS) || rc=1; \
	build/bpf-loadcheck matrix -results $(LOADCHECK_OUT) || rc=1; exit $$rc

# Every kernel runs even if one fails; the matrix then reports on all of them.
loadcheck-matrix: $(BUILD)/bpf-loadcheck $(BUILD)/bpf-loadcheck-init $(BUILD)/loadcheck.test loadcheck-tools
	rm -rf $(ROOT)/$(LOADCHECK_OUT)
	cd $(ROOT) && rc=0; $(LOADCHECK_RUN) -all $(LOADCHECK_FLAGS) -- $(LOADCHECK_ARGS) || rc=1; \
	build/bpf-loadcheck matrix -results $(LOADCHECK_OUT) || rc=1; exit $$rc

loadcheck-refresh:
	go run ./cmd/bpf-loadcheck refresh -root $(ROOT)

loadcheck-clean:
	rm -rf $(BUILD)

# The host checks of bpf-seccomp check, in the pinned kernels:
# make -C internal/harness check-vm KERNEL=6.1
check-vm: $(BUILD)/bpf-loadcheck $(BUILD)/bpf-loadcheck-init loadcheck-tools
	cd $(ROOT) && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c -o build/bpf-seccomp.test ./cmd/bpf-seccomp
	cd $(ROOT) && $(LOADCHECK_RUN) -kernel $(KERNEL) -test-binary build/bpf-seccomp.test \
		-init-binary build/bpf-loadcheck-init -out build/check-vm -data cmd/bpf-seccomp/testdata \
		-workdir /src/cmd/bpf-seccomp -env BPF_SECCOMP_CHECK_VM=1 -- -test.v -test.run VMHost

# --- Tetragon oracle ---------------------------------------------------------
#
# Runs the real Tetragon agent in a qemu guest on the smoke policy and checks
# its verdicts. The Tetragon release tarball (it holds GPL BPF objects) and the
# kernel are fetched into the user cache, never into the repository.
# TETRAGONVM_ACCEL picks kvm, hvf or tcg (default: kvm when usable, else tcg).
# TETRAGONVM_ARCH=arm64 boots an arm64 guest (hvf on an arm64 Mac).

tetragonvm-smoke:
	TETRAGONVM=1 go test -count=1 -timeout 15m -run TestRecordSmoke ./tetragonvm/

tetragonvm-smoke-arm64:
	TETRAGONVM=1 TETRAGONVM_ARCH=arm64 go test -count=1 -timeout 15m -run TestRecordSmoke ./tetragonvm/

# --- Verifier selftest corpus ------------------------------------------------
#
# The selftests are GPL-2.0, so they are compiled on demand and never committed.
# The build (sources, headers, vmlinux.h) is cached in SELFTESTS_CACHE, outside
# build/, so loadcheck-clean does not force a refetch; only the objects and the
# BUILD.txt and SOURCES.txt records are staged into build/selftests.

SELFTESTS_CACHE ?= $(HOME)/.cache/bpf-selftests/v7.3

corpus:
	sh selftests/build.sh "$(SELFTESTS_CACHE)"
	rm -rf $(BUILD)/selftests
	mkdir -p $(BUILD)/selftests
	cp "$(SELFTESTS_CACHE)"/*.bpf.o "$(SELFTESTS_CACHE)"/BUILD.txt "$(SELFTESTS_CACHE)"/SOURCES.txt $(BUILD)/selftests/

# bpf_testmod, the selftests' kernel module, built for the 7.x guest kernels
# from their kernel.org releases (GPL-2.0, never committed) and staged into
# build/testmod/<release>. "make loadcheck BPF_TESTMOD=1" inserts it in the
# guests, so the corpus programs that call its kfuncs are judged.
TESTMOD_CACHE ?= $(HOME)/.cache/bpf-testmod

testmod:
	sh selftests/build_testmod.sh "$(TESTMOD_CACHE)"
	cd "$(TESTMOD_CACHE)" && for ko in */bpf_testmod.ko; do \
		rel=$${ko%/*}; mkdir -p "$(BUILD)/testmod/$$rel" && \
		cp "$$rel/bpf_testmod.ko" "$$rel/BUILD.txt" "$(BUILD)/testmod/$$rel/"; \
	done

# The BTF of every pinned kernel, extracted into the kernel cache (vmlinux.btf).
# The verifier needs it to judge tracing and LSM programs, and the corpus tests
# read it only from the cache.
kernel-btf:
	BPF_FETCH_KERNELS=1 go test -count=1 -run TestCachedKernels ./kernelbtf/

# Set SELFTESTS_RESULTS=/abs/file to also write one JSON line per case.
corpus-test: kernel-btf
	BPF_SELFTESTS_DIR="$(BUILD)/selftests" go test -run 'TestCorpus|TestFeaturesCorpus' -v ./selftests/ ./corpus/
	BPF_SELFTESTS_DIR="$(BUILD)/selftests" go test -run TestAgreement -timeout 60m -v ./agreement/

# --- Feature profiles --------------------------------------------------------
#
#   make profiles                      probe every distro kernel and every pinned mainline kernel
#   make profiles PROFILE_NAMES="rhel-9.4 debian-12"   only those (no mainline kernels)
#   make profiles-refresh              resolve the newest kernel of each profile, then probe what changed
#   make profiles-docs                 rewrite kernel/testdata/backports.txt and docs/profiles.md
#
# The kernels come from "bpf-distro fetch" into LOADCHECK_CACHE, and are booted
# by qemu-system-x86_64 from PATH (KVM when /dev/kvm is usable, else slow
# emulation): the probe never runs on this machine's own kernel. The tests in
# profiles/ check the result (oracles 5 to 7).

PROFILE_NAMES ?=

profiles: $(BUILD)/bpf-distro $(BUILD)/bpf-loadcheck
	LOADCHECK_CACHE="$(LOADCHECK_CACHE)" $(BUILD)/bpf-distro fetch $(PROFILE_NAMES)
	LOADCHECK_CACHE="$(LOADCHECK_CACHE)" $(BUILD)/bpf-distro userspace $(PROFILE_NAMES) > $(BUILD)/userspace.json
	$(BUILD)/bpf-loadcheck profile generate -root $(ROOT) -cache "$(LOADCHECK_CACHE)" -userspace $(BUILD)/userspace.json -work $(BUILD)/profiles $(PROFILE_NAMES)
	$(if $(PROFILE_NAMES),,$(BUILD)/bpf-loadcheck profile generate -root $(ROOT) -mainline -cache "$(LOADCHECK_CACHE)" -work $(BUILD)/profiles)
	$(MAKE) profiles-docs

profiles-refresh: $(BUILD)/bpf-distro $(BUILD)/profiles-bot
	cp distro/kernels.txt $(BUILD)/kernels.old
	LOADCHECK_CACHE="$(LOADCHECK_CACHE)" $(BUILD)/bpf-distro refresh -manifest distro/kernels.txt
	changed="$$($(BUILD)/profiles-bot changed -names -old $(BUILD)/kernels.old -new distro/kernels.txt | tr '\n' ' ')"; \
	if [ -z "$$changed" ]; then echo "the manifest is up to date"; else $(MAKE) profiles PROFILE_NAMES="$$changed"; fi

profiles-docs:
	go test ./profiles -run TestBackports -update
	go run ./cmd/bpf-loadcheck profile table -root $(ROOT) -write docs/profiles.md

# refresh-replay RUN=ID runs the verify job of a since-refresh or profiles run
# on this checkout's HEAD, with the tables and profiles that run produced:
# minutes instead of a new dry run, and every failure in one go. It needs an
# authenticated gh. A failing replay keeps its tree and says where.
RUN ?=

refresh-replay:
	@test -n "$(RUN)" || { echo "usage: make -C internal/harness refresh-replay RUN=<run id>"; exit 2; }
	GOFLAGS=-p=4 ./refresh.sh replay $(RUN)
