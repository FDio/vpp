SUDO?=sudo --preserve-env=http_proxy,https_proxy,no_proxy,HTTP_PROXY,HTTPS_PROXY,NO_PROXY,DEBIAN_FRONTEND

export HS_ROOT=$(CURDIR)

# sets WS_ROOT if called from test/hs-test
ifeq ($(WS_ROOT),)
export WS_ROOT=$(HS_ROOT)/../..
endif

ifeq ($(VERBOSE),)
VERBOSE=0
endif

ifneq ($(V),)
VERBOSE=$(V)
endif

ifeq ($(PERSIST),)
PERSIST=false
endif

ifeq ($(TEST),)
TEST=all
endif

ifeq ($(TEST-HS),)
TEST-HS=all
endif

ifeq ($(DEBUG),)
DEBUG=false
endif

ifeq ($(CPUS),)
CPUS=1
endif

ifeq ($(VPP_CPUS),)
VPP_CPUS=1
endif

ifeq ($(PARALLEL),)
PARALLEL=1
endif

# The parallel allocator assumes the default container CPU counts.
ifneq ($(filter test test-debug test-cov,$(MAKECMDGOALS)),)
ifneq ($(PARALLEL),1)
ifneq ($(CPUS) $(VPP_CPUS),1 1)
$(error Non-default CPUS or VPP_CPUS requires PARALLEL=1)
endif
endif
endif

ifeq ($(REPEAT),)
REPEAT=0
endif

ifeq ($(CPU0),)
CPU0=false
endif

ifeq ($(PCAP),)
PCAP=false
endif

# RUN_ID lets several checkouts run 'make test' at once. It names the Ginkgo
# container owning the run's network namespace, is part of every container name,
# and labels every container so cleanup can target one run. Defaults to the branch
# name; pass it explicitly to run the same branch twice.
ifeq ($(RUN_ID),)
RUN_ID:=$(shell git -C $(WS_ROOT) rev-parse --abbrev-ref HEAD 2>/dev/null | \
	sed 's/[^a-zA-Z0-9_.-]/-/g; s/^[^a-zA-Z0-9]*//' | cut -c1-40)
endif

# detached HEAD says nothing about which checkout this is, so fall back to the
# directory name, then to this make process' PID
ifeq ($(RUN_ID),HEAD)
RUN_ID:=
endif
ifeq ($(RUN_ID),)
RUN_ID:=$(shell basename "$$(cd $(WS_ROOT) && pwd)" | \
	sed 's/[^a-zA-Z0-9_.-]/-/g; s/^[^a-zA-Z0-9]*//' | cut -c1-40)
endif
ifeq ($(RUN_ID),)
RUN_ID:=$(shell echo $$PPID)
# a PID identifies one invocation rather than one checkout, so unlike the other
# defaults it tells 'make cleanup-hst' nothing about a run that already finished
RUN_ID_IS_PID:=1
endif

# must be usable as a docker container name; length is not a concern because paths
# use RunPathToken instead (see infra/suite_base.go)
ifneq ($(shell printf '%s' '$(RUN_ID)' | grep -cE '^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,39}$$'),1)
$(error RUN_ID must match [a-zA-Z0-9][a-zA-Z0-9_.-]{0,39}, got '$(RUN_ID)')
endif

# must match GinkgoContainerName() in infra/suite_base.go
GINKGO_CONTAINER:=ginkgo-$(RUN_ID)

# cleanup-hst targets the run RUN_ID names. A PID default identifies nothing, so
# fall back to the id the last run recorded.
ifeq ($(RUN_ID_IS_PID),1)
CLEANUP_RUN_ID=$(shell cat .last_hst_run_id 2>/dev/null)
else
CLEANUP_RUN_ID=$(RUN_ID)
endif

ifeq ($(VPPSRC),)
VPPSRC=$(shell pwd)/../..
endif

ifeq ($(UBUNTU_CODENAME),)
UBUNTU_CODENAME=$(shell grep '^UBUNTU_CODENAME=' /etc/os-release | cut -f2- -d=)
endif

ifeq ($(ARCH),)
ARCH=$(shell dpkg --print-architecture)
endif

ifeq ($(NO_COLOR),)
NO_COLOR=false
endif

ifeq ($(TIMEOUT),)
TIMEOUT=5
endif

ifeq ($(GINKGO_TIMEOUT),)
GINKGO_TIMEOUT=3h
endif

CORE_PATTERN := $(shell cat /proc/sys/kernel/core_pattern)
CORE_VOLUME:=
DOCKER_TTY:=

ifeq ($(shell expr "$(CORE_PATTERN)" : '^/'), 1)
CORE_VOLUME := -v $(CORE_PATTERN):$(CORE_PATTERN)
endif

ifeq ($(shell tty -s && echo $$?), 0)
DOCKER_TTY := -it
endif

ifeq ($(HT),)
HT=false
endif

ifeq ($(MW_PARALLEL),)
MW_PARALLEL=false
endif

ifneq ($(MW_PARALLEL),true)
ifneq ($(MW_PARALLEL),false)
$(error MW_PARALLEL must be true or false)
endif
endif

ifeq ($(MW_PARALLEL),true)
ifneq ($(PARALLEL),auto)
$(error MW_PARALLEL=true requires PARALLEL=auto)
endif
ifeq ($(MW_WORKERS_PER_NUMA),)
MW_WORKERS_PER_NUMA=auto
endif
MW_WORKERS_PER_NUMA_ARG=--mw_workers_per_numa=$(MW_WORKERS_PER_NUMA)
else
ifneq ($(MW_WORKERS_PER_NUMA),)
$(error MW_WORKERS_PER_NUMA requires MW_PARALLEL=true)
endif
MW_WORKERS_PER_NUMA_ARG=
endif

# it's better to omit these if not set
SEED_ARG := $(if $(SEED),--seed=$(SEED))
LABEL_ARG := $(if $(LABEL),--label="$(LABEL)")

FORCE_BUILD?=true

# where runs keep their cpu reservations and, unless HST_LOG_DIR names another directory, where
# tests leave their logs, core dumps and generated configs. must match hstTmpDir and LogDir in
# infra/suite_base.go
HST_TMP_DIR:=/tmp/hst
LOG_DIR:=$(HST_TMP_DIR)
DOCKER_LOG_DIR:=
ifneq ($(filter-out $(HST_TMP_DIR),$(abspath $(HST_LOG_DIR))),)
LOG_DIR:=$(abspath $(HST_LOG_DIR))
DOCKER_LOG_DIR:=-v $(LOG_DIR):$(LOG_DIR) -e HST_LOG_DIR=$(LOG_DIR)
endif

# privileged is needed for "ip netns" otherwise we are not able to create namespace
DOCKER_CAPABILITIES:=--privileged
DOCKER_DEVICES:=--device /dev/vhost-net:/dev/vhost-net --device /dev/net/tun:/dev/net/tun
# Keep the Go build cache outside the workspace and reuse it across test runs.
GO_BUILD_CACHE_VOLUME := hs-test-go-build-cache
DOCKER_VOLUMES:=-v $(WS_ROOT):$(WS_ROOT) -v /var/run/docker.sock:/var/run/docker.sock -v $(HST_TMP_DIR):$(HST_TMP_DIR) \
	-v /etc/localtime:/etc/localtime:ro $(CORE_VOLUME) -v $(GO_BUILD_CACHE_VOLUME):/root/.cache/go-build
DOCKER_PROXY:=-e HTTP_PROXY=$(HTTP_PROXY) -e HTTPS_PROXY=$(HTTPS_PROXY) -e NO_PROXY=$(NO_PROXY)
export HST_CGROUP_PARENT HST_GINKGO_CPUSET
DOCKER_COMMON_ARGS:=$(DOCKER_TTY) --rm $(DOCKER_CAPABILITIES) $(DOCKER_DEVICES) $(DOCKER_PROXY) \
		-e GITHUB_REPO_URL=$(GITHUB_REPO_URL) $(DOCKER_VOLUMES) $(DOCKER_LOG_DIR) --name $(GINKGO_CONTAINER) \
		--label io.fd.hs-test.run=$(RUN_ID) hs-test/ginkgo:$(RUN_ID) \
		.$(HS_ROOT)/hs_test.sh --persist=$(PERSIST) --verbose=$(VERBOSE) \
		--debug=$(DEBUG) --cpus=$(CPUS) --vppsrc=$(VPPSRC) --parallel=$(PARALLEL) \
		--repeat=$(REPEAT) --cpu0=$(CPU0) --dryrun=$(DRYRUN) --skip=MemLeakTest,$(SKIP) --no_color=$(NO_COLOR) \
		--timeout=$(TIMEOUT) --ginkgo_timeout=$(GINKGO_TIMEOUT) --vpp_cpus=$(VPP_CPUS) --hs_root=$(HS_ROOT) \
		$(LABEL_ARG) --host_ppid=$$PPID --run_id=$(RUN_ID) --image_tag=$(RUN_ID) $(SEED_ARG) \
		--hyperthread=$(HT) --mw_parallel=$(MW_PARALLEL) $(MW_WORKERS_PER_NUMA_ARG) --pcap=$(PCAP)

.PHONY: help
help:
	@echo "Make targets:"
	@echo " build                    - build test infra"
	@echo " build-cov                - coverage build of VPP and Docker images"
	@echo " build-debug              - build test infra (vpp debug image)"
	@echo " checkstyle-go            - check style of .go source files"
	@echo " clean-hst-images         - delete this run's docker images (or RUN_ID=<id>)"
	@echo " clean-hst-images-all     - delete the docker images of every run"
	@echo " clean-hst-docker-state   - remove all hs-test docker resources"
	@echo " clean-hst-registry       - delete images and repositories from local registry"
	@echo " cleanup-hst              - removes all docker containers and namespaces from last test run"
	@echo " fixstyle-go              - format .go source files"
	@echo " install-deps             - install software dependencies"
	@echo " list-tests               - list all tests"
	@echo " test                     - run tests"
	@echo " test-debug               - run tests (vpp debug image)"
	@echo " test-leak                - run memory leak tests (vpp debug image)"
	@echo " test-wipe                - wipe temporary files generated by tests"
	@echo
	@echo "'make build' and 'make test' arguments:"
	@echo " UBUNTU_VERSION           - ubuntu version for docker image, VPP is built in a container when it differs from the host"
	@echo " FORCE_BUILD=[true|false] - force docker image building"
	@echo
	@echo "'make test' specific arguments:"
	@echo " CPU0=[true|false]        - use cpu0"
	@echo " CPUS=[n]                 - CPUs per non-VPP container (default = 1, other values require PARALLEL=1)"
	@echo " DEBUG=[true|false]       - attach VPP to GDB"
	@echo " DRYRUN=[true|false]      - set up containers but don't run tests"
	@echo " GINKGO_TIMEOUT=[Ns/m/h]  - Ginkgo timeout override (3h by default)"
	@echo " HST_CGROUP_PARENT=[name] - existing cgroup v2 parent for this test run"
	@echo " HST_GINKGO_CPUSET=[list] - dedicated runner CPUs within HST_CGROUP_PARENT"
	@echo " HST_LOG_DIR=[dir]        - where tests leave their logs, core dumps and configs (/tmp/hst by default)"
	@echo " HT=[true|false]          - enable or disable hyperthread allocation (false by default)"
	@echo " LABEL=[suite labels]     - filter by suite labels, case insensitive (https://onsi.github.io/ginkgo/#spec-labels)"
	@echo " MW_PARALLEL=[true|false] - allow MW suites to run in parallel workers (false by default)"
	@echo " MW_WORKERS_PER_NUMA=[n|auto] - MW workers per NUMA node; only valid with MW_PARALLEL=true (auto by default)"
	@echo " NO_COLOR=[true|false]    - disables colorful Docker and Ginkgo output"
	@echo " PARALLEL=[n|auto]        - number of test processes; auto splits MW into NUMA-aware phases when MW_PARALLEL=true"
	@echo " PCAP=[true|false]        - capture packets on every VPP instance (false by default)"
	@echo " PERSIST=[true|false]     - whether clean up topology and dockers after test"
	@echo " REPEAT=[n]               - repeat the selected test sequence N additional times or until failure"
	@echo " RUN_ID=[id]              - isolates this run's containers from concurrent runs (default = branch name)"
	@echo " SEED=[n]                 - set Ginkgo seed"
	@echo " SKIP=[name1,name2...]    - specific test(s) to skip"
	@echo " TEST=[name1,name2...]    - specific test(s) to run"
	@echo " TIMEOUT=[minutes]        - test timeout override (5 minutes by default)"
	@echo " V or VERBOSE=[0|1|2]     - verbose output"
	@echo " VPP_CPUS=[n]             - CPUs per VPP container (default = 1, other values require PARALLEL=1)"
	@echo " VPPSRC=[path-to-vpp-src] - path to vpp source files (for gdb)"

.PHONY: list-tests
list-tests:
	@out=$$(go run github.com/onsi/ginkgo/v2/ginkgo --dry-run -v --no-color --seed=2) || \
		{ rv=$$?; printf '%s\n' "$$out" >&2; exit $$rv; }; \
	printf '%s\n' "$$out" | head -n -1 | grep 'test.go' | sed 's/^/* /; s/\(Suite\) /\1\//g'

.PHONY: .set-core-pattern
.set-core-pattern:
	-if [ -n "$(GITHUB_REPO_URL)" ]; then \
        echo /var/lib/vpp/vppcore.%e.%p | sudo tee /proc/sys/kernel/core_pattern; \
    fi

.PHONY: build-vpp-release
build-vpp-release: .set-core-pattern
	@MAKE=$(MAKE) ./script/build_vpp.sh build-release

.PHONY: build-vpp-debug
build-vpp-debug: .set-core-pattern
	@MAKE=$(MAKE) ./script/build_vpp.sh build

.PHONY: build-vpp-gcov
build-vpp-gcov: .set-core-pattern
	@MAKE=$(MAKE) ./script/build_vpp.sh build-gcov

.build.ok: build
	@touch .build.ok

.build.cov.ok: build-cov
	@touch .build.ok

.build_debug.ok: build-debug
	@touch .build.ok

.PHONY: test
test: FORCE_BUILD=false
test: .deps.ok .build.ok
	bash ./script/run_hst.sh $(DOCKER_COMMON_ARGS) --test=$(TEST); \
		./script/compress.sh $$?

.PHONY: test-debug
test-debug: FORCE_BUILD=false
test-debug: .deps.ok .build_debug.ok
	bash ./script/run_hst.sh $(DOCKER_COMMON_ARGS) --test=$(TEST) --debug_build=true; \
		./script/compress.sh $$?

.PHONY: wipe-lcov
wipe-lcov:
	@lcov --zerocounters --directory $(WS_ROOT)/build-root/build-vpp_gcov-native/vpp

.PHONY: test-cov
test-cov: FORCE_BUILD=false
test-cov: .deps.ok .build.cov.ok wipe-lcov
	-bash ./script/run_hst.sh $(DOCKER_COMMON_ARGS) --test=$(TEST-HS) --coverage=true; \
		./script/compress.sh $$?
	$(MAKE) -C ../.. test-cov-post-standalone HS_TEST=1

.PHONY: test-leak
test-leak: FORCE_BUILD=false
test-leak: .deps.ok .build_debug.ok
	bash ./script/run_hst.sh $(DOCKER_TTY) --rm $(DOCKER_CAPABILITIES) $(DOCKER_DEVICES) $(DOCKER_PROXY)\
		-e GITHUB_REPO_URL=$(GITHUB_REPO_URL) $(DOCKER_VOLUMES) $(DOCKER_LOG_DIR) --name $(GINKGO_CONTAINER) \
		--label io.fd.hs-test.run=$(RUN_ID) hs-test/ginkgo:$(RUN_ID) \
		.$(HS_ROOT)/hs_test.sh --test=$(TEST) --skip=$(SKIP) --debug_build=true --leak_check=true --vppsrc=$(VPPSRC) \
		--timeout=$(TIMEOUT) --ginkgo_timeout=$(GINKGO_TIMEOUT) --vpp_cpus=$(VPP_CPUS) --hs_root=$(HS_ROOT) \
		$(LABEL_ARG) --host_ppid=$$PPID --run_id=$(RUN_ID) --image_tag=$(RUN_ID) $(SEED_ARG) \
		--hyperthread=$(HT) --cpu0=$(CPU0) --cpus=$(CPUS); \

.PHONY: build
build: .deps.ok build-vpp-release
	@rm -f .build.ok
	IMAGE_TAG=$(RUN_ID) bash ./script/build_hst.sh release $(FORCE_BUILD)
	@touch .build.ok

.PHONY: build-cov
build-cov: .deps.ok build-vpp-gcov
	@rm -f .build.cov.ok
	IMAGE_TAG=$(RUN_ID) bash ./script/build_hst.sh gcov $(FORCE_BUILD)
	@touch .build.cov.ok

.PHONY: build-debug
build-debug: .deps.ok build-vpp-debug
	@rm -f .build.ok
	IMAGE_TAG=$(RUN_ID) bash ./script/build_hst.sh debug $(FORCE_BUILD)
	@touch .build.ok

.deps.ok:
	@$(MAKE) install-deps

.PHONY: install-deps
install-deps:
	@rm -f .deps.ok
	@if [ -d "/usr/local/go" ]; then \
        echo "Go is already installed. You may have to update it manually if version < 1.27.4"; \
		go version; \
    else \
        echo "Installing Go 1.27.4"; \
		wget -t 2 https://go.dev/dl/go1.27.4.linux-$(ARCH).tar.gz -O /tmp/go1.27.4.linux-$(ARCH).tar.gz && sudo tar -C /usr/local -xzf /tmp/go1.27.4.linux-$(ARCH).tar.gz; \
		sudo ln -s /usr/local/go/bin/go /usr/bin/go ; \
	fi
	@if ! command -v docker >/dev/null 2>&1; then \
        echo "Docker not found. Installing..."; \
        $(SUDO) apt-get update; \
        $(SUDO) apt-get install -y apt-transport-https ca-certificates curl software-properties-common bridge-utils gpg; \
        if [ ! -f /usr/share/keyrings/docker-archive-keyring.gpg ] ; then \
            curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /usr/share/keyrings/docker-archive-keyring.gpg; \
            echo "deb [arch=$(ARCH) signed-by=/usr/share/keyrings/docker-archive-keyring.gpg] https://download.docker.com/linux/ubuntu $(UBUNTU_CODENAME) stable" \
                | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null ; \
            sudo apt-get update; \
        fi; \
        $(SUDO) apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin; \
    else \
        echo "Docker is already installed. You may have to update manually."; \
    fi
	@touch .deps.ok

.PHONY: checkstyle-go
checkstyle-go:
	@output=$$(find . -type f -name '*.go' -not -path './.go_cache/*' -exec go run golang.org/x/tools/cmd/goimports@v0.52.0 -d {} +); \
	status=$$?; \
	if [ $$status -ne 0 ]; then \
		exit $$status; \
    elif [ -z "$$output" ]; then \
        echo "******************************************************************************"; \
        echo "* HST Golang Checkstyle OK."; \
        echo "******************************************************************************"; \
    else \
        echo "$$output"; \
        echo "******************************************************************************"; \
        echo "* HST Golang Checkstyle FAILED. Use 'make fixstyle-go' or fix errors manually."; \
        echo "******************************************************************************"; \
        exit 1; \
    fi

.PHONY: fixstyle-go
fixstyle-go:
	@echo "Modified files:"
	@find . -type f -name '*.go' -not -path './.go_cache/*' -exec go run golang.org/x/tools/cmd/goimports@v0.52.0 -w -l {} +
	@go mod tidy
	@echo "*******************************************************************"
	@echo "Fixstyle done."
	@echo "*******************************************************************"

# Cleans up a single run, identified by RUN_ID. Filtering by label instead of by
# container name matters once several runs are in flight: the old name filter was
# a substring match on the PPID and could reap a concurrent run's containers.
.PHONY: cleanup-hst
cleanup-hst:
	@run_id="$(CLEANUP_RUN_ID)"; \
	if [ -z "$$run_id" ]; then \
		echo "Cannot tell which run to clean up. Pass RUN_ID=<id> or run 'make test' first."; \
		exit 1; \
	fi; \
	echo "****************************"; \
	echo "Removing docker containers of run $$run_id:"; \
	ids=$$(sudo docker ps -a -q --filter "label=io.fd.hs-test.run=$$run_id"); \
	if [ -n "$$ids" ]; then \
		sudo docker rm -f $$ids; \
	else \
		echo "no containers found"; \
	fi; \
	echo "****************************"; \
	echo "Done."; \
	echo "****************************"

# Images are tagged per run, so every checkout that has been built leaves a set
# behind and a rebuild only reclaims the ones it replaces. Only images this
# framework built are considered.
.PHONY: clean-hst-images
clean-hst-images: IMAGE_FILTER=grep ":$(RUN_ID)$$"
clean-hst-images: STATE_IS_OURS=grep -q -- "-$(RUN_ID)$$" .last_state_hash
clean-hst-images: WHAT=tagged $(RUN_ID)
clean-hst-images: remove-hst-images

.PHONY: clean-hst-images-all
clean-hst-images-all: IMAGE_FILTER=cat
clean-hst-images-all: STATE_IS_OURS=true
clean-hst-images-all: WHAT=of every run
clean-hst-images-all: remove-hst-images

.PHONY: remove-hst-images
remove-hst-images:
	@echo "****************************"
	@echo "Removing hs-test images $(WHAT):"
	@refs=$$(docker images --filter "label=io.fd.hs-test.image=1" \
		--format '{{.Repository}}:{{.Tag}}' | $(IMAGE_FILTER) || true); \
	if [ -n "$$refs" ]; then \
		echo "$$refs" | xargs docker rmi; \
	else \
		echo "none found"; \
	fi
	@# the build is skipped when .last_state_hash matches, so a state hash naming
	@# an image we just removed would make the next 'make test' fail on the missing
	@# image instead of rebuilding it
	@if [ -f .last_state_hash ] && $(STATE_IS_OURS); then \
		rm -f .last_state_hash; \
		echo "Removed .last_state_hash; the next build will not be skipped."; \
	fi
	@echo "****************************"

# Test containers write these as root, so removing them needs sudo. Both are
# recreated by the next run.
.PHONY: test-wipe
test-wipe:
	@echo "Removing $(LOG_DIR) and $(HS_ROOT)/summary"
	@sudo rm -rf $(LOG_DIR) $(HS_ROOT)/summary

.PHONY: clear-hst-registry
clear-hst-registry:
	@bash ./script/clean_registry.sh

# Full hst cleanup. Run only when no other hst instance is running.
# It removes all containers labelled by hs-test, all images, the local registry
# and its contents, the hst_builder, the default builder cache, and the Go build
# cache volume.
.PHONY: clean-hst-docker-state
clean-hst-docker-state:
	@echo "Removing all hs-test containers and their anonymous volumes:"
	@ids=$$(docker ps -a -q --filter "label=io.fd.hs-test.run"); \
	if [ -n "$$ids" ]; then \
		docker rm -f -v $$ids; \
	else \
		echo "no hs-test containers found"; \
	fi
	@$(MAKE) clean-hst-images-all
	@$(MAKE) clear-hst-registry
	@if docker container inspect local-registry >/dev/null 2>&1; then \
		docker rm -f local-registry; \
	else \
		echo "local-registry not found"; \
	fi
	@if docker buildx inspect hst_builder >/dev/null 2>&1; then \
		docker buildx rm --force hst_builder; \
	else \
		echo "hst_builder not found"; \
	fi
	@docker buildx prune --builder default --all --force
	@docker volume prune --force
	@if docker volume inspect "$(GO_BUILD_CACHE_VOLUME)" >/dev/null 2>&1; then \
		docker volume rm "$(GO_BUILD_CACHE_VOLUME)"; \
	fi
