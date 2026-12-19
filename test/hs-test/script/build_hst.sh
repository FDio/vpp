#!/usr/bin/env bash

if [ "$(lsb_release -is)" != Ubuntu ]; then
	echo "Host stack test framework is supported only on Ubuntu"
	exit 1
fi

export VPP_WS=../..
export UBUNTU_VERSION=${UBUNTU_VERSION:-"$(lsb_release -rs)"}
echo "Ubuntu version is set to ${UBUNTU_VERSION}"

if [ "$1" == "debug" ]; then
	VPP_BUILD_ROOT=${VPP_WS}/build-root/build-vpp_debug-native/vpp
elif [ "$1" == "gcov" ]; then
  VPP_BUILD_ROOT=${VPP_WS}/build-root/build-vpp_gcov-native/vpp
else
	VPP_BUILD_ROOT=${VPP_WS}/build-root/build-vpp-native/vpp
fi

LAST_STATE_FILE=".last_state_hash"

# the tag is part of the state: with a new IMAGE_TAG this run's images do not exist
# yet, however unchanged the sources are
export IMAGE_TAG=${IMAGE_TAG:-latest}

# get current state hash and ubuntu version
ctime_hash1=$(stat -c %Z "$VPP_BUILD_ROOT"/.mu_build_install_timestamp | sha1sum | awk '{print $1}')
ctime_hash2=$(stat -c %Z docker/* | sha1sum | awk '{print $1}')
go_deps_hash=$(
    set -o pipefail
    sha1sum go.mod go.sum | sha1sum | awk '{print $1}'
) || exit 1
current_state_hash=$ctime_hash1-$ctime_hash2-$go_deps_hash-$UBUNTU_VERSION$1-$IMAGE_TAG

if [ -f "$LAST_STATE_FILE" ]; then
    last_state_hash=$(cat "$LAST_STATE_FILE")
else
    last_state_hash=""
fi

# compare current state with last state and check FORCE_BUILD
if [ "$current_state_hash" = "$last_state_hash" ] && [ "$2" = "false" ]; then
    echo "*** Skipping docker build - no new changes ***"
    exit 0
fi

OS_ARCH="$(uname -m)"
PROD_DOCKER_BUILD="/scratch/docker-build"
DOCKER_CACHE_DIR="${PROD_DOCKER_BUILD}/docker_cache"
DOCKER_LOGIN_SCRIPT="/scratch/nomad/.docker-ro/dlogin.sh"
REGISTRY_PORT=5001
if [ -x "$DOCKER_LOGIN_SCRIPT" ] ; then
  $DOCKER_LOGIN_SCRIPT
fi

# Set up the local registry before creating containers
echo "=== Setting up local registry ==="
if [ -x "$(dirname "$0")/../docker/setup-local-registry.sh" ]; then
  "$(dirname "$0")/../docker/setup-local-registry.sh" "$REGISTRY_PORT"
else
  echo "Warning: setup-local-registry.sh not found or not executable"
  echo "Attempting to create and use local registry at localhost:5000"
  if ! docker ps | grep -q "local-registry"; then
    docker run -d -e REGISTRY_STORAGE_DELETE_ENABLED=true --restart=always -p $REGISTRY_PORT:5000 --name local-registry registry:2
  fi
fi

echo "Taking build objects from ${VPP_BUILD_ROOT}"

export PATH=${VPP_BUILD_ROOT}/bin:$PATH

bin=vpp-data/bin
lib=vpp-data/lib
gdb=vpp-data/gdb

mkdir -p ${bin} ${lib} ${gdb} || true
rm -rf vpp-data/bin/* || true
rm -rf vpp-data/lib/* || true
rm -rf vpp-data/gdb/* || true

declare -i res=0
cp ${VPP_BUILD_ROOT}/bin/* ${bin}
res+=$?
cp -r ${VPP_BUILD_ROOT}/lib/"${OS_ARCH}"-linux-gnu/* ${lib}
res+=$?
if [ "$res" -ne 0 ]; then
	echo "Failed to copy VPP files. Is VPP built? Try running 'make build' in VPP directory."
	exit 1
fi
# not checking exit status because gdb files aren't needed for tests to run
cp -r ${VPP_WS}/extras/gdb/* ${gdb}

# Use the build-images.sh script to build all containers
echo "=== Building all containers using build-images.sh ==="
(
    # Export necessary environment variables for build-images.sh
    export BASE_TAG="localhost:$REGISTRY_PORT/vpp-test-base:$IMAGE_TAG"
    export OS_ARCH
    export UBUNTU_VERSION
    export HTTP_PROXY
    export HTTPS_PROXY
    export NO_PROXY
    export DOCKER_CACHE_DIR="${DOCKER_CACHE_DIR}"
    export DOCKER_HST_BUILDER="${DOCKER_HST_BUILDER}"
    export GO_VERSION=$(go env GOVERSION | sed 's/^go//')

    # Run the build script
    ./script/build-images.sh
)

# Check if the build was successful
if [ $? -ne 0 ]; then
    echo "Failed to build Docker images. Check the output above for errors."
    exit 1
fi

echo "$current_state_hash" > "$LAST_STATE_FILE"
