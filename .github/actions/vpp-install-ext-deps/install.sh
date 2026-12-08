#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

. /etc/os-release
branch=${GERRIT_BRANCH:-master}
stream=${branch#stable/}

if [[ "$ID" != ubuntu && "$ID" != debian ]] ||
    [[ ! "$stream" =~ ^[a-zA-Z0-9._-]+$ || ! "${VERSION_CODENAME:-}" =~ ^[a-zA-Z0-9._-]+$ ]]; then
    exec make UNATTENDED=yes install-ext-deps
fi

# Use the checkout's package version calculation on master and older branches.
if ! version=$(make --no-print-directory -s -C build/external \
    --eval='ci-deb-version: ; @printf "%s\n" "$(DEB_VER)-$(PKG_SUFFIX)"' ci-deb-version) ||
    ! arch=$(dpkg --print-architecture) ||
    [[ ! "$version" =~ ^[0-9][a-zA-Z0-9.+~]*-[0-9]+$ || ! "$arch" =~ ^[a-z0-9]+$ ]]; then
    echo "Cannot determine the published vpp-ext-deps package for this checkout"
    exec make UNATTENDED=yes install-ext-deps
fi
package="vpp-ext-deps_${version}_${arch}.deb"

build_from_source()
{
    echo "Building $package from source"
    # A file or installed package with the same version can come from a
    # different change based on the same commit.
    rm -f -- "build/external/$package" build/external/deb/debian/changelog
    make UNATTENDED=yes INSTALLED_VER= install-ext-deps
}

recipes_match()
{
    local base
    base=$(git merge-base HEAD "$1") &&
        git diff --quiet "$base" HEAD -- build/external/ build/build_common.mk build/packages_common.mk
}

if [[ ${GERRIT_REFSPEC:-} != "refs/heads/$branch" ]] &&
    ! recipes_match "refs/remotes/origin/$branch" &&
    ! { git fetch --quiet --no-tags origin "refs/heads/$branch" && recipes_match FETCH_HEAD; }; then
    echo "Cannot reuse published external dependencies for this checkout"
    build_from_source
    exit 0
fi

installed=$(dpkg-query -W -f='${db:Status-Status} ${Version}' vpp-ext-deps 2>/dev/null) || installed=
if [[ "$installed" == "installed $version" ]]; then
    echo "vpp-ext-deps $version already installed"
    exit 0
fi

# Keep the source, signing key and package lists local to this step.
apt_dir=$(mktemp -d)
trap 'rm -rf -- "$apt_dir"' EXIT
chmod 755 "$apt_dir"
repo="https://packagecloud.io/fdio/$stream"
keyring="$apt_dir/fdio.gpg"
apt_options=(
    -o "Dir::Etc::sourcelist=$apt_dir/sources.list"
    -o 'Dir::Etc::sourceparts=-'
    -o "Dir::State::lists=$apt_dir/lists"
    -o 'Dir::Cache::pkgcache='
    -o 'Dir::Cache::srcpkgcache='
    -o 'APT::Update::Error-Mode=any'
    -o 'Acquire::Retries=1'
    -o 'Acquire::https::Timeout=10'
)

install_published_package()
{
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
        --connect-timeout 5 --max-time 15 "$repo/gpgkey" |
        gpg --batch --dearmor -o "$keyring" || return 1
    chmod 644 "$keyring" || return 1
    printf 'deb [arch=%s signed-by=%s] %s/%s/ %s main\n' \
        "$arch" "$keyring" "$repo" "$ID" "$VERSION_CODENAME" > "$apt_dir/sources.list" || return 1
    mkdir "$apt_dir/lists" || return 1
    apt-get "${apt_options[@]}" update -qq || return 1
    (cd "$apt_dir" && apt-get "${apt_options[@]}" download "vpp-ext-deps:$arch=$version") || return 1
    sudo dpkg -i "$apt_dir/$package"
}

if ! install_published_package; then
    echo "Could not install vpp-ext-deps $version from the signed APT index"
    build_from_source
fi
