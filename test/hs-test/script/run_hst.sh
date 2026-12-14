#!/usr/bin/env bash

set -euo pipefail

fail() {
    echo "HST: $*" >&2
    exit 2
}

parent=${HST_CGROUP_PARENT:-}
if [ -z "$parent" ]; then
    [ -z "${HST_GINKGO_CPUSET:-}" ] || fail 'HST_GINKGO_CPUSET requires HST_CGROUP_PARENT'
    exec docker run -e HST_MANAGED_RUN=1 "$@"
fi

read -r driver version <<< "$(docker info --format '{{.CgroupDriver}} {{.CgroupVersion}}')"
[ "$version" = 2 ] || fail 'HST_CGROUP_PARENT requires cgroup v2'

root=/sys/fs/cgroup
case "$driver" in
    systemd)
        component='([a-zA-Z0-9:_.]|\\x[0-9a-fA-F]{2})+'
        slice_name="^$component(-$component)*\.slice\$"
        [[ "$parent" =~ $slice_name ]] ||
            fail 'the systemd cgroup driver requires a slice name (for example, hst-a.slice)'
        IFS=- read -r -a parts <<< "${parent%.slice}"
        path=$root
        slice=
        for part in "${parts[@]}"; do
            slice=${slice:+$slice-}$part
            path=$path/$slice.slice
        done
        ;;
    cgroupfs)
        [[ "$parent" == /* ]] || fail 'the cgroupfs driver requires an absolute cgroup path'
        path=$(realpath -e -- "$root$parent") || fail "cgroup parent $parent does not exist"
        [[ "$path" == "$root/"* ]] || fail "invalid cgroup parent $parent"
        parent=${path#"$root"}
        ;;
    *) fail "unsupported Docker cgroup driver $driver" ;;
esac

[ -d "$path" ] || fail "cgroup parent $parent does not exist at $path"
mask_path=$path
while [ ! -e "$mask_path/cpuset.cpus.effective" ] || [ ! -e "$mask_path/cpuset.mems.effective" ]; do
    [ "$mask_path" != "$root" ] || fail "cannot find effective cpuset masks for $parent"
    mask_path=${mask_path%/*}
done
read -r cpus < "$mask_path/cpuset.cpus.effective" || fail "cannot read effective CPUs of $parent"
read -r mems < "$mask_path/cpuset.mems.effective" || fail "cannot read effective memory nodes of $parent"
[ -n "$cpus" ] && [ -n "$mems" ] || fail "cgroup parent $parent has an empty effective CPU or memory-node mask"
read -r root_cpus < "$root/cpuset.cpus.effective" || fail 'cannot read the root cgroup effective CPU mask'

# Reject occupied masks before the runner starts compiling inside the cgroup.
# The in-container check still runs after startup to catch concurrent launches.
active_runs=$(docker ps --filter label=io.fd.hs-test.run \
    --format '{{.Label "io.fd.hs-test.run"}} {{.Label "io.fd.hs-test.cpus"}}') ||
    fail 'could not list running HST containers'
awk -v cpus="$cpus" -v root_cpus="$root_cpus" '
    BEGIN {
        # Docker validates fixture cpusets against the root cgroup. An exclusive
        # partition can take CPUs out of that mask while keeping them in its own.
        root_count = split(root_cpus, root_ranges, ",")
        for (i = 1; i <= root_count; i++) {
            fields = split(root_ranges[i], bounds, "-")
            for (cpu = bounds[1] + 0; cpu <= bounds[fields] + 0; cpu++) available[cpu] = 1
        }
        requested_count = split(cpus, requested, ",")
        for (i = 1; i <= requested_count; i++) {
            fields = split(requested[i], bounds, "-")
            for (cpu = bounds[1] + 0; cpu <= bounds[fields] + 0; cpu++) {
                if (!(cpu in available)) {
                    printf "HST: Docker cannot pin fixtures to CPU %d outside the root cgroup effective CPU mask (%s)\n", cpu, root_cpus
                    exit 2
                }
            }
        }
    }
    NF == 1 {
        printf "HST: legacy HST run %s can use the whole host; wait for it to finish\n", $1
        exit 2
    }
    NF {
        if (NF != 2 || $2 !~ /^[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*$/) {
            printf "HST: run %s has an invalid CPU scope\n", $1
            exit 2
        }
        active_count = split($2, active, ",")
        for (i = 1; i <= active_count; i++) {
            fields = split(active[i], bounds, "-")
            first = bounds[1] + 0
            last = bounds[fields] + 0
            for (j = 1; j <= requested_count; j++) {
                fields = split(requested[j], bounds, "-")
                cpu = bounds[1] + 0
                if (cpu < first) cpu = first
                if (cpu <= last && cpu <= bounds[fields] + 0) {
                    printf "HST: cgroup overlaps HST run %s on CPU %d (its cgroup CPUs are %s)\n", $1, cpu, $2
                    exit 2
                }
            }
        }
    }
' <<< "$active_runs" >&2

echo "* HST cgroup parent $parent ($driver), CPUs $cpus, memory nodes $mems"
# Keep the parent's whole CPU set on the labels, including CPUs held for Ginkgo
# and SMT siblings. Running fixtures keep this reservation after the runner exits.
exec docker run --cgroup-parent "$parent" --label "io.fd.hs-test.cpus=$cpus" \
    -e "HST_CGROUP_PARENT=$parent" -e "HST_PARENT_CPUS=$cpus" \
    -e HST_GINKGO_CPUSET "$@"
