#!/usr/bin/env bash

args=
focused_test=0
persist_set=0
dryrun_set=0
coverage_set=0
debug_set=0
leak_check_set=0
debug_build=
ginkgo_args="--trace"
tc_names=()
skip_names=()
dryrun=
no_color=
hs_root=
run_id=
label=
verbose=0
hyperthread=false
parallel=
use_cpu0=false
mw_parallel=false
mw_workers_per_numa=auto
mw_workers_per_numa_set=0
repeat=0

for i in "$@"
do
case "${i}" in
    --persist=*)
        persist="${i#*=}"
        if [ "$persist" = "true" ]; then
            args="$args -persist"
            persist_set=1
        fi
        ;;
    --coverage=*)
        coverage="${i#*=}"
        if [ "$coverage" = "true" ]; then
            args="$args -coverage"
            coverage_set=1
        fi
        ;;
    --debug=*)
        debug="${i#*=}"
        if [ "$debug" = "true" ]; then
            args="$args -debug"
            debug_set=1
        fi
        ;;
    --debug_build=*)
        debug_build="${i#*=}"
        if [ "$debug_build" = "true" ]; then
            args="$args -debug_build"
        fi
        ;;
    --verbose=*)
        verbose="${i#*=}"
        ;;
    --cpus=*)
        args="$args -cpus ${i#*=}"
        ;;
    --vpp_cpus=*)
        args="$args -vpp_cpus ${i#*=}"
        ;;
    --vppsrc=*)
        args="$args -vppsrc ${i#*=}"
        ;;
    --test=*)
        tc_list="${i#*=}"
        if [ "$tc_list" != "all" ]; then
            focused_test=1
            IFS=',' read -r -a tc_names <<< "$tc_list"
        fi
        ;;
    --skip=*)
        skip_list="${i#*=}"
        IFS=',' read -r -a skip_names <<< "$skip_list"
        ;;
    --parallel=*)
        parallel="${i#*=}"
        ;;
    --ginkgo_timeout=*)
        ginkgo_args="$ginkgo_args --timeout=${i#*=}"
        ;;
    --repeat=*)
        repeat="${i#*=}"
        ;;
    --cpu0=*)
        cpu0="${i#*=}"
        if [ "$cpu0" = "true" ]; then
            args="$args -cpu0"
            use_cpu0=true
        fi
        ;;
    --pcap=*)
        pcap="${i#*=}"
        if [ "$pcap" = "true" ]; then
            args="$args -pcap"
        fi
        ;;
    --dryrun=*)
        dryrun="${i#*=}"
        if [ "$dryrun" = "true" ]; then
            args="$args -dryrun"
            dryrun_set=1
        fi
        ;;
    --leak_check=*)
        leak_check="${i#*=}"
        if [ "$leak_check" = "true" ]; then
            args="$args -leak_check"
            leak_check_set=1
        fi
        ;;
    --no_color=*)
        no_color="${i#*=}"
        if [ "$no_color" = "true" ]; then
            ginkgo_args="$ginkgo_args --no-color"
        fi
        ;;
    --timeout=*)
        args="$args -timeout ${i#*=}"
        ;;
    --hs_root=*)
        hs_root="${i#*=}"
        cd $hs_root
        ;;
    --label=*)
        label="${i#*=}"
        focused_test=1
        ;;
    --host_ppid=*)
        args="$args -host_ppid ${i#*=}"
        ;;
    --run_id=*)
        run_id=${i#*=}
        args="$args -run_id $run_id"
        ;;
    --image_tag=*)
        args="$args -image_tag ${i#*=}"
        ;;
    --seed=*)
        seed="${i#*=}"
        ginkgo_args="$ginkgo_args --seed=$seed"
        ;;
    --hyperthread=*)
        args="$args -hyperthread=${i#*=}"
        hyperthread=${i#*=}
        ;;
    --mw_parallel=*)
        mw_parallel="${i#*=}"
        ;;
    --mw_workers_per_numa=*)
        mw_workers_per_numa="${i#*=}"
        mw_workers_per_numa_set=1
        ;;
esac
done

if [ "$mw_parallel" != "true" ] && [ "$mw_parallel" != "false" ]; then
    echo -e "\e[1;31mMW_PARALLEL must be true or false\e[1;0m"
    exit 2
fi

if [ "$mw_workers_per_numa_set" -eq 1 ] && [ "$mw_parallel" != "true" ]; then
    echo -e "\e[1;31mMW_WORKERS_PER_NUMA requires MW_PARALLEL=true\e[1;0m"
    exit 2
fi

if [ "$mw_workers_per_numa" != "auto" ] && ! [[ "$mw_workers_per_numa" =~ ^[1-9][0-9]*$ ]]; then
    echo -e "\e[1;31mMW_WORKERS_PER_NUMA must be 'auto' or a positive integer\e[1;0m"
    exit 2
fi

if ! [[ "$repeat" =~ ^[0-9]+$ ]]; then
    echo -e "\e[1;31mREPEAT must be a non-negative integer\e[1;0m"
    exit 2
fi

if [ -n "$parallel" ] && [ "$parallel" != "auto" ] && ! [[ "$parallel" =~ ^[1-9][0-9]*$ ]]; then
    echo -e "\e[1;31mPARALLEL must be 'auto' or a positive integer\e[1;0m"
    exit 2
fi

if [ "$mw_parallel" = "true" ] && [ "$parallel" != "auto" ]; then
    echo -e "\e[1;31mMW_PARALLEL=true requires PARALLEL=auto\e[1;0m"
    exit 2
fi

if [ ${#tc_names[@]} -gt 1 ]
then
    focused_test=0
fi

for name in "${tc_names[@]}"; do
    ginkgo_args="$ginkgo_args --focus $name"
done

for skip in "${skip_names[@]}"; do
    ginkgo_args="$ginkgo_args --skip $skip"
done

if [ $focused_test -eq 0 ] && { [ $persist_set -eq 1 ] || [ $dryrun_set -eq 1 ]; }; then
    echo -e "\e[1;31mpersist/dryrun flag is not supported while running all tests!\e[1;0m"
    exit 2
fi

if [ $focused_test -eq 0 ] && [ $debug_set -eq 1 ]; then
    echo -e "\e[1;31mVPP debug flag is not supported while running all tests!\e[1;0m"
    exit 2
fi

if [ "$verbose" == "true" ]; then
    echo -e "\e[1;33mPlease use V=[0|1|2] or VERBOSE=[0|1|2]\e[1;0m"
    verbose=1
fi

if { [ $focused_test -eq 1 ] && [ $verbose -eq 0 ]; } || [ $verbose -eq 1 ]; then
    args="$args -verbose"
    ginkgo_args="$ginkgo_args -v"
elif [ $verbose -eq 2 ]; then
    args="$args -verbose"
    ginkgo_args="$ginkgo_args -vv"
fi

if [ $leak_check_set -eq 1 ]; then
  if [ $focused_test -eq 0 ]; then
    echo -e "\e[1;31ma single test has to be specified via TEST var when leak_check is set\e[1;0m"
    exit 2
  else
    if [[ $tc_list != *"MemLeak"* ]]; then
        echo -e "\e[1;31mnone of the selected tests are memleak tests\e[1;0m"
        exit 2
    fi
  fi
fi

if [ -n "${GITHUB_REPO_URL}" ]; then
        ginkgo_args="$ginkgo_args --no-color --github-output"
fi

# Clear the previous run's reports before either CPU startup check can fail.
mkdir -p summary
rm -f summary/*

if [ "${HST_MANAGED_RUN:-}" = 1 ] && [ -z "${HST_CGROUP_PARENT:-}" ]; then
    # Bound both the lock wait and the Docker query. Keep the lock in flock.
    if ! scoped_runs=$(flock --timeout 10 --close /tmp/hst/cpu-reservations.lock \
        timeout --kill-after=1s 10s docker ps -q --filter label=io.fd.hs-test.cpus); then
        echo 'HST: could not check for active cgroup-backed runs' >&2
        exit 2
    fi
    if [ -n "$scoped_runs" ]; then
        echo 'HST: a cgroup-backed run is active; use a disjoint HST_CGROUP_PARENT or wait for it to finish' >&2
        exit 2
    fi
fi
# shellcheck disable=SC2086

CPUS_PER_WORKER=4
MW_AUTO_MAX_WORKERS_PER_NUMA=2
REQUIRED_PHYSICAL_CORES=20
CORES_TO_USE=10

# Get physical (or all, if HT enabled) core IDs for a given NUMA node.
# Falls back to non-NUMA-aware listing if NODE field is unavailable.
get_cores_on_node() {
    local node_id=$1

    # Check if lscpu reports NODE field
    local has_node
    has_node=$(lscpu -p=NODE,CORE,CPU 2>/dev/null | grep -v '^#' | head -1 | cut -d, -f1)

    if [ -z "$has_node" ]; then
        # NODE field is empty — get all cores without node filtering
        if [ "$hyperthread" = true ]; then
            lscpu -p=CORE,CPU | grep -v '^#' | sort -t, -k2,2n | cut -d, -f2
        else
            lscpu -p=CORE,CPU | grep -v '^#' | sort -t, -k2,2n | sort -u -t, -k1,1n | cut -d, -f2
        fi
    else
        if [ "$hyperthread" = true ]; then
            lscpu -p=NODE,CORE,CPU | \
            grep "^$node_id," | \
            sort -t, -k3,3n | \
            cut -d, -f3
        else
            lscpu -p=NODE,CORE,CPU | \
            grep "^$node_id," | \
            sort -t, -k3,3n | \
            sort -u -n -t, -k2,2 | \
            cut -d, -f3
        fi
    fi
}

# Get list of NUMA node IDs, falling back to "0" if NUMA is not available
get_numa_nodes() {
    if [ -d /sys/devices/system/node ] && ls /sys/devices/system/node/node* &>/dev/null; then
        for node in /sys/devices/system/node/node*; do
            basename "$node" | sed 's/node//'
        done
    else
        # No NUMA topology exposed — treat as single node 0
        echo "0"
    fi
}

# Determine available cores and set up taskset
taskset_cmd=""
taskset_node_id=""
total_usable_cores=0

numa_nodes=()

numa_process_count() {
    local count=${#numa_nodes[@]}
    if [ "$count" -lt 1 ]; then
        count=1
    fi
    echo "$count"
}

mw_usable_cores_on_node() {
    local node_id=$1

    mapfile -t node_cores < <(get_cores_on_node "$node_id")
    local usable=${#node_cores[@]}

    if [ "$usable" -gt 0 ] && [ "${node_cores[0]}" = "0" ] && [ "$use_cpu0" != true ]; then
        usable=$((usable - 1))
    fi

    if [ -n "$taskset_cmd" ] && [ "$node_id" = "$taskset_node_id" ] && [ "$usable" -gt "$CORES_TO_USE" ]; then
        usable=$((usable - CORES_TO_USE))
    fi

    if [ "$usable" -lt 0 ]; then
        usable=0
    fi

    echo "$usable"
}

resolve_mw_workers_per_numa() {
    if [ "$mw_workers_per_numa" != "auto" ]; then
        return
    fi

    if [ "$mw_parallel" != "true" ] || [ "$parallel" != "auto" ]; then
        mw_workers_per_numa=1
        return
    fi

    local min_usable=
    local node_id
    local usable
    for node_id in "${numa_nodes[@]}"; do
        usable=$(mw_usable_cores_on_node "$node_id")
        if [ -z "$min_usable" ] || [ "$usable" -lt "$min_usable" ]; then
            min_usable=$usable
        fi
    done

    mw_workers_per_numa=$((min_usable / CPUS_PER_WORKER))
    if [ "$mw_workers_per_numa" -lt 1 ]; then
        mw_workers_per_numa=1
    elif [ "$mw_workers_per_numa" -gt "$MW_AUTO_MAX_WORKERS_PER_NUMA" ]; then
        mw_workers_per_numa=$MW_AUTO_MAX_WORKERS_PER_NUMA
    fi

    echo "* MW_WORKERS_PER_NUMA=auto resolved to $mw_workers_per_numa worker(s) per NUMA node (smallest NUMA node has $min_usable usable cores, cap $MW_AUTO_MAX_WORKERS_PER_NUMA)"
}

configure_legacy_ginkgo_cpus() {
    mapfile -t numa_nodes < <(get_numa_nodes)
    for node_id in "${numa_nodes[@]}"; do
        mapfile -t phys_cores < <(get_cores_on_node "$node_id")
        count=${#phys_cores[@]}

        if [ "$count" -ge "$REQUIRED_PHYSICAL_CORES" ]; then
            if [ "$use_cpu0" = true ]; then
                # Include core 0: take CORES_TO_USE starting from index 0
                selected_cores=("${phys_cores[@]:0:$CORES_TO_USE}")
                node_usable=$((count - CORES_TO_USE))
            else
                # Skip core 0: take CORES_TO_USE starting from index 1
                selected_cores=("${phys_cores[@]:1:$CORES_TO_USE}")
                node_usable=$((count - 1 - CORES_TO_USE))
            fi

            cpu_list=$(IFS=,; echo "${selected_cores[*]}")
            taskset_cmd="taskset -c $cpu_list"
            taskset_node_id=$node_id
            args="$args -cpu_offset=$CORES_TO_USE"
            if [ "$mw_parallel" = "true" ]; then
                args="$args -cpu_offset_numa_node=$node_id"
            fi

            total_usable_cores=$((total_usable_cores + node_usable))
            echo "* Node $node_id: $count cores, $node_usable usable for tests"

            # Add all other NUMA nodes entirely
            for other_id in "${numa_nodes[@]}"; do
                if [ "$other_id" != "$node_id" ]; then
                    mapfile -t other_cores < <(get_cores_on_node "$other_id")
                    other_count=${#other_cores[@]}
                    total_usable_cores=$((total_usable_cores + other_count))
                    echo "* Node $other_id: $other_count cores, all usable for tests"
                fi
            done

            echo "* System has enough CPUs to run Ginkgo with taskset!"
            echo "* Total usable cores for tests: $total_usable_cores"
            break
        fi
    done
}

resolve_auto_process_count() {
    if [ "$total_usable_cores" -le 0 ]; then
        # No taskset / small system fallback: count all physical cores,
        # no offset reservation since taskset is not used.
        if [ "$hyperthread" = true ]; then
            total_cores=$(lscpu -p=CPU | grep -vc '^#')
        else
            total_cores=$(lscpu -p=CORE,CPU | grep -v '^#' | sort -u -t, -k1,1 | wc -l)
        fi

        if [ "$use_cpu0" = true ]; then
            total_usable_cores=$total_cores
        else
            total_usable_cores=$((total_cores - 1))
        fi
    fi

    auto_procs=$((total_usable_cores / CPUS_PER_WORKER))
    if [ "$auto_procs" -lt 1 ]; then
        auto_procs=1
    fi
}

auto_procs=1
numa_procs=1
mw_procs=1
scoped_cpu_groups=
scoped_wide_groups=
scoped_narrow_groups=
if [ -n "${HST_CGROUP_PARENT:-}" ]; then
    scoped_mw_workers=
    if [ "$mw_parallel" = true ]; then
        scoped_mw_workers=$mw_workers_per_numa
    fi
    cpu_plan=$(go run ./cmd/hst-cpus -run-id="$run_id" -include-cpu0="$use_cpu0" -include-ht="$hyperthread" \
        -parallel="$parallel" -mw-workers="$scoped_mw_workers") || exit 2
    read -r runner_cpus scoped_cpu_groups total_usable_cores scoped_wide_groups numa_procs \
        scoped_narrow_groups mw_procs mw_workers_per_numa <<< "$cpu_plan" || exit 2
    taskset_cmd="taskset -c $runner_cpus"
    echo "* Ginkgo CPUs: $runner_cpus; fixture CPUs by NUMA node: $scoped_cpu_groups"
else
    configure_legacy_ginkgo_cpus
    if [ "$mw_parallel" = "true" ]; then
        numa_procs=$(numa_process_count)
        resolve_mw_workers_per_numa
        mw_procs=$((numa_procs * mw_workers_per_numa))
    fi
fi
parallel_ginkgo_args=
label_ginkgo_arg=

if [ -n "$label" ]; then
    label_ginkgo_arg="--label-filter=$label"
fi

case "$parallel" in
    auto)
        resolve_auto_process_count
        echo "* PARALLEL=auto resolved to $auto_procs processes ($total_usable_cores usable cores / $CPUS_PER_WORKER CPUs per worker)"
        parallel_ginkgo_args="-procs=$auto_procs"
        ;;
    "")
        ;;
    *)
        parallel_ginkgo_args="-procs=$parallel"
        ;;
esac

run_ginkgo() {
    local report_path=$1
    local extra_ginkgo_args=$2
    local extra_test_args=$3
    local cpu_groups=${4:-$scoped_cpu_groups}

    if [ -n "$cpu_groups" ]; then
        extra_test_args="$extra_test_args -scoped_cpu_groups=$cpu_groups"
    fi

    local cmd="go run github.com/onsi/ginkgo/v2/ginkgo --json-report=$report_path $ginkgo_args $extra_ginkgo_args -- $args $extra_test_args"

    if [ -n "$taskset_cmd" ]; then
        cmd="$taskset_cmd $cmd"
    fi

    echo "$cmd"
    $cmd
    local status=$?
    # Check the report from every successful phase, even if the file is missing.
    if [ "$status" -eq 0 ] || [ -f "$report_path" ]; then
        ginkgo_reports+=("$report_path")
    fi
    return $status
}

combine_ginkgo_reports() {
    local reports=()
    local report

    for report in "${ginkgo_reports[@]}"; do
        if [ -f "$report" ]; then
            reports+=("$report")
        fi
    done

    if [ ${#reports[@]} -eq 1 ]; then
        cp "${reports[0]}" summary/report.json
    elif [ ${#reports[@]} -gt 1 ]; then
        jq -s 'add' "${reports[@]}" > summary/report.json.tmp &&
            mv summary/report.json.tmp summary/report.json
    fi
}

format_elapsed_time() {
    local elapsed=$1
    printf '%02d:%02d:%02d' "$((elapsed / 3600))" "$(((elapsed % 3600) / 60))" "$((elapsed % 60))"
}

print_aggregate_summary() {
    local elapsed=$1
    local passed
    local failed
    local skipped
    local executed
    local selected

    read -r passed failed skipped < <(jq -r '
        [.[].SpecReports[] |
            select(.LeafNodeType == "It" and .NumAttempts > 0) |
            .State] as $states |
        [
            ($states | map(select(. == "passed")) | length),
            ($states | map(select(
                . == "failed" or . == "timedout" or . == "panicked" or
                . == "aborted" or . == "interrupted"
            )) | length),
            ($states | map(select(. == "skipped")) | length)
        ] | @tsv
    ' summary/report.json)
    executed=$((passed + failed))
    selected=$((executed + skipped))

    echo "*************************** AGGREGATE SUMMARY ***************************"
    echo "Selected: $selected | Executed: $executed | Passed: $passed | Failed: $failed | Skipped: $skipped"
    echo "Total time: $(format_elapsed_time "$elapsed")"
}

should_split_auto_mw_run() {
    [ "$parallel" = "auto" ] && [ "$mw_parallel" = "true" ] && [ "${tc_list:-all}" = "all" ] && [ -z "$label" ]
}

should_run_mw_only_numa() {
    [ "$parallel" = "auto" ] && [ "$mw_parallel" = "true" ] && \
        { [ "$label" = "MW" ] || [ "${tc_list:-all}" = "MW" ]; }
}

validate_auto_mw_run() {
    if [ "$parallel" = "auto" ] && [ "$mw_parallel" = "true" ] &&
        ! should_split_auto_mw_run && ! should_run_mw_only_numa; then
        echo -e "\e[1;31mMW_PARALLEL=true with PARALLEL=auto supports a full run, LABEL=MW, or TEST=MW\e[1;0m"
        return 2
    fi
}

run_mw_numa_ginkgo() {
    local report_path=$1
    local label_filter=$2
    local workers_per_numa=$3
    local procs=$4
    local cpu_groups=${5:-}
    local filter_arg=

    if [ -n "$label_filter" ]; then
        filter_arg="--label-filter=$label_filter"
    fi

    export HST_MW_PARALLEL=true
    run_ginkgo "$report_path" "-procs=$procs $filter_arg" "-numa_per_process -numa_workers_per_node=$workers_per_numa" "$cpu_groups"
}

mw_wide_filter='MW&&MWWide'
mw_narrow_filter='MW&&!MWWide'

validate_scoped_mw_phase() {
    local phase=$1 filter=$2 procs=$3
    local report_path="summary/report-mw-$phase-selection.json"
    local output selected

    [ "$procs" -eq 0 ] || return 0
    # Only query Ginkgo when a phase cannot fit. Use the same focus, skip and
    # label filters as the real run, with fixture setup disabled by dry-run.
    output=$(HST_MW_PARALLEL=true run_ginkgo "$report_path" "--dry-run --label-filter=$filter" "" 2>&1) || {
        printf '%s\n' "$output" >&2
        return 2
    }
    selected=$(jq -er '.[0].PreRunStats.SpecsThatWillRun' "$report_path") || return 2
    if [ "$selected" -gt 0 ]; then
        rm -f "$report_path"
        echo "HST: MW $phase phase selected $selected specs but has no NUMA node with enough fixture CPUs ($scoped_cpu_groups)" >&2
        return 2
    fi
    ginkgo_reports+=("$report_path")
    echo "* MW $phase phase: no specs selected"
}

run_mw_ginkgo_phases() {
    local report_suffix=$1

    if [ -z "$scoped_cpu_groups" ] && [ "$mw_workers_per_numa" -eq 1 ]; then
        echo "* MW phase: $numa_procs NUMA-aware process(es) (${#numa_nodes[@]} NUMA node(s), 1 worker per NUMA node)"
        run_mw_numa_ginkgo "summary/report-mw${report_suffix}.json" "MW" 1 "$numa_procs"
        return $?
    fi

    if [ "$numa_procs" -gt 0 ]; then
        echo "* MW wide phase: $numa_procs NUMA-aware process(es) ($numa_procs NUMA node(s), 1 worker per NUMA node)"
        run_mw_numa_ginkgo "summary/report-mw-wide${report_suffix}.json" "$mw_wide_filter" 1 "$numa_procs" "$scoped_wide_groups" || return $?
    fi

    if [ "$mw_procs" -gt 0 ]; then
        echo "* MW narrow phase: $mw_procs NUMA-aware process(es) ($((mw_procs / mw_workers_per_numa)) NUMA node(s), $mw_workers_per_numa worker(s) per NUMA node)"
        run_mw_numa_ginkgo "summary/report-mw-narrow${report_suffix}.json" "$mw_narrow_filter" "$mw_workers_per_numa" "$mw_procs" "$scoped_narrow_groups"
    fi
}

check_split_attempt_selection() {
    local has_selection=false

    if [ "$#" -gt 0 ]; then
        if ! has_selection=$(jq -ers --argjson phases "$#" '
            select(length == $phases and all(.[]; type == "array" and length > 0)) |
            [.[][] | .PreRunStats.SpecsThatWillRun] |
            select(all(.[]; type == "number" and . >= 0)) |
            any(.[]; . > 0) | tostring
        ' "$@"); then
            echo "HST: could not verify the split attempt's test selection" >&2
            return 1
        fi
    fi

    if [ "$has_selection" = false ]; then
        echo "HST: no specs matched the test filters" >&2
        keep_ginkgo_alive=false
        return 1
    fi
}

run_repeated_split_ginkgo() {
    local run_non_mw=$1
    local attempts=$((repeat + 1))
    local attempt
    local first_report
    local report_suffix
    local phase_status

    for ((attempt = 1; attempt <= attempts; attempt++)); do
        first_report=${#ginkgo_reports[@]}
        report_suffix=
        if [ "$attempts" -gt 1 ]; then
            report_suffix="-attempt-$attempt"
            echo "* Split run attempt $attempt of $attempts"
        fi

        if [ "$run_non_mw" = "true" ]; then
            export HST_MW_PARALLEL=false
            run_ginkgo "summary/report-non-mw${report_suffix}.json" "$parallel_ginkgo_args --label-filter=!MW" ""
            phase_status=$?
            if [ $phase_status -ne 0 ]; then
                return $phase_status
            fi
        fi

        run_mw_ginkgo_phases "$report_suffix"
        phase_status=$?
        if [ $phase_status -ne 0 ]; then
            return $phase_status
        fi

        check_split_attempt_selection "${ginkgo_reports[@]:first_report}" || return $?
    done
}

exit_status=0
run_start_seconds=$SECONDS
ginkgo_reports=()
keep_ginkgo_alive=false
if [ "$dryrun_set" = "1" ] || [ "$persist_set" = "1" ]; then
    keep_ginkgo_alive=true
fi

validate_auto_mw_run || exit $?

if [ -n "$scoped_cpu_groups" ] && [ "$mw_parallel" = "true" ]; then
    validate_scoped_mw_phase wide "$mw_wide_filter" "$numa_procs" || exit $?
    validate_scoped_mw_phase narrow "$mw_narrow_filter" "$mw_procs" || exit $?
fi

if should_split_auto_mw_run || should_run_mw_only_numa; then
    run_non_mw=false
    if should_split_auto_mw_run; then
        echo "* PARALLEL=auto with MW_PARALLEL=true: running non-MW specs with auto parallelism, then MW specs with NUMA-aware parallelism"
        echo "* non-MW phase: $auto_procs process(es)"
        run_non_mw=true
    else
        echo "* PARALLEL=auto with MW_PARALLEL=true: running the MW-only selection with NUMA-aware parallelism"
    fi

    run_repeated_split_ginkgo "$run_non_mw"
    exit_status=$?
    if ! combine_ginkgo_reports; then
        echo "HST: could not combine Ginkgo phase reports" >&2
        if [ "$exit_status" -eq 0 ]; then
            exit_status=1
        fi
    elif [ -f summary/report.json ]; then
        print_aggregate_summary "$((SECONDS - run_start_seconds))"
    fi
else
    export HST_MW_PARALLEL="$mw_parallel"
    run_ginkgo "summary/report.json" "$parallel_ginkgo_args $label_ginkgo_arg --repeat=$repeat --fail-on-empty" ""
    exit_status=$?
    if [ "$keep_ginkgo_alive" = true ] && [ -f summary/report.json ] &&
        jq -e 'length > 0 and all(.[]; .PreRunStats.SpecsThatWillRun == 0)' summary/report.json >/dev/null; then
        keep_ginkgo_alive=false
    fi
fi

if [ "$keep_ginkgo_alive" = true ]; then
    # Keep the Ginkgo container alive so its network namespaces remain accessible.
    trap 'exit 0' SIGINT
    echo -e "\e[1;33mDRYRUN=true or PERSIST=true, sleeping to keep Ginkgo container alive.\nPress 'Ctrl+C' to exit\e[1;0m"
    sleep infinity
fi

if [ ! -f summary/report.json ]; then
    exit "$exit_status"
fi

if [ $exit_status != 0 ]; then
    jq -r '.[] | .SpecReports[] | select((.State == "failed") or (.State == "timedout") or (.State == "panicked") or (.State == "aborted") or (.State == "interrupted")) | select(.Failure != null) |
"TestName:
    \(.LeafNodeText)
Suite:
    \(.Failure.FailureNodeLocation.FileName)
Message:\n"
+ (
    (.ReportEntries[]? | select(.Name | contains("Backtrace")) |
        "\tFull Back Trace:
\(.Value.Representation | ltrimstr("{{red}}") | rtrimstr("{{/}}"))"
    ) // .Failure.Message
)
+ (
    if .Failure.Message == "A spec timeout occurred" then
        "\n"
    else
        "\nFull Stack Trace:
\(.Failure.Location.FullStackTrace)\n"
    end
)' summary/report.json > summary/failed-summary.log \
&& echo "Summary generated -> summary/failed-summary.log"
    chmod 666 summary/report.json
    chmod 666 summary/failed-summary.log
    exit $exit_status
else
    chmod 666 summary/report.json
    exit $exit_status
fi
