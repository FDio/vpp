package hst

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/filters"
	"github.com/docker/docker/client"
)

const (
	// Shared with script/run_hst.sh and the legacy startup check in hs_test.sh.
	cpuScopeLabel = "io.fd.hs-test.cpus"
	// The proxy iperf tests in the narrow phase use 3 VPP CPUs and 2 app CPUs.
	// The wide cut-through iperf test uses 3 CPUs in each of its 3 containers.
	narrowMWCpus = 5
	wideMWCpus   = 9
)

type cpuNode struct {
	id   int
	cpus []int
}

func (c *CpuAllocatorT) setScopedWorker(process, total int, serial bool) error {
	c.lastCpu = 0
	if *NumaPerProcess {
		cpus, node, worker, err := c.numaWorkerCpus(process)
		if err != nil {
			return err
		}
		c.scopedWorker = cpus
		Log("Ginkgo process %d fixture CPUs %s on NUMA node %d worker %d",
			process, formatCpuSet(cpus), c.scopedNodes[node].id, worker)
		return nil
	}
	if process < 1 || process > total || total > len(c.cpus) {
		return fmt.Errorf("invalid Ginkgo process %d of %d for %d fixture CPUs", process, total, len(c.cpus))
	}
	c.scopedWorker = c.cpus
	if !serial {
		start, end := (process-1)*len(c.cpus)/total, process*len(c.cpus)/total
		c.scopedWorker = c.cpus[start:end]
	}
	Log("Ginkgo process %d fixture CPUs %s", process, formatCpuSet(c.scopedWorker))
	return nil
}

func procCPUList() ([]int, error) {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return nil, err
	}
	for line := range strings.SplitSeq(string(status), "\n") {
		if cpus, ok := strings.CutPrefix(line, "Cpus_allowed_list:"); ok {
			return parseLinuxList(cpus)
		}
	}
	return nil, fmt.Errorf("missing Cpus_allowed_list in /proc/self/status")
}

func eligibleScopedCPUs(allowed []int, useCPU0, ht bool) ([]int, error) {
	var eligible []int
	cores := make(map[string]bool)
	for _, cpu := range allowed {
		if cpu == 0 && !useCPU0 {
			continue
		}
		if !ht {
			path := fmt.Sprintf("/sys/devices/system/cpu/cpu%d/topology/thread_siblings_list", cpu)
			siblings, err := os.ReadFile(path)
			if err != nil {
				return nil, err
			}
			core := strings.TrimSpace(string(siblings))
			if cores[core] {
				continue
			}
			cores[core] = true
		}
		eligible = append(eligible, cpu)
	}
	if len(eligible) == 0 {
		return nil, fmt.Errorf("no eligible CPUs in %s with CPU0=%t HT=%t", formatCpuSet(allowed), useCPU0, ht)
	}
	return eligible, nil
}

func scopedCPUNodes(cpus []int) ([]cpuNode, error) {
	ids, err := readLinuxList("/sys/devices/system/node/online")
	if os.IsNotExist(err) {
		return []cpuNode{{0, cpus}}, nil
	}
	if err != nil {
		return nil, err
	}
	var nodes []cpuNode
	remaining := len(cpus)
	for _, id := range ids {
		path := fmt.Sprintf("/sys/devices/system/node/node%d/cpulist", id)
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(string(data)) == "" {
			continue
		}
		onNode, err := parseLinuxList(string(data))
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
		var eligible []int
		for _, cpu := range cpus {
			if slices.Contains(onNode, cpu) {
				eligible = append(eligible, cpu)
			}
		}
		if len(eligible) > 0 {
			remaining -= len(eligible)
			nodes = append(nodes, cpuNode{id, eligible})
		}
	}
	if remaining != 0 {
		return nil, fmt.Errorf("could not map fixture CPUs %s to NUMA nodes", formatCpuSet(cpus))
	}
	return nodes, nil
}

func formatCPUNodes(nodes []cpuNode) string {
	var groups []string
	for _, node := range nodes {
		groups = append(groups, fmt.Sprintf("%d:%s", node.id, formatCpuSet(node.cpus)))
	}
	return strings.Join(groups, ";")
}

func parseCPUNodes(groups string) ([]cpuNode, error) {
	var nodes []cpuNode
	for group := range strings.SplitSeq(groups, ";") {
		idText, cpuText, found := strings.Cut(group, ":")
		id, err := strconv.Atoi(idText)
		if !found || err != nil || id < 0 {
			return nil, fmt.Errorf("invalid NUMA CPU group %q", group)
		}
		cpus, err := parseLinuxList(cpuText)
		if err != nil {
			return nil, fmt.Errorf("invalid CPUs for NUMA node %d: %w", id, err)
		}
		nodes = append(nodes, cpuNode{id, cpus})
	}
	return nodes, nil
}

// A phase can have no eligible nodes. The launcher checks Ginkgo's selection
// to determine whether that phase needs to run.
func scopedMWPlans(nodes []cpuNode, workersArg string) (wide, narrow []cpuNode, workers int, err error) {
	workers = 2 // cap automatic narrow workers at two per node
	auto := workersArg == "auto"
	if !auto {
		workers, err = strconv.Atoi(workersArg)
		if err != nil || workers < 1 {
			return nil, nil, 0, fmt.Errorf("invalid MW_WORKERS_PER_NUMA=%q", workersArg)
		}
	}
	for _, node := range nodes {
		if len(node.cpus) >= wideMWCpus {
			wide = append(wide, node)
		}
		if capacity := len(node.cpus) / narrowMWCpus; auto && capacity > 0 {
			workers = min(workers, capacity)
		}
	}
	for _, node := range nodes {
		if len(node.cpus)/narrowMWCpus >= workers {
			narrow = append(narrow, node)
		}
	}
	return wide, narrow, workers, nil
}

// Running container labels retain the fixed mask for the lifetime of both the
// runner and its fixtures. A legacy run can use the whole host, so it conflicts
// with a fixed mask even before the legacy fixture reservation is recorded.
func checkCPUScopes(parentCPUs []int, runID string) error {
	docker, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		return err
	}
	defer docker.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return withReservationLock(ctx, func() error {
		running, err := docker.ContainerList(ctx, container.ListOptions{
			Filters: filters.NewArgs(filters.Arg("label", runLabel)),
		})
		if err != nil {
			return fmt.Errorf("list running HST containers: %w", err)
		}
		return checkRunningCPUScopes(parentCPUs, runID, running)
	})
}

func checkRunningCPUScopes(parentCPUs []int, runID string, running []container.Summary) error {
	var runnerFound bool
	for _, c := range running {
		otherID, cpus := c.Labels[runLabel], c.Labels[cpuScopeLabel]
		if otherID == runID && slices.Contains(c.Names, "/ginkgo-"+runID) {
			runnerFound = true
			continue
		}
		if otherID == runID {
			return fmt.Errorf("run %s still has running fixtures; use another RUN_ID or clean up the previous run", runID)
		}
		if cpus == "" {
			return fmt.Errorf("legacy HST run %s can use the whole host; wait for it to finish", otherID)
		}
		otherCPUs, err := parseLinuxList(cpus)
		if err != nil {
			return fmt.Errorf("run %s has an invalid CPU scope: %w", otherID, err)
		}
		for _, cpu := range otherCPUs {
			if slices.Contains(parentCPUs, cpu) {
				return fmt.Errorf("cgroup overlaps HST run %s on CPU %d (its cgroup CPUs are %s)", otherID, cpu, cpus)
			}
		}
	}
	if !runnerFound {
		return fmt.Errorf("could not find running HST runner ginkgo-%s", runID)
	}
	return nil
}

// PrepareScopedCPUs runs in the runner container before taskset. The emitted
// CPU lists are the inventory used by the launcher and the allocator.
func PrepareScopedCPUs(runID, parallel, mwWorkers string, useCPU0, ht bool) (string, error) {
	parent, err := parseLinuxList(os.Getenv("HST_PARENT_CPUS"))
	if err != nil {
		return "", fmt.Errorf("invalid effective CPU mask for HST_CGROUP_PARENT: %w", err)
	}
	allowed, err := procCPUList()
	if err != nil {
		return "", err
	}
	if !slices.Equal(allowed, parent) {
		return "", fmt.Errorf("runner permits CPUs %s, expected parent CPUs %s", formatCpuSet(allowed), formatCpuSet(parent))
	}
	eligible, err := eligibleScopedCPUs(allowed, useCPU0, ht)
	if err != nil {
		return "", err
	}
	runner, fixtures := eligible, eligible
	if preset := os.Getenv("HST_GINKGO_CPUSET"); preset != "" {
		runner, err = parseLinuxListBounded(preset, eligible[len(eligible)-1])
		if err != nil {
			return "", fmt.Errorf("invalid HST_GINKGO_CPUSET: %w", err)
		}
		for _, cpu := range runner {
			if !slices.Contains(eligible, cpu) {
				return "", fmt.Errorf("Ginkgo CPU %d is outside eligible CPUs %s", cpu, formatCpuSet(eligible))
			}
		}
		fixtures = slices.DeleteFunc(slices.Clone(eligible), func(cpu int) bool { return slices.Contains(runner, cpu) })
		if len(fixtures) == 0 {
			return "", fmt.Errorf("HST_GINKGO_CPUSET leaves no CPUs for fixtures")
		}
	}
	if parallel != "auto" && parallel != "" {
		procs, err := strconv.Atoi(parallel)
		if err != nil || procs < 1 || procs > len(fixtures) {
			return "", fmt.Errorf("PARALLEL=%s must be between 1 and %d, with at least one fixture CPU per process", parallel, len(fixtures))
		}
	}
	nodes, err := scopedCPUNodes(fixtures)
	if err != nil {
		return "", err
	}
	wideGroups, narrowGroups := "-", "-"
	var wideProcs, narrowProcs, workers int
	if mwWorkers != "" {
		wide, narrow, perNode, err := scopedMWPlans(nodes, mwWorkers)
		if err != nil {
			return "", err
		}
		if len(wide) > 0 {
			wideGroups = formatCPUNodes(wide)
		}
		if len(narrow) > 0 {
			narrowGroups = formatCPUNodes(narrow)
		}
		wideProcs, narrowProcs, workers = len(wide), len(narrow)*perNode, perNode
	}
	if err := checkCPUScopes(parent, runID); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s %s %d %s %d %s %d %d", formatCpuSet(runner), formatCPUNodes(nodes), len(fixtures),
		wideGroups, wideProcs, narrowGroups, narrowProcs, workers), nil
}
