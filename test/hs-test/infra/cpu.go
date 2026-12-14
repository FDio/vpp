package hst

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

var CgroupPath = "/sys/fs/cgroup/"

type CpuContext struct {
	cpuAllocator *CpuAllocatorT
	cpus         []int
}

type CpuAllocatorT struct {
	cpus    []int
	numa    [][]int
	numa0   []int
	numa1   []int
	lastCpu int
	suite   *HstSuite
	// the machine as read from sysfs, kept so a reservation that changes mid-run is
	// re-applied to it rather than narrowing the current lists again
	allCpus  []int
	allNuma  [][]int
	allNuma0 []int
	allNuma1 []int
	// the reservation in force, so a change can be reported once
	appliedReservation string
	scopedNodes        []cpuNode
	scopedWorker       []int
}

var cpuAllocator *CpuAllocatorT = nil

func parseLinuxList(list string) ([]int, error) {
	return parseLinuxListBounded(list, math.MaxInt)
}

func parseLinuxListBounded(list string, maxValue int) ([]int, error) {
	var values []int
	for entry := range strings.SplitSeq(strings.TrimSpace(list), ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			return nil, fmt.Errorf("invalid empty entry in %q", list)
		}

		firstString, lastString, isRange := strings.Cut(entry, "-")
		first, err := strconv.Atoi(firstString)
		if err != nil || first < 0 {
			return nil, fmt.Errorf("invalid list entry %q", entry)
		}

		last := first
		if isRange {
			last, err = strconv.Atoi(lastString)
			if err != nil || last < first {
				return nil, fmt.Errorf("invalid list range %q", entry)
			}
		}

		if last > maxValue {
			return nil, fmt.Errorf("list entry %q exceeds maximum %d", entry, maxValue)
		}
		for value := first; ; value++ {
			values = append(values, value)
			if value == last {
				break
			}
		}
	}

	if len(values) == 0 {
		return nil, fmt.Errorf("empty list")
	}
	return values, nil
}

func readLinuxList(path string) ([]int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	values, err := parseLinuxList(string(data))
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return values, nil
}

/*
On a 128 thread, 2 numa system, CPUs will be allocated like this (HT=false):
[11 12 13 14	15 16 17 18		19 20 21 22		23 24 25 26		27 28 29 30 	31 - this core is used, subsequent containers will use cpus from numa1]
[	32 33 34	35 36 37 38		39 40 41 42		43 44 45 46		47 48 49 50		51 52 53 54		55 56 57 58		59 60 61 62		63 (unused)]

suite 1 will use cores 11-14, suite 6 will use cores 31-34...
*/

func (c *CpuAllocatorT) Allocate(nCpus int, offset int) (*CpuContext, error) {
	if *scopedCPUGroups != "" {
		if nCpus < 1 || offset < 0 || offset > len(c.scopedWorker) || nCpus > len(c.scopedWorker)-offset {
			msg := fmt.Sprintf("Ginkgo process %s cannot allocate %d CPUs at offset %d in fixture CPU list %s",
				c.suite.ProcessIndex, nCpus, offset, formatCpuSet(c.scopedWorker))
			if c.suite.SkipIfNotEnoughCpus {
				c.suite.Skip(msg)
			}
			return nil, errors.New(msg)
		}
		c.lastCpu = offset + nCpus
		return &CpuContext{cpuAllocator: c, cpus: c.scopedWorker[offset:c.lastCpu]}, nil
	}

	var cpuCtx CpuContext
	// indexes, not actual cores
	var minCpu, maxCpu, minCpu1, maxCpu1 int

	minCpu = offset
	maxCpu = nCpus - 1 + offset

	if *NumaPerProcess {
		processIndex, err := strconv.Atoi(c.suite.ProcessIndex)
		if err != nil || processIndex < 1 {
			return nil, fmt.Errorf("invalid Ginkgo process index %q", c.suite.ProcessIndex)
		}

		workerCpus, numaIndex, workerIndex, err := c.numaWorkerCpus(processIndex)
		if err != nil {
			return nil, err
		}

		if len(workerCpus)-1 < maxCpu {
			msg := fmt.Sprintf("could not allocate %d CPUs on numa #%d worker #%d; available count: %d; attempted to allocate cores with index %d-%d; max index: %d; available cores: %v",
				nCpus, numaIndex, workerIndex, len(workerCpus), minCpu, maxCpu, len(workerCpus)-1, workerCpus)
			if c.suite.SkipIfNotEnoughCpus {
				c.suite.Skip("skipping: " + msg)
			}
			return nil, fmt.Errorf("%s", msg)
		}

		Log("Allocating CPUs from numa #%d worker #%d for Ginkgo process %d", numaIndex, workerIndex, processIndex)
		cpuCtx.cpus = workerCpus[minCpu : minCpu+nCpus]
		c.lastCpu = minCpu + nCpus
		cpuCtx.cpuAllocator = c
		return &cpuCtx, nil
	}

	// a run's share can shrink mid-run while lastCpu keeps advancing, so the next
	// block can start past the cores still held. Wrap instead of failing: containers
	// of one run sharing a core beats a test that cannot run.
	if maxCpu > len(c.cpus)-1 && nCpus <= len(c.cpus) {
		Log("CPU block %d-%d is outside this run's %d cores; wrapping to the start",
			minCpu, maxCpu, len(c.cpus))
		minCpu = 0
		maxCpu = nCpus - 1
	}

	if len(c.cpus)-1 < maxCpu {
		msg := fmt.Sprintf("could not allocate %d CPUs; available count: %d; attempted to allocate cores with index %d-%d; max index: %d;\n"+
			"available cores: %v\ntry running hs-test with HT=true and/or CPU0=true", nCpus, len(c.cpus), minCpu, maxCpu, len(c.cpus)-1, c.cpus)
		if c.suite.SkipIfNotEnoughCpus {
			c.suite.Skip("skipping: " + msg)
		}
		err := fmt.Errorf("%s", msg)
		return nil, err
	}

	if NumaAwareCpuAlloc {
		// numa0 takes only the blocks that fit whole. Index numa1 from where
		// those end, so the block cut short at numa0's end starts numa1 and
		// the next block follows it. Clamping that block to numa1's start
		// instead pinned it to the cores of the next one.
		numa0Fit := len(c.numa0) / nCpus * nCpus
		minCpu1 = minCpu - numa0Fit
		maxCpu1 = maxCpu - numa0Fit
		if minCpu1 < 0 {
			minCpu1 = 0
			maxCpu1 = nCpus - 1
		}

		if len(c.numa0) > maxCpu {
			Log("Allocating CPUs from numa #0")
			cpuCtx.cpus = c.numa0[minCpu : minCpu+nCpus]
		} else if len(c.numa1) > maxCpu1 {
			Log("Allocating CPUs from numa #1")
			cpuCtx.cpus = c.numa1[minCpu1 : minCpu1+nCpus]
		} else {
			err := fmt.Errorf("could not allocate %d CPUs; not enough CPUs in either numa node", nCpus)
			return nil, err
		}
	} else {
		cpuCtx.cpus = c.cpus[minCpu : minCpu+nCpus]
	}

	c.lastCpu = minCpu + nCpus
	cpuCtx.cpuAllocator = c
	return &cpuCtx, nil
}

func (c *CpuAllocatorT) numaWorkerCpus(processIndex int) ([]int, int, int, error) {
	workersPerNode := *NumaWorkersPerNode
	if workersPerNode < 1 {
		return nil, 0, 0, fmt.Errorf("numa_workers_per_node must be at least 1, got %d", workersPerNode)
	}

	numaIndex := (processIndex - 1) / workersPerNode
	workerIndex := (processIndex - 1) % workersPerNode
	if len(c.numa) <= numaIndex {
		return nil, 0, 0, fmt.Errorf("could not allocate CPUs for Ginkgo process %d; only %d NUMA nodes with %d worker(s) each available",
			processIndex, len(c.numa), workersPerNode)
	}

	nodeCpus := c.numa[numaIndex]
	workerStart := workerIndex * len(nodeCpus) / workersPerNode
	workerEnd := (workerIndex + 1) * len(nodeCpus) / workersPerNode
	if workerStart >= workerEnd {
		return nil, 0, 0, fmt.Errorf("could not allocate CPUs for Ginkgo process %d; numa #%d worker #%d is empty; available cores: %v",
			processIndex, numaIndex, workerIndex, nodeCpus)
	}

	return nodeCpus[workerStart:workerEnd], numaIndex, workerIndex, nil
}

// Helper to get physical cores only
func getPhysicalCores() (map[int]bool, error) {
	cmd := exec.Command("lscpu", "-p=CORE,CPU")
	output, err := cmd.Output()
	if err != nil {
		return nil, err
	}

	// Map to track which physical Core IDs we have already seen.
	// We want to keep the first CPU ID associated with a Core ID and discard the rest.
	seenCores := make(map[int]bool)
	physicalCpuSet := make(map[int]bool)

	scanner := bufio.NewScanner(bytes.NewReader(output))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ",")
		if len(parts) < 2 {
			continue
		}
		coreID, _ := strconv.Atoi(parts[0])
		cpuID, _ := strconv.Atoi(parts[1])

		if !seenCores[coreID] {
			seenCores[coreID] = true
			physicalCpuSet[cpuID] = true
		}
	}
	return physicalCpuSet, nil
}

func (c *CpuAllocatorT) readNumaWorkerCpus() error {
	var physicalCores map[int]bool
	var err error

	if !*HyperThreading {
		physicalCores, err = getPhysicalCores()
		if err != nil {
			return fmt.Errorf("failed to get physical cores: %v", err)
		}
	}

	numaNodes, err := readLinuxList("/sys/devices/system/node/online")
	if err != nil {
		return err
	}

	for _, nodeID := range numaNodes {
		nodeCpus, err := readLinuxList(fmt.Sprintf("/sys/devices/system/node/node%d/cpulist", nodeID))
		if err != nil {
			return err
		}

		filteredCpus := make([]int, 0, len(nodeCpus))
		for _, cpu := range nodeCpus {
			if !*HyperThreading {
				if _, isPhysical := physicalCores[cpu]; !isPhysical {
					continue
				}
			}
			filteredCpus = append(filteredCpus, cpu)
		}

		if len(filteredCpus) > 0 && filteredCpus[0] == 0 && !*UseCpu0 {
			filteredCpus = filteredCpus[1:]
		}

		if nodeID == *CpuOffsetNumaNode && *CpuOffset > 0 {
			if len(filteredCpus) <= *CpuOffset {
				filteredCpus = nil
			} else {
				filteredCpus = filteredCpus[*CpuOffset:]
			}
		}

		c.numa = append(c.numa, filteredCpus)
	}
	return nil
}

func (c *CpuAllocatorT) readCpus() error {
	if *scopedCPUGroups != "" {
		var err error
		c.scopedNodes, err = parseCPUNodes(*scopedCPUGroups)
		if err != nil {
			return err
		}
		for _, node := range c.scopedNodes {
			c.cpus = append(c.cpus, node.cpus...)
			c.numa = append(c.numa, node.cpus)
		}
		return nil
	}
	if os.Getenv("HST_CGROUP_PARENT") != "" {
		return errors.New("cgroup fixture CPU lists are missing; start HST through make")
	}
	if *NumaPerProcess {
		return c.readNumaWorkerCpus()
	}

	var first, second int
	var physicalCores map[int]bool
	var err error

	if !*HyperThreading {
		physicalCores, err = getPhysicalCores()
		if err != nil {
			return fmt.Errorf("failed to get physical cores: %v", err)
		}
	}

	if NumaAwareCpuAlloc {
		var range1, range2 int
		var tmpCpus []int

		file, err := os.Open("/sys/devices/system/node/online")
		if err != nil {
			return err
		}
		defer file.Close()

		sc := bufio.NewScanner(file)
		sc.Scan()
		line := sc.Text()
		// get numa node range
		_, err = fmt.Sscanf(line, "%d-%d", &first, &second)
		if err != nil {
			return err
		}

		for i := first; i <= second; i++ {
			file, err := os.Open("/sys/devices/system/node/node" + fmt.Sprint(i) + "/cpulist")
			if err != nil {
				return err
			}
			defer file.Close()

			// get numa node cores
			sc := bufio.NewScanner(file)
			sc.Scan()
			line := sc.Text()

			for coreRange := range strings.SplitSeq(line, ",") {
				if strings.ContainsRune(coreRange, '-') {
					_, err = fmt.Sscanf(coreRange, "%d-%d", &range1, &range2)
					if err != nil {
						return err
					}
					// filter range
					for cpu := range1; cpu <= range2; cpu++ {
						if !*HyperThreading {
							if _, isPhysical := physicalCores[cpu]; !isPhysical {
								continue
							}
						}
						tmpCpus = append(tmpCpus, cpu)
					}
				} else {
					_, err = fmt.Sscanf(coreRange, "%d", &range1)
					if err != nil {
						return err
					}
					// filter single CPU
					if !*HyperThreading {
						if _, isPhysical := physicalCores[range1]; !isPhysical {
							continue
						}
					}
					tmpCpus = append(tmpCpus, range1)
				}
			}

			// discard cpu 0
			if len(tmpCpus) > 0 && tmpCpus[0] == 0 && !*UseCpu0 {
				tmpCpus = tmpCpus[1:]
			}

			c.cpus = append(c.cpus, tmpCpus...)
			if i == 0 {
				if len(tmpCpus) > *CpuOffset {
					tmpCpus = tmpCpus[*CpuOffset:]
				}
				c.numa0 = append(c.numa0, tmpCpus...)
			} else {
				c.numa1 = append(c.numa1, tmpCpus...)
			}
			tmpCpus = tmpCpus[:0]
		}
	} else {
		// Path depends on cgroup version. We need to check which version is in use.
		// For that following command can be used: 'stat -fc %T /sys/fs/cgroup/'
		// In case the output states 'cgroup2fs' then cgroups v2 is used, 'tmpfs' in case cgroups v1.
		cmd := exec.Command("stat", "-fc", "%T", "/sys/fs/cgroup/")
		byteOutput, err := cmd.CombinedOutput()
		if err != nil {
			return err
		}

		CpuPath := CgroupPath
		if strings.Contains(string(byteOutput), "tmpfs") {
			CpuPath += "cpuset/cpuset.effective_cpus"
		} else if strings.Contains(string(byteOutput), "cgroup2fs") {
			CpuPath += "cpuset.cpus.effective"
		} else {
			return errors.New("cgroup unknown fs: " + string(byteOutput))
		}

		file, err := os.Open(CpuPath)
		if err != nil {
			return err
		}
		defer file.Close()

		sc := bufio.NewScanner(file)
		sc.Scan()
		line := sc.Text()
		_, err = fmt.Sscanf(line, "%d-%d", &first, &second)
		if err != nil {
			// fallback if not a range (single cpu)
			_, err = fmt.Sscanf(line, "%d", &first)
			if err == nil {
				second = first
			} else {
				return err
			}
		}

		for i := first; i <= second; i++ {
			if !*HyperThreading {
				if _, isPhysical := physicalCores[i]; !isPhysical {
					continue
				}
			}
			c.cpus = append(c.cpus, i)
		}

		if len(c.cpus) > 0 && c.cpus[0] == 0 && !*UseCpu0 {
			c.cpus = c.cpus[1:]
		}

		if len(c.cpus) > *CpuOffset {
			c.cpus = c.cpus[*CpuOffset:]
		}
	}

	return nil
}

// allocatableCpus returns the cores Allocate can hand out, which is what a
// reservation is carved from.
func (c *CpuAllocatorT) allocatableCpus() []int {
	if c.allCpus == nil {
		c.allCpus, c.allNuma0, c.allNuma1, c.allNuma = c.cpus, c.numa0, c.numa1, c.numa
	}
	// -numa_per_process fills only the per-node lists, leaving the flat one empty
	if *NumaPerProcess {
		var all []int
		for _, nodeCpus := range c.allNuma {
			all = append(all, nodeCpus...)
		}
		return all
	}
	if NumaAwareCpuAlloc {
		return append(append([]int{}, c.allNuma0...), c.allNuma1...)
	}
	return c.allCpus
}

// applyReservation narrows the allocator to the cores this run holds. A run holding
// everything is left alone, so one run on a machine allocates as it did before.
func (c *CpuAllocatorT) applyReservation(reserved []int) {
	allocatable := c.allocatableCpus()
	if len(reserved) >= len(allocatable) {
		c.cpus, c.numa0, c.numa1, c.numa = c.allCpus, c.allNuma0, c.allNuma1, c.allNuma
		c.appliedReservation = ""
		return
	}

	isReserved := make(map[int]bool, len(reserved))
	for _, cpu := range reserved {
		isReserved[cpu] = true
	}
	keep := func(cpus []int) []int {
		filtered := make([]int, 0, len(cpus))
		for _, cpu := range cpus {
			if isReserved[cpu] {
				filtered = append(filtered, cpu)
			}
		}
		return filtered
	}

	c.cpus = keep(c.allCpus)
	c.numa0 = keep(c.allNuma0)
	c.numa1 = keep(c.allNuma1)
	c.numa = make([][]int, len(c.allNuma))
	for i := range c.allNuma {
		c.numa[i] = keep(c.allNuma[i])
	}

	if applied := formatCpuSet(c.cpus); applied != c.appliedReservation {
		Log("CPU reservation in force: %s", applied)
		c.appliedReservation = applied
	}
}

// WorkerOffset returns where a Ginkgo process starts allocating within this run's
// cores. The spacing was a constant 4, which puts later processes past the end of a
// reservation smaller than processes x 4, leaving them unable to allocate. Space
// them over what the run holds, and let them share if one core each does not fit.
func (c *CpuAllocatorT) WorkerOffset(processIndex int) int {
	// same per-worker budget hs_test.sh uses to size PARALLEL=auto (CPUS_PER_WORKER)
	stride := cpusPerWorker
	if ParallelTotal != nil {
		if total, err := strconv.Atoi(ParallelTotal.Value.String()); err == nil && total > 0 {
			if fitted := len(c.cpus) / total; fitted < stride {
				stride = fitted
			}
		}
	}
	if stride < 1 {
		stride = 1
	}

	offset := (processIndex - 1) * stride
	if last := len(c.cpus) - 1; offset > last {
		offset = last
	}
	if offset < 0 {
		offset = 0
	}
	return offset
}

func CpuAllocator() (*CpuAllocatorT, error) {
	if cpuAllocator == nil {
		var err error
		cpuAllocator = new(CpuAllocatorT)
		err = cpuAllocator.readCpus()
		if err != nil {
			return nil, err
		}
	}
	return cpuAllocator, nil
}
