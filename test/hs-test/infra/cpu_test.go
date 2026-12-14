package hst

import (
	"reflect"
	"strings"
	"testing"

	"github.com/docker/docker/api/types/container"
)

func TestParseLinuxList(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected []int
	}{
		{name: "single", input: "0", expected: []int{0}},
		{name: "range", input: "0-2", expected: []int{0, 1, 2}},
		{name: "non-contiguous", input: "0,2-3", expected: []int{0, 2, 3}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			actual, err := parseLinuxList(test.input)
			if err != nil {
				t.Fatalf("parseLinuxList(%q) returned an error: %v", test.input, err)
			}
			if !reflect.DeepEqual(actual, test.expected) {
				t.Fatalf("parseLinuxList(%q) = %v, expected %v", test.input, actual, test.expected)
			}
		})
	}
}

func TestParseLinuxListRejectsInvalidInput(t *testing.T) {
	for _, input := range []string{"", "1-", "2-1", "a", "0,,1"} {
		t.Run(input, func(t *testing.T) {
			if _, err := parseLinuxList(input); err == nil {
				t.Fatalf("parseLinuxList(%q) unexpectedly succeeded", input)
			}
		})
	}
}

func TestScopedCPUWorkers(t *testing.T) {
	groups, numa, workers := *scopedCPUGroups, *NumaPerProcess, *NumaWorkersPerNode
	t.Cleanup(func() {
		*scopedCPUGroups, *NumaPerProcess, *NumaWorkersPerNode = groups, numa, workers
	})
	*scopedCPUGroups = "2:2,4-6;7:33,35,37,39"
	*NumaPerProcess = false
	c := &CpuAllocatorT{suite: &HstSuite{ProcessIndex: "2"}}
	if err := c.readCpus(); err != nil {
		t.Fatal(err)
	}
	if err := c.setScopedWorker(2, 2, false); err != nil {
		t.Fatal(err)
	}
	ctx, err := c.Allocate(3, 0)
	if err != nil || !reflect.DeepEqual(ctx.cpus, []int{33, 35, 37}) {
		t.Fatalf("expected sparse CPU allocation, got %v, error %v", ctx, err)
	}
	if _, err := c.Allocate(2, c.lastCpu); err == nil {
		t.Fatal("allocation crossed the worker boundary")
	}
	if err := c.setScopedWorker(1, 2, true); err != nil || len(c.scopedWorker) != 8 {
		t.Fatalf("serial spec should have the full pool, got %v, error %v", c.scopedWorker, err)
	}
	*NumaPerProcess, *NumaWorkersPerNode = true, 2
	if err := c.setScopedWorker(3, 4, false); err != nil || !reflect.DeepEqual(c.scopedWorker, []int{33, 35}) {
		t.Fatalf("expected the first worker on NUMA node 7, got %v, error %v", c.scopedWorker, err)
	}
}

func TestScopedMWPhaseCapacity(t *testing.T) {
	nodes, err := parseCPUNodes("0:1-4;2:10-19;7:41-47")
	if err != nil {
		t.Fatal(err)
	}
	wide, narrow, workers, err := scopedMWPlans(nodes, "auto")
	if err != nil || workers != 1 || !reflect.DeepEqual(wide, nodes[1:2]) || !reflect.DeepEqual(narrow, nodes[1:]) {
		t.Fatalf("unexpected automatic MW layout: wide %v, narrow %v, workers %d, error %v", wide, narrow, workers, err)
	}
	_, narrow, workers, err = scopedMWPlans(nodes, "2")
	if err != nil || workers != 2 || !reflect.DeepEqual(narrow, nodes[1:2]) {
		t.Fatalf("unexpected two-worker MW layout: narrow %v, workers %d, error %v", narrow, workers, err)
	}
	wide, narrow, workers, err = scopedMWPlans(nodes[2:], "auto")
	if err != nil || len(wide) != 0 || !reflect.DeepEqual(narrow, nodes[2:]) || workers != 1 {
		t.Fatalf("unexpected narrow-only layout: wide %v, narrow %v, workers %d, error %v", wide, narrow, workers, err)
	}
	wide, narrow, workers, err = scopedMWPlans(nodes[1:2], "3")
	if err != nil || !reflect.DeepEqual(wide, nodes[1:2]) || len(narrow) != 0 || workers != 3 {
		t.Fatalf("unexpected wide-only layout: wide %v, narrow %v, workers %d, error %v", wide, narrow, workers, err)
	}
}

func TestScopedCPUOverlap(t *testing.T) {
	runner := container.Summary{Names: []string{"/ginkgo-test"}, Labels: map[string]string{runLabel: "test", cpuScopeLabel: "3,7"}}
	for _, tc := range []struct{ run, cpus, want string }{
		{"other", "4,8-9", ""},
		{"other", "7-9", "overlaps HST run other on CPU 7"},
		{"legacy", "", "legacy HST run legacy"},
		{"test", "3,7", "still has running fixtures"},
	} {
		// The other container can be a persistent fixture with no runner.
		other := container.Summary{Labels: map[string]string{runLabel: tc.run, cpuScopeLabel: tc.cpus}}
		err := checkRunningCPUScopes([]int{3, 7}, "test", []container.Summary{runner, other})
		if tc.want == "" && err == nil {
			continue
		}
		if tc.want == "" || err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("run %s with CPUs %q: want error %q, got %v", tc.run, tc.cpus, tc.want, err)
		}
	}
}
