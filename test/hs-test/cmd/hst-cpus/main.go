package main

import (
	"flag"
	"fmt"
	"os"

	hst "fd.io/hs-test/infra"
)

func main() {
	runID := flag.String("run-id", "", "identity of the running HST container")
	parallel := flag.String("parallel", "", "requested Ginkgo process count")
	mwWorkers := flag.String("mw-workers", "", "requested narrow MW workers per NUMA node")
	useCPU0 := flag.Bool("include-cpu0", false, "use CPU 0")
	ht := flag.Bool("include-ht", false, "use SMT siblings")
	flag.Parse()

	plan, err := hst.PrepareScopedCPUs(*runID, *parallel, *mwWorkers, *useCPU0, *ht)
	if err != nil {
		fmt.Fprintln(os.Stderr, "HST CPU scope:", err)
		os.Exit(2)
	}
	fmt.Println(plan)
}
