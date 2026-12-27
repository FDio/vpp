package hst

import (
	"reflect"
	"runtime"
	"strings"

	. "github.com/onsi/ginkgo/v2"
)

var tlsSoloTests = map[string][]func(s *TlsSuite){}
var tlsMWTests = map[string][]func(s *TlsSuite){}

type TlsSuite struct {
	TapSuite
}

func RegisterSoloTlsTests(tests ...func(s *TlsSuite)) {
	tlsSoloTests[GetTestFilename()] = tests
}
func RegisterTlsMWTests(tests ...func(s *TlsSuite)) {
	tlsMWTests[GetTestFilename()] = tests
}

func RegisterTlsSuite(name string, tests ...func(s *TlsSuite)) {
	filename := GetTestFilename()
	Describe(name, Ordered, ContinueOnFailure, Label("Tap", "Tls"), func() {
		var s TlsSuite
		BeforeAll(func() {
			s.SetupSuite()
		})
		BeforeEach(func() {
			s.SetupTest()
		})
		AfterAll(func() {
			s.TeardownSuite()

		})
		AfterEach(func() {
			s.TeardownTest()
		})

		for _, test := range tests {
			pc := reflect.ValueOf(test).Pointer()
			funcValue := runtime.FuncForPC(pc)
			testName := filename + "/" + strings.Split(funcValue.Name(), ".")[2]
			It(testName, func(ctx SpecContext) {
				Log("[* TEST BEGIN]: " + testName)
				test(&s)
			}, SpecTimeout(TestTimeout))
		}
	})
}

var _ = Describe("TlsSuiteSolo", Ordered, ContinueOnFailure, Serial, Label("Tap", "Tls"), func() {
	var s TlsSuite
	BeforeAll(func() {
		s.SetupSuite()
	})
	BeforeEach(func() {
		s.SetupTest()
	})
	AfterAll(func() {
		s.TeardownSuite()
	})
	AfterEach(func() {
		s.TeardownTest()
	})

	// https://onsi.github.io/ginkgo/#dynamically-generating-specs
	for filename, tests := range tlsSoloTests {
		for _, test := range tests {
			test := test
			pc := reflect.ValueOf(test).Pointer()
			funcValue := runtime.FuncForPC(pc)
			testName := filename + "/" + strings.Split(funcValue.Name(), ".")[2]
			It(testName, func(ctx SpecContext) {
				Log("[* TEST BEGIN]: " + testName)
				test(&s)
			}, SpecTimeout(TestTimeout))
		}
	}
})

var _ = DescribeMWSuite("TlsSuiteMW", []string{"Tap", "Tls", "MW"}, func() {
	var s TlsSuite
	BeforeAll(func() {
		s.SetupSuite()
	})
	BeforeEach(func() {
		s.SkipIfNotEnoughCpus = true
	})
	AfterAll(func() {
		s.TeardownSuite()
	})
	AfterEach(func() {
		s.TeardownTest()
	})

	// https://onsi.github.io/ginkgo/#dynamically-generating-specs
	for filename, tests := range tlsMWTests {
		for _, test := range tests {
			test := test
			pc := reflect.ValueOf(test).Pointer()
			funcValue := runtime.FuncForPC(pc)
			testName := filename + "/" + strings.Split(funcValue.Name(), ".")[2]
			It(testName, Label("SOLO", "VPP Multi-Worker"), func(ctx SpecContext) {
				Log("[* TEST BEGIN]: " + testName)
				test(&s)
			}, SpecTimeout(TestTimeout))
		}
	}
})
