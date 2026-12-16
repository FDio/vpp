package hst

import (
	"reflect"
	"runtime"
	"strings"

	. "github.com/onsi/ginkgo/v2"
)

var httpStaticSrvSoloTests = map[string][]func(s *HttpStaticSrvSuite){}
var httpStaticSrvMWTests = map[string][]func(s *HttpStaticSrvSuite){}

type HttpStaticSrvSuite struct {
	Http1Suite
}

func RegisterHttpStaticSrvSoloTests(tests ...func(s *HttpStaticSrvSuite)) {
	httpStaticSrvSoloTests[GetTestFilename()] = tests
}
func RegisterHttpStaticSrvMWTests(tests ...func(s *HttpStaticSrvSuite)) {
	httpStaticSrvMWTests[GetTestFilename()] = tests
}

func RegisterHttpStaticSrvSuite(name string, tests ...func(s *HttpStaticSrvSuite)) {
	filename := GetTestFilename()
	Describe(name, Ordered, ContinueOnFailure, Label("HTTP", "StaticServer"), func() {
		var s HttpStaticSrvSuite
		BeforeAll(func() {
			s.Http1Suite.SetupSuite()
		})
		BeforeEach(func() {
			s.Http1Suite.SetupTest()
		})
		AfterAll(func() {
			s.Http1Suite.TeardownSuite()
		})
		AfterEach(func() {
			s.Http1Suite.TeardownTest()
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

var _ = Describe("HttpStaticSrvSuiteSolo", Ordered, ContinueOnFailure, Serial, Label("HTTP", "StaticServer"), func() {
	var s HttpStaticSrvSuite
	BeforeAll(func() {
		s.Http1Suite.SetupSuite()
	})
	BeforeEach(func() {
		s.Http1Suite.SetupTest()
	})
	AfterAll(func() {
		s.Http1Suite.TeardownSuite()
	})
	AfterEach(func() {
		s.Http1Suite.TeardownTest()
	})

	for filename, tests := range httpStaticSrvSoloTests {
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

var _ = DescribeMWSuite("HttpStaticSrvMWSuite", []string{"HTTP", "StaticServer", "MW"}, func() {
	var s HttpStaticSrvSuite
	BeforeAll(func() {
		s.Http1Suite.SetupSuite()
	})
	BeforeEach(func() {
		s.Http1Suite.SkipIfNotEnoughCpus = true
	})
	AfterAll(func() {
		s.Http1Suite.TeardownSuite()
	})
	AfterEach(func() {
		s.Http1Suite.TeardownTest()
	})

	for filename, tests := range httpStaticSrvMWTests {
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
