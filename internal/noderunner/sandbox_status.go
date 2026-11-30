package noderunner

import (
	"fmt"
	"sort"
	"sync"
)

// SandboxReport is safe for the operator API: it contains no paths or payloads.
type SandboxReport struct {
	Runner   string `json:"runner"`
	Mode     string `json:"mode"`
	SelfTest bool   `json:"self_test"`
	Network  string `json:"network"`
}

var sandboxReports struct {
	sync.Mutex
	reports map[string]SandboxReport
}

func recordSandbox(report SandboxReport) {
	sandboxReports.Lock()
	defer sandboxReports.Unlock()
	if sandboxReports.reports == nil {
		sandboxReports.reports = map[string]SandboxReport{}
	}
	sandboxReports.reports[report.Runner] = report
}

// SandboxStatus returns the last startup check of each configured runner pool.
func SandboxStatus() []SandboxReport {
	sandboxReports.Lock()
	defer sandboxReports.Unlock()
	out := make([]SandboxReport, 0, len(sandboxReports.reports))
	for _, report := range sandboxReports.reports {
		out = append(out, report)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Runner < out[j].Runner })
	return out
}

func sandboxDecision(unsandboxed bool, check func() error) (SandboxReport, error) {
	report := SandboxReport{Mode: "linux", Network: "javascript (unix sockets only; TCP unrestricted)"}
	err := check()
	report.SelfTest = err == nil
	if err != nil {
		report.Mode = "refused"
		if unsandboxed {
			report.Mode = "unsandboxed (explicit opt-out)"
			return report, nil
		}
		return report, fmt.Errorf("%w: %v; explicitly set ZEROAUTHY_RUNNER__UNSANDBOXED=1 to opt out", ErrUnavailable, err)
	}
	// Opt-out is explicit even when the current host supports the sandbox.
	if unsandboxed {
		report.Mode = "unsandboxed (explicit opt-out)"
	}
	return report, nil
}
