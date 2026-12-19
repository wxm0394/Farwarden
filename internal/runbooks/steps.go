package runbooks

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/wxm0394/Farwarden/policy"
)

// StepRegistry maps runbook step action names ("exec:*") to their risk
// levels. It is the Go half of the single source of truth shared with the
// Rust trusted core: policy/steps.json is embedded into fw-policy with
// include_str! and parsed by this package from the same embedded data, so the
// two halves can never drift apart.
//
// Step actions are deliberately NOT authorizable actions: authorization is
// per-runbook ("runbook:*"), so a step name must never be decidable on its
// own. The registry exists so a runbook cannot declare a risk lower than the
// risk of the steps it contains.
type StepRegistry struct {
	risks map[string]RiskLevel
}

// stepEntry mirrors one entry of policy/steps.json.
type stepEntry struct {
	Name        string `json:"name"`
	Risk        string `json:"risk"`
	Description string `json:"description"`
}

// LoadStepRegistry parses a steps.json document.
func LoadStepRegistry(data []byte) (*StepRegistry, error) {
	var entries []stepEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("runbooks: parse steps.json: %w", err)
	}
	reg := &StepRegistry{risks: make(map[string]RiskLevel, len(entries))}
	for _, e := range entries {
		switch e.Risk {
		case string(RiskReadOnly), string(RiskLow), string(RiskMedium), string(RiskHigh):
		default:
			return nil, fmt.Errorf("runbooks: step %q has invalid risk %q", e.Name, e.Risk)
		}
		if _, dup := reg.risks[e.Name]; dup {
			return nil, fmt.Errorf("runbooks: duplicate step name %q in steps.json", e.Name)
		}
		if e.Name == "" {
			return nil, errors.New("runbooks: step name must not be empty")
		}
		reg.risks[e.Name] = RiskLevel(e.Risk)
	}
	return reg, nil
}

// DefaultStepRegistry returns a StepRegistry loaded from the embedded
// policy/steps.json. This never fails at runtime because the data is
// embedded at build time and validated by tests.
func DefaultStepRegistry() (*StepRegistry, error) {
	return LoadStepRegistry(policy.StepsJSON)
}

// Risk returns the registered risk of a step action and whether it is
// registered at all.
func (r *StepRegistry) Risk(action string) (RiskLevel, bool) {
	if r == nil {
		return "", false
	}
	risk, ok := r.risks[action]
	return risk, ok
}

// rank orders risk levels so they can be compared. forbidden ranks highest.
func rank(r RiskLevel) int {
	switch r {
	case RiskReadOnly:
		return 0
	case RiskLow:
		return 1
	case RiskMedium:
		return 2
	case RiskHigh:
		return 3
	case RiskForbidden:
		return 4
	}
	return -1
}
