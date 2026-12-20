// Package runbooks defines the declarative runbook format used by the Farwarden
// control plane. A runbook is a named, risk-graded procedure made of ordered
// steps. Runbooks are data, not code: they are parsed strictly from YAML and
// validated before use. No runbook step may contain a shell command; steps
// reference named actions that the executor layer knows how to perform.
package runbooks

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// RiskLevel mirrors the proto RiskLevel enum for the control plane.
type RiskLevel string

const (
	RiskReadOnly  RiskLevel = "read_only"
	RiskLow       RiskLevel = "low"
	RiskMedium    RiskLevel = "medium"
	RiskHigh      RiskLevel = "high"
	RiskForbidden RiskLevel = "forbidden"
)

// Step is a single ordered action within a runbook.
type Step struct {
	// Action is the canonical action name, e.g. "exec:disk_usage".
	Action string `yaml:"action"`
	// Description is a human-readable explanation of the step.
	Description string `yaml:"description,omitempty"`
	// Params are the step parameters. Values are strings and are validated by
	// the executor for the action; they are never interpolated into a shell.
	Params map[string]string `yaml:"params,omitempty"`
}

// Runbook is a named, risk-graded procedure.
type Runbook struct {
	// Name is the unique runbook name. Must match [a-z0-9][a-z0-9_-]*.
	Name string `yaml:"name"`
	// Description is a human-readable summary.
	Description string `yaml:"description"`
	// Risk is the declared risk level of the runbook as a whole.
	Risk RiskLevel `yaml:"risk"`
	// Steps are the ordered steps of the runbook.
	Steps []Step `yaml:"steps"`
}

var (
	// nameRe validates runbook names.
	nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
	// actionRe validates action names: namespace:verb form.
	actionRe = regexp.MustCompile(`^[a-z][a-z0-9_]*:[a-z][a-z0-9_]*$`)
)

// LoadDir loads and validates every *.yaml / *.yml runbook in a directory.
// Files are processed in sorted order for determinism.
//
// In addition to format validation, every runbook's steps are checked
// against the step registry (policy/steps.json): an unregistered step, or a
// step riskier than the runbook's declared risk, is rejected at load time.
// This is the shared runtime entry point used by both the CLI and the
// gateway, so a bad runbook can never reach execution.
func LoadDir(dir string) ([]*Runbook, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("runbooks: read dir %s: %w", dir, err)
	}
	var paths []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext == ".yaml" || ext == ".yml" {
			paths = append(paths, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(paths)

	reg, err := DefaultStepRegistry()
	if err != nil {
		return nil, err
	}

	var out []*Runbook
	seen := make(map[string]string, len(paths))
	for _, p := range paths {
		rb, err := loadFile(p, reg)
		if err != nil {
			return nil, err
		}
		if prev, dup := seen[rb.Name]; dup {
			return nil, fmt.Errorf("runbooks: duplicate name %q in %s and %s", rb.Name, prev, p)
		}
		seen[rb.Name] = p
		out = append(out, rb)
	}
	return out, nil
}

// LoadFile reads and validates a single runbook file, including its steps
// against the step registry.
func LoadFile(path string) (*Runbook, error) {
	reg, err := DefaultStepRegistry()
	if err != nil {
		return nil, err
	}
	return loadFile(path, reg)
}

// loadFile reads, parses and validates one runbook against a registry.
func loadFile(path string, reg *StepRegistry) (*Runbook, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("runbooks: read %s: %w", path, err)
	}
	rb, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("runbooks: %s: %w", path, err)
	}
	if err := rb.ValidateSteps(reg); err != nil {
		return nil, fmt.Errorf("runbooks: %s: %w", path, err)
	}
	return rb, nil
}

// Parse validates raw runbook bytes. It is strict and fails closed.
func Parse(data []byte) (*Runbook, error) {
	var rb Runbook
	if err := yaml.Unmarshal(data, &rb); err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	if err := rb.Validate(); err != nil {
		return nil, err
	}
	return &rb, nil
}

// Validate checks the runbook and every step.
func (rb *Runbook) Validate() error {
	if rb == nil {
		return errors.New("nil runbook")
	}
	if !nameRe.MatchString(rb.Name) {
		return fmt.Errorf("invalid name %q: must match %s", rb.Name, nameRe.String())
	}
	if strings.TrimSpace(rb.Description) == "" {
		return errors.New("description must be non-empty")
	}
	switch rb.Risk {
	case RiskReadOnly, RiskLow, RiskMedium, RiskHigh, RiskForbidden:
	default:
		return fmt.Errorf("invalid risk %q", rb.Risk)
	}
	if len(rb.Steps) == 0 {
		return errors.New("runbook must have at least one step")
	}
	for i := range rb.Steps {
		if err := rb.Steps[i].Validate(); err != nil {
			return fmt.Errorf("step %d: %w", i, err)
		}
	}
	return nil
}

// ValidateSteps checks the runbook's steps against the step registry: every
// step action must be registered in policy/steps.json, and no step may be
// riskier than the runbook's declared risk. Fails closed.
func (rb *Runbook) ValidateSteps(reg *StepRegistry) error {
	if rb == nil {
		return errors.New("nil runbook")
	}
	if reg == nil {
		return errors.New("runbooks: nil step registry")
	}
	for i, s := range rb.Steps {
		risk, ok := reg.Risk(s.Action)
		if !ok {
			return fmt.Errorf("step %d: action %q is not registered in policy/steps.json", i, s.Action)
		}
		if rank(risk) > rank(rb.Risk) {
			return fmt.Errorf("step %d: action %q (risk=%s) is riskier than runbook %q (risk=%s)",
				i, s.Action, risk, rb.Name, rb.Risk)
		}
	}
	return nil
}

// Validate checks a single step.
func (s *Step) Validate() error {
	if s == nil {
		return errors.New("nil step")
	}
	if !actionRe.MatchString(s.Action) {
		return fmt.Errorf("invalid action %q: must match %s", s.Action, actionRe.String())
	}
	for k, v := range s.Params {
		if strings.TrimSpace(k) == "" {
			return errors.New("param key must be non-empty")
		}
		if strings.ContainsAny(v, "\x00\n\r") {
			return fmt.Errorf("param %q contains control characters", k)
		}
	}
	return nil
}

// Find returns the runbook with the given name, or nil.
func Find(rbs []*Runbook, name string) *Runbook {
	for _, rb := range rbs {
		if rb.Name == name {
			return rb
		}
	}
	return nil
}
