// Package executors implements the action execution layer of the Farwarden
// control plane. Executors are dry-run by default: they never mutate the target
// device. Each executor validates its parameters strictly and returns a
// structured result. No executor ever interpolates a parameter into a shell
// command; parameters are treated as opaque, validated data.
package executors

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Result is the outcome of executing a single action.
type Result struct {
	// Action is the canonical action name that produced this result.
	Action string `json:"action"`
	// OK is true if the action completed without error.
	OK bool `json:"ok"`
	// Summary is a short human-readable summary.
	Summary string `json:"summary"`
	// Details holds structured, non-secret output.
	Details map[string]string `json:"details,omitempty"`
	// DryRun is always true for the scaffold executors.
	DryRun bool `json:"dry_run"`
}

// Executor executes a single named action with validated parameters.
type Executor interface {
	// Name returns the canonical action name this executor handles.
	Name() string
	// Execute runs the action. Params are validated before use.
	Execute(ctx context.Context, params map[string]string) (*Result, error)
}

// Registry maps action names to executors.
type Registry struct {
	executors map[string]Executor
}

// NewRegistry builds an empty registry.
func NewRegistry() *Registry {
	return &Registry{executors: make(map[string]Executor)}
}

// Register adds an executor. Registering a duplicate name is an error.
func (r *Registry) Register(e Executor) error {
	if r == nil || e == nil {
		return errors.New("executors: nil registry or executor")
	}
	name := e.Name()
	if _, dup := r.executors[name]; dup {
		return fmt.Errorf("executors: duplicate executor %q", name)
	}
	r.executors[name] = e
	return nil
}

// Lookup returns the executor for an action name, or nil.
func (r *Registry) Lookup(name string) Executor {
	if r == nil {
		return nil
	}
	return r.executors[name]
}

// Names returns the sorted list of registered action names.
func (r *Registry) Names() []string {
	if r == nil {
		return nil
	}
	names := make([]string, 0, len(r.executors))
	for n := range r.executors {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// DefaultRegistry returns a registry with the built-in dry-run executors.
func DefaultRegistry() (*Registry, error) {
	r := NewRegistry()
	for _, e := range []Executor{
		&DiskUsageExecutor{},
		&ServiceStatusExecutor{},
		&TailLogsExecutor{},
		&RestartServiceExecutor{},
		&DeployReleaseExecutor{},
		&RollbackExecutor{},
	} {
		if err := r.Register(e); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// requireParams ensures all required params are present and non-empty.
func requireParams(params map[string]string, required ...string) error {
	for _, k := range required {
		if strings.TrimSpace(params[k]) == "" {
			return fmt.Errorf("missing required param %q", k)
		}
	}
	return nil
}
