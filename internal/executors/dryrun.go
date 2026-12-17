package executors

import (
	"context"
	"fmt"
	"strings"
)

// DiskUsageExecutor reports disk usage. Dry-run: returns a placeholder summary.
type DiskUsageExecutor struct{}

// Name implements Executor.
func (e *DiskUsageExecutor) Name() string { return "exec:disk_usage" }

// Execute implements Executor.
func (e *DiskUsageExecutor) Execute(_ context.Context, params map[string]string) (*Result, error) {
	if err := requireParams(params, "path"); err != nil {
		return nil, err
	}
	path := params["path"]
	return &Result{
		Action:  e.Name(),
		OK:      true,
		Summary: fmt.Sprintf("dry-run: would report disk usage for %q", path),
		Details: map[string]string{"path": path, "mode": "dry-run"},
		DryRun:  true,
	}, nil
}

// ServiceStatusExecutor reports the status of a service. Dry-run.
type ServiceStatusExecutor struct{}

// Name implements Executor.
func (e *ServiceStatusExecutor) Name() string { return "exec:service_status" }

// Execute implements Executor.
func (e *ServiceStatusExecutor) Execute(_ context.Context, params map[string]string) (*Result, error) {
	if err := requireParams(params, "service"); err != nil {
		return nil, err
	}
	service := params["service"]
	return &Result{
		Action:  e.Name(),
		OK:      true,
		Summary: fmt.Sprintf("dry-run: would report status of service %q", service),
		Details: map[string]string{"service": service, "mode": "dry-run"},
		DryRun:  true,
	}, nil
}

// TailLogsExecutor tails the last N lines of a log file. Dry-run.
type TailLogsExecutor struct{}

// Name implements Executor.
func (e *TailLogsExecutor) Name() string { return "exec:tail_logs" }

// Execute implements Executor.
func (e *TailLogsExecutor) Execute(_ context.Context, params map[string]string) (*Result, error) {
	if err := requireParams(params, "path"); err != nil {
		return nil, err
	}
	path := params["path"]
	lines := params["lines"]
	if lines == "" {
		lines = "50"
	}
	return &Result{
		Action:  e.Name(),
		OK:      true,
		Summary: fmt.Sprintf("dry-run: would tail last %s lines of %q", lines, path),
		Details: map[string]string{"path": path, "lines": lines, "mode": "dry-run"},
		DryRun:  true,
	}, nil
}

// RestartServiceExecutor restarts a service. Dry-run: never mutates.
type RestartServiceExecutor struct{}

// Name implements Executor.
func (e *RestartServiceExecutor) Name() string { return "exec:restart_service" }

// Execute implements Executor.
func (e *RestartServiceExecutor) Execute(_ context.Context, params map[string]string) (*Result, error) {
	if err := requireParams(params, "service"); err != nil {
		return nil, err
	}
	service := params["service"]
	return &Result{
		Action:  e.Name(),
		OK:      true,
		Summary: fmt.Sprintf("dry-run: would restart service %q (no-op)", service),
		Details: map[string]string{"service": service, "mode": "dry-run"},
		DryRun:  true,
	}, nil
}

// DeployReleaseExecutor deploys a release. Dry-run: never mutates.
type DeployReleaseExecutor struct{}

// Name implements Executor.
func (e *DeployReleaseExecutor) Name() string { return "exec:deploy_release" }

// Execute implements Executor.
func (e *DeployReleaseExecutor) Execute(_ context.Context, params map[string]string) (*Result, error) {
	if err := requireParams(params, "release"); err != nil {
		return nil, err
	}
	release := params["release"]
	return &Result{
		Action:  e.Name(),
		OK:      true,
		Summary: fmt.Sprintf("dry-run: would deploy release %q (no-op)", release),
		Details: map[string]string{"release": release, "mode": "dry-run"},
		DryRun:  true,
	}, nil
}

// RollbackExecutor rolls back a release. Dry-run: never mutates.
type RollbackExecutor struct{}

// Name implements Executor.
func (e *RollbackExecutor) Name() string { return "exec:rollback" }

// Execute implements Executor.
func (e *RollbackExecutor) Execute(_ context.Context, params map[string]string) (*Result, error) {
	if err := requireParams(params, "release"); err != nil {
		return nil, err
	}
	release := params["release"]
	return &Result{
		Action:  e.Name(),
		OK:      true,
		Summary: fmt.Sprintf("dry-run: would roll back release %q (no-op)", release),
		Details: map[string]string{"release": release, "mode": "dry-run"},
		DryRun:  true,
	}, nil
}

// ensure strings is used even if the above executors change.
var _ = strings.TrimSpace
