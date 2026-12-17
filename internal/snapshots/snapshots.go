// Package snapshots captures and stores point-in-time inventory snapshots.
// A snapshot is a read-only, non-secret record of the device inventory at a
// given moment, used for drift detection and audit. Snapshots are stored as
// JSON files and are never used to drive live actions.
package snapshots

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/wxm0394/Farwarden/internal/inventory"
)

// Snapshot is a point-in-time view of the inventory.
type Snapshot struct {
	// CapturedAt is the RFC3339 timestamp of capture.
	CapturedAt time.Time `json:"captured_at"`
	// Devices is the captured device list, sorted by ID.
	Devices []DeviceState `json:"devices"`
}

// DeviceState is the captured state of a single device.
type DeviceState struct {
	ID      string               `json:"id"`
	Name    string               `json:"name"`
	Tier    inventory.DeviceTier `json:"tier"`
	Address string               `json:"address"`
	Labels  map[string]string    `json:"labels,omitempty"`
}

// Capture builds a snapshot from an inventory at the current time.
func Capture(inv *inventory.Inventory) (*Snapshot, error) {
	if inv == nil {
		return nil, errors.New("snapshots: nil inventory")
	}
	snap := &Snapshot{CapturedAt: time.Now().UTC()}
	for i := range inv.Devices {
		d := &inv.Devices[i]
		snap.Devices = append(snap.Devices, DeviceState{
			ID:      d.ID,
			Name:    d.Name,
			Tier:    d.Tier,
			Address: d.Address,
			Labels:  d.Labels,
		})
	}
	sort.Slice(snap.Devices, func(i, j int) bool {
		return snap.Devices[i].ID < snap.Devices[j].ID
	})
	return snap, nil
}

// Save writes the snapshot as JSON to dir/<timestamp>.json.
func (s *Snapshot) Save(dir string) (string, error) {
	if s == nil {
		return "", errors.New("snapshots: nil snapshot")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("snapshots: mkdir %s: %w", dir, err)
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return "", fmt.Errorf("snapshots: marshal: %w", err)
	}
	name := s.CapturedAt.Format("20060102T150405Z") + ".json"
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return "", fmt.Errorf("snapshots: write %s: %w", path, err)
	}
	return path, nil
}

// Load reads a snapshot from a JSON file.
func Load(path string) (*Snapshot, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("snapshots: read %s: %w", path, err)
	}
	var s Snapshot
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("snapshots: parse %s: %w", path, err)
	}
	return &s, nil
}

// Diff reports the differences between two snapshots. It returns a list of
// human-readable change descriptions.
func Diff(before, after *Snapshot) []string {
	if before == nil || after == nil {
		return []string{"snapshot missing"}
	}
	byID := func(s *Snapshot) map[string]DeviceState {
		m := make(map[string]DeviceState, len(s.Devices))
		for _, d := range s.Devices {
			m[d.ID] = d
		}
		return m
	}
	pre := byID(before)
	post := byID(after)

	var changes []string
	for id, d := range post {
		old, ok := pre[id]
		if !ok {
			changes = append(changes, fmt.Sprintf("device %q added", id))
			continue
		}
		if old.Tier != d.Tier {
			changes = append(changes, fmt.Sprintf("device %q tier %s -> %s", id, old.Tier, d.Tier))
		}
		if old.Address != d.Address {
			changes = append(changes, fmt.Sprintf("device %q address changed", id))
		}
	}
	for id := range pre {
		if _, ok := post[id]; !ok {
			changes = append(changes, fmt.Sprintf("device %q removed", id))
		}
	}
	sort.Strings(changes)
	return changes
}
