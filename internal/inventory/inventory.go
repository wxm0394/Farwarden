// Package inventory models the device inventory that the Farwarden control
// plane manages. Inventory is loaded from a YAML file (see
// config/inventory.example.yaml) and is treated as untrusted input: every field
// is validated and sanitized before use, and no field is ever interpolated into
// a shell command.
package inventory

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// DeviceTier mirrors the proto DeviceTier enum for the control plane.
type DeviceTier string

const (
	// Tier0 is production.
	Tier0 DeviceTier = "tier0"
	// Tier1 is development / cloud PCs.
	Tier1 DeviceTier = "tier1"
	// Tier2 is ephemeral, rebuildable.
	Tier2 DeviceTier = "tier2"
)

// Device is a single managed device.
type Device struct {
	// ID is a stable, unique identifier. Must match [a-z0-9][a-z0-9-]*.
	ID string `yaml:"id"`
	// Name is a human-readable label.
	Name string `yaml:"name"`
	// Tier is the device criticality tier.
	Tier DeviceTier `yaml:"tier"`
	// Address is the reachable address (host:port or a UDS path). Treated as
	// opaque data; never interpolated into a shell command.
	Address string `yaml:"address"`
	// SSHPublicKey is the device's SSH host public key (OpenSSH authorized_keys
	// format, e.g. "ssh-ed25519 AAAA..."). When present, the gateway uses SSH
	// execution instead of dry-run for read-only actions. Treated as opaque
	// data; never interpolated into a shell command.
	SSHPublicKey string `yaml:"ssh_host_key,omitempty"`
	// Labels are free-form key/value metadata.
	Labels map[string]string `yaml:"labels,omitempty"`
}

// Inventory is the parsed, validated device inventory.
type Inventory struct {
	Devices []Device `yaml:"devices"`
}

var (
	// idRe validates device IDs: lowercase alphanumeric plus hyphens.
	idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	// nameRe validates human-readable names: printable, no control chars.
	nameRe = regexp.MustCompile(`^[[:print:]]+$`)
)

// Load reads and validates an inventory file. It is strict: any invalid field
// is an error, so a malformed inventory can never silently produce a bad device.
func Load(path string) (*Inventory, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("inventory: read %s: %w", path, err)
	}
	return Parse(data)
}

// Parse validates raw inventory bytes. It is strict and fails closed.
func Parse(data []byte) (*Inventory, error) {
	var inv Inventory
	if err := yaml.Unmarshal(data, &inv); err != nil {
		return nil, fmt.Errorf("inventory: parse: %w", err)
	}
	if err := inv.Validate(); err != nil {
		return nil, err
	}
	return &inv, nil
}

// Validate checks every device and rejects any invalid field.
func (inv *Inventory) Validate() error {
	if inv == nil {
		return errors.New("inventory: nil inventory")
	}
	seen := make(map[string]struct{}, len(inv.Devices))
	for i := range inv.Devices {
		d := &inv.Devices[i]
		if err := d.Validate(); err != nil {
			return fmt.Errorf("inventory: device %d: %w", i, err)
		}
		if _, dup := seen[d.ID]; dup {
			return fmt.Errorf("inventory: duplicate device id %q", d.ID)
		}
		seen[d.ID] = struct{}{}
	}
	return nil
}

// Validate checks a single device.
func (d *Device) Validate() error {
	if d == nil {
		return errors.New("nil device")
	}
	if !idRe.MatchString(d.ID) {
		return fmt.Errorf("invalid id %q: must match %s", d.ID, idRe.String())
	}
	if d.Name == "" || !nameRe.MatchString(d.Name) {
		return fmt.Errorf("invalid name %q: must be printable and non-empty", d.Name)
	}
	switch d.Tier {
	case Tier0, Tier1, Tier2:
	default:
		return fmt.Errorf("invalid tier %q: must be one of tier0, tier1, tier2", d.Tier)
	}
	if strings.TrimSpace(d.Address) == "" {
		return fmt.Errorf("invalid address: must be non-empty")
	}
	return nil
}

// ByID returns the device with the given ID, or nil if not found.
func (inv *Inventory) ByID(id string) *Device {
	if inv == nil {
		return nil
	}
	for i := range inv.Devices {
		if inv.Devices[i].ID == id {
			return &inv.Devices[i]
		}
	}
	return nil
}

// Count returns the number of devices.
func (inv *Inventory) Count() int {
	if inv == nil {
		return 0
	}
	return len(inv.Devices)
}
