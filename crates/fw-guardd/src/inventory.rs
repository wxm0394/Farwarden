//! Device inventory for `farwarden-guardd`.
//!
//! guardd resolves a device's criticality tier from its own inventory, never
//! from the client. This module parses the `--inventory` YAML strictly:
//!
//! - Unknown fields are rejected (fail-closed on typos).
//! - The inventory file must be a regular file with mode `<= 0640`.
//! - A `device_id` not present in the inventory is rejected at decision time.
//!
//! # Security invariants
//!
//! - The tier is authoritative: a client cannot escalate by claiming a
//!   production `device_id` for a low-tier device, because guardd looks the
//!   device up in its own inventory.
//! - Unknown devices are denied, not defaulted to a permissive tier.

#![forbid(unsafe_code)]

use fw_policy::DeviceTier;
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;
use thiserror::Error;

/// Maximum permitted mode (octal) for the inventory file. `0640` allows the
/// owner to read/write and the group to read; anything looser is rejected.
pub const MAX_INVENTORY_MODE: u32 = 0o640;

/// Errors produced by inventory loading.
#[derive(Debug, Error)]
pub enum InventoryError {
    /// The inventory file could not be read.
    #[error("failed to read inventory '{0}': {1}")]
    Read(String, String),
    /// The inventory file is not a regular file.
    #[error("inventory '{0}' is not a regular file")]
    NotRegularFile(String),
    /// The inventory file mode is too permissive.
    #[error("inventory '{0}' mode {1:o} is too permissive (max {2:o})")]
    ModeTooPermissive(String, u32, u32),
    /// The inventory file is not owned by the effective UID.
    #[error("inventory '{0}' owner uid {1} does not match process euid {2}")]
    InvalidOwner(String, u32, u32),
    /// The inventory YAML could not be parsed.
    #[error("failed to parse inventory '{0}': {1}")]
    Parse(String, String),
    /// A device entry is missing a required field.
    #[error("inventory device entry missing field: {0}")]
    MissingField(String),
    /// A device id is duplicated.
    #[error("duplicate device id '{0}' in inventory")]
    DuplicateDevice(String),
    /// An unknown device was referenced.
    #[error("unknown device '{0}'")]
    UnknownDevice(String),
}

/// A single device entry in the inventory.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceEntry {
    /// Stable device identifier.
    pub id: String,
    /// Device criticality tier (0, 1, or 2).
    pub tier: u32,
    /// Allowed mount points for the `disk_usage` operation. Empty means the
    /// device has no allowed mount points (fail-closed).
    #[serde(default)]
    pub allowed_mounts: Vec<String>,
    /// Allowed service names for the `service_status` operation. Empty means
    /// the device has no allowed services (fail-closed).
    #[serde(default)]
    pub allowed_services: Vec<String>,
    /// Allowed log paths for the `tail_logs` operation. Empty means the device
    /// has no allowed log paths (fail-closed).
    #[serde(default)]
    pub allowed_log_paths: Vec<String>,
}

/// Per-device details resolved from the inventory: the criticality tier and the
/// per-device operation whitelists (mount points, service names, log paths).
///
/// guardd is the sole authority for these whitelists. The gateway only passes a
/// whitelisted name; it never passes a raw command, and guardd never trusts a
/// name that is not present in the device's whitelist.
#[derive(Debug, Clone)]
pub struct DeviceDetails {
    /// Device criticality tier.
    pub tier: DeviceTier,
    /// Allowed mount points for the `disk_usage` operation.
    pub allowed_mounts: Vec<String>,
    /// Allowed service names for the `service_status` operation.
    pub allowed_services: Vec<String>,
    /// Allowed log paths for the `tail_logs` operation.
    pub allowed_log_paths: Vec<String>,
}

/// The parsed inventory: a map of device_id -> device details.
#[derive(Debug, Clone)]
pub struct Inventory {
    devices: HashMap<String, DeviceDetails>,
}

impl Inventory {
    /// Load and strictly parse the inventory from a YAML file.
    ///
    /// Enforces: regular file, mode `<= 0640`, no unknown fields, no duplicate
    /// device ids, and valid tier values.
    pub fn load(path: &Path) -> Result<Self, InventoryError> {
        let meta = std::fs::metadata(path)
            .map_err(|e| InventoryError::Read(path.display().to_string(), e.to_string()))?;
        if !meta.is_file() {
            return Err(InventoryError::NotRegularFile(path.display().to_string()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mode = meta.mode() & 0o7777;
            if (mode & !0o640) != 0 {
                return Err(InventoryError::ModeTooPermissive(
                    path.display().to_string(),
                    mode,
                    MAX_INVENTORY_MODE,
                ));
            }
            let euid = nix::unistd::geteuid().as_raw();
            if meta.uid() != euid {
                return Err(InventoryError::InvalidOwner(
                    path.display().to_string(),
                    meta.uid(),
                    euid,
                ));
            }
        }

        let bytes = std::fs::read(path)
            .map_err(|e| InventoryError::Read(path.display().to_string(), e.to_string()))?;
        Self::parse(&bytes)
            .map_err(|e| InventoryError::Parse(path.display().to_string(), e.to_string()))
    }

    /// Strictly parse inventory YAML bytes.
    ///
    /// Uses `serde_yaml` with `deny_unknown_fields` so any unrecognized key is
    /// rejected rather than silently ignored.
    pub fn parse(bytes: &[u8]) -> Result<Self, InventoryError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawInventory {
            devices: Vec<DeviceEntry>,
        }

        let raw: RawInventory = serde_yaml::from_slice(bytes)
            .map_err(|e| InventoryError::Parse("<bytes>".to_string(), e.to_string()))?;

        let mut devices = HashMap::new();
        for entry in raw.devices {
            if entry.id.is_empty() {
                return Err(InventoryError::MissingField("id".to_string()));
            }
            let tier = match entry.tier {
                0 => DeviceTier::Tier0,
                1 => DeviceTier::Tier1,
                2 => DeviceTier::Tier2,
                other => {
                    return Err(InventoryError::Parse(
                        "<bytes>".to_string(),
                        format!("invalid tier {other} for device '{}'", entry.id),
                    ))
                }
            };
            let details = DeviceDetails {
                tier,
                allowed_mounts: entry.allowed_mounts,
                allowed_services: entry.allowed_services,
                allowed_log_paths: entry.allowed_log_paths,
            };
            if devices.insert(entry.id.clone(), details).is_some() {
                return Err(InventoryError::DuplicateDevice(entry.id));
            }
        }
        Ok(Self { devices })
    }

    /// Resolve the full details (tier + operation whitelists) for a device id.
    /// Unknown devices are rejected.
    pub fn device_details(&self, device_id: &str) -> Result<&DeviceDetails, InventoryError> {
        self.devices
            .get(device_id)
            .ok_or_else(|| InventoryError::UnknownDevice(device_id.to_string()))
    }

    /// Resolve the tier for a device id. Unknown devices are rejected.
    pub fn tier_for(&self, device_id: &str) -> Result<DeviceTier, InventoryError> {
        Ok(self.device_details(device_id)?.tier)
    }

    /// Number of devices in the inventory.
    pub fn len(&self) -> usize {
        self.devices.len()
    }

    /// Whether the inventory is empty.
    pub fn is_empty(&self) -> bool {
        self.devices.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_inventory(
        dir: &std::path::Path,
        name: &str,
        contents: &str,
        mode: u32,
    ) -> std::path::PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, contents).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        path
    }

    #[test]
    fn parses_valid_inventory() {
        let inv = Inventory::parse(
            b"devices:\n  - id: prod-01\n    tier: 0\n    allowed_mounts:\n      - /var\n  - id: dev-01\n    tier: 1\n",
        )
        .unwrap();
        assert_eq!(inv.len(), 2);
        assert_eq!(inv.tier_for("prod-01").unwrap(), DeviceTier::Tier0);
        assert_eq!(inv.tier_for("dev-01").unwrap(), DeviceTier::Tier1);
        let details = inv.device_details("prod-01").unwrap();
        assert_eq!(details.allowed_mounts, vec!["/var"]);
        assert!(details.allowed_services.is_empty());
    }

    #[test]
    fn rejects_unknown_fields() {
        let err = Inventory::parse(b"devices:\n  - id: prod-01\n    tier: 0\n    bogus: true\n")
            .unwrap_err();
        assert!(err.to_string().contains("bogus"));
    }

    #[test]
    fn rejects_unknown_device() {
        let inv = Inventory::parse(b"devices:\n  - id: prod-01\n    tier: 0\n").unwrap();
        let err = inv.tier_for("ghost-99").unwrap_err();
        assert!(matches!(err, InventoryError::UnknownDevice(_)));
    }

    #[test]
    fn rejects_duplicate_device() {
        let err = Inventory::parse(
            b"devices:\n  - id: prod-01\n    tier: 0\n  - id: prod-01\n    tier: 1\n",
        )
        .unwrap_err();
        assert!(matches!(err, InventoryError::DuplicateDevice(_)));
    }

    #[test]
    fn rejects_invalid_tier() {
        let err = Inventory::parse(b"devices:\n  - id: prod-01\n    tier: 9\n").unwrap_err();
        assert!(err.to_string().contains("invalid tier"));
    }

    #[test]
    fn rejects_missing_id() {
        // A device entry with no `id` field fails strict deserialization.
        let err = Inventory::parse(b"devices:\n  - tier: 0\n").unwrap_err();
        assert!(matches!(err, InventoryError::Parse(..)));
        // An empty `id` is rejected as a missing field.
        let err = Inventory::parse(b"devices:\n  - id: \"\"\n    tier: 0\n").unwrap_err();
        assert!(matches!(err, InventoryError::MissingField(_)));
    }

    #[test]
    fn load_rejects_too_permissive_mode() {
        let dir = std::env::temp_dir().join(format!("fw-inv-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bad_modes = [0o666, 0o604, 0o602, 0o606, 0o620, 0o610, 0o642];
        for (i, &mode) in bad_modes.iter().enumerate() {
            let path = write_inventory(
                &dir,
                &format!("inv_{i}.yaml"),
                "devices:\n  - id: prod-01\n    tier: 0\n",
                mode,
            );
            let err = Inventory::load(&path).unwrap_err();
            assert!(
                matches!(err, InventoryError::ModeTooPermissive(..)),
                "mode {mode:o} should have been rejected as too permissive"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_accepts_valid_modes() {
        let dir = std::env::temp_dir().join(format!("fw-inv-test-ok-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for &mode in &[0o600, 0o640] {
            let path = write_inventory(
                &dir,
                &format!("inv_{mode:o}.yaml"),
                "devices:\n  - id: prod-01\n    tier: 0\n",
                mode,
            );
            let inv = Inventory::load(&path).unwrap();
            assert_eq!(inv.tier_for("prod-01").unwrap(), DeviceTier::Tier0);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_checks_owner_uid() {
        let dir = std::env::temp_dir().join(format!("fw-inv-test-owner-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = write_inventory(
            &dir,
            "inv_owner.yaml",
            "devices:\n  - id: prod-01\n    tier: 0\n",
            0o600,
        );
        let euid = nix::unistd::geteuid().as_raw();
        if euid == 0 {
            let other_uid = 1000;
            std::os::unix::fs::chown(&path, Some(other_uid), None).expect("chown inventory file");
            let err = Inventory::load(&path).unwrap_err();
            match err {
                InventoryError::InvalidOwner(_path, file_uid, expected_uid) => {
                    assert_eq!(file_uid, other_uid);
                    assert_eq!(expected_uid, 0);
                }
                other => panic!("expected InvalidOwner, got {other:?}"),
            }
        } else {
            println!("skipping root chown test because current process UID ({euid}) is non-root");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
