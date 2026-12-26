#!/usr/bin/env python3
"""Convert or verify Farwarden gateway inventory and guardd inventory files.

Usage:
  python3 convert_inventory.py convert --gateway-inventory config/inventory.example.yaml --out config/guardd-inventory.yaml
  python3 convert_inventory.py check --gateway-inventory config/inventory.example.yaml --guardd-inventory config/guardd-inventory.yaml
"""
import sys, argparse, yaml

TIER_MAP = {
    "tier0": 0,
    "tier1": 1,
    "tier2": 2,
    0: 0,
    1: 1,
    2: 2,
}

def load_yaml(path):
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)

def convert(gw_path, out_path):
    data = load_yaml(gw_path)
    devices = data.get("devices", [])
    guardd_devices = []
    for d in devices:
        dev_id = d.get("id")
        raw_tier = d.get("tier")
        if raw_tier not in TIER_MAP:
            sys.exit(f"Error: device {dev_id} has invalid tier {raw_tier}")
        guardd_devices.append({"id": dev_id, "tier": TIER_MAP[raw_tier]})
    out_data = {"devices": guardd_devices}
    with open(out_path, "w", encoding="utf-8") as f:
        yaml.safe_dump(out_data, f, sort_keys=False)
    print(f"Successfully converted {len(guardd_devices)} devices to {out_path}")

def check(gw_path, guardd_path):
    gw_data = load_yaml(gw_path)
    guardd_data = load_yaml(guardd_path)
    
    gw_devs = {d["id"]: TIER_MAP.get(d.get("tier")) for d in gw_data.get("devices", [])}
    guardd_devs = {d["id"]: d.get("tier") for d in guardd_data.get("devices", [])}
    
    mismatches = []
    for dev_id, gw_tier in gw_devs.items():
        if dev_id not in guardd_devs:
            mismatches.append(f"Device {dev_id} present in gateway inventory but missing in guardd inventory")
        elif guardd_devs[dev_id] != gw_tier:
            mismatches.append(f"Device {dev_id} tier mismatch: gateway={gw_tier}, guardd={guardd_devs[dev_id]}")
            
    for dev_id in guardd_devs:
        if dev_id not in gw_devs:
            mismatches.append(f"Device {dev_id} present in guardd inventory but missing in gateway inventory")
            
    if mismatches:
        print("Inventory inconsistency detected:")
        for m in mismatches:
            print(f"  - {m}")
        sys.exit(1)
    print(f"OK: Both inventories match ({len(gw_devs)} devices verified)")

def main():
    parser = argparse.ArgumentParser(description="Farwarden inventory conversion and verification tool")
    subparsers = parser.add_subparsers(dest="cmd", required=True)
    
    conv_p = subparsers.add_parser("convert")
    conv_p.add_argument("--gateway-inventory", required=True, help="Path to gateway inventory YAML")
    conv_p.add_argument("--out", required=True, help="Output path for guardd inventory YAML")
    
    chk_p = subparsers.add_parser("check")
    chk_p.add_argument("--gateway-inventory", required=True, help="Path to gateway inventory YAML")
    chk_p.add_argument("--guardd-inventory", required=True, help="Path to guardd inventory YAML")
    
    args = parser.parse_args()
    if args.cmd == "convert":
        convert(args.gateway_inventory, args.out)
    elif args.cmd == "check":
        check(args.gateway_inventory, args.guardd_inventory)

if __name__ == "__main__":
    main()
