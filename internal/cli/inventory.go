package cli

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/wxm0394/Farwarden/internal/inventory"
)

// newInventoryCmd builds the inventory subcommand.
func newInventoryCmd(cfg *Config) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "inventory",
		Short: "Inspect the device inventory",
	}
	cmd.AddCommand(
		&cobra.Command{
			Use:   "list",
			Short: "List all devices",
			RunE: func(_ *cobra.Command, _ []string) error {
				inv, err := loadInventory(cfg.InventoryPath)
				if err != nil {
					return err
				}
				for i := range inv.Devices {
					d := &inv.Devices[i]
					fmt.Printf("%s\t%s\ttier=%s\t%s\n", d.ID, d.Name, d.Tier, d.Address)
				}
				return nil
			},
		},
		&cobra.Command{
			Use:   "get ID",
			Short: "Get a single device by ID",
			Args:  cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, args []string) error {
				inv, err := loadInventory(cfg.InventoryPath)
				if err != nil {
					return err
				}
				d := inv.ByID(args[0])
				if d == nil {
					return fmt.Errorf("device %q not found", args[0])
				}
				out, _ := json.MarshalIndent(d, "", "  ")
				fmt.Println(string(out))
				return nil
			},
		},
		newInventoryCheckCmd(cfg),
	)
	return cmd
}

func newInventoryCheckCmd(cfg *Config) *cobra.Command {
	var guarddInvPath string
	cmd := &cobra.Command{
		Use:   "check",
		Short: "Validate inventory files or compare gateway and guardd inventories",
		RunE: func(_ *cobra.Command, _ []string) error {
			inv, err := loadInventory(cfg.InventoryPath)
			if err != nil {
				return fmt.Errorf("gateway inventory validation failed: %w", err)
			}
			fmt.Printf("Gateway inventory %s is valid (%d devices).\n", cfg.InventoryPath, inv.Count())

			if guarddInvPath != "" {
				// Also validate guardd inventory if provided
				type guarddDevice struct {
					ID   string  `yaml:"id"`
					Tier *uint32 `yaml:"tier"`
				}
				type guarddInventory struct {
					Devices []guarddDevice `yaml:"devices"`
				}

				// Read and validate guardd inventory format
				data, err := os.ReadFile(guarddInvPath)
				if err != nil {
					return fmt.Errorf("read guardd inventory %s: %w", guarddInvPath, err)
				}
				var gInv guarddInventory
				if err := yaml.Unmarshal(data, &gInv); err != nil {
					return fmt.Errorf("parse guardd inventory %s: %w", guarddInvPath, err)
				}

				if len(gInv.Devices) != inv.Count() {
					return fmt.Errorf("device count mismatch: gateway has %d, guardd has %d", inv.Count(), len(gInv.Devices))
				}

				gMap := make(map[string]uint32, len(gInv.Devices))
				for _, d := range gInv.Devices {
					if d.ID == "" {
						return fmt.Errorf("guardd inventory contains entry missing id")
					}
					if d.Tier == nil {
						return fmt.Errorf("guardd device %s missing tier", d.ID)
					}
					if *d.Tier > 2 {
						return fmt.Errorf("guardd device %s invalid tier %d", d.ID, *d.Tier)
					}
					gMap[d.ID] = *d.Tier
				}

				for _, d := range inv.Devices {
					gt, ok := gMap[d.ID]
					if !ok {
						return fmt.Errorf("device %s present in gateway inventory but missing in guardd inventory", d.ID)
					}
					var expectedTier uint32
					switch d.Tier {
					case inventory.Tier0:
						expectedTier = 0
					case inventory.Tier1:
						expectedTier = 1
					case inventory.Tier2:
						expectedTier = 2
					}
					if gt != expectedTier {
						return fmt.Errorf("device %s tier mismatch: gateway=%s (%d), guardd=%d", d.ID, d.Tier, expectedTier, gt)
					}
				}
				fmt.Printf("Guardd inventory %s is valid and matches gateway inventory.\n", guarddInvPath)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&guarddInvPath, "guardd-inventory", "", "Path to guardd inventory YAML to validate and compare against gateway inventory")
	return cmd
}
