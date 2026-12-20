package cli

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"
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
	)
	return cmd
}
