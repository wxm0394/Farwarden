package cli

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/wxm0394/Farwarden/internal/snapshots"
)

// newSnapshotCmd builds the snapshot subcommand.
func newSnapshotCmd(cfg *Config) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "snapshot",
		Short: "Capture and inspect inventory snapshots",
	}
	cmd.AddCommand(
		&cobra.Command{
			Use:   "capture",
			Short: "Capture a point-in-time inventory snapshot",
			RunE: func(_ *cobra.Command, _ []string) error {
				inv, err := loadInventory(cfg.InventoryPath)
				if err != nil {
					return err
				}
				if cfg.SnapshotDir == "" {
					return fmt.Errorf("snapshots directory is required (--snapshots)")
				}
				snap, err := snapshots.Capture(inv)
				if err != nil {
					return err
				}
				path, err := snap.Save(cfg.SnapshotDir)
				if err != nil {
					return err
				}
				fmt.Printf("snapshot saved: %s (%d devices)\n", path, len(snap.Devices))
				return nil
			},
		},
		&cobra.Command{
			Use:   "diff BEFORE AFTER",
			Short: "Diff two inventory snapshots",
			Args:  cobra.ExactArgs(2),
			RunE: func(_ *cobra.Command, args []string) error {
				before, err := snapshots.Load(args[0])
				if err != nil {
					return err
				}
				after, err := snapshots.Load(args[1])
				if err != nil {
					return err
				}
				changes := snapshots.Diff(before, after)
				if len(changes) == 0 {
					fmt.Println("no changes")
					return nil
				}
				for _, c := range changes {
					fmt.Println(c)
				}
				return nil
			},
		},
	)
	return cmd
}
