package main

import (
	"fmt"
	"github.com/spf13/cobra"
	"github.com/zeroauthy/zeroauthy/internal/app"
	"github.com/zeroauthy/zeroauthy/internal/config"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/storage"
	"os"
	"sort"
)

func newKeysCmd() *cobra.Command {
	var configPath string
	parent := &cobra.Command{Use: "keys", Short: "Inspect and rewrap encrypted key material"}
	parent.PersistentFlags().StringVarP(&configPath, "config", "c", os.Getenv("ZEROAUTHY_CONFIG"), "path to YAML config")
	for _, op := range []string{"status", "rewrap"} {
		parent.AddCommand(&cobra.Command{Use: op, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.Load(configPath, os.Environ())
			if err != nil {
				return err
			}
			master, err := app.MasterKey(cfg, nil)
			if err != nil {
				return err
			}
			previous, err := cfg.Security.PreviousMasterKeyBytes()
			if err != nil {
				return err
			}
			st, err := storage.Open(cmd.Context(), cfg.Storage.DSN)
			if err != nil {
				return err
			}
			defer st.Close()
			w, err := keys.NewTenantWrapper(cmd.Context(), st, master, previous)
			if err != nil {
				return err
			}
			w.TLSDeploymentID = cfg.Server.ACME.DeploymentID
			w.TLSDirectoryURL = cfg.Server.ACME.DirectoryURL
			if op == "rewrap" {
				n, err := w.RewrapRoots(cmd.Context())
				if err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "hierarchy records rewrapped: %d\n", n)
				n, err = w.RewrapRecords(cmd.Context(), "")
				if err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "record envelopes rewrapped: %d\n", n)
				if err = w.DestroyUnusedTMKs(cmd.Context(), ""); err != nil {
					return err
				}
			}
			roots, err := w.RootStatus(cmd.Context())
			if err != nil {
				return err
			}
			refs, err := w.RecordReferences(cmd.Context(), "")
			if err != nil {
				return err
			}
			for kid, n := range refs {
				roots[kid] += n
			}
			kids := make([]string, 0, len(roots))
			for kid := range roots {
				kids = append(kids, kid)
			}
			sort.Strings(kids)
			for _, kid := range kids {
				fmt.Fprintf(cmd.OutOrStdout(), "%s %d\n", kid, roots[kid])
			}
			return nil
		}})
	}
	return parent
}
