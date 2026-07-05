package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var cfgFile string

// rootCmd represents the base command when called without any subcommands
var rootCmd = &cobra.Command{
	Use:   "goAuth",
	Short: "goAuth is an authentication and authorization service",
	Long: `goAuth provides a robust HTTP REST API, a reusable Go library, 
and this administrative CLI for managing users, roles, and tokens.`,
}

// Execute adds all child commands to the root command and sets flags appropriately.
// This is called by main.main(). It only needs to happen once to the rootCmd.
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func init() {
	// Global flag for all subcommands
	rootCmd.PersistentFlags().StringVarP(&cfgFile, "config", "c", "", "path to YAML or JSON config file (default is to search in ./configs)")
}
