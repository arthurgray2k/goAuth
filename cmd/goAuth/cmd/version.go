package cmd

import (
	"fmt"
	"runtime/debug"

	"github.com/spf13/cobra"
)

var Version = "dev" // Can be overridden at build time using -ldflags

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print the application version",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Printf("goAuth version %s\n", Version)
		if info, ok := debug.ReadBuildInfo(); ok {
			fmt.Printf("Go version: %s\n", info.GoVersion)
			for _, setting := range info.Settings {
				if setting.Key == "vcs.revision" {
					fmt.Printf("Commit: %s\n", setting.Value)
				}
				if setting.Key == "vcs.time" {
					fmt.Printf("Built at: %s\n", setting.Value)
				}
			}
		}
	},
}

func init() {
	rootCmd.AddCommand(versionCmd)
}
