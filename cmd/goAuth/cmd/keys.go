package cmd

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"

	"github.com/spf13/cobra"
)

var generateKeyCmd = &cobra.Command{
	Use:   "generate-key",
	Short: "Generate a random 32-byte signing key for JWT",
	RunE: func(cmd *cobra.Command, args []string) error {
		key := make([]byte, 32)
		_, err := rand.Read(key)
		if err != nil {
			return fmt.Errorf("failed to generate random key: %w", err)
		}

		encoded := base64.StdEncoding.EncodeToString(key)
		fmt.Printf("Generated 32-byte (256-bit) JWT Secret Key:\n\n%s\n\n", encoded)
		fmt.Println("Keep this secret safe and use it in your configuration.")
		return nil
	},
}

func init() {
	rootCmd.AddCommand(generateKeyCmd)
}
