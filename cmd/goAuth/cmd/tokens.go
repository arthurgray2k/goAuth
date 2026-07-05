package cmd

import (
	"fmt"
	"encoding/json"

	"github.com/spf13/cobra"
)

var (
	tokenUserID string
	tokenRoles  []string
	tokenString string
)

var generateTokenCmd = &cobra.Command{
	Use:   "generate-token",
	Short: "Generate a signed JWT for testing",
	RunE: func(cmd *cobra.Command, args []string) error {
		app, err := setupApp()
		if err != nil {
			return err
		}
		defer app.Close()

		if tokenUserID == "" {
			return fmt.Errorf("user-id is required")
		}

		token, err := app.AuthLib.GenerateAccessToken(tokenUserID, tokenRoles)
		if err != nil {
			return fmt.Errorf("failed to generate token: %w", err)
		}

		fmt.Printf("Token:\n%s\n", token)
		return nil
	},
}

var verifyTokenCmd = &cobra.Command{
	Use:   "verify-token",
	Short: "Verify a signed JWT and print its claims",
	RunE: func(cmd *cobra.Command, args []string) error {
		app, err := setupApp()
		if err != nil {
			return err
		}
		defer app.Close()

		if tokenString == "" {
			return fmt.Errorf("token string is required")
		}

		claims, err := app.AuthLib.ValidateToken(tokenString)
		if err != nil {
			return fmt.Errorf("token validation failed: %w", err)
		}

		b, _ := json.MarshalIndent(claims, "", "  ")
		fmt.Printf("Valid Token Claims:\n%s\n", string(b))
		return nil
	},
}

func init() {
	generateTokenCmd.Flags().StringVar(&tokenUserID, "user-id", "", "User ID for the token")
	generateTokenCmd.Flags().StringSliceVar(&tokenRoles, "roles", []string{"user"}, "Roles for the token (comma-separated)")

	verifyTokenCmd.Flags().StringVar(&tokenString, "token", "", "JWT string to verify")

	rootCmd.AddCommand(generateTokenCmd)
	rootCmd.AddCommand(verifyTokenCmd)
}
