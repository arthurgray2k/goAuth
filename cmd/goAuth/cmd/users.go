package cmd

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"
	"github.com/arthurgray2k/goAuth/internal/service"
)

var (
	flagUsername string
	flagEmail    string
	flagPassword string
	flagRoles    []string
)

var createUserCmd = &cobra.Command{
	Use:   "create-user",
	Short: "Create a new user",
	RunE: func(cmd *cobra.Command, args []string) error {
		app, err := setupApp()
		if err != nil {
			return err
		}
		defer app.Close()

		if flagUsername == "" || flagEmail == "" || flagPassword == "" {
			return fmt.Errorf("username, email, and password are required")
		}

		user, err := app.AuthService.Register(context.Background(), service.RegisterRequest{
			Username: flagUsername,
			Email:    flagEmail,
			Password: flagPassword,
		})
		if err != nil {
			return fmt.Errorf("failed to create user: %w", err)
		}

		// Update roles if specific roles were provided
		if len(flagRoles) > 0 {
			user.Roles = flagRoles
			if err := app.UserRepo.Update(context.Background(), user); err != nil {
				return fmt.Errorf("failed to update roles: %w", err)
			}
		}

		fmt.Printf("User created successfully: ID=%s Username=%s Roles=%v\n", user.ID, user.Username, user.Roles)
		return nil
	},
}

var deleteUserCmd = &cobra.Command{
	Use:   "delete-user [username]",
	Short: "Delete a user by username",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		app, err := setupApp()
		if err != nil {
			return err
		}
		defer app.Close()

		uname := args[0]
		user, err := app.UserRepo.FindByUsername(context.Background(), uname)
		if err != nil {
			return fmt.Errorf("failed to find user %s: %w", uname, err)
		}

		if err := app.UserRepo.Delete(context.Background(), user.ID); err != nil {
			return fmt.Errorf("failed to delete user: %w", err)
		}

		fmt.Printf("User %s (ID: %s) deleted successfully.\n", user.Username, user.ID)
		return nil
	},
}

var resetPasswordCmd = &cobra.Command{
	Use:   "reset-password [username]",
	Short: "Reset a user's password",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		app, err := setupApp()
		if err != nil {
			return err
		}
		defer app.Close()

		if flagPassword == "" {
			return fmt.Errorf("new password is required (--password)")
		}

		uname := args[0]
		user, err := app.UserRepo.FindByUsername(context.Background(), uname)
		if err != nil {
			return fmt.Errorf("failed to find user %s: %w", uname, err)
		}

		hash, err := app.AuthLib.HashPassword(flagPassword)
		if err != nil {
			return fmt.Errorf("failed to hash password: %w", err)
		}

		user.PassHash = hash
		
		// If account was locked due to brute force, reset it
		user.Locked = false
		user.FailedAttempts = 0

		if err := app.UserRepo.Update(context.Background(), user); err != nil {
			return fmt.Errorf("failed to update user: %w", err)
		}

		// Optionally, we could revoke all tokens here, but we will keep it simple for now.
		if err := app.TokenRepo.RevokeAllForUser(context.Background(), user.ID); err != nil {
			fmt.Printf("Warning: failed to revoke existing tokens: %v\n", err)
		}

		fmt.Printf("Password for user %s reset successfully. All active sessions revoked.\n", user.Username)
		return nil
	},
}

// User role management can be simple helper commands
var grantRoleCmd = &cobra.Command{
	Use:   "grant-role [username] [role]",
	Short: "Grant a role to a user",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		app, err := setupApp()
		if err != nil {
			return err
		}
		defer app.Close()

		uname := args[0]
		role := args[1]

		user, err := app.UserRepo.FindByUsername(context.Background(), uname)
		if err != nil {
			return fmt.Errorf("failed to find user %s: %w", uname, err)
		}

		// Check if already has role
		for _, r := range user.Roles {
			if r == role {
				fmt.Printf("User %s already has role %s\n", uname, role)
				return nil
			}
		}

		user.Roles = append(user.Roles, role)
		if err := app.UserRepo.Update(context.Background(), user); err != nil {
			return fmt.Errorf("failed to update user: %w", err)
		}

		fmt.Printf("Granted role %s to user %s\n", role, uname)
		return nil
	},
}

func init() {
	createUserCmd.Flags().StringVarP(&flagUsername, "username", "u", "", "Username")
	createUserCmd.Flags().StringVarP(&flagEmail, "email", "e", "", "Email address")
	createUserCmd.Flags().StringVarP(&flagPassword, "password", "p", "", "Password")
	createUserCmd.Flags().StringSliceVarP(&flagRoles, "roles", "r", []string{"user"}, "Roles (comma-separated)")

	resetPasswordCmd.Flags().StringVarP(&flagPassword, "password", "p", "", "New password")

	rootCmd.AddCommand(createUserCmd)
	rootCmd.AddCommand(deleteUserCmd)
	rootCmd.AddCommand(resetPasswordCmd)
	rootCmd.AddCommand(grantRoleCmd)
}
