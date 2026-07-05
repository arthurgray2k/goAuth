package cmd

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/arthurgray2k/goAuth/internal/api"
	"github.com/arthurgray2k/goAuth/internal/middleware"
)

var serverCmd = &cobra.Command{
	Use:   "server",
	Short: "Start the goAuth HTTP server",
	RunE: func(cmd *cobra.Command, args []string) error {
		app, err := setupApp()
		if err != nil {
			return err
		}
		defer app.Close()

		app.Logger.Info("goAuth starting",
			slog.String("host", app.Config.Server.Host),
			slog.Int("port", app.Config.Server.Port),
			slog.String("db_driver", app.Config.Database.Driver),
		)

		corsCfg := middleware.CORSConfig{
			AllowedOrigins: app.Config.CORS.AllowedOrigins,
			AllowedMethods: app.Config.CORS.AllowedMethods,
			AllowedHeaders: app.Config.CORS.AllowedHeaders,
			MaxAge:         app.Config.CORS.MaxAge,
		}

		handler := api.NewHandler(app.AuthService)
		router := api.NewRouter(handler, app.AuthLib, app.Logger, corsCfg)

		srv := &http.Server{
			Addr:         app.Config.Server.Address(),
			Handler:      router,
			ReadTimeout:  app.Config.Server.ReadTimeout,
			WriteTimeout: app.Config.Server.WriteTimeout,
			IdleTimeout:  app.Config.Server.IdleTimeout,
		}

		serverErr := make(chan error, 1)
		go func() {
			app.Logger.Info("HTTP server listening", slog.String("addr", srv.Addr))
			if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				serverErr <- err
			}
		}()

		quit := make(chan os.Signal, 1)
		signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)

		select {
		case err := <-serverErr:
			app.Logger.Error("server error", slog.Any("error", err))
			return err
		case sig := <-quit:
			app.Logger.Info("shutdown signal received", slog.String("signal", sig.String()))
		}

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		if err := srv.Shutdown(ctx); err != nil {
			app.Logger.Error("graceful shutdown failed", slog.Any("error", err))
			return err
		}

		app.Logger.Info("server stopped gracefully")
		return nil
	},
}

func init() {
	rootCmd.AddCommand(serverCmd)
}
