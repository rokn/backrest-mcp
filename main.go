// Command backrest-mcp is a Model Context Protocol server for Backrest
// (https://github.com/garethgeorge/backrest), the web UI and orchestrator for
// restic backups.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var version = "dev"

const instructions = `Tools for a Backrest server (restic backup orchestrator).
Start with get_summary for health, get_config for repos/plans, list_operations to find failures and get_operation_logs to see why.
Secrets (repository passwords, cloud credentials, notification tokens) are never available through these tools; output is redacted, so "[REDACTED]" is expected and is not an error.`

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))

	if len(os.Args) > 1 && (os.Args[1] == "--version" || os.Args[1] == "version") {
		fmt.Println(version)
		return
	}

	if err := run(); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	api, err := newBackrestClient(cfg)
	if err != nil {
		return err
	}
	s := newServer(cfg, api)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Connectivity check; non-fatal so the MCP client still gets a server that
	// can report a useful error per tool call.
	if _, err := s.getConfig(ctx); err != nil {
		slog.Warn("cannot reach backrest yet", "url", cfg.BackrestURL, "err", s.scrub.Scrub(err.Error()))
	} else {
		slog.Info("connected to backrest", "url", cfg.BackrestURL, "mode", cfg.Mode)
	}

	srv := mcp.NewServer(&mcp.Implementation{
		Name:       "backrest-mcp",
		Title:      "Backrest",
		Version:    version,
		WebsiteURL: "https://github.com/rokn/backrest-mcp",
	}, &mcp.ServerOptions{Instructions: instructions})
	s.register(srv)

	switch cfg.Transport {
	case "http":
		return serveHTTP(ctx, cfg, srv)
	default:
		return srv.Run(ctx, &mcp.StdioTransport{})
	}
}

func serveHTTP(ctx context.Context, cfg *Config, srv *mcp.Server) error {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	var h http.Handler = mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{
		// Inside a container we listen on 0.0.0.0 and are reached via a
		// published port, so the Host header won't be localhost; the bearer
		// token is the protection there.
		DisableLocalhostProtection: cfg.HTTPAuthToken != "",
	})
	if cfg.HTTPAuthToken != "" {
		h = requireBearer(cfg.HTTPAuthToken, h)
	} else {
		slog.Warn("HTTP transport running WITHOUT authentication (MCP_HTTP_ALLOW_UNAUTHENTICATED=true); anyone who can reach it controls your backups within the configured mode")
	}
	mux.Handle("/mcp", h)

	hs := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		slog.Info("listening", "addr", cfg.HTTPAddr, "endpoint", "/mcp")
		errCh <- hs.ListenAndServe()
	}()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return hs.Shutdown(shutdownCtx)
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// requireBearer checks "Authorization: Bearer <token>" in constant time.
func requireBearer(token string, next http.Handler) http.Handler {
	want := sha256.Sum256([]byte(token))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		gotSum := sha256.Sum256([]byte(got))
		if !ok || subtle.ConstantTimeCompare(gotSum[:], want[:]) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="backrest-mcp"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
