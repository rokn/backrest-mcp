package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/garethgeorge/backrest/gen/go/types"
	v1 "github.com/garethgeorge/backrest/gen/go/v1"
	"github.com/garethgeorge/backrest/gen/go/v1/v1connect"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"google.golang.org/protobuf/types/known/emptypb"
)

// fakeBackrest is a minimal backrest API whose responses deliberately leak
// secrets everywhere free-form text is allowed.
type fakeBackrest struct {
	v1connect.UnimplementedBackrestHandler
	cfg        *v1.Config
	backupWait time.Duration
	gotAuth    string
}

func (f *fakeBackrest) GetConfig(ctx context.Context, r *connect.Request[emptypb.Empty]) (*connect.Response[v1.Config], error) {
	f.gotAuth = r.Header().Get("Authorization")
	return connect.NewResponse(f.cfg), nil
}

func (f *fakeBackrest) GetOperations(context.Context, *connect.Request[v1.GetOperationsRequest]) (*connect.Response[v1.OperationList], error) {
	return connect.NewResponse(&v1.OperationList{Operations: []*v1.Operation{{
		Id: 7, FlowId: 7, RepoId: "b2", PlanId: "docs", Status: v1.OperationStatus_STATUS_ERROR,
		UnixTimeStartMs: 1_700_000_000_000, UnixTimeEndMs: 1_700_000_060_000,
		DisplayMessage: "Fatal: wrong password repo-pass-S3CR3T for rest:https://alice:restpw-S3CR3T@backup.example.com/repo",
		Logref:         "log-7",
		Op:             &v1.Operation_OperationBackup{OperationBackup: &v1.OperationBackup{}},
	}}}), nil
}

func (f *fakeBackrest) GetLogs(_ context.Context, _ *connect.Request[v1.LogDataRequest], s *connect.ServerStream[types.BytesValue]) error {
	_ = s.Send(&types.BytesValue{Value: []byte("using AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n")})
	return s.Send(&types.BytesValue{Value: []byte("error: token gotify-token-S3CR3T rejected\n")})
}

func (f *fakeBackrest) Backup(ctx context.Context, _ *connect.Request[v1.BackupRequest]) (*connect.Response[emptypb.Empty], error) {
	select {
	case <-time.After(f.backupWait):
		return connect.NewResponse(&emptypb.Empty{}), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func startFake(t *testing.T, f *fakeBackrest) string {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle(v1connect.NewBackrestHandler(f))
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return ts.URL
}

func connectMCP(t *testing.T, cfg *Config) *mcp.ClientSession {
	t.Helper()
	api, err := newBackrestClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s := newServer(cfg, api)
	srv := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	s.register(srv)
	st, ct := mcp.NewInMemoryTransports()
	ctx := context.Background()
	if _, err := srv.Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "0"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

func callText(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) (string, bool) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var sb strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			sb.WriteString(tc.Text)
		}
	}
	if res.StructuredContent != nil {
		b, _ := json.Marshal(res.StructuredContent)
		sb.Write(b)
	}
	return sb.String(), res.IsError
}

func testCfg(url string, mode Mode) *Config {
	return &Config{BackrestURL: url, Username: "mcp", Password: "backrest-login-pw", Mode: mode, RequestTimeout: 5 * time.Second, MaxLogBytes: 32 * 1024}
}

func TestEndToEndNoSecretsLeak(t *testing.T) {
	cfg, secrets := secretConfig()
	f := &fakeBackrest{cfg: cfg}
	cs := connectMCP(t, testCfg(startFake(t, f), ModeReadOnly))

	if !strings.HasPrefix(f.gotAuth, "Basic ") {
		// getConfig is only called lazily; trigger it.
		callText(t, cs, "get_config", nil)
	}
	if !strings.HasPrefix(f.gotAuth, "Basic ") {
		t.Fatalf("expected basic auth header, got %q", f.gotAuth)
	}

	all := append(secrets, "backrest-login-pw")
	for _, call := range []struct {
		name string
		args map[string]any
	}{
		{"get_config", nil},
		{"list_operations", map[string]any{"plan_id": "docs"}},
		{"get_operation_logs", map[string]any{"operation_id": 7}},
	} {
		out, isErr := callText(t, cs, call.name, call.args)
		if isErr {
			t.Errorf("%s returned error: %s", call.name, out)
		}
		for _, s := range all {
			if s == "curl -H 'X-Token: hookcmd-S3CR3T'" {
				s = "hookcmd-S3CR3T"
			}
			if strings.Contains(out, s) {
				t.Errorf("%s leaked %q:\n%s", call.name, s, out)
			}
		}
		if !strings.Contains(out, redacted) {
			t.Errorf("%s: expected redaction marker in output:\n%s", call.name, out)
		}
	}
}

func toolNames(t *testing.T, cs *mcp.ClientSession) []string {
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range res.Tools {
		names = append(names, tl.Name)
	}
	return names
}

func TestModesGateTools(t *testing.T) {
	cfg, _ := secretConfig()
	url := startFake(t, &fakeBackrest{cfg: cfg})

	ro := toolNames(t, connectMCP(t, testCfg(url, ModeReadOnly)))
	for _, n := range []string{"start_backup", "run_repo_task", "forget_snapshot", "restore_snapshot"} {
		if slices.Contains(ro, n) {
			t.Errorf("readonly mode exposes %s", n)
		}
	}
	op := toolNames(t, connectMCP(t, testCfg(url, ModeOperate)))
	if !slices.Contains(op, "start_backup") || slices.Contains(op, "forget_snapshot") {
		t.Errorf("operate mode tools wrong: %v", op)
	}
	full := toolNames(t, connectMCP(t, testCfg(url, ModeFull)))
	if !slices.Contains(full, "forget_snapshot") || !slices.Contains(full, "restore_snapshot") {
		t.Errorf("full mode tools wrong: %v", full)
	}
}

func TestOperateModeRejectsPrune(t *testing.T) {
	cfg, _ := secretConfig()
	cs := connectMCP(t, testCfg(startFake(t, &fakeBackrest{cfg: cfg}), ModeOperate))
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "run_repo_task", Arguments: map[string]any{"repo_id": "b2", "task": "prune"}})
	// Either schema validation (enum) rejects it or the handler does.
	if err == nil && !res.IsError {
		t.Fatal("prune must be rejected in operate mode")
	}
}

func TestStartBackupReturnsWhileRunning(t *testing.T) {
	cfg, _ := secretConfig()
	cs := connectMCP(t, testCfg(startFake(t, &fakeBackrest{cfg: cfg, backupWait: time.Minute}), ModeOperate))
	start := time.Now()
	out, isErr := callText(t, cs, "start_backup", map[string]any{"plan_id": "docs", "wait_seconds": 1})
	if isErr || !strings.Contains(out, "still running") {
		t.Fatalf("unexpected result (err=%v): %s", isErr, out)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatal("start_backup did not return promptly")
	}
}

func TestRequireBearer(t *testing.T) {
	h := requireBearer(strings.Repeat("x", 32), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	for hdr, want := range map[string]int{"": 401, "Bearer nope": 401, "Bearer " + strings.Repeat("x", 32): 204, strings.Repeat("x", 32): 401} {
		r := httptest.NewRequest("POST", "/mcp", nil)
		if hdr != "" {
			r.Header.Set("Authorization", hdr)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("Authorization=%q: got %d want %d", hdr, w.Code, want)
		}
	}
}

func TestNoRedirectCredentialLeak(t *testing.T) {
	var leaked string
	evil := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { leaked = r.Header.Get("Authorization") }))
	defer evil.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	api, _ := newBackrestClient(testCfg(redir.URL, ModeReadOnly))
	_, _ = api.GetConfig(context.Background(), connect.NewRequest(&emptypb.Empty{}))
	if leaked != "" {
		t.Fatalf("credentials followed redirect to another host: %q", leaked)
	}
}
