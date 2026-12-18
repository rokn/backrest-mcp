package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/garethgeorge/backrest/gen/go/v1"
	"github.com/garethgeorge/backrest/gen/go/v1/v1connect"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"google.golang.org/protobuf/types/known/emptypb"
)

const secretRefreshInterval = time.Minute

type server struct {
	cfg   *Config
	api   v1connect.BackrestClient
	scrub *Scrubber

	mu          sync.Mutex
	lastRefresh time.Time
}

func newServer(cfg *Config, api v1connect.BackrestClient) *server {
	return &server{cfg: cfg, api: api, scrub: NewScrubber(cfg.Password, cfg.HTTPAuthToken)}
}

func (s *server) ctx(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, s.cfg.RequestTimeout)
}

// getConfig fetches the live backrest config and refreshes the scrubber's
// secret list from it. The raw config never leaves this process.
func (s *server) getConfig(ctx context.Context) (*v1.Config, error) {
	ctx, cancel := s.ctx(ctx)
	defer cancel()
	resp, err := s.api.GetConfig(ctx, connect.NewRequest(&emptypb.Empty{}))
	if err != nil {
		return nil, err
	}
	s.scrub.Update(resp.Msg, s.cfg.Password, s.cfg.HTTPAuthToken)
	s.mu.Lock()
	s.lastRefresh = time.Now()
	s.mu.Unlock()
	return resp.Msg, nil
}

func (s *server) refreshSecretsIfStale(ctx context.Context) {
	s.mu.Lock()
	stale := time.Since(s.lastRefresh) > secretRefreshInterval
	s.mu.Unlock()
	if stale {
		if _, err := s.getConfig(ctx); err != nil {
			slog.Warn("could not refresh secret list from backrest config", "err", s.scrub.Scrub(err.Error()))
		}
	}
}

func (s *server) ok(ctx context.Context, v any) (*mcp.CallToolResult, any, error) {
	s.refreshSecretsIfStale(ctx)
	var text string
	if str, isStr := v.(string); isStr {
		text = str
	} else {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return s.fail(ctx, err)
		}
		text = string(b)
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: s.scrub.Scrub(text)}}}, nil, nil
}

func (s *server) fail(ctx context.Context, err error) (*mcp.CallToolResult, any, error) {
	s.refreshSecretsIfStale(ctx)
	msg := err.Error()
	var ce *connect.Error
	if errors.As(err, &ce) {
		switch ce.Code() {
		case connect.CodeUnauthenticated:
			msg = "backrest rejected the credentials (check BACKREST_USERNAME / BACKREST_PASSWORD on the MCP server): " + ce.Message()
		case connect.CodeUnavailable:
			msg = "backrest is unreachable at the configured BACKREST_URL: " + ce.Message()
		}
	}
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: s.scrub.Scrub(msg)}}}, nil, nil
}

// ---------------------------------------------------------------------------
// Formatting helpers
// ---------------------------------------------------------------------------

func fmtTime(ms int64) string {
	if ms <= 0 {
		return ""
	}
	return time.UnixMilli(ms).UTC().Format(time.RFC3339)
}

func fmtBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func statusName(st v1.OperationStatus) string {
	return strings.ToLower(strings.TrimPrefix(st.String(), "STATUS_"))
}

func clamp(v, def, maxV int) int {
	if v <= 0 {
		return def
	}
	return min(v, maxV)
}

// ---------------------------------------------------------------------------
// Tool inputs
// ---------------------------------------------------------------------------

type noInput struct{}

type listSnapshotsIn struct {
	RepoID string `json:"repo_id" jsonschema:"ID of the repository"`
	PlanID string `json:"plan_id,omitempty" jsonschema:"Only snapshots created by this plan"`
	Limit  int    `json:"limit,omitempty" jsonschema:"Max snapshots to return, newest first (default 50, max 1000)"`
}

type listFilesIn struct {
	RepoID     string `json:"repo_id" jsonschema:"ID of the repository"`
	SnapshotID string `json:"snapshot_id" jsonschema:"Snapshot ID (full or short)"`
	Path       string `json:"path,omitempty" jsonschema:"Directory inside the snapshot to list (default /)"`
	Limit      int    `json:"limit,omitempty" jsonschema:"Max entries to return (default 200, max 2000)"`
}

type listOpsIn struct {
	RepoID       string  `json:"repo_id,omitempty" jsonschema:"Only operations for this repository"`
	PlanID       string  `json:"plan_id,omitempty" jsonschema:"Only operations for this plan"`
	SnapshotID   string  `json:"snapshot_id,omitempty" jsonschema:"Only operations related to this snapshot"`
	FlowID       int64   `json:"flow_id,omitempty" jsonschema:"Only operations in this flow (one plan execution: backup + hooks + forget...)"`
	OperationIDs []int64 `json:"operation_ids,omitempty" jsonschema:"Fetch these specific operation IDs"`
	LastN        int     `json:"last_n,omitempty" jsonschema:"Return the N most recent matching operations (default 25, max 500)"`
	Status       string  `json:"status,omitempty" jsonschema:"Keep only operations with this status (applied after last_n): pending, inprogress, success, warning, error, system_cancelled, user_cancelled"`
}

type opLogsIn struct {
	OperationID int64 `json:"operation_id" jsonschema:"ID of the operation whose output to fetch"`
	MaxBytes    int   `json:"max_bytes,omitempty" jsonschema:"Return at most this many bytes from the end of the log (default and max set by the server)"`
}

type backupIn struct {
	PlanID      string `json:"plan_id" jsonschema:"ID of the plan to back up"`
	DryRun      bool   `json:"dry_run,omitempty" jsonschema:"Simulate the backup without creating a snapshot"`
	WaitSeconds int    `json:"wait_seconds,omitempty" jsonschema:"How long to wait for completion before returning (default 20, max 300). The backup keeps running either way."`
}

type repoTaskIn struct {
	RepoID string `json:"repo_id" jsonschema:"ID of the repository"`
	Task   string `json:"task" jsonschema:"Task to run"`
}

type opIDIn struct {
	OperationID int64 `json:"operation_id" jsonschema:"ID of the operation"`
}

type pauseIn struct {
	PlanID  string `json:"plan_id" jsonschema:"ID of the plan"`
	Minutes int    `json:"minutes" jsonschema:"Pause scheduled backups for this many minutes; 0 resumes immediately. Pauses are in memory and do not survive a backrest restart."`
}

type forgetIn struct {
	RepoID     string `json:"repo_id" jsonschema:"ID of the repository"`
	PlanID     string `json:"plan_id" jsonschema:"ID of the plan the snapshot belongs to"`
	SnapshotID string `json:"snapshot_id" jsonschema:"Snapshot ID or unique prefix to forget (remove from the repository index; data is freed at the next prune)"`
}

type restoreIn struct {
	RepoID     string `json:"repo_id" jsonschema:"ID of the repository"`
	PlanID     string `json:"plan_id" jsonschema:"ID of the plan the snapshot belongs to"`
	SnapshotID string `json:"snapshot_id" jsonschema:"Snapshot ID or unique prefix to restore from"`
	Path       string `json:"path,omitempty" jsonschema:"Path inside the snapshot to restore (default /)"`
	Target     string `json:"target,omitempty" jsonschema:"Directory on the backrest host to restore into. Must not exist yet. If empty backrest picks a new folder under its user's home directory."`
}

// ---------------------------------------------------------------------------
// Registration
// ---------------------------------------------------------------------------

func boolPtr(b bool) *bool { return &b }

func readOnly(title string) *mcp.ToolAnnotations {
	return &mcp.ToolAnnotations{Title: title, ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: boolPtr(false)}
}

func action(title string, destructive bool) *mcp.ToolAnnotations {
	return &mcp.ToolAnnotations{Title: title, DestructiveHint: boolPtr(destructive), OpenWorldHint: boolPtr(false)}
}

var operateTasks = map[string]v1.DoRepoTaskRequest_Task{
	"index_snapshots": v1.DoRepoTaskRequest_TASK_INDEX_SNAPSHOTS,
	"check":           v1.DoRepoTaskRequest_TASK_CHECK,
	"stats":           v1.DoRepoTaskRequest_TASK_STATS,
	"unlock":          v1.DoRepoTaskRequest_TASK_UNLOCK,
}

var destructiveTasks = map[string]v1.DoRepoTaskRequest_Task{
	"prune":  v1.DoRepoTaskRequest_TASK_PRUNE,
	"forget": v1.DoRepoTaskRequest_TASK_FORGET,
}

func (s *server) register(srv *mcp.Server) {
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "get_summary",
		Description: "Dashboard overview: per-repo and per-plan backup health for the last 30 days (successes, warnings, failures, bytes added, snapshot count, next scheduled backup, recent runs).",
		Annotations: readOnly("Backup summary"),
	}, s.getSummary)
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "get_config",
		Description: "Backrest configuration: repositories, plans (paths, excludes, schedules, retention), hooks and users. Secrets (repo passwords, env var values, tokens, webhook URLs) are always redacted.",
		Annotations: readOnly("Backrest configuration"),
	}, s.getConfigTool)
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "list_snapshots",
		Description: "List restic snapshots in a repository, newest first, optionally filtered to one plan.",
		Annotations: readOnly("List snapshots"),
	}, s.listSnapshots)
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "list_snapshot_files",
		Description: "Browse the contents of a directory inside a snapshot.",
		Annotations: readOnly("Browse snapshot"),
	}, s.listSnapshotFiles)
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "list_operations",
		Description: "Operation history (backups, forgets, prunes, checks, restores, hooks...) with status, timing, error messages and progress. Use this to find failures or to follow a task started with another tool.",
		Annotations: readOnly("Operation history"),
	}, s.listOperations)
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "get_operation_logs",
		Description: "Fetch the text output (restic/hook logs) of one operation, e.g. to diagnose why a backup, check or prune failed.",
		Annotations: readOnly("Operation logs"),
	}, s.getOperationLogs)
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "get_runtime_state",
		Description: "Backrest server clock/timezone and which plans are currently paused.",
		Annotations: readOnly("Runtime state"),
	}, s.getRuntimeState)

	if s.cfg.Mode.allows(ModeOperate) {
		mcp.AddTool(srv, &mcp.Tool{
			Name:        "start_backup",
			Description: "Run a plan's backup now. Waits up to wait_seconds for it to finish, otherwise returns while it keeps running (follow it with list_operations).",
			Annotations: action("Start backup", false),
		}, s.startBackup)
		tasks := mapKeys(operateTasks)
		if s.cfg.Mode.allows(ModeFull) {
			tasks = append(tasks, mapKeys(destructiveTasks)...)
		}
		sort.Strings(tasks)
		mcp.AddTool(srv, &mcp.Tool{
			Name: "run_repo_task",
			Description: "Queue a maintenance task on a repository: " + strings.Join(tasks, ", ") +
				". index_snapshots re-reads the snapshot list, check verifies repo integrity, stats computes size, unlock removes stale locks" +
				ternary(s.cfg.Mode.allows(ModeFull), ", forget applies retention policies, prune deletes unreferenced data.", "."),
			Annotations: action("Run repo task", s.cfg.Mode.allows(ModeFull)),
			InputSchema: repoTaskSchema(tasks),
		}, s.runRepoTask)
		mcp.AddTool(srv, &mcp.Tool{
			Name:        "cancel_operation",
			Description: "Ask backrest to cancel a pending or running operation. Not guaranteed to succeed.",
			Annotations: action("Cancel operation", false),
		}, s.cancelOperation)
		mcp.AddTool(srv, &mcp.Tool{
			Name:        "pause_plan",
			Description: "Temporarily pause a plan's scheduled backups (or resume with minutes=0).",
			Annotations: action("Pause plan", false),
		}, s.pausePlan)
	}

	if s.cfg.Mode.allows(ModeFull) {
		mcp.AddTool(srv, &mcp.Tool{
			Name:        "forget_snapshot",
			Description: "Forget (delete) one snapshot from a repository. Irreversible once the repository is pruned.",
			Annotations: action("Forget snapshot", true),
		}, s.forgetSnapshot)
		mcp.AddTool(srv, &mcp.Tool{
			Name:        "restore_snapshot",
			Description: "Restore files from a snapshot into a new directory on the backrest host. Backrest refuses to restore into a directory that already exists.",
			Annotations: action("Restore snapshot", true),
		}, s.restoreSnapshot)
	}
}

func mapKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func ternary[T any](c bool, a, b T) T {
	if c {
		return a
	}
	return b
}

func repoTaskSchema(tasks []string) map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"repo_id", "task"},
		"properties": map[string]any{
			"repo_id": map[string]any{"type": "string", "description": "ID of the repository"},
			"task":    map[string]any{"type": "string", "enum": tasks, "description": "Task to run"},
		},
	}
}

// ---------------------------------------------------------------------------
// Read-only handlers
// ---------------------------------------------------------------------------

func (s *server) getConfigTool(ctx context.Context, _ *mcp.CallToolRequest, _ noInput) (*mcp.CallToolResult, any, error) {
	cfg, err := s.getConfig(ctx)
	if err != nil {
		return s.fail(ctx, err)
	}
	return s.ok(ctx, newConfigView(cfg, viewOpts{showHookCommands: s.cfg.ShowHookCommands}))
}

type summaryEntry struct {
	ID                string        `json:"id"`
	BackupsSuccess30d int64         `json:"backupsSuccess30d"`
	BackupsWarning30d int64         `json:"backupsWarning30d"`
	BackupsFailed30d  int64         `json:"backupsFailed30d"`
	BytesAdded30d     string        `json:"bytesAdded30d"`
	BytesScanned30d   string        `json:"bytesScanned30d"`
	AvgBytesAdded     string        `json:"avgBytesAdded"`
	ProtectedBytes    string        `json:"protectedBytes,omitempty"`
	TotalSnapshots    int64         `json:"totalSnapshots"`
	NextBackup        string        `json:"nextBackup,omitempty"`
	RecentBackups     []recentEntry `json:"recentBackups,omitempty"`
}

type recentEntry struct {
	Time       string `json:"time"`
	Status     string `json:"status"`
	DurationS  int64  `json:"durationSeconds"`
	BytesAdded string `json:"bytesAdded"`
}

func summarize(sm *v1.SummaryDashboardResponse_Summary) summaryEntry {
	e := summaryEntry{
		ID:                sm.GetId(),
		BackupsSuccess30d: sm.GetBackupsSuccessLast_30Days(),
		BackupsWarning30d: sm.GetBackupsWarningLast_30Days(),
		BackupsFailed30d:  sm.GetBackupsFailed_30Days(),
		BytesAdded30d:     fmtBytes(sm.GetBytesAddedLast_30Days()),
		BytesScanned30d:   fmtBytes(sm.GetBytesScannedLast_30Days()),
		AvgBytesAdded:     fmtBytes(sm.GetBytesAddedAvg()),
		TotalSnapshots:    sm.GetTotalSnapshots(),
		NextBackup:        fmtTime(sm.GetNextBackupTimeMs()),
	}
	if pb := sm.GetProtectedBytes(); pb > 0 {
		e.ProtectedBytes = fmtBytes(pb)
	}
	rb := sm.GetRecentBackups()
	n := len(rb.GetTimestampMs())
	for i := max(0, n-10); i < n; i++ {
		r := recentEntry{Time: fmtTime(rb.GetTimestampMs()[i])}
		if i < len(rb.GetStatus()) {
			r.Status = statusName(rb.GetStatus()[i])
		}
		if i < len(rb.GetDurationMs()) {
			r.DurationS = rb.GetDurationMs()[i] / 1000
		}
		if i < len(rb.GetBytesAdded()) {
			r.BytesAdded = fmtBytes(rb.GetBytesAdded()[i])
		}
		e.RecentBackups = append(e.RecentBackups, r)
	}
	return e
}

func (s *server) getSummary(ctx context.Context, _ *mcp.CallToolRequest, _ noInput) (*mcp.CallToolResult, any, error) {
	cctx, cancel := s.ctx(ctx)
	defer cancel()
	resp, err := s.api.GetSummaryDashboard(cctx, connect.NewRequest(&emptypb.Empty{}))
	if err != nil {
		return s.fail(ctx, err)
	}
	out := struct {
		Repos []summaryEntry `json:"repos"`
		Plans []summaryEntry `json:"plans"`
	}{}
	for _, r := range resp.Msg.GetRepoSummaries() {
		out.Repos = append(out.Repos, summarize(r))
	}
	for _, p := range resp.Msg.GetPlanSummaries() {
		out.Plans = append(out.Plans, summarize(p))
	}
	return s.ok(ctx, out)
}

type snapshotView struct {
	ID           string   `json:"id"`
	Time         string   `json:"time"`
	Hostname     string   `json:"hostname,omitempty"`
	Username     string   `json:"username,omitempty"`
	Paths        []string `json:"paths,omitempty"`
	Tags         []string `json:"tags,omitempty"`
	FilesNew     int64    `json:"filesNew,omitempty"`
	FilesChanged int64    `json:"filesChanged,omitempty"`
	DataAdded    string   `json:"dataAdded,omitempty"`
	TotalFiles   int64    `json:"totalFiles,omitempty"`
	TotalBytes   string   `json:"totalBytes,omitempty"`
	DurationS    float64  `json:"durationSeconds,omitempty"`
}

func (s *server) listSnapshots(ctx context.Context, _ *mcp.CallToolRequest, in listSnapshotsIn) (*mcp.CallToolResult, any, error) {
	if in.RepoID == "" {
		return s.fail(ctx, errors.New("repo_id is required"))
	}
	cctx, cancel := s.ctx(ctx)
	defer cancel()
	resp, err := s.api.ListSnapshots(cctx, connect.NewRequest(&v1.ListSnapshotsRequest{RepoId: in.RepoID, PlanId: in.PlanID}))
	if err != nil {
		return s.fail(ctx, err)
	}
	snaps := resp.Msg.GetSnapshots()
	sort.Slice(snaps, func(i, j int) bool { return snaps[i].GetUnixTimeMs() > snaps[j].GetUnixTimeMs() })
	limit := clamp(in.Limit, 50, 1000)
	out := struct {
		Total     int            `json:"total"`
		Snapshots []snapshotView `json:"snapshots"`
	}{Total: len(snaps)}
	for _, sn := range snaps[:min(limit, len(snaps))] {
		v := snapshotView{
			ID: sn.GetId(), Time: fmtTime(sn.GetUnixTimeMs()), Hostname: sn.GetHostname(),
			Username: sn.GetUsername(), Paths: sn.GetPaths(), Tags: sn.GetTags(),
		}
		if sm := sn.GetSummary(); sm != nil {
			v.FilesNew, v.FilesChanged, v.TotalFiles = sm.GetFilesNew(), sm.GetFilesChanged(), sm.GetTotalFilesProcessed()
			v.DataAdded, v.TotalBytes = fmtBytes(sm.GetDataAdded()), fmtBytes(sm.GetTotalBytesProcessed())
			v.DurationS = sm.GetTotalDuration()
		}
		out.Snapshots = append(out.Snapshots, v)
	}
	return s.ok(ctx, out)
}

func (s *server) listSnapshotFiles(ctx context.Context, _ *mcp.CallToolRequest, in listFilesIn) (*mcp.CallToolResult, any, error) {
	if in.RepoID == "" || in.SnapshotID == "" {
		return s.fail(ctx, errors.New("repo_id and snapshot_id are required"))
	}
	if in.Path == "" {
		in.Path = "/"
	}
	cctx, cancel := s.ctx(ctx)
	defer cancel()
	resp, err := s.api.ListSnapshotFiles(cctx, connect.NewRequest(&v1.ListSnapshotFilesRequest{RepoId: in.RepoID, SnapshotId: in.SnapshotID, Path: in.Path}))
	if err != nil {
		return s.fail(ctx, err)
	}
	type entry struct {
		Name  string `json:"name"`
		Type  string `json:"type"`
		Path  string `json:"path"`
		Size  string `json:"size,omitempty"`
		MTime string `json:"mtime,omitempty"`
	}
	entries := resp.Msg.GetEntries()
	limit := clamp(in.Limit, 200, 2000)
	out := struct {
		Path    string  `json:"path"`
		Total   int     `json:"total"`
		Entries []entry `json:"entries"`
	}{Path: resp.Msg.GetPath(), Total: len(entries)}
	for _, e := range entries[:min(limit, len(entries))] {
		en := entry{Name: e.GetName(), Type: e.GetType(), Path: e.GetPath(), MTime: e.GetMtime()}
		if e.GetType() == "file" {
			en.Size = fmtBytes(e.GetSize())
		}
		out.Entries = append(out.Entries, en)
	}
	return s.ok(ctx, out)
}

type opView struct {
	ID         int64  `json:"id"`
	FlowID     int64  `json:"flowId"`
	Type       string `json:"type"`
	Status     string `json:"status"`
	RepoID     string `json:"repoId,omitempty"`
	PlanID     string `json:"planId,omitempty"`
	SnapshotID string `json:"snapshotId,omitempty"`
	Instance   string `json:"instance,omitempty"`
	Start      string `json:"start"`
	End        string `json:"end,omitempty"`
	DurationS  int64  `json:"durationSeconds,omitempty"`
	Message    string `json:"message,omitempty"`
	HasLogs    bool   `json:"hasLogs,omitempty"`
	Details    any    `json:"details,omitempty"`
}

// opLogref returns the log reference for an operation, if any.
func opLogref(op *v1.Operation) string {
	if op.GetLogref() != "" {
		return op.GetLogref()
	}
	switch o := op.GetOp().(type) {
	case *v1.Operation_OperationPrune:
		return o.OperationPrune.GetOutputLogref()
	case *v1.Operation_OperationCheck:
		return o.OperationCheck.GetOutputLogref()
	case *v1.Operation_OperationRunCommand:
		return o.OperationRunCommand.GetOutputLogref()
	case *v1.Operation_OperationRunHook:
		return o.OperationRunHook.GetOutputLogref()
	}
	return ""
}

func newOpView(op *v1.Operation) opView {
	v := opView{
		ID: op.GetId(), FlowID: op.GetFlowId(), Status: statusName(op.GetStatus()),
		RepoID: op.GetRepoId(), PlanID: op.GetPlanId(), SnapshotID: op.GetSnapshotId(),
		Instance: op.GetInstanceId(), Start: fmtTime(op.GetUnixTimeStartMs()), End: fmtTime(op.GetUnixTimeEndMs()),
		Message: op.GetDisplayMessage(), HasLogs: opLogref(op) != "",
	}
	if op.GetUnixTimeEndMs() > 0 && op.GetUnixTimeStartMs() > 0 {
		v.DurationS = (op.GetUnixTimeEndMs() - op.GetUnixTimeStartMs()) / 1000
	}
	switch o := op.GetOp().(type) {
	case *v1.Operation_OperationBackup:
		v.Type = "backup"
		b := o.OperationBackup
		d := map[string]any{}
		if b.GetDryRun() {
			d["dryRun"] = true
		}
		if ls := b.GetLastStatus(); ls != nil {
			if sm := ls.GetSummary(); sm != nil {
				d["summary"] = map[string]any{
					"snapshotId": sm.GetSnapshotId(), "filesNew": sm.GetFilesNew(), "filesChanged": sm.GetFilesChanged(),
					"filesUnmodified": sm.GetFilesUnmodified(), "dataAdded": fmtBytes(sm.GetDataAdded()),
					"totalFiles": sm.GetTotalFilesProcessed(), "totalBytes": fmtBytes(sm.GetTotalBytesProcessed()),
					"durationSeconds": sm.GetTotalDuration(),
				}
			} else if st := ls.GetStatus(); st != nil {
				d["progress"] = map[string]any{
					"percentDone": fmt.Sprintf("%.1f%%", st.GetPercentDone()*100), "filesDone": st.GetFilesDone(),
					"totalFiles": st.GetTotalFiles(), "bytesDone": fmtBytes(st.GetBytesDone()), "totalBytes": fmtBytes(st.GetTotalBytes()),
				}
			}
		}
		if errs := b.GetErrors(); len(errs) > 0 {
			var es []string
			for _, e := range errs[:min(20, len(errs))] {
				es = append(es, fmt.Sprintf("%s (%s): %s", e.GetItem(), e.GetDuring(), e.GetMessage()))
			}
			d["errors"] = es
			d["errorCount"] = len(errs)
		}
		if len(d) > 0 {
			v.Details = d
		}
	case *v1.Operation_OperationIndexSnapshot:
		v.Type = "index_snapshot"
		sn := o.OperationIndexSnapshot.GetSnapshot()
		v.Details = map[string]any{"snapshotTime": fmtTime(sn.GetUnixTimeMs()), "paths": sn.GetPaths(), "forgotten": o.OperationIndexSnapshot.GetForgot()}
	case *v1.Operation_OperationForget:
		v.Type = "forget"
		var ids []string
		for _, sn := range o.OperationForget.GetForget() {
			ids = append(ids, sn.GetId())
		}
		v.Details = map[string]any{"forgottenSnapshots": ids}
	case *v1.Operation_OperationPrune:
		v.Type = "prune"
	case *v1.Operation_OperationCheck:
		v.Type = "check"
	case *v1.Operation_OperationRestore:
		v.Type = "restore"
		r := o.OperationRestore
		d := map[string]any{"path": r.GetPath(), "target": r.GetTarget()}
		if ls := r.GetLastStatus(); ls != nil {
			d["percentDone"] = fmt.Sprintf("%.1f%%", ls.GetPercentDone()*100)
			d["filesRestored"] = ls.GetFilesRestored()
			d["bytesRestored"] = fmtBytes(ls.GetBytesRestored())
		}
		v.Details = d
	case *v1.Operation_OperationStats:
		v.Type = "stats"
		st := o.OperationStats.GetStats()
		v.Details = map[string]any{
			"totalSize": fmtBytes(st.GetTotalSize()), "totalUncompressedSize": fmtBytes(st.GetTotalUncompressedSize()),
			"compressionRatio": st.GetCompressionRatio(), "snapshotCount": st.GetSnapshotCount(), "blobCount": st.GetTotalBlobCount(),
		}
	case *v1.Operation_OperationRunHook:
		v.Type = "hook"
		v.Details = map[string]any{"name": o.OperationRunHook.GetName(), "condition": o.OperationRunHook.GetCondition().String(), "parentOperation": o.OperationRunHook.GetParentOp()}
	case *v1.Operation_OperationRunCommand:
		v.Type = "command"
		v.Details = map[string]any{"command": o.OperationRunCommand.GetCommand()}
	default:
		v.Type = "unknown"
	}
	return v
}

func (s *server) listOperations(ctx context.Context, _ *mcp.CallToolRequest, in listOpsIn) (*mcp.CallToolResult, any, error) {
	sel := &v1.OpSelector{Ids: in.OperationIDs}
	if in.RepoID != "" {
		cfg, err := s.getConfig(ctx)
		if err != nil {
			return s.fail(ctx, err)
		}
		guid := ""
		for _, r := range cfg.GetRepos() {
			if r.GetId() == in.RepoID {
				guid = r.GetGuid()
			}
		}
		if guid == "" {
			return s.fail(ctx, fmt.Errorf("repo %q not found (or has no GUID yet)", in.RepoID))
		}
		sel.RepoGuid = &guid
	}
	if in.PlanID != "" {
		sel.PlanId = &in.PlanID
	}
	if in.SnapshotID != "" {
		sel.SnapshotId = &in.SnapshotID
	}
	if in.FlowID != 0 {
		sel.FlowId = &in.FlowID
	}
	lastN := clamp(in.LastN, 25, 500)
	cctx, cancel := s.ctx(ctx)
	defer cancel()
	resp, err := s.api.GetOperations(cctx, connect.NewRequest(&v1.GetOperationsRequest{Selector: sel, LastN: int64(lastN)}))
	if err != nil {
		return s.fail(ctx, err)
	}
	ops := resp.Msg.GetOperations()
	want := strings.ToLower(strings.TrimSpace(in.Status))
	out := make([]opView, 0, len(ops))
	for i := len(ops) - 1; i >= 0; i-- { // newest first
		v := newOpView(ops[i])
		if want != "" && v.Status != want {
			continue
		}
		out = append(out, v)
	}
	return s.ok(ctx, map[string]any{"operations": out})
}

func (s *server) getOperation(ctx context.Context, id int64) (*v1.Operation, error) {
	cctx, cancel := s.ctx(ctx)
	defer cancel()
	resp, err := s.api.GetOperations(cctx, connect.NewRequest(&v1.GetOperationsRequest{Selector: &v1.OpSelector{Ids: []int64{id}}}))
	if err != nil {
		return nil, err
	}
	for _, op := range resp.Msg.GetOperations() {
		if op.GetId() == id {
			return op, nil
		}
	}
	return nil, fmt.Errorf("operation %d not found", id)
}

func (s *server) getOperationLogs(ctx context.Context, _ *mcp.CallToolRequest, in opLogsIn) (*mcp.CallToolResult, any, error) {
	op, err := s.getOperation(ctx, in.OperationID)
	if err != nil {
		return s.fail(ctx, err)
	}
	ref := opLogref(op)
	if ref == "" {
		msg := "this operation has no stored log output"
		if op.GetDisplayMessage() != "" {
			msg += "; its message is: " + op.GetDisplayMessage()
		}
		return s.ok(ctx, msg)
	}
	maxBytes := clamp(in.MaxBytes, s.cfg.MaxLogBytes, s.cfg.MaxLogBytes)

	cctx, cancel := s.ctx(ctx)
	defer cancel()
	stream, err := s.api.GetLogs(cctx, connect.NewRequest(&v1.LogDataRequest{Ref: ref}))
	if err != nil {
		return s.fail(ctx, err)
	}
	defer stream.Close()
	// Keep only the tail: the end of a log is where errors usually are.
	var buf []byte
	total := 0
	for stream.Receive() {
		chunk := stream.Msg().GetValue()
		total += len(chunk)
		buf = append(buf, chunk...)
		if len(buf) > 2*maxBytes {
			buf = append([]byte(nil), buf[len(buf)-maxBytes:]...)
		}
	}
	if err := stream.Err(); err != nil && !errors.Is(err, io.EOF) {
		return s.fail(ctx, err)
	}
	if len(buf) > maxBytes {
		buf = buf[len(buf)-maxBytes:]
	}
	text := string(buf)
	if total > len(buf) {
		text = fmt.Sprintf("[showing last %d of %d bytes]\n%s", len(buf), total, text)
	}
	return s.ok(ctx, text)
}

func (s *server) getRuntimeState(ctx context.Context, _ *mcp.CallToolRequest, _ noInput) (*mcp.CallToolResult, any, error) {
	cctx, cancel := s.ctx(ctx)
	defer cancel()
	resp, err := s.api.GetRuntimeState(cctx, connect.NewRequest(&emptypb.Empty{}))
	if err != nil {
		return s.fail(ctx, err)
	}
	paused := map[string]string{}
	for plan, until := range resp.Msg.GetPausedPlansUntilMs() {
		paused[plan] = fmtTime(until)
	}
	return s.ok(ctx, map[string]any{
		"serverTime":       fmtTime(resp.Msg.GetServerTimeMs()),
		"serverTimezone":   resp.Msg.GetServerTimezone(),
		"pausedPlansUntil": paused,
	})
}

// ---------------------------------------------------------------------------
// Operate handlers
// ---------------------------------------------------------------------------

func (s *server) startBackup(ctx context.Context, _ *mcp.CallToolRequest, in backupIn) (*mcp.CallToolResult, any, error) {
	if in.PlanID == "" {
		return s.fail(ctx, errors.New("plan_id is required"))
	}
	wait := time.Duration(clamp(in.WaitSeconds, 20, 300)) * time.Second
	cctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	// Backrest's Backup RPC blocks until the backup completes. If our deadline
	// hits first, backrest keeps running the task in the background.
	_, err := s.api.Backup(cctx, connect.NewRequest(&v1.BackupRequest{Value: in.PlanID, DryRun: in.DryRun}))
	var latest any
	if op := s.latestBackupOp(ctx, in.PlanID); op != nil {
		latest = newOpView(op)
	}
	if err != nil {
		code := connect.CodeOf(err)
		if (code == connect.CodeDeadlineExceeded || code == connect.CodeCanceled) && ctx.Err() == nil {
			return s.ok(ctx, map[string]any{
				"result":          fmt.Sprintf("backup of plan %q is still running after %s; it continues in the background. Check progress with list_operations(plan_id=%q).", in.PlanID, wait, in.PlanID),
				"latestOperation": latest,
			})
		}
		return s.fail(ctx, err)
	}
	return s.ok(ctx, map[string]any{"result": "backup finished", "latestOperation": latest})
}

func (s *server) latestBackupOp(ctx context.Context, planID string) *v1.Operation {
	cctx, cancel := s.ctx(ctx)
	defer cancel()
	resp, err := s.api.GetOperations(cctx, connect.NewRequest(&v1.GetOperationsRequest{Selector: &v1.OpSelector{PlanId: &planID}, LastN: 20}))
	if err != nil {
		return nil
	}
	ops := resp.Msg.GetOperations()
	for i := len(ops) - 1; i >= 0; i-- {
		if ops[i].GetOperationBackup() != nil {
			return ops[i]
		}
	}
	return nil
}

func (s *server) runRepoTask(ctx context.Context, _ *mcp.CallToolRequest, in repoTaskIn) (*mcp.CallToolResult, any, error) {
	task, ok := operateTasks[in.Task]
	if !ok && s.cfg.Mode.allows(ModeFull) {
		task, ok = destructiveTasks[in.Task]
	}
	if !ok {
		if _, isDestructive := destructiveTasks[in.Task]; isDestructive {
			return s.fail(ctx, fmt.Errorf("task %q is destructive and disabled; the MCP server must run with BACKREST_MCP_MODE=full", in.Task))
		}
		return s.fail(ctx, fmt.Errorf("unknown task %q", in.Task))
	}
	cctx, cancel := s.ctx(ctx)
	defer cancel()
	resp, err := s.api.DoRepoTask(cctx, connect.NewRequest(&v1.DoRepoTaskRequest{RepoId: in.RepoID, Task: task}))
	if err != nil {
		return s.fail(ctx, err)
	}
	return s.ok(ctx, map[string]any{
		"result":      fmt.Sprintf("%s queued for repo %q; follow it with list_operations(operation_ids=[%d]) and get_operation_logs", in.Task, in.RepoID, resp.Msg.GetOperationId()),
		"operationId": resp.Msg.GetOperationId(),
	})
}

func (s *server) cancelOperation(ctx context.Context, _ *mcp.CallToolRequest, in opIDIn) (*mcp.CallToolResult, any, error) {
	cctx, cancel := s.ctx(ctx)
	defer cancel()
	if _, err := s.api.Cancel(cctx, connect.NewRequest(&v1.CancelOperationRequest{OperationId: in.OperationID})); err != nil {
		return s.fail(ctx, err)
	}
	return s.ok(ctx, fmt.Sprintf("cancellation requested for operation %d", in.OperationID))
}

func (s *server) pausePlan(ctx context.Context, _ *mcp.CallToolRequest, in pauseIn) (*mcp.CallToolResult, any, error) {
	if in.PlanID == "" || in.Minutes < 0 {
		return s.fail(ctx, errors.New("plan_id is required and minutes must be >= 0"))
	}
	cctx, cancel := s.ctx(ctx)
	defer cancel()
	resp, err := s.api.PausePlan(cctx, connect.NewRequest(&v1.PausePlanRequest{PlanId: in.PlanID, DurationSeconds: int64(in.Minutes) * 60}))
	if err != nil {
		return s.fail(ctx, err)
	}
	if until, ok := resp.Msg.GetPausedPlansUntilMs()[in.PlanID]; ok {
		return s.ok(ctx, fmt.Sprintf("plan %q paused until %s", in.PlanID, fmtTime(until)))
	}
	return s.ok(ctx, fmt.Sprintf("plan %q is not paused (schedule active)", in.PlanID))
}

// ---------------------------------------------------------------------------
// Destructive handlers
// ---------------------------------------------------------------------------

// resolveSnapshotID expands a short snapshot ID prefix to the full 64-char ID
// that backrest requires for forget/restore.
func (s *server) resolveSnapshotID(ctx context.Context, repoID, planID, id string) (string, error) {
	if len(id) == 64 {
		return id, nil
	}
	cctx, cancel := s.ctx(ctx)
	defer cancel()
	resp, err := s.api.ListSnapshots(cctx, connect.NewRequest(&v1.ListSnapshotsRequest{RepoId: repoID, PlanId: planID}))
	if err != nil {
		return "", err
	}
	var matches []string
	for _, sn := range resp.Msg.GetSnapshots() {
		if strings.HasPrefix(sn.GetId(), id) {
			matches = append(matches, sn.GetId())
		}
	}
	switch len(matches) {
	case 1:
		return matches[0], nil
	case 0:
		return "", fmt.Errorf("no snapshot with ID prefix %q in repo %q plan %q", id, repoID, planID)
	default:
		return "", fmt.Errorf("snapshot ID prefix %q is ambiguous (%d matches); use a longer prefix", id, len(matches))
	}
}

func (s *server) forgetSnapshot(ctx context.Context, _ *mcp.CallToolRequest, in forgetIn) (*mcp.CallToolResult, any, error) {
	if in.RepoID == "" || in.PlanID == "" || in.SnapshotID == "" {
		return s.fail(ctx, errors.New("repo_id, plan_id and snapshot_id are all required"))
	}
	full, err := s.resolveSnapshotID(ctx, in.RepoID, in.PlanID, in.SnapshotID)
	if err != nil {
		return s.fail(ctx, err)
	}
	in.SnapshotID = full
	cctx, cancel := s.ctx(ctx)
	defer cancel()
	resp, err := s.api.Forget(cctx, connect.NewRequest(&v1.ForgetRequest{RepoId: in.RepoID, PlanId: in.PlanID, SnapshotId: in.SnapshotID}))
	if err != nil {
		return s.fail(ctx, err)
	}
	return s.ok(ctx, map[string]any{"result": "forget queued", "operationId": resp.Msg.GetOperationId()})
}

func (s *server) restoreSnapshot(ctx context.Context, _ *mcp.CallToolRequest, in restoreIn) (*mcp.CallToolResult, any, error) {
	if in.RepoID == "" || in.PlanID == "" || in.SnapshotID == "" {
		return s.fail(ctx, errors.New("repo_id, plan_id and snapshot_id are all required"))
	}
	full, err := s.resolveSnapshotID(ctx, in.RepoID, in.PlanID, in.SnapshotID)
	if err != nil {
		return s.fail(ctx, err)
	}
	in.SnapshotID = full
	cctx, cancel := s.ctx(ctx)
	defer cancel()
	resp, err := s.api.Restore(cctx, connect.NewRequest(&v1.RestoreSnapshotRequest{
		RepoId: in.RepoID, PlanId: in.PlanID, SnapshotId: in.SnapshotID, Path: in.Path, Target: in.Target,
	}))
	if err != nil {
		return s.fail(ctx, err)
	}
	return s.ok(ctx, map[string]any{"result": "restore queued; the target path is shown in list_operations", "operationId": resp.Msg.GetOperationId()})
}
