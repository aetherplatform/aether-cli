package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/aetherplatform/aether-cli/internal/client"
)

func backupClient(fs *flag.FlagSet, cf CommonFlags, deps Deps, scope string) (*client.Client, error) {
	c, _, err := buildPlatformClient(fs, cf, deps, "db", dbAudience, scope, false)
	return c, err
}

func backupIdemKey(cf CommonFlags) string {
	if k := idemKey(cf); k != "" {
		return k
	}
	buf := make([]byte, 8)
	_, _ = rand.Read(buf)
	return "cli_bkp_" + hex.EncodeToString(buf)
}

func backupDo(ctx context.Context, c *client.Client, method, path, idem string, body any) ([]byte, error) {
	var out json.RawMessage
	if err := c.DoJSON(ctx, method, path, idem, body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func runBackup(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether backup <command> [flags]

Commands:
  policies    create | list | get <policy-id> | update <policy-id> | delete <policy-id> | run <policy-id>
  points      list | get <point-id> | legal-hold <point-id> | delete <point-id>
  restore     <point-id> [--destination-name N] [--point-in-time RFC3339]
  drill       <point-id> [--reason R]
  jobs        list | get <job-id>
  posture     Show unified RPO compliance and verification posture summary
  audit-logs  List immutable backup and recovery audit logs`)
		return nil
	}

	sub, rest := args[0], args[1:]
	switch sub {
	case "policies", "policy":
		return runBackupPolicies(ctx, rest, deps)
	case "points", "recovery-points", "point":
		return runBackupPoints(ctx, rest, deps)
	case "restore":
		return runBackupRestore(ctx, rest, deps)
	case "drill":
		return runBackupDrill(ctx, rest, deps)
	case "jobs", "restore-jobs":
		return runBackupJobs(ctx, rest, deps)
	case "posture":
		return runBackupPosture(ctx, rest, deps)
	case "audit-logs", "audit":
		return runBackupAuditLogs(ctx, rest, deps)
	default:
		return fmt.Errorf("unknown backup subcommand %q (run 'aether backup --help')", sub)
	}
}

func runBackupPolicies(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, "Usage: aether backup policies <create|list|get|update|delete|run> [flags]")
		return nil
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "create":
		fs := flag.NewFlagSet("backup policies create", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		name := fs.String("name", "", "Policy name")
		targetKind := fs.String("target-kind", "", "Target kind (db_instance|compute_volume|storage_namespace|kv_instance)")
		targetAppID := fs.String("target-app-id", "", "Target platform application ID (defaults to DB app)")
		targetID := fs.String("target-id", "", "Target resource ID")
		region := fs.String("region", "eu-north-1", "Target region")
		schedKind := fs.String("schedule-kind", "daily", "Schedule kind (hourly|daily|weekly|custom_cron)")
		schedCron := fs.String("schedule-cron", "", "5-field UTC cron when schedule-kind=custom_cron")
		drillCron := fs.String("drill-cron", "", "Optional 5-field UTC Restore Drill cron (>= 24h interval)")
		rpo := fs.Int("rpo-minutes", 1440, "RPO target in minutes (60..10080)")
		retDays := fs.Int("retention-days", 30, "Retention window in days (1..365)")
		maxPoints := fs.Int("max-points", 30, "Max retained points per policy (1..100)")
		keepMinOne := fs.Bool("keep-minimum-one", true, "Always retain at least one completed recovery point")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if *name == "" || *targetKind == "" || *targetID == "" {
			return fmt.Errorf("usage: aether backup policies create --name N --target-kind K --target-id ID [flags]")
		}
		c, err := backupClient(fs, cf, deps, "db:backups/*:create")
		if err != nil {
			return err
		}
		body := map[string]any{
			"name":                *name,
			"target_kind":         *targetKind,
			"target_id":           *targetID,
			"target_region":       *region,
			"schedule_kind":       *schedKind,
			"rpo_target_minutes":  *rpo,
			"retention_days":      *retDays,
			"max_retained_points": *maxPoints,
			"keep_minimum_one":    *keepMinOne,
		}
		if *targetAppID != "" {
			body["target_application_id"] = *targetAppID
		}
		if *schedCron != "" {
			body["schedule_cron"] = *schedCron
		}
		if *drillCron != "" {
			body["drill_schedule_cron"] = *drillCron
		}
		raw, err := backupDo(ctx, c, http.MethodPost, "/v1/db/backup/policies", backupIdemKey(cf), body)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(deps.Stdout, string(raw))
		return err

	case "list":
		fs := flag.NewFlagSet("backup policies list", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		targetKind := fs.String("target-kind", "", "Filter by target_kind")
		status := fs.String("status", "", "Filter by status")
		limit := fs.Int("limit", 0, "Page size (1..100)")
		cursor := fs.String("cursor", "", "Pagination cursor")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		q := url.Values{}
		if *targetKind != "" {
			q.Set("target_kind", *targetKind)
		}
		if *status != "" {
			q.Set("status", *status)
		}
		if *limit > 0 {
			q.Set("limit", strconv.Itoa(*limit))
		}
		if *cursor != "" {
			q.Set("cursor", *cursor)
		}
		path := "/v1/db/backup/policies"
		if enc := q.Encode(); enc != "" {
			path += "?" + enc
		}
		c, err := backupClient(fs, cf, deps, "db:backups/*:read")
		if err != nil {
			return err
		}
		raw, err := backupDo(ctx, c, http.MethodGet, path, "", nil)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(deps.Stdout, string(raw))
		return err

	case "get":
		return runBackupSimpleID(ctx, rest, deps, http.MethodGet, "/v1/db/backup/policies/", "", "db:backups/%s:read", "backup policies get", false)

	case "update":
		fs := flag.NewFlagSet("backup policies update", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		name := fs.String("name", "", "Updated policy name")
		status := fs.String("status", "", "Policy status (active|paused)")
		schedKind := fs.String("schedule-kind", "", "Schedule kind")
		schedCron := fs.String("schedule-cron", "", "Schedule cron")
		drillCron := fs.String("drill-cron", "", "Restore Drill cron")
		rpo := fs.Int("rpo-minutes", 0, "RPO target in minutes")
		retDays := fs.Int("retention-days", 0, "Retention window in days")
		maxPoints := fs.Int("max-points", 0, "Max retained points")
		id, flagArgs := extractLeadingID(rest)
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if id == "" && fs.NArg() > 0 {
			id = fs.Arg(0)
		}
		if id == "" {
			return fmt.Errorf("usage: aether backup policies update <policy-id> [flags]")
		}
		body := map[string]any{}
		if *name != "" {
			body["name"] = *name
		}
		if *status != "" {
			body["status"] = *status
		}
		if *schedKind != "" {
			body["schedule_kind"] = *schedKind
		}
		if cf.flagWasSet(fs, "schedule-cron") {
			body["schedule_cron"] = *schedCron
		}
		if cf.flagWasSet(fs, "drill-cron") {
			body["drill_schedule_cron"] = *drillCron
		}
		if *rpo > 0 {
			body["rpo_target_minutes"] = *rpo
		}
		if *retDays > 0 {
			body["retention_days"] = *retDays
		}
		if *maxPoints > 0 {
			body["max_retained_points"] = *maxPoints
		}
		c, err := backupClient(fs, cf, deps, fmt.Sprintf("db:backups/%s:manage", id))
		if err != nil {
			return err
		}
		raw, err := backupDo(ctx, c, http.MethodPatch, "/v1/db/backup/policies/"+url.PathEscape(id), idemKey(cf), body)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(deps.Stdout, string(raw))
		return err

	case "delete":
		fs := flag.NewFlagSet("backup policies delete", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		deletePoints := fs.Bool("delete-recovery-points", false, "Also delete eligible non-held recovery points")
		id, flagArgs := extractLeadingID(rest)
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if id == "" && fs.NArg() > 0 {
			id = fs.Arg(0)
		}
		if id == "" {
			return fmt.Errorf("usage: aether backup policies delete <policy-id> [--delete-recovery-points]")
		}
		path := "/v1/db/backup/policies/" + url.PathEscape(id)
		if *deletePoints {
			path += "?delete_recovery_points=true"
		}
		c, err := backupClient(fs, cf, deps, fmt.Sprintf("db:backups/%s:delete", id))
		if err != nil {
			return err
		}
		raw, err := backupDo(ctx, c, http.MethodDelete, path, idemKey(cf), nil)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(deps.Stdout, string(raw))
		return err

	case "run":
		return runBackupSimpleID(ctx, rest, deps, http.MethodPost, "/v1/db/backup/policies/", "/run", "db:backups/%s:create", "backup policies run", true)

	default:
		return fmt.Errorf("unknown backup policies subcommand %q", sub)
	}
}

func runBackupPoints(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, "Usage: aether backup points <list|get|legal-hold|delete> [flags]")
		return nil
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "list":
		fs := flag.NewFlagSet("backup points list", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		policyID := fs.String("policy-id", "", "Filter by policy_id")
		targetKind := fs.String("target-kind", "", "Filter by target_kind")
		targetID := fs.String("target-id", "", "Filter by target_id")
		status := fs.String("status", "", "Filter by status")
		legalHold := fs.String("legal-hold", "", "Filter by legal_hold (true|false)")
		limit := fs.Int("limit", 0, "Page size (1..100)")
		cursor := fs.String("cursor", "", "Pagination cursor")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		q := url.Values{}
		if *policyID != "" {
			q.Set("policy_id", *policyID)
		}
		if *targetKind != "" {
			q.Set("target_kind", *targetKind)
		}
		if *targetID != "" {
			q.Set("target_id", *targetID)
		}
		if *status != "" {
			q.Set("status", *status)
		}
		if *legalHold != "" {
			q.Set("legal_hold", *legalHold)
		}
		if *limit > 0 {
			q.Set("limit", strconv.Itoa(*limit))
		}
		if *cursor != "" {
			q.Set("cursor", *cursor)
		}
		path := "/v1/db/backup/recovery-points"
		if enc := q.Encode(); enc != "" {
			path += "?" + enc
		}
		c, err := backupClient(fs, cf, deps, "db:backups/*:read")
		if err != nil {
			return err
		}
		raw, err := backupDo(ctx, c, http.MethodGet, path, "", nil)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(deps.Stdout, string(raw))
		return err

	case "get":
		return runBackupSimpleID(ctx, rest, deps, http.MethodGet, "/v1/db/backup/recovery-points/", "", "db:backups/%s:read", "backup points get", false)

	case "legal-hold":
		fs := flag.NewFlagSet("backup points legal-hold", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		enabled := fs.Bool("enabled", true, "Set legal hold state (true|false)")
		reason := fs.String("reason", "", "Reason for legal hold")
		id, flagArgs := extractLeadingID(rest)
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if id == "" && fs.NArg() > 0 {
			id = fs.Arg(0)
		}
		if id == "" {
			return fmt.Errorf("usage: aether backup points legal-hold <point-id> --enabled=true|false [--reason R]")
		}
		body := map[string]any{"legal_hold": *enabled}
		if strings.TrimSpace(*reason) != "" {
			body["legal_hold_reason"] = strings.TrimSpace(*reason)
		}
		c, err := backupClient(fs, cf, deps, fmt.Sprintf("db:backups/%s:manage", id))
		if err != nil {
			return err
		}
		raw, err := backupDo(ctx, c, http.MethodPatch, "/v1/db/backup/recovery-points/"+url.PathEscape(id), idemKey(cf), body)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(deps.Stdout, string(raw))
		return err

	case "delete":
		return runBackupSimpleID(ctx, rest, deps, http.MethodDelete, "/v1/db/backup/recovery-points/", "", "db:backups/%s:delete", "backup points delete", false)

	default:
		return fmt.Errorf("unknown backup points subcommand %q", sub)
	}
}

func runBackupRestore(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("backup restore", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	destName := fs.String("destination-name", "", "Destination target name")
	pit := fs.String("point-in-time", "", "Optional RFC3339 timestamp for DB PITR restore")
	id, flagArgs := extractLeadingID(args)
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if id == "" && fs.NArg() > 0 {
		id = fs.Arg(0)
	}
	if id == "" {
		return fmt.Errorf("usage: aether backup restore <point-id> [--destination-name N] [--point-in-time RFC3339]")
	}
	body := map[string]any{}
	if *destName != "" {
		body["destination_name"] = *destName
	}
	if *pit != "" {
		body["point_in_time"] = *pit
	}
	c, err := backupClient(fs, cf, deps, fmt.Sprintf("db:backups/%s:manage", id))
	if err != nil {
		return err
	}
	raw, err := backupDo(ctx, c, http.MethodPost, "/v1/db/backup/recovery-points/"+url.PathEscape(id)+"/restore", backupIdemKey(cf), body)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(deps.Stdout, string(raw))
	return err
}

func runBackupDrill(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("backup drill", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	reason := fs.String("reason", "", "Optional reason for Restore Drill")
	id, flagArgs := extractLeadingID(args)
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if id == "" && fs.NArg() > 0 {
		id = fs.Arg(0)
	}
	if id == "" {
		return fmt.Errorf("usage: aether backup drill <point-id> [--reason R]")
	}
	body := map[string]any{}
	if *reason != "" {
		body["reason"] = *reason
	}
	c, err := backupClient(fs, cf, deps, fmt.Sprintf("db:backups/%s:manage", id))
	if err != nil {
		return err
	}
	raw, err := backupDo(ctx, c, http.MethodPost, "/v1/db/backup/recovery-points/"+url.PathEscape(id)+"/drill", backupIdemKey(cf), body)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(deps.Stdout, string(raw))
	return err
}

func runBackupJobs(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, "Usage: aether backup jobs <list|get> [flags]")
		return nil
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "list":
		fs := flag.NewFlagSet("backup jobs list", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		policyID := fs.String("policy-id", "", "Filter by policy_id")
		pointID := fs.String("recovery-point-id", "", "Filter by recovery_point_id")
		jobKind := fs.String("job-kind", "", "Filter by job_kind (restore|drill)")
		status := fs.String("status", "", "Filter by status")
		limit := fs.Int("limit", 0, "Page size (1..100)")
		cursor := fs.String("cursor", "", "Pagination cursor")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		q := url.Values{}
		if *policyID != "" {
			q.Set("policy_id", *policyID)
		}
		if *pointID != "" {
			q.Set("recovery_point_id", *pointID)
		}
		if *jobKind != "" {
			q.Set("job_kind", *jobKind)
		}
		if *status != "" {
			q.Set("status", *status)
		}
		if *limit > 0 {
			q.Set("limit", strconv.Itoa(*limit))
		}
		if *cursor != "" {
			q.Set("cursor", *cursor)
		}
		path := "/v1/db/backup/restore-jobs"
		if enc := q.Encode(); enc != "" {
			path += "?" + enc
		}
		c, err := backupClient(fs, cf, deps, "db:backups/*:read")
		if err != nil {
			return err
		}
		raw, err := backupDo(ctx, c, http.MethodGet, path, "", nil)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(deps.Stdout, string(raw))
		return err

	case "get":
		return runBackupSimpleID(ctx, rest, deps, http.MethodGet, "/v1/db/backup/restore-jobs/", "", "db:backups/%s:read", "backup jobs get", false)

	default:
		return fmt.Errorf("unknown backup jobs subcommand %q", sub)
	}
}

func runBackupPosture(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("backup posture", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := backupClient(fs, cf, deps, "db:backups/*:read")
	if err != nil {
		return err
	}
	raw, err := backupDo(ctx, c, http.MethodGet, "/v1/db/backup/posture", "", nil)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(deps.Stdout, string(raw))
	return err
}

func runBackupAuditLogs(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("backup audit-logs", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	policyID := fs.String("policy-id", "", "Filter by policy_id")
	pointID := fs.String("recovery-point-id", "", "Filter by recovery_point_id")
	action := fs.String("action", "", "Filter by action")
	limit := fs.Int("limit", 0, "Page size (1..100)")
	cursor := fs.String("cursor", "", "Pagination cursor")
	if err := fs.Parse(args); err != nil {
		return err
	}
	q := url.Values{}
	if *policyID != "" {
		q.Set("policy_id", *policyID)
	}
	if *pointID != "" {
		q.Set("recovery_point_id", *pointID)
	}
	if *action != "" {
		q.Set("action", *action)
	}
	if *limit > 0 {
		q.Set("limit", strconv.Itoa(*limit))
	}
	if *cursor != "" {
		q.Set("cursor", *cursor)
	}
	path := "/v1/db/backup/audit-logs"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	c, err := backupClient(fs, cf, deps, "db:backups/*:read")
	if err != nil {
		return err
	}
	raw, err := backupDo(ctx, c, http.MethodGet, path, "", nil)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(deps.Stdout, string(raw))
	return err
}

func runBackupSimpleID(ctx context.Context, args []string, deps Deps, method, prefix, suffix, scopeFmt, label string, requireIdem bool) error {
	fs := flag.NewFlagSet(label, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	id, flagArgs := extractLeadingID(args)
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if id == "" && fs.NArg() > 0 {
		id = fs.Arg(0)
	}
	if id == "" {
		return fmt.Errorf("usage: aether %s <id>", label)
	}
	c, err := backupClient(fs, cf, deps, fmt.Sprintf(scopeFmt, id))
	if err != nil {
		return err
	}
	idem := idemKey(cf)
	if requireIdem {
		idem = backupIdemKey(cf)
	}
	raw, err := backupDo(ctx, c, method, prefix+url.PathEscape(id)+suffix, idem, nil)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(deps.Stdout, string(raw))
	return err
}
