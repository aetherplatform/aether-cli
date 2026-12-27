package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/aetherplatform/aether-cli/internal/client"
)

const dbAudience = "aether-db"

func dbClient(fs *flag.FlagSet, cf CommonFlags, deps Deps, scope string) (*client.Client, error) {
	c, _, err := buildPlatformClient(fs, cf, deps, "db", dbAudience, scope, false)
	return c, err
}

func runDB(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether db <command> [flags]

Commands:
  instances    list, get, create, delete, restart
  connection   <instance-id>
  branches     list <instance-id>, create <instance-id> --name <name> [--ttl-hours 48]
  backups      list <instance-id>, create <instance-id>
  replicas     list <instance-id>, create <instance-id> --region <region>
  promote      <instance-id>
  databases    list <instance-id>, create <instance-id> --name <name>, delete <instance-id> <db-id>
  roles        list <instance-id>, create <instance-id> --name <name>, rotate-password <instance-id> <role-id>, delete <instance-id> <role-id>
  extensions   list <instance-id>, enable <instance-id> <name>, disable <instance-id> <name>
  search       indexes, docs, query, templates (Aether DB Search)
  data-api     config, schema, audit-logs, query, rows, rpc (Aether DB Data API)
  realtime     publications (Aether DB Realtime CDC)
  logs         <instance-id>
  metrics      <instance-id>`)
		return nil
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "instances":
		return runDBInstances(ctx, rest, deps)
	case "connection":
		return simpleResourceGET(ctx, rest, deps, "db", dbAudience, "db:instances/*:read", "instance-id", func(id string) string {
			return "/v1/db/instances/" + url.PathEscape(id) + "/connection"
		})
	case "logs":
		return simpleResourceGET(ctx, rest, deps, "db", dbAudience, "db:logs/*:read", "instance-id", func(id string) string {
			return "/v1/db/instances/" + url.PathEscape(id) + "/logs"
		})
	case "metrics":
		return simpleResourceGET(ctx, rest, deps, "db", dbAudience, "db:metrics/*:read", "instance-id", func(id string) string {
			return "/v1/db/instances/" + url.PathEscape(id) + "/metrics"
		})
	case "promote":
		return simpleResourcePOST(ctx, rest, deps, "db", dbAudience, "db:instances/*:update", "instance-id", "db-promote", func(id string) string {
			return "/v1/db/instances/" + url.PathEscape(id) + "/promote"
		})
	case "branches":
		return runDBBranches(ctx, rest, deps)
	case "backups":
		return runDBBackups(ctx, rest, deps)
	case "replicas":
		return runDBReplicas(ctx, rest, deps)
	case "databases":
		return runDBDatabases(ctx, rest, deps)
	case "roles":
		return runDBRoles(ctx, rest, deps)
	case "extensions":
		return runDBExtensions(ctx, rest, deps)
	case "search":
		return runDBSearch(ctx, rest, deps)
	case "data-api":
		return runDBDataAPI(ctx, rest, deps)
	case "realtime":
		return runDBRealtime(ctx, rest, deps)
	default:
		return fmt.Errorf("unknown db subcommand %q", sub)
	}
}

func runDBInstances(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether db instances <list|get|create|delete|restart>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("db instances "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		c, err := dbClient(fs, cf, deps, "db:instances/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/db/instances", "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		rows := [][]string{}
		for _, item := range asSlice(resp["data"]) {
			m := asMap(item)
			rows = append(rows, []string{formatVal(m["id"]), formatVal(m["name"]), formatVal(m["region"]), formatVal(m["compute_profile"]), formatVal(m["storage_gib"]), formatVal(m["status"])})
		}
		return writeTable(deps.Stdout, []string{"ID", "NAME", "REGION", "PROFILE", "GIB", "STATUS"}, rows)
	case "get":
		return runSingleGet(ctx, fs, cf, rest, deps, "db", dbAudience, "db:instances/*:read", "instance-id", "/v1/db/instances/")
	case "create":
		name := fs.String("name", "", "Instance name")
		region := fs.String("region", "eu-north-1", "Region slug")
		profile := fs.String("profile-size", "db.small", "Compute profile (e.g. db.small)")
		storage := fs.Int("storage-gib", 20, "Storage size in GiB")
		pgVersion := fs.Int("pg-version", 17, "PostgreSQL major version")
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		if strings.TrimSpace(*name) == "" {
			return errors.New("db instances create requires --name")
		}
		key, _ := cf.idempotencyKey(deps, "db-create")
		c, err := dbClient(fs, cf, deps, "db:instances/*:create")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/db/instances", key, map[string]any{
			"name":            strings.TrimSpace(*name),
			"region":          strings.TrimSpace(*region),
			"compute_profile": strings.TrimSpace(*profile),
			"storage_gib":     *storage,
			"pg_version":      *pgVersion,
		}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("instance-id", pos[0]) != nil {
			return errors.New("db instances delete requires <instance-id>")
		}
		key, _ := cf.idempotencyKey(deps, "db-del")
		c, err := dbClient(fs, cf, deps, "db:instances/*:delete")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/db/instances/"+url.PathEscape(pos[0]), key, nil, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	case "restart":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("instance-id", pos[0]) != nil {
			return errors.New("db instances restart requires <instance-id>")
		}
		key, _ := cf.idempotencyKey(deps, "db-restart")
		c, err := dbClient(fs, cf, deps, "db:instances/*:update")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/db/instances/"+url.PathEscape(pos[0])+"/restart", key, struct{}{}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	default:
		return fmt.Errorf("unknown db instances subcommand %q", sub)
	}
}

func runDBBranches(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether db branches <list|create> <instance-id> ...")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("db branches "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	switch sub {
	case "list":
		return runSingleGet(ctx, fs, cf, rest, deps, "db", dbAudience, "db:instances/*:read", "instance-id", "/v1/db/instances/", "/branches")
	case "create":
		name := fs.String("name", "", "Branch name")
		ttl := fs.Int("ttl-hours", 48, "Branch TTL hours (1..168)")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("instance-id", pos[0]) != nil || strings.TrimSpace(*name) == "" {
			return errors.New("db branches create requires <instance-id> --name <name>")
		}
		key, _ := cf.idempotencyKey(deps, "db-br")
		c, err := dbClient(fs, cf, deps, "db:instances/*:create")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/db/instances/"+url.PathEscape(pos[0])+"/branches", key, map[string]any{
			"name":      strings.TrimSpace(*name),
			"ttl_hours": *ttl,
		}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	default:
		return fmt.Errorf("unknown db branches subcommand %q", sub)
	}
}

func runDBBackups(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether db backups <list|create> <instance-id>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("db backups "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	switch sub {
	case "list":
		return runSingleGet(ctx, fs, cf, rest, deps, "db", dbAudience, "db:backups/*:read", "instance-id", "/v1/db/instances/", "/backups")
	case "create":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("instance-id", pos[0]) != nil {
			return errors.New("db backups create requires <instance-id>")
		}
		key, _ := cf.idempotencyKey(deps, "db-bkp")
		c, err := dbClient(fs, cf, deps, "db:backups/*:create")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/db/instances/"+url.PathEscape(pos[0])+"/backups", key, struct{}{}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	default:
		return fmt.Errorf("unknown db backups subcommand %q", sub)
	}
}

func runDBReplicas(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether db replicas <list|create> <instance-id> ...")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("db replicas "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	switch sub {
	case "list":
		return runSingleGet(ctx, fs, cf, rest, deps, "db", dbAudience, "db:instances/*:read", "instance-id", "/v1/db/instances/", "/replicas")
	case "create":
		region := fs.String("region", "", "Target replica region")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("instance-id", pos[0]) != nil || strings.TrimSpace(*region) == "" {
			return errors.New("db replicas create requires <instance-id> --region <region>")
		}
		key, _ := cf.idempotencyKey(deps, "db-rep")
		c, err := dbClient(fs, cf, deps, "db:instances/*:create")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/db/instances/"+url.PathEscape(pos[0])+"/replicas", key, map[string]any{
			"region": strings.TrimSpace(*region),
		}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	default:
		return fmt.Errorf("unknown db replicas subcommand %q", sub)
	}
}

func runDBDatabases(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether db databases <list|create|delete> <instance-id> ...")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("db databases "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	switch sub {
	case "list":
		return runSingleGet(ctx, fs, cf, rest, deps, "db", dbAudience, "db:databases/*:read", "instance-id", "/v1/db/instances/", "/databases")
	case "create":
		name := fs.String("name", "", "Database name")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("instance-id", pos[0]) != nil || strings.TrimSpace(*name) == "" {
			return errors.New("db databases create requires <instance-id> --name <name>")
		}
		key, _ := cf.idempotencyKey(deps, "db-db")
		c, err := dbClient(fs, cf, deps, "db:databases/*:create")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/db/instances/"+url.PathEscape(pos[0])+"/databases", key, map[string]any{"name": strings.TrimSpace(*name)}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 || validateID("instance-id", pos[0]) != nil || validateID("db-id", pos[1]) != nil {
			return errors.New("db databases delete requires <instance-id> <db-id>")
		}
		key, _ := cf.idempotencyKey(deps, "db-db-del")
		c, err := dbClient(fs, cf, deps, "db:databases/*:delete")
		if err != nil {
			return err
		}
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/db/instances/"+url.PathEscape(pos[0])+"/databases/"+url.PathEscape(pos[1]), key, nil, nil); err != nil {
			return err
		}
		_, err = fmt.Fprintf(deps.Stdout, "Deleted database %s\n", pos[1])
		return err
	default:
		return fmt.Errorf("unknown db databases subcommand %q", sub)
	}
}

func runDBRoles(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether db roles <list|create|rotate-password|delete> <instance-id> ...")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("db roles "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	switch sub {
	case "list":
		return runSingleGet(ctx, fs, cf, rest, deps, "db", dbAudience, "db:roles/*:read", "instance-id", "/v1/db/instances/", "/roles")
	case "create":
		name := fs.String("name", "", "Role name")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("instance-id", pos[0]) != nil || strings.TrimSpace(*name) == "" {
			return errors.New("db roles create requires <instance-id> --name <name>")
		}
		key, _ := cf.idempotencyKey(deps, "db-role")
		c, err := dbClient(fs, cf, deps, "db:roles/*:create")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/db/instances/"+url.PathEscape(pos[0])+"/roles", key, map[string]any{"name": strings.TrimSpace(*name)}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	case "rotate-password":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 || validateID("instance-id", pos[0]) != nil || validateID("role-id", pos[1]) != nil {
			return errors.New("db roles rotate-password requires <instance-id> <role-id>")
		}
		key, _ := cf.idempotencyKey(deps, "db-role-rot")
		c, err := dbClient(fs, cf, deps, "db:roles/*:update")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/db/instances/"+url.PathEscape(pos[0])+"/roles/"+url.PathEscape(pos[1])+"/rotate-password", key, struct{}{}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 || validateID("instance-id", pos[0]) != nil || validateID("role-id", pos[1]) != nil {
			return errors.New("db roles delete requires <instance-id> <role-id>")
		}
		key, _ := cf.idempotencyKey(deps, "db-role-del")
		c, err := dbClient(fs, cf, deps, "db:roles/*:delete")
		if err != nil {
			return err
		}
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/db/instances/"+url.PathEscape(pos[0])+"/roles/"+url.PathEscape(pos[1]), key, nil, nil); err != nil {
			return err
		}
		_, err = fmt.Fprintf(deps.Stdout, "Deleted role %s\n", pos[1])
		return err
	default:
		return fmt.Errorf("unknown db roles subcommand %q", sub)
	}
}

func runDBExtensions(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether db extensions <list|enable|disable> <instance-id> [name]")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("db extensions "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	switch sub {
	case "list":
		return runSingleGet(ctx, fs, cf, rest, deps, "db", dbAudience, "db:extensions/*:read", "instance-id", "/v1/db/instances/", "/extensions")
	case "enable":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 || validateID("instance-id", pos[0]) != nil || validateSafeSegment("extension", pos[1]) != nil {
			return errors.New("db extensions enable requires <instance-id> <extension-name>")
		}
		key, _ := cf.idempotencyKey(deps, "db-ext-en")
		c, err := dbClient(fs, cf, deps, "db:extensions/*:manage")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/db/instances/"+url.PathEscape(pos[0])+"/extensions", key, map[string]any{"name": pos[1]}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	case "disable":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 || validateID("instance-id", pos[0]) != nil || validateSafeSegment("extension", pos[1]) != nil {
			return errors.New("db extensions disable requires <instance-id> <extension-name>")
		}
		key, _ := cf.idempotencyKey(deps, "db-ext-dis")
		c, err := dbClient(fs, cf, deps, "db:extensions/*:manage")
		if err != nil {
			return err
		}
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/db/instances/"+url.PathEscape(pos[0])+"/extensions/"+url.PathEscape(pos[1]), key, nil, nil); err != nil {
			return err
		}
		_, err = fmt.Fprintf(deps.Stdout, "Disabled extension %s\n", pos[1])
		return err
	default:
		return fmt.Errorf("unknown db extensions subcommand %q", sub)
	}
}

func simpleResourceGET(ctx context.Context, args []string, deps Deps, platform, audience, scope, label string, pathFn func(string) string) error {
	fs := flag.NewFlagSet(platform, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || validateID(label, pos[0]) != nil {
		return fmt.Errorf("requires <%s>", label)
	}
	c, _, err := buildPlatformClient(fs, cf, deps, platform, audience, scope, false)
	if err != nil {
		return err
	}
	var resp map[string]any
	if err := c.DoJSON(ctx, http.MethodGet, pathFn(pos[0]), "", nil, &resp); err != nil {
		return err
	}
	return writeJSON(deps.Stdout, resp)
}

func simpleResourcePOST(ctx context.Context, args []string, deps Deps, platform, audience, scope, label, prefix string, pathFn func(string) string) error {
	fs := flag.NewFlagSet(platform, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || validateID(label, pos[0]) != nil {
		return fmt.Errorf("requires <%s>", label)
	}
	key, _ := cf.idempotencyKey(deps, prefix)
	c, _, err := buildPlatformClient(fs, cf, deps, platform, audience, scope, false)
	if err != nil {
		return err
	}
	var resp map[string]any
	if err := c.DoJSON(ctx, http.MethodPost, pathFn(pos[0]), key, struct{}{}, &resp); err != nil {
		return err
	}
	return writeJSON(deps.Stdout, resp)
}

func runSingleGet(ctx context.Context, fs *flag.FlagSet, cf CommonFlags, rest []string, deps Deps, platform, audience, scope, label, prefix string, suffix ...string) error {
	pos, err := parseFlagsInterleaved(fs, rest)
	if err != nil {
		return err
	}
	if len(pos) != 1 || validateID(label, pos[0]) != nil {
		return fmt.Errorf("requires <%s>", label)
	}
	c, _, err := buildPlatformClient(fs, cf, deps, platform, audience, scope, false)
	if err != nil {
		return err
	}
	target := prefix + url.PathEscape(pos[0])
	for _, s := range suffix {
		target += s
	}
	var resp map[string]any
	if err := c.DoJSON(ctx, http.MethodGet, target, "", nil, &resp); err != nil {
		return err
	}
	return writeJSON(deps.Stdout, resp)
}
