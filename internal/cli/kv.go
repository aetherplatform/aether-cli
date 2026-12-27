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

const kvAudience = "aether-kv"

func kvClient(fs *flag.FlagSet, cf CommonFlags, deps Deps, scope string) (*client.Client, error) {
	c, _, err := buildPlatformClient(fs, cf, deps, "kv", kvAudience, scope, false)
	return c, err
}

func runKV(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether kv <command> [flags]

Commands:
  instances    list, get, create, delete, restart
  connection   <instance-id>
  metrics      <instance-id>
  acl-users    list <instance-id>, create <instance-id> --username <u>, rotate-password <instance-id> <user-id>, delete <instance-id> <user-id>`)
		return nil
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "instances":
		return runKVInstances(ctx, rest, deps)
	case "connection":
		return simpleResourceGET(ctx, rest, deps, "kv", kvAudience, "kv:instances/*:read", "instance-id", func(id string) string {
			return "/v1/kv/instances/" + url.PathEscape(id) + "/connection"
		})
	case "metrics":
		return simpleResourceGET(ctx, rest, deps, "kv", kvAudience, "kv:metrics/*:read", "instance-id", func(id string) string {
			return "/v1/kv/instances/" + url.PathEscape(id) + "/metrics"
		})
	case "acl-users":
		return runKVAclUsers(ctx, rest, deps)
	default:
		return fmt.Errorf("unknown kv subcommand %q", sub)
	}
}

func runKVInstances(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether kv instances <list|get|create|delete|restart>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("kv instances "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	switch sub {
	case "list":
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		c, err := kvClient(fs, cf, deps, "kv:instances/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/kv/instances", "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		rows := [][]string{}
		for _, item := range asSlice(resp["data"]) {
			m := asMap(item)
			rows = append(rows, []string{formatVal(m["id"]), formatVal(m["name"]), formatVal(m["region"]), formatVal(m["topology_mode"]), formatVal(m["status"])})
		}
		return writeTable(deps.Stdout, []string{"ID", "NAME", "REGION", "TOPOLOGY", "STATUS"}, rows)
	case "get":
		return runSingleGet(ctx, fs, cf, rest, deps, "kv", kvAudience, "kv:instances/*:read", "instance-id", "/v1/kv/instances/")
	case "create":
		name := fs.String("name", "", "KV instance name")
		region := fs.String("region", "eu-north-1", "Region slug")
		profile := fs.String("profile-size", "kv.small", "Compute profile (e.g. kv.small)")
		topology := fs.String("topology", "standalone", "Topology mode (standalone or ha)")
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		if strings.TrimSpace(*name) == "" {
			return errors.New("kv instances create requires --name")
		}
		key, _ := cf.idempotencyKey(deps, "kv-create")
		c, err := kvClient(fs, cf, deps, "kv:instances/*:create")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/kv/instances", key, map[string]any{
			"name":            strings.TrimSpace(*name),
			"region":          strings.TrimSpace(*region),
			"compute_profile": strings.TrimSpace(*profile),
			"topology_mode":   strings.TrimSpace(*topology),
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
			return errors.New("kv instances delete requires <instance-id>")
		}
		key, _ := cf.idempotencyKey(deps, "kv-del")
		c, err := kvClient(fs, cf, deps, "kv:instances/*:delete")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/kv/instances/"+url.PathEscape(pos[0]), key, nil, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	case "restart":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("instance-id", pos[0]) != nil {
			return errors.New("kv instances restart requires <instance-id>")
		}
		key, _ := cf.idempotencyKey(deps, "kv-restart")
		c, err := kvClient(fs, cf, deps, "kv:instances/*:update")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/kv/instances/"+url.PathEscape(pos[0])+"/restart", key, struct{}{}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	default:
		return fmt.Errorf("unknown kv instances subcommand %q", sub)
	}
}

func runKVAclUsers(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether kv acl-users <list|create|rotate-password|delete> <instance-id> ...")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("kv acl-users "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	switch sub {
	case "list":
		return runSingleGet(ctx, fs, cf, rest, deps, "kv", kvAudience, "kv:acl-users/*:read", "instance-id", "/v1/kv/instances/", "/acl-users")
	case "create":
		username := fs.String("username", "", "ACL username")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("instance-id", pos[0]) != nil || strings.TrimSpace(*username) == "" {
			return errors.New("kv acl-users create requires <instance-id> --username <u>")
		}
		key, _ := cf.idempotencyKey(deps, "kv-acl")
		c, err := kvClient(fs, cf, deps, "kv:acl-users/*:create")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/kv/instances/"+url.PathEscape(pos[0])+"/acl-users", key, map[string]any{
			"username": strings.TrimSpace(*username),
		}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	case "rotate-password":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 || validateID("instance-id", pos[0]) != nil || validateID("user-id", pos[1]) != nil {
			return errors.New("kv acl-users rotate-password requires <instance-id> <user-id>")
		}
		key, _ := cf.idempotencyKey(deps, "kv-acl-rot")
		c, err := kvClient(fs, cf, deps, "kv:acl-users/*:update")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/kv/instances/"+url.PathEscape(pos[0])+"/acl-users/"+url.PathEscape(pos[1])+"/rotate-password", key, struct{}{}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 || validateID("instance-id", pos[0]) != nil || validateID("user-id", pos[1]) != nil {
			return errors.New("kv acl-users delete requires <instance-id> <user-id>")
		}
		key, _ := cf.idempotencyKey(deps, "kv-acl-del")
		c, err := kvClient(fs, cf, deps, "kv:acl-users/*:delete")
		if err != nil {
			return err
		}
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/kv/instances/"+url.PathEscape(pos[0])+"/acl-users/"+url.PathEscape(pos[1]), key, nil, nil); err != nil {
			return err
		}
		_, err = fmt.Fprintf(deps.Stdout, "Deleted ACL user %s\n", pos[1])
		return err
	default:
		return fmt.Errorf("unknown kv acl-users subcommand %q", sub)
	}
}
