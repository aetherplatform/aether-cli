package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

func runComputeMesh(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether compute mesh <command> [flags]

Commands:
  status [service-id]              List mesh services or inspect a single service
  enable <service-id> [flags]      Enable/update Private Service Mesh for a service
  disable <service-id>             Disable Private Service Mesh for a service
  policies list|create|delete      Manage explicit same-scope allow policies`)
		return nil
	}

	sub, rest := args[0], args[1:]
	switch sub {
	case "status":
		return runComputeMeshStatus(ctx, rest, deps)
	case "enable":
		return runComputeMeshEnable(ctx, rest, deps)
	case "disable":
		return runComputeMeshDisable(ctx, rest, deps)
	case "policies":
		return runComputeMeshPolicies(ctx, rest, deps)
	default:
		return fmt.Errorf("unknown compute mesh subcommand %q", sub)
	}
}

func runComputeMeshStatus(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("compute mesh status", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}

	if len(pos) == 0 {
		c, err := computeClient(fs, cf, deps, "compute:mesh/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/compute/mesh/services", "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Mesh domain: %s\n", formatVal(resp["mesh_domain"]))
		rows := asSlice(resp["data"])
		if len(rows) == 0 {
			fmt.Fprintln(deps.Stdout, "No services in scope.")
			return nil
		}
		for _, row := range rows {
			m := asMap(row)
			fmt.Fprintf(deps.Stdout, "%s\t%s\tenabled=%v\tfqdn=%s\n",
				formatVal(m["service_id"]), formatVal(m["service_name"]), m["mesh_enabled"], formatVal(m["mesh_fqdn"]))
		}
		return nil
	}

	serviceID := pos[0]
	c, err := computeClient(fs, cf, deps, "compute:services/*:read")
	if err != nil {
		return err
	}
	var resp map[string]any
	if err := c.DoJSON(ctx, http.MethodGet, "/v1/compute/services/"+url.PathEscape(serviceID)+"/mesh", "", nil, &resp); err != nil {
		return err
	}
	if *cf.JSON {
		return writeJSON(deps.Stdout, resp)
	}
	data := asMap(resp["data"])
	fmt.Fprintf(deps.Stdout, "%s\tenabled=%v\talias=%s\tfqdn=%s\tport=%s\tvisibility=%s\tmtls=%s\n",
		formatVal(data["service_id"]), data["mesh_enabled"], formatVal(data["mesh_alias"]),
		formatVal(data["mesh_fqdn"]), formatVal(data["mesh_port"]), formatVal(data["mesh_visibility"]),
		formatVal(data["mtls_mode"]))
	return nil
}

func runComputeMeshEnable(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("compute mesh enable", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	alias := fs.String("alias", "", "Private DNS alias (2..44 lowercase alphanumeric/hyphen chars)")
	port := fs.Int("port", 0, "Virtual mesh Service port (1..65535)")
	protocol := fs.String("protocol", "http1", "Mesh protocol: http1|h2c|grpc|tcp")
	visibility := fs.String("visibility", "app_default", "Visibility: app_default|explicit_allow")
	force := fs.Bool("force", false, "Force rename even when active compute bindings reference the alias")

	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return errors.New("usage: aether compute mesh enable <service-id> [--alias <alias>] [--port <port>] [--protocol http1|h2c|grpc|tcp] [--visibility app_default|explicit_allow] [--force]")
	}
	serviceID := pos[0]

	body := map[string]any{
		"mesh_enabled":    true,
		"mesh_protocol":   strings.TrimSpace(*protocol),
		"mesh_visibility": strings.TrimSpace(*visibility),
	}
	if strings.TrimSpace(*alias) != "" {
		body["mesh_alias"] = strings.TrimSpace(*alias)
	}
	if *port > 0 {
		body["mesh_port"] = *port
	}
	if *force {
		body["force"] = true
	}

	c, err := computeClient(fs, cf, deps, "compute:services/*:update")
	if err != nil {
		return err
	}
	idem, _ := cf.idempotencyKey(deps, "mesh")
	var resp map[string]any
	if err := c.DoJSON(ctx, http.MethodPut, "/v1/compute/services/"+url.PathEscape(serviceID)+"/mesh", idem, body, &resp); err != nil {
		return err
	}
	if *cf.JSON {
		return writeJSON(deps.Stdout, resp)
	}
	data := asMap(resp["data"])
	fmt.Fprintf(deps.Stdout, "Enabled mesh on %s: %s (port=%s target_port=%s mtls=%s)\n",
		serviceID, formatVal(data["mesh_fqdn"]), formatVal(data["mesh_port"]),
		formatVal(data["target_port"]), formatVal(data["mtls_mode"]))
	return nil
}

func runComputeMeshDisable(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("compute mesh disable", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return errors.New("usage: aether compute mesh disable <service-id>")
	}
	serviceID := pos[0]

	c, err := computeClient(fs, cf, deps, "compute:services/*:update")
	if err != nil {
		return err
	}
	idem, _ := cf.idempotencyKey(deps, "mesh")
	var resp map[string]any
	if err := c.DoJSON(ctx, http.MethodPut, "/v1/compute/services/"+url.PathEscape(serviceID)+"/mesh", idem, map[string]any{"mesh_enabled": false}, &resp); err != nil {
		return err
	}
	if *cf.JSON {
		return writeJSON(deps.Stdout, resp)
	}
	fmt.Fprintf(deps.Stdout, "Disabled mesh on %s\n", serviceID)
	return nil
}

func runComputeMeshPolicies(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether compute mesh policies <list|create|delete>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("compute mesh policies "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		source := fs.String("source", "", "Filter by source_service_id")
		target := fs.String("target", "", "Filter by target_service_id")
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		q := url.Values{}
		if strings.TrimSpace(*source) != "" {
			q.Set("source_service_id", strings.TrimSpace(*source))
		}
		if strings.TrimSpace(*target) != "" {
			q.Set("target_service_id", strings.TrimSpace(*target))
		}
		path := "/v1/compute/mesh/policies"
		if enc := q.Encode(); enc != "" {
			path += "?" + enc
		}
		c, err := computeClient(fs, cf, deps, "compute:mesh/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, path, "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		for _, row := range asSlice(resp["data"]) {
			m := asMap(row)
			fmt.Fprintf(deps.Stdout, "%s\t%s -> %s\tstatus=%s\n",
				formatVal(m["id"]), formatVal(m["source_service_id"]),
				formatVal(m["target_service_id"]), formatVal(m["status"]))
		}
		return nil

	case "create":
		source := fs.String("source", "", "Source service ID")
		target := fs.String("target", "", "Target service ID")
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		if strings.TrimSpace(*source) == "" || strings.TrimSpace(*target) == "" {
			return errors.New("usage: aether compute mesh policies create --source <service-id> --target <service-id>")
		}
		c, err := computeClient(fs, cf, deps, "compute:mesh/*:write")
		if err != nil {
			return err
		}
		idem, _ := cf.idempotencyKey(deps, "mpol")
		var resp map[string]any
		body := map[string]any{
			"source_service_id": strings.TrimSpace(*source),
			"target_service_id": strings.TrimSpace(*target),
		}
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/compute/mesh/policies", idem, body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		data := asMap(resp["data"])
		fmt.Fprintf(deps.Stdout, "Created mesh policy %s (%s -> %s)\n",
			formatVal(data["id"]), formatVal(data["source_service_id"]), formatVal(data["target_service_id"]))
		return nil

	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) == 0 {
			return errors.New("usage: aether compute mesh policies delete <policy-id>")
		}
		policyID := pos[0]
		c, err := computeClient(fs, cf, deps, "compute:mesh/*:delete")
		if err != nil {
			return err
		}
		idem, _ := cf.idempotencyKey(deps, "mpol")
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/compute/mesh/policies/"+url.PathEscape(policyID), idem, nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Deleted mesh policy %s\n", policyID)
		return nil

	default:
		return fmt.Errorf("unknown compute mesh policies subcommand %q", sub)
	}
}
