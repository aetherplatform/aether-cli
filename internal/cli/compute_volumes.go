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

func computeVolumesClient(fs *flag.FlagSet, cf CommonFlags, deps Deps, scope string) (*client.Client, error) {
	c, _, err := buildPlatformClient(fs, cf, deps, "compute", computeAudience, scope, false)
	return c, err
}

func computeVolumesIdemKey(cf CommonFlags) string {
	if k := idemKey(cf); k != "" {
		return k
	}
	buf := make([]byte, 8)
	_, _ = rand.Read(buf)
	return "cli_vol_" + hex.EncodeToString(buf)
}

func computeVolumesDo(ctx context.Context, c *client.Client, method, path, idem string, body any) ([]byte, error) {
	var out json.RawMessage
	if err := c.DoJSON(ctx, method, path, idem, body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func runComputeVolumes(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether compute volumes <command> [flags]

Commands:
  create      --name N --region R --size-gib S [--source-snapshot ID] [--storage-class SC]
  list        [--status S] [--region R] [--limit N]
  get         <volume-id>
  resize      <volume-id> --size-gib S
  delete      <volume-id>
  attach      <volume-id> --service S --mount-path P [--read-only]
  detach      <volume-id>
  snapshots   create <volume-id> --name N | list <volume-id> [--limit N] | get <snapshot-id> | delete <snapshot-id>
  audit-logs  <volume-id> [--limit N]`)
		return nil
	}

	sub, rest := args[0], args[1:]
	switch sub {
	case "create":
		return runComputeVolumesCreate(ctx, rest, deps)
	case "list":
		return runComputeVolumesList(ctx, rest, deps)
	case "get":
		return runComputeVolumesSimpleID(ctx, rest, deps, http.MethodGet, "", "compute:volumes/%s:read", "compute volumes get")
	case "resize":
		return runComputeVolumesResize(ctx, rest, deps)
	case "delete":
		return runComputeVolumesSimpleID(ctx, rest, deps, http.MethodDelete, "", "compute:volumes/%s:delete", "compute volumes delete")
	case "attach":
		return runComputeVolumesAttach(ctx, rest, deps)
	case "detach":
		return runComputeVolumesSimpleID(ctx, rest, deps, http.MethodPost, "/detach", "compute:volumes/%s:manage", "compute volumes detach")
	case "snapshots", "snapshot":
		return runComputeVolumeSnapshots(ctx, rest, deps)
	case "audit-logs", "audit":
		return runComputeVolumesAuditLogs(ctx, rest, deps)
	default:
		return fmt.Errorf("unknown compute volumes subcommand %q (run 'aether compute volumes --help')", sub)
	}
}

func runComputeVolumesSimpleID(ctx context.Context, args []string, deps Deps, method, suffix, scopeFmt, label string) error {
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
		return fmt.Errorf("usage: aether %s <volume-id>", label)
	}
	c, err := computeVolumesClient(fs, cf, deps, fmt.Sprintf(scopeFmt, id))
	if err != nil {
		return err
	}
	raw, err := computeVolumesDo(ctx, c, method, "/v1/compute/volumes/"+url.PathEscape(id)+suffix, idemKey(cf), nil)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runComputeVolumesCreate(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("compute volumes create", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	name := fs.String("name", "", "volume name")
	region := fs.String("region", "", "region slug")
	sizeGib := fs.Int("size-gib", 0, "volume size in GiB (1..1000)")
	sourceSnap := fs.String("source-snapshot", "", "optional source snapshot ID to clone")
	storageClass := fs.String("storage-class", "", "optional storage class")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*name) == "" || strings.TrimSpace(*region) == "" || *sizeGib <= 0 {
		return fmt.Errorf("compute volumes create requires --name, --region, and --size-gib")
	}
	body := map[string]any{
		"name":     strings.TrimSpace(*name),
		"region":   strings.TrimSpace(*region),
		"size_gib": *sizeGib,
	}
	if strings.TrimSpace(*sourceSnap) != "" {
		body["source_snapshot_id"] = strings.TrimSpace(*sourceSnap)
	}
	if strings.TrimSpace(*storageClass) != "" {
		body["storage_class"] = strings.TrimSpace(*storageClass)
	}
	c, err := computeVolumesClient(fs, cf, deps, "compute:volumes/*:create")
	if err != nil {
		return err
	}
	raw, err := computeVolumesDo(ctx, c, http.MethodPost, "/v1/compute/volumes", computeVolumesIdemKey(cf), body)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runComputeVolumesList(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("compute volumes list", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	status := fs.String("status", "", "filter by status")
	region := fs.String("region", "", "filter by region")
	limit := fs.Int("limit", 50, "max items (1..100)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	q := url.Values{}
	if *status != "" {
		q.Set("status", *status)
	}
	if *region != "" {
		q.Set("region", *region)
	}
	if *limit > 0 {
		q.Set("limit", strconv.Itoa(*limit))
	}
	path := "/v1/compute/volumes"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	c, err := computeVolumesClient(fs, cf, deps, "compute:volumes/*:read")
	if err != nil {
		return err
	}
	raw, err := computeVolumesDo(ctx, c, http.MethodGet, path, "", nil)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runComputeVolumesResize(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("compute volumes resize", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	sizeGib := fs.Int("size-gib", 0, "new volume size in GiB (grow-only, 1..1000)")
	id, flagArgs := extractLeadingID(args)
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if id == "" && fs.NArg() > 0 {
		id = fs.Arg(0)
	}
	if id == "" || *sizeGib <= 0 {
		return fmt.Errorf("usage: aether compute volumes resize <volume-id> --size-gib <n>")
	}
	c, err := computeVolumesClient(fs, cf, deps, fmt.Sprintf("compute:volumes/%s:manage", id))
	if err != nil {
		return err
	}
	raw, err := computeVolumesDo(ctx, c, http.MethodPost, "/v1/compute/volumes/"+url.PathEscape(id)+"/resize", computeVolumesIdemKey(cf), map[string]any{
		"size_gib": *sizeGib,
	})
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runComputeVolumesAttach(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("compute volumes attach", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	serviceID := fs.String("service", "", "target Compute service ID")
	mountPath := fs.String("mount-path", "", "absolute mount path (e.g. /data)")
	readOnly := fs.Bool("read-only", false, "mount volume read-only")
	id, flagArgs := extractLeadingID(args)
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if id == "" && fs.NArg() > 0 {
		id = fs.Arg(0)
	}
	if id == "" || strings.TrimSpace(*serviceID) == "" || strings.TrimSpace(*mountPath) == "" {
		return fmt.Errorf("usage: aether compute volumes attach <volume-id> --service <service-id> --mount-path <path>")
	}
	c, err := computeVolumesClient(fs, cf, deps, fmt.Sprintf("compute:volumes/%s:manage", id))
	if err != nil {
		return err
	}
	raw, err := computeVolumesDo(ctx, c, http.MethodPost, "/v1/compute/volumes/"+url.PathEscape(id)+"/attach", idemKey(cf), map[string]any{
		"service_id": strings.TrimSpace(*serviceID),
		"mount_path": strings.TrimSpace(*mountPath),
		"read_only":  *readOnly,
	})
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runComputeVolumeSnapshots(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: aether compute volumes snapshots <create|list|get|delete>")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "create":
		fs := flag.NewFlagSet("compute volumes snapshots create", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		name := fs.String("name", "", "snapshot name")
		id, flagArgs := extractLeadingID(rest)
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if id == "" && fs.NArg() > 0 {
			id = fs.Arg(0)
		}
		if id == "" || strings.TrimSpace(*name) == "" {
			return fmt.Errorf("usage: aether compute volumes snapshots create <volume-id> --name <name>")
		}
		c, err := computeVolumesClient(fs, cf, deps, fmt.Sprintf("compute:volumes/%s:manage", id))
		if err != nil {
			return err
		}
		raw, err := computeVolumesDo(ctx, c, http.MethodPost, "/v1/compute/volumes/"+url.PathEscape(id)+"/snapshots", computeVolumesIdemKey(cf), map[string]any{
			"name": strings.TrimSpace(*name),
		})
		if err != nil {
			return err
		}
		return printRaw(deps, raw)

	case "list":
		fs := flag.NewFlagSet("compute volumes snapshots list", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		limit := fs.Int("limit", 50, "max items (1..100)")
		id, flagArgs := extractLeadingID(rest)
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if id == "" && fs.NArg() > 0 {
			id = fs.Arg(0)
		}
		if id == "" {
			return fmt.Errorf("usage: aether compute volumes snapshots list <volume-id> [--limit N]")
		}
		path := "/v1/compute/volumes/" + url.PathEscape(id) + "/snapshots"
		if *limit > 0 {
			path += "?limit=" + strconv.Itoa(*limit)
		}
		c, err := computeVolumesClient(fs, cf, deps, fmt.Sprintf("compute:volumes/%s:read", id))
		if err != nil {
			return err
		}
		raw, err := computeVolumesDo(ctx, c, http.MethodGet, path, "", nil)
		if err != nil {
			return err
		}
		return printRaw(deps, raw)

	case "get":
		fs := flag.NewFlagSet("compute volumes snapshots get", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		snapID, flagArgs := extractLeadingID(rest)
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if snapID == "" && fs.NArg() > 0 {
			snapID = fs.Arg(0)
		}
		if snapID == "" {
			return fmt.Errorf("usage: aether compute volumes snapshots get <snapshot-id>")
		}
		c, err := computeVolumesClient(fs, cf, deps, fmt.Sprintf("compute:volumes/%s:read", snapID))
		if err != nil {
			return err
		}
		raw, err := computeVolumesDo(ctx, c, http.MethodGet, "/v1/compute/volume-snapshots/"+url.PathEscape(snapID), "", nil)
		if err != nil {
			return err
		}
		return printRaw(deps, raw)

	case "delete":
		fs := flag.NewFlagSet("compute volumes snapshots delete", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		snapID, flagArgs := extractLeadingID(rest)
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if snapID == "" && fs.NArg() > 0 {
			snapID = fs.Arg(0)
		}
		if snapID == "" {
			return fmt.Errorf("usage: aether compute volumes snapshots delete <snapshot-id>")
		}
		c, err := computeVolumesClient(fs, cf, deps, fmt.Sprintf("compute:volumes/%s:delete", snapID))
		if err != nil {
			return err
		}
		raw, err := computeVolumesDo(ctx, c, http.MethodDelete, "/v1/compute/volume-snapshots/"+url.PathEscape(snapID), idemKey(cf), nil)
		if err != nil {
			return err
		}
		return printRaw(deps, raw)

	default:
		return fmt.Errorf("unknown compute volumes snapshots subcommand %q", sub)
	}
}

func runComputeVolumesAuditLogs(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("compute volumes audit-logs", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	limit := fs.Int("limit", 50, "max items (1..100)")
	id, flagArgs := extractLeadingID(args)
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if id == "" && fs.NArg() > 0 {
		id = fs.Arg(0)
	}
	if id == "" {
		return fmt.Errorf("usage: aether compute volumes audit-logs <volume-id> [--limit N]")
	}
	path := "/v1/compute/volumes/" + url.PathEscape(id) + "/audit-logs"
	if *limit > 0 {
		path += "?limit=" + strconv.Itoa(*limit)
	}
	c, err := computeVolumesClient(fs, cf, deps, fmt.Sprintf("compute:volumes/%s:read", id))
	if err != nil {
		return err
	}
	raw, err := computeVolumesDo(ctx, c, http.MethodGet, path, "", nil)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}
