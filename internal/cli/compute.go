package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/aetherplatform/aether-cli/internal/archive"
	"github.com/aetherplatform/aether-cli/internal/client"
)

const (
	defaultRegistryHost = "registry.useaether.co"
	computeAudience     = "aether-compute"
)

var sha256DigestRegex = regexp.MustCompile(`sha256:[0-9a-f]{64}`)

func runCompute(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether compute <command> [flags]

Commands:
  services         list, get, create, delete, restart, suspend, resume
  deploy           <service-id> (--image <ref> | --source <dir> | --static <dir>) [--wait]
  rollback         <service-id> [--revision-id <id>]
  env              list, set KEY=VALUE [--secret] [--build] [--previews], unset KEY
  domains          list, add, delete
  bindings         list, add, delete
  source           get, set
  git              init <service-id> [--transport https|ssh] [--apply]
  ssh-keys         list, add, delete
  builds           list, get, logs, cancel
  static-releases  list, get, rollback
  previews         list, get, create, delete, reset-db
  mesh             status, enable, disable, policies
  volumes          list, get, create, resize, delete, attach, detach, snapshots, audit-logs
  registry-login   Authenticate docker/podman against managed Zot registry
  push             Tag and push local image to managed Zot registry
  logs             <service-id> [--follow] [--limit 200] [--since <rfc3339>]
  runs             list, trigger, cancel`)
		return nil
	}

	sub, rest := args[0], args[1:]
	switch sub {
	case "services":
		return runComputeServices(ctx, rest, deps)
	case "deploy":
		return runComputeDeploy(ctx, rest, deps)
	case "rollback":
		return runComputeRollback(ctx, rest, deps)
	case "env":
		return runComputeEnv(ctx, rest, deps)
	case "domains":
		return runComputeDomains(ctx, rest, deps)
	case "bindings":
		return runComputeBindings(ctx, rest, deps)
	case "source":
		return runComputeSource(ctx, rest, deps)
	case "git":
		return runComputeGit(ctx, rest, deps)
	case "ssh-keys":
		return runComputeSSHKeys(ctx, rest, deps)
	case "builds":
		return runComputeBuilds(ctx, rest, deps)
	case "static-releases":
		return runComputeStaticReleases(ctx, rest, deps)
	case "previews":
		return runComputePreviews(ctx, rest, deps)
	case "mesh":
		return runComputeMesh(ctx, rest, deps)
	case "volumes", "volume":
		return runComputeVolumes(ctx, rest, deps)
	case "registry-login":
		return runComputeRegistryLogin(ctx, rest, deps)
	case "push":
		return runComputePush(ctx, rest, deps)
	case "logs":
		return runComputeLogs(ctx, rest, deps)
	case "runs":
		return runComputeRuns(ctx, rest, deps)
	default:
		return fmt.Errorf("unknown compute subcommand %q", sub)
	}
}

func computeClient(fs *flag.FlagSet, cf CommonFlags, deps Deps, scope string) (*client.Client, error) {
	c, _, err := buildPlatformClient(fs, cf, deps, "compute", computeAudience, scope, false)
	return c, err
}

func runComputeServices(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether compute services <list|get|create|delete|restart|suspend|resume>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("compute services "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		c, err := computeClient(fs, cf, deps, "compute:services/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/compute/services", "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		rows := [][]string{}
		for _, item := range asSlice(resp["data"]) {
			m := asMap(item)
			rows = append(rows, []string{formatVal(m["id"]), formatVal(m["name"]), formatVal(m["workload_kind"]), formatVal(m["status"]), formatVal(m["region"]), formatVal(m["default_url"])})
		}
		return writeTable(deps.Stdout, []string{"ID", "NAME", "KIND", "STATUS", "REGION", "URL"}, rows)

	case "get":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("services get requires <service-id>")
		}
		if err := validateID("service-id", pos[0]); err != nil {
			return err
		}
		c, err := computeClient(fs, cf, deps, "compute:services/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/compute/services/"+url.PathEscape(pos[0]), "", nil, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)

	case "create":
		name := fs.String("name", "", "Service name")
		kind := fs.String("kind", "web_service", "Workload kind (web_service, serverless_web, static_site, worker, cron_job, job)")
		image := fs.String("image", "", "Container image (omit for static_site)")
		region := fs.String("region", "", "Target region slug")
		profile := fs.String("compute-profile", "", "Compute profile (e.g. compute.micro, compute.small)")
		port := fs.Int("port", 0, "Container HTTP port")
		cron := fs.String("schedule", "", "Cron expression for cron_job")
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		if strings.TrimSpace(*name) == "" {
			return errors.New("services create requires --name")
		}
		body := map[string]any{
			"name":          strings.TrimSpace(*name),
			"workload_kind": strings.TrimSpace(*kind),
		}
		if strings.TrimSpace(*image) != "" {
			body["image"] = strings.TrimSpace(*image)
		}
		if strings.TrimSpace(*region) != "" {
			body["region"] = strings.TrimSpace(*region)
		}
		if strings.TrimSpace(*profile) != "" {
			body["compute_profile"] = strings.TrimSpace(*profile)
		}
		if *port > 0 {
			body["port"] = *port
		}
		if strings.TrimSpace(*cron) != "" {
			body["schedule_cron"] = strings.TrimSpace(*cron)
		}
		key, err := cf.idempotencyKey(deps, "svc-create")
		if err != nil {
			return err
		}
		c, err := computeClient(fs, cf, deps, "compute:services/*:create")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/compute/services", key, body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		d := asMap(resp["data"])
		_, err = fmt.Fprintf(deps.Stdout, "Created service %s (%s, kind=%s, status=%s)\n", formatVal(d["id"]), formatVal(d["name"]), formatVal(d["workload_kind"]), formatVal(d["status"]))
		return err

	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("services delete requires <service-id>")
		}
		if err := validateID("service-id", pos[0]); err != nil {
			return err
		}
		key, err := cf.idempotencyKey(deps, "svc-del")
		if err != nil {
			return err
		}
		c, err := computeClient(fs, cf, deps, "compute:services/*:delete")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/compute/services/"+url.PathEscape(pos[0]), key, nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		_, err = fmt.Fprintf(deps.Stdout, "Deleting service %s\n", pos[0])
		return err

	case "restart", "suspend", "resume":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return fmt.Errorf("services %s requires <service-id>", sub)
		}
		if err := validateID("service-id", pos[0]); err != nil {
			return err
		}
		key, err := cf.idempotencyKey(deps, "svc-"+sub)
		if err != nil {
			return err
		}
		scope := "compute:services/*:manage"
		if sub == "restart" {
			scope = "compute:services/*:update"
		}
		c, err := computeClient(fs, cf, deps, scope)
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/compute/services/"+url.PathEscape(pos[0])+"/"+sub, key, struct{}{}, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		_, err = fmt.Fprintf(deps.Stdout, "Service %s %s requested\n", pos[0], sub)
		return err

	default:
		return fmt.Errorf("unknown services subcommand %q", sub)
	}
}

func runComputeDeploy(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("compute deploy", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	image := fs.String("image", "", "Container image reference")
	sourceDir := fs.String("source", "", "Local source directory to archive, upload, and build remotely")
	staticDir := fs.String("static", "", "Local pre-built static output directory (0 build minutes)")
	builderKind := fs.String("builder", "", "Remote builder (auto, dockerfile, railpack, nixpacks)")
	branch := fs.String("branch", "main", "Branch metadata")
	commitSHA := fs.String("commit-sha", "", "Optional commit SHA")
	arch := fs.String("arch", "", "Target CPU arch (amd64 or arm64)")
	credID := fs.String("registry-credential-id", "", "External registry credential ID")
	port := fs.Int("port", 0, "Container HTTP port override")
	healthPath := fs.String("healthcheck-path", "", "HTTP healthcheck path override")
	wait := fs.Bool("wait", false, "Poll deployment operation or build until completion")
	waitTimeout := fs.Duration("wait-timeout", 5*time.Minute, "Maximum wait duration")

	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("compute deploy requires <service-id>")
	}
	serviceID := strings.TrimSpace(pos[0])
	if err := validateID("service-id", serviceID); err != nil {
		return err
	}

	img := strings.TrimSpace(*image)
	src := strings.TrimSpace(*sourceDir)
	stat := strings.TrimSpace(*staticDir)
	modes := 0
	if img != "" {
		modes++
	}
	if src != "" {
		modes++
	}
	if stat != "" {
		modes++
	}
	if modes != 1 {
		return errors.New("deploy requires exactly one of --image, --source, or --static")
	}

	if stat != "" || src != "" {
		isStatic := stat != ""
		dir := src
		artifactKind := "source_archive"
		timeout := *waitTimeout
		if isStatic {
			dir = stat
			artifactKind = "static_bundle"
		} else if !cf.flagWasSet(fs, "wait-timeout") {
			timeout = 30 * time.Minute
		}
		if !isStatic && strings.ToLower(strings.TrimSpace(*builderKind)) == "cnb" {
			return errors.New("builder 'cnb' is not enabled")
		}
		c, err := computeClient(fs, cf, deps, "compute:builds/*:create compute:builds/*:read")
		if err != nil {
			return err
		}
		var tarBytes []byte
		var shaHex string
		var fileCount int
		if isStatic {
			tarBytes, shaHex, fileCount, err = archive.PackageStaticDir(dir, archive.MaxCompressedBytes)
		} else {
			tarBytes, shaHex, fileCount, err = archive.PackageSourceDir(dir, archive.MaxCompressedBytes)
		}
		if err != nil {
			return err
		}
		if !*cf.JSON {
			fmt.Fprintf(deps.Stdout, "Packaged %d files (%d bytes, sha256=%s)\n", fileCount, len(tarBytes), shaHex)
		}
		uplKey, _ := cf.idempotencyKey(deps, "upl")
		var uplResp struct {
			Data struct {
				SourceUploadID string `json:"source_upload_id"`
				UploadURL      string `json:"upload_url"`
			} `json:"data"`
		}
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/compute/services/"+url.PathEscape(serviceID)+"/source-uploads", uplKey, map[string]any{
			"compressed_bytes": int64(len(tarBytes)),
			"source_sha256":    shaHex,
			"artifact_kind":    artifactKind,
		}, &uplResp); err != nil {
			return err
		}
		if err := c.PutBinary(ctx, uplResp.Data.UploadURL, tarBytes, "application/gzip", nil); err != nil {
			return fmt.Errorf("upload archive: %w", err)
		}
		bldBody := map[string]any{
			"source_upload_id": uplResp.Data.SourceUploadID,
			"branch":           strings.TrimSpace(*branch),
		}
		if strings.TrimSpace(*commitSHA) != "" {
			bldBody["commit_sha"] = strings.TrimSpace(*commitSHA)
		}
		if !isStatic && strings.TrimSpace(*builderKind) != "" {
			bldBody["builder_kind"] = strings.ToLower(strings.TrimSpace(*builderKind))
		}
		bldKey, _ := cf.idempotencyKey(deps, "bld")
		var bldResp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/compute/services/"+url.PathEscape(serviceID)+"/builds", bldKey, bldBody, &bldResp); err != nil {
			return err
		}
		bld := asMap(bldResp["data"])
		buildID := formatVal(bld["id"])
		if !*wait {
			if *cf.JSON {
				return writeJSON(deps.Stdout, bldResp)
			}
			_, err = fmt.Fprintf(deps.Stdout, "Build %s queued (status=%s, kind=%s)\n", buildID, formatVal(bld["status"]), artifactKind)
			return err
		}
		return waitForComputeBuild(ctx, c, serviceID, buildID, timeout, deps)
	}

	// Container image deploy
	body := map[string]any{"image": img}
	if a := strings.TrimSpace(*arch); a != "" {
		if a != "amd64" && a != "arm64" {
			return fmt.Errorf("invalid --arch %q (expected amd64 or arm64)", a)
		}
		body["arch"] = a
	}
	if cr := strings.TrimSpace(*credID); cr != "" {
		body["registry_credential_id"] = cr
	}
	if *port > 0 {
		body["port"] = *port
	}
	if hp := strings.TrimSpace(*healthPath); hp != "" {
		if !strings.HasPrefix(hp, "/") || hasWhitespaceOrControl(hp) {
			return fmt.Errorf("invalid --healthcheck-path %q", hp)
		}
		body["healthcheck_path"] = hp
	}
	key, err := cf.idempotencyKey(deps, "dep")
	if err != nil {
		return err
	}
	c, err := computeClient(fs, cf, deps, "compute:deployments/*:create compute:operations/*:read")
	if err != nil {
		return err
	}
	var resp map[string]any
	if err := c.DoJSON(ctx, http.MethodPost, "/v1/compute/services/"+url.PathEscape(serviceID)+"/deployments", key, body, &resp); err != nil {
		return err
	}
	if *cf.JSON && !*wait {
		return writeJSON(deps.Stdout, resp)
	}
	d := asMap(resp["data"])
	op := asMap(resp["operation"])
	opID := formatVal(op["id"])
	fmt.Fprintf(deps.Stdout, "Deployment %s (status=%s, revision=%s, operation=%s)\n", formatVal(d["id"]), formatVal(d["status"]), formatVal(d["revision_id"]), opID)
	if !*wait || opID == "-" || strings.EqualFold(formatVal(op["status"]), "succeeded") {
		return nil
	}
	return waitForOperation(ctx, c, "/v1/compute/operations/"+url.PathEscape(opID), *waitTimeout, deps)
}

func waitForOperation(ctx context.Context, c *client.Client, path string, timeout time.Duration, deps Deps) error {
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	interval := deps.PollInterval
	if interval <= 0 {
		interval = 2 * time.Second
	}
	for {
		var resp map[string]any
		if err := c.DoJSON(waitCtx, http.MethodGet, path, "", nil, &resp); err != nil {
			return err
		}
		op := asMap(resp["data"])
		status := strings.ToLower(formatVal(op["status"]))
		switch status {
		case "succeeded":
			_, err := fmt.Fprintf(deps.Stdout, "Operation %s succeeded\n", formatVal(op["id"]))
			return err
		case "failed", "cancelled", "canceled":
			return fmt.Errorf("operation %s %s (%s: %s)", formatVal(op["id"]), status, formatVal(op["error_code"]), formatVal(op["error_message"]))
		}
		t := time.NewTimer(interval)
		select {
		case <-waitCtx.Done():
			t.Stop()
			return fmt.Errorf("timed out waiting for operation %s after %s", path, timeout)
		case <-t.C:
		}
	}
}

func waitForComputeBuild(ctx context.Context, c *client.Client, serviceID, buildID string, timeout time.Duration, deps Deps) error {
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	interval := deps.PollInterval
	if interval <= 0 {
		interval = 2 * time.Second
	}
	path := "/v1/compute/services/" + url.PathEscape(serviceID) + "/builds/" + url.PathEscape(buildID)
	for {
		var resp map[string]any
		if err := c.DoJSON(waitCtx, http.MethodGet, path, "", nil, &resp); err != nil {
			return err
		}
		b := asMap(resp["data"])
		status := strings.ToLower(formatVal(b["status"]))
		switch status {
		case "succeeded":
			if srel := formatVal(b["static_release_id"]); srel != "-" {
				_, err := fmt.Fprintf(deps.Stdout, "Build %s succeeded (static_release=%s)\n", buildID, srel)
				return err
			}
			_, err := fmt.Fprintf(deps.Stdout, "Build %s succeeded (digest=%s, deployment=%s)\n", buildID, formatVal(b["image_digest"]), formatVal(b["deployment_id"]))
			return err
		case "failed", "cancelled", "timed_out":
			return fmt.Errorf("build %s %s: %s", buildID, status, formatVal(b["error_message"]))
		}
		t := time.NewTimer(interval)
		select {
		case <-waitCtx.Done():
			t.Stop()
			return fmt.Errorf("timed out waiting for build %s after %s", buildID, timeout)
		case <-t.C:
		}
	}
}

func runComputeRollback(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("compute rollback", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	revID := fs.String("revision-id", "", "Target revision ID (optional)")
	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("compute rollback requires <service-id>")
	}
	if err := validateID("service-id", pos[0]); err != nil {
		return err
	}
	body := map[string]any{}
	if strings.TrimSpace(*revID) != "" {
		body["revision_id"] = strings.TrimSpace(*revID)
	}
	key, _ := cf.idempotencyKey(deps, "rb")
	c, err := computeClient(fs, cf, deps, "compute:deployments/*:manage")
	if err != nil {
		return err
	}
	var resp map[string]any
	if err := c.DoJSON(ctx, http.MethodPost, "/v1/compute/services/"+url.PathEscape(pos[0])+"/rollback", key, body, &resp); err != nil {
		return err
	}
	return writeJSON(deps.Stdout, resp)
}

func runComputeEnv(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether compute env <list|set|unset> <service-id> ...")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("compute env "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("env list requires <service-id>")
		}
		if err := validateID("service-id", pos[0]); err != nil {
			return err
		}
		c, err := computeClient(fs, cf, deps, "compute:env-vars/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/compute/services/"+url.PathEscape(pos[0])+"/env-vars", "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		rows := [][]string{}
		for _, item := range asSlice(resp["data"]) {
			m := asMap(item)
			val := formatVal(m["value_preview"])
			if m["is_secret"] == true {
				val = "********"
			} else if val == "-" {
				val = formatVal(m["value"])
			}
			rows = append(rows, []string{formatVal(m["key"]), val, formatVal(m["is_secret"]), formatVal(m["available_at_build"]), formatVal(m["available_in_previews"])})
		}
		return writeTable(deps.Stdout, []string{"KEY", "VALUE", "SECRET", "BUILD", "PREVIEWS"}, rows)

	case "set":
		isSecret := fs.Bool("secret", false, "Store as encrypted secret")
		atBuild := fs.Bool("build", false, "Expose at build time (BuildKit secret mount)")
		inPreviews := fs.Bool("previews", false, "Expose in PR preview environments")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 {
			return errors.New("env set requires <service-id> KEY=VALUE")
		}
		if err := validateID("service-id", pos[0]); err != nil {
			return err
		}
		k, v, ok := strings.Cut(pos[1], "=")
		if !ok || strings.TrimSpace(k) == "" {
			return errors.New("env set expects KEY=VALUE")
		}
		k = strings.TrimSpace(k)
		c, err := computeClient(fs, cf, deps, "compute:env-vars/*:read compute:env-vars/*:manage")
		if err != nil {
			return err
		}
		var existingResp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/compute/services/"+url.PathEscape(pos[0])+"/env-vars", "", nil, &existingResp); err != nil {
			return err
		}
		vars := preserveEnvVars(asSlice(existingResp["data"]), k)
		vars = append(vars, map[string]any{
			"key":                   k,
			"value":                 v,
			"is_secret":             *isSecret,
			"available_at_build":    *atBuild,
			"available_in_previews": *inPreviews,
		})
		key, _ := cf.idempotencyKey(deps, "env")
		var putResp map[string]any
		if err := c.DoJSON(ctx, http.MethodPut, "/v1/compute/services/"+url.PathEscape(pos[0])+"/env-vars", key, map[string]any{"variables": vars}, &putResp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, putResp)
		}
		_, err = fmt.Fprintf(deps.Stdout, "Set env var %s on %s\n", k, pos[0])
		return err

	case "unset":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 {
			return errors.New("env unset requires <service-id> <KEY>")
		}
		if err := validateID("service-id", pos[0]); err != nil {
			return err
		}
		targetKey := strings.TrimSpace(pos[1])
		c, err := computeClient(fs, cf, deps, "compute:env-vars/*:read compute:env-vars/*:manage")
		if err != nil {
			return err
		}
		var existingResp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/compute/services/"+url.PathEscape(pos[0])+"/env-vars", "", nil, &existingResp); err != nil {
			return err
		}
		vars := preserveEnvVars(asSlice(existingResp["data"]), targetKey)
		key, _ := cf.idempotencyKey(deps, "env")
		var putResp map[string]any
		if err := c.DoJSON(ctx, http.MethodPut, "/v1/compute/services/"+url.PathEscape(pos[0])+"/env-vars", key, map[string]any{"variables": vars}, &putResp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, putResp)
		}
		_, err = fmt.Fprintf(deps.Stdout, "Removed env var %s from %s\n", targetKey, pos[0])
		return err

	default:
		return fmt.Errorf("unknown env subcommand %q (expected list, set, unset)", sub)
	}
}

// preserveEnvVars retains all variables except excludeKey, omitting `value` for secrets so encrypted envelopes stay intact.
func preserveEnvVars(existing []any, excludeKey string) []map[string]any {
	out := make([]map[string]any, 0, len(existing))
	for _, item := range existing {
		m := asMap(item)
		k, _ := m["key"].(string)
		if k == "" || k == excludeKey {
			continue
		}
		entry := map[string]any{
			"key":                   k,
			"is_secret":             m["is_secret"] == true,
			"available_at_build":    m["available_at_build"] == true,
			"available_in_previews": m["available_in_previews"] == true,
		}
		if m["is_secret"] != true {
			if val, ok := m["value_preview"].(string); ok {
				entry["value"] = val
			} else if val, ok := m["value"].(string); ok {
				entry["value"] = val
			} else {
				entry["value"] = ""
			}
		}
		out = append(out, entry)
	}
	return out
}

func runComputeDomains(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether compute domains <list|add|delete>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("compute domains "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	switch sub {
	case "list":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("service-id", pos[0]) != nil {
			return errors.New("domains list requires <service-id>")
		}
		c, err := computeClient(fs, cf, deps, "compute:domains/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/compute/services/"+url.PathEscape(pos[0])+"/domains", "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		rows := [][]string{}
		for _, item := range asSlice(resp["data"]) {
			m := asMap(item)
			rows = append(rows, []string{formatVal(m["id"]), formatVal(m["hostname"]), formatVal(m["state"]), formatVal(m["cname_target"])})
		}
		return writeTable(deps.Stdout, []string{"ID", "HOSTNAME", "STATE", "CNAME_TARGET"}, rows)
	case "add":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 || validateID("service-id", pos[0]) != nil {
			return errors.New("domains add requires <service-id> <hostname>")
		}
		key, _ := cf.idempotencyKey(deps, "dom-add")
		c, err := computeClient(fs, cf, deps, "compute:domains/*:create")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/compute/services/"+url.PathEscape(pos[0])+"/domains", key, map[string]any{"hostname": pos[1]}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 || validateID("service-id", pos[0]) != nil || validateID("domain-id", pos[1]) != nil {
			return errors.New("domains delete requires <service-id> <domain-id>")
		}
		key, _ := cf.idempotencyKey(deps, "dom-del")
		c, err := computeClient(fs, cf, deps, "compute:domains/*:delete")
		if err != nil {
			return err
		}
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/compute/services/"+url.PathEscape(pos[0])+"/domains/"+url.PathEscape(pos[1]), key, nil, nil); err != nil {
			return err
		}
		_, err = fmt.Fprintf(deps.Stdout, "Deleted domain %s\n", pos[1])
		return err
	default:
		return fmt.Errorf("unknown domains subcommand %q", sub)
	}
}

func runComputeBindings(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether compute bindings <list|add|delete>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("compute bindings "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	switch sub {
	case "list":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("service-id", pos[0]) != nil {
			return errors.New("bindings list requires <service-id>")
		}
		c, err := computeClient(fs, cf, deps, "compute:bindings/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/compute/services/"+url.PathEscape(pos[0])+"/bindings", "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		rows := [][]string{}
		for _, item := range asSlice(resp["data"]) {
			m := asMap(item)
			rows = append(rows, []string{formatVal(m["id"]), formatVal(m["target_platform"]), formatVal(m["target_resource_id"]), formatVal(m["status"])})
		}
		return writeTable(deps.Stdout, []string{"ID", "PLATFORM", "RESOURCE", "STATUS"}, rows)
	case "add":
		platform := fs.String("platform", "", "Target platform (db, kv, storage, events, notifications, webhooks)")
		resourceID := fs.String("resource", "", "Target resource ID")
		inheritPreviews := fs.Bool("inherit-in-previews", false, "Allow preview environments to inherit this non-DB binding")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("service-id", pos[0]) != nil || strings.TrimSpace(*platform) == "" || strings.TrimSpace(*resourceID) == "" {
			return errors.New("bindings add requires <service-id> --platform <p> --resource <id>")
		}
		key, _ := cf.idempotencyKey(deps, "bnd-add")
		c, err := computeClient(fs, cf, deps, "compute:bindings/*:create")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/compute/services/"+url.PathEscape(pos[0])+"/bindings", key, map[string]any{
			"target_platform":     strings.TrimSpace(*platform),
			"target_resource_id":  strings.TrimSpace(*resourceID),
			"inherit_in_previews": *inheritPreviews,
		}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 || validateID("service-id", pos[0]) != nil || validateID("binding-id", pos[1]) != nil {
			return errors.New("bindings delete requires <service-id> <binding-id>")
		}
		key, _ := cf.idempotencyKey(deps, "bnd-del")
		c, err := computeClient(fs, cf, deps, "compute:bindings/*:delete")
		if err != nil {
			return err
		}
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/compute/services/"+url.PathEscape(pos[0])+"/bindings/"+url.PathEscape(pos[1]), key, nil, nil); err != nil {
			return err
		}
		_, err = fmt.Fprintf(deps.Stdout, "Deleted binding %s\n", pos[1])
		return err
	default:
		return fmt.Errorf("unknown bindings subcommand %q", sub)
	}
}

func runComputeSource(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether compute source <get|set> <service-id> ...")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("compute source "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	switch sub {
	case "get":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("service-id", pos[0]) != nil {
			return errors.New("source get requires <service-id>")
		}
		c, err := computeClient(fs, cf, deps, "compute:services/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/compute/services/"+url.PathEscape(pos[0])+"/source", "", nil, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	case "set":
		sourceKind := fs.String("kind", "git_push", "Source kind (git_push, github, cli_upload, image)")
		branch := fs.String("branch", "main", "Branch name")
		builder := fs.String("builder", "auto", "Builder kind (auto, dockerfile, railpack, nixpacks)")
		outputDir := fs.String("output-dir", "", "Static site output directory")
		previewEnabled := fs.Bool("preview-enabled", false, "Enable PR previews")
		previewDB := fs.Bool("preview-db-branching", false, "Enable auto DB branching for PR previews")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("service-id", pos[0]) != nil {
			return errors.New("source set requires <service-id>")
		}
		body := map[string]any{
			"source_kind":  strings.TrimSpace(*sourceKind),
			"branch":       strings.TrimSpace(*branch),
			"builder_kind": strings.TrimSpace(*builder),
		}
		if cf.flagWasSet(fs, "output-dir") {
			body["output_dir"] = strings.TrimSpace(*outputDir)
		}
		if cf.flagWasSet(fs, "preview-enabled") {
			body["preview_enabled"] = *previewEnabled
		}
		if cf.flagWasSet(fs, "preview-db-branching") {
			body["preview_db_branching"] = *previewDB
		}
		key, _ := cf.idempotencyKey(deps, "src-put")
		c, err := computeClient(fs, cf, deps, "compute:services/*:update")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPut, "/v1/compute/services/"+url.PathEscape(pos[0])+"/source", key, body, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	default:
		return fmt.Errorf("unknown source subcommand %q", sub)
	}
}

func runComputeGit(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] != "init" {
		return errors.New("usage: aether compute git init <service-id> [--transport https|ssh] [--remote aether] [--apply]")
	}
	fs := flag.NewFlagSet("compute git init", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	transport := fs.String("transport", "https", "Preferred remote transport (https or ssh)")
	remoteName := fs.String("remote", "aether", "Git remote name")
	apply := fs.Bool("apply", false, "Run `git remote add` locally")
	pos, err := parseFlagsInterleaved(fs, args[1:])
	if err != nil {
		return err
	}
	if len(pos) != 1 || validateID("service-id", pos[0]) != nil {
		return errors.New("git init requires <service-id>")
	}
	if err := validateSafeSegment("remote", strings.TrimSpace(*remoteName)); err != nil {
		return err
	}
	c, err := computeClient(fs, cf, deps, "compute:services/*:read")
	if err != nil {
		return err
	}
	var resp map[string]any
	if err := c.DoJSON(ctx, http.MethodGet, "/v1/compute/services/"+url.PathEscape(pos[0])+"/source", "", nil, &resp); err != nil {
		return err
	}
	d := asMap(resp["data"])
	httpsURL := formatVal(d["git_remote_https_url"])
	sshURL := formatVal(d["git_remote_ssh_url"])
	selected := httpsURL
	if strings.EqualFold(*transport, "ssh") {
		selected = sshURL
	}
	fmt.Fprintf(deps.Stdout, "HTTPS remote: %s\nSSH remote:   %s\n", httpsURL, sshURL)
	if *apply && selected != "-" {
		return deps.RunCmd(ctx, nil, deps.Stdout, deps.Stderr, "git", "remote", "add", strings.TrimSpace(*remoteName), selected)
	}
	return nil
}

func runComputeSSHKeys(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether compute ssh-keys <list|add|delete>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("compute ssh-keys "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	switch sub {
	case "list":
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		c, err := computeClient(fs, cf, deps, "compute:git/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/compute/git/ssh-keys", "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		rows := [][]string{}
		for _, item := range asSlice(resp["data"]) {
			m := asMap(item)
			rows = append(rows, []string{formatVal(m["id"]), formatVal(m["name"]), formatVal(m["algorithm"]), formatVal(m["fingerprint_sha256"])})
		}
		return writeTable(deps.Stdout, []string{"ID", "NAME", "ALGO", "FINGERPRINT"}, rows)
	case "add":
		pub := fs.String("public-key", "", "OpenSSH public key")
		pubFile := fs.String("public-key-file", "", "Path to OpenSSH public key file")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("ssh-keys add requires <name>")
		}
		keyVal := strings.TrimSpace(*pub)
		if keyVal == "" && strings.TrimSpace(*pubFile) != "" {
			raw, err := os.ReadFile(strings.TrimSpace(*pubFile))
			if err != nil {
				return err
			}
			keyVal = strings.TrimSpace(string(raw))
		}
		if keyVal == "" {
			return errors.New("ssh-keys add requires --public-key or --public-key-file")
		}
		key, _ := cf.idempotencyKey(deps, "ssh-add")
		c, err := computeClient(fs, cf, deps, "compute:git/*:manage")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/compute/git/ssh-keys", key, map[string]any{"name": pos[0], "public_key": keyVal}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("key-id", pos[0]) != nil {
			return errors.New("ssh-keys delete requires <key-id>")
		}
		key, _ := cf.idempotencyKey(deps, "ssh-del")
		c, err := computeClient(fs, cf, deps, "compute:git/*:manage")
		if err != nil {
			return err
		}
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/compute/git/ssh-keys/"+url.PathEscape(pos[0]), key, nil, nil); err != nil {
			return err
		}
		_, err = fmt.Fprintf(deps.Stdout, "Deleted SSH key %s\n", pos[0])
		return err
	default:
		return fmt.Errorf("unknown ssh-keys subcommand %q", sub)
	}
}

func runComputeBuilds(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether compute builds <list|get|logs|cancel>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("compute builds "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	switch sub {
	case "list":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("service-id", pos[0]) != nil {
			return errors.New("builds list requires <service-id>")
		}
		c, err := computeClient(fs, cf, deps, "compute:builds/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/compute/services/"+url.PathEscape(pos[0])+"/builds", "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		rows := [][]string{}
		for _, item := range asSlice(resp["data"]) {
			m := asMap(item)
			rows = append(rows, []string{formatVal(m["id"]), formatVal(m["status"]), formatVal(m["trigger_kind"]), formatVal(m["builder_kind"]), formatVal(m["branch"])})
		}
		return writeTable(deps.Stdout, []string{"ID", "STATUS", "TRIGGER", "BUILDER", "BRANCH"}, rows)
	case "get":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 || validateID("service-id", pos[0]) != nil || validateID("build-id", pos[1]) != nil {
			return errors.New("builds get requires <service-id> <build-id>")
		}
		c, err := computeClient(fs, cf, deps, "compute:builds/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/compute/services/"+url.PathEscape(pos[0])+"/builds/"+url.PathEscape(pos[1]), "", nil, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	case "logs":
		follow := fs.Bool("follow", false, "Stream logs via SSE")
		limit := fs.Int("limit", 200, "Max lines")
		since := fs.String("since", "", "RFC3339 lower bound")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 || validateID("service-id", pos[0]) != nil || validateID("build-id", pos[1]) != nil {
			return errors.New("builds logs requires <service-id> <build-id>")
		}
		c, err := computeClient(fs, cf, deps, "compute:builds/*:read")
		if err != nil {
			return err
		}
		return c.StreamLogs(ctx, "/v1/compute/services/"+url.PathEscape(pos[0])+"/builds/"+url.PathEscape(pos[1])+"/logs", *follow, *limit, *since, deps.Stdout)
	case "cancel":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 || validateID("service-id", pos[0]) != nil || validateID("build-id", pos[1]) != nil {
			return errors.New("builds cancel requires <service-id> <build-id>")
		}
		key, _ := cf.idempotencyKey(deps, "bld-cancel")
		c, err := computeClient(fs, cf, deps, "compute:builds/*:manage")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/compute/services/"+url.PathEscape(pos[0])+"/builds/"+url.PathEscape(pos[1])+"/cancel", key, struct{}{}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	default:
		return fmt.Errorf("unknown builds subcommand %q", sub)
	}
}

func runComputeStaticReleases(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether compute static-releases <list|get|rollback>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("compute static-releases "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	switch sub {
	case "list":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("service-id", pos[0]) != nil {
			return errors.New("static-releases list requires <service-id>")
		}
		c, err := computeClient(fs, cf, deps, "compute:revisions/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/compute/services/"+url.PathEscape(pos[0])+"/static-releases", "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		rows := [][]string{}
		for _, item := range asSlice(resp["data"]) {
			m := asMap(item)
			rows = append(rows, []string{formatVal(m["id"]), formatVal(m["status"]), formatVal(m["pin_status"]), formatVal(m["file_count"]), formatVal(m["total_bytes"]), formatVal(m["manifest_sha256"])})
		}
		return writeTable(deps.Stdout, []string{"ID", "STATUS", "PIN", "FILES", "BYTES", "MANIFEST_SHA256"}, rows)
	case "get":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 || validateID("service-id", pos[0]) != nil || validateID("release-id", pos[1]) != nil {
			return errors.New("static-releases get requires <service-id> <release-id>")
		}
		c, err := computeClient(fs, cf, deps, "compute:revisions/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/compute/services/"+url.PathEscape(pos[0])+"/static-releases/"+url.PathEscape(pos[1]), "", nil, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	case "rollback":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 || validateID("service-id", pos[0]) != nil || validateID("release-id", pos[1]) != nil {
			return errors.New("static-releases rollback requires <service-id> <release-id>")
		}
		key, _ := cf.idempotencyKey(deps, "srel-rb")
		c, err := computeClient(fs, cf, deps, "compute:deployments/*:create")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/compute/services/"+url.PathEscape(pos[0])+"/static-releases/"+url.PathEscape(pos[1])+"/rollback", key, struct{}{}, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		_, err = fmt.Fprintf(deps.Stdout, "Rolled back %s to static release %s\n", pos[0], pos[1])
		return err
	default:
		return fmt.Errorf("unknown static-releases subcommand %q", sub)
	}
}

func runComputePreviews(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether compute previews <list|get|create|delete|reset-db>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("compute previews "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	switch sub {
	case "list":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("service-id", pos[0]) != nil {
			return errors.New("previews list requires <service-id>")
		}
		c, err := computeClient(fs, cf, deps, "compute:previews/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/compute/services/"+url.PathEscape(pos[0])+"/previews", "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		rows := [][]string{}
		for _, item := range asSlice(resp["data"]) {
			m := asMap(item)
			rows = append(rows, []string{formatVal(m["id"]), formatVal(m["pr_number"]), formatVal(m["head_branch"]), formatVal(m["status"]), formatVal(m["preview_url"]), formatVal(m["db_branch_instance_id"])})
		}
		return writeTable(deps.Stdout, []string{"ID", "PR", "BRANCH", "STATUS", "URL", "DB_BRANCH"}, rows)
	case "get":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 || validateID("service-id", pos[0]) != nil || validateID("preview-id", pos[1]) != nil {
			return errors.New("previews get requires <service-id> <preview-id>")
		}
		c, err := computeClient(fs, cf, deps, "compute:previews/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/compute/services/"+url.PathEscape(pos[0])+"/previews/"+url.PathEscape(pos[1]), "", nil, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	case "create":
		branch := fs.String("branch", "", "Head branch name")
		pr := fs.Int("pr", 0, "PR number")
		title := fs.String("title", "", "PR title")
		ttl := fs.Int("ttl-hours", 0, "TTL hours (1..168)")
		dbBranching := fs.Bool("db-branching", false, "Provision isolated DB branch")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("service-id", pos[0]) != nil || strings.TrimSpace(*branch) == "" {
			return errors.New("previews create requires <service-id> --branch <branch>")
		}
		body := map[string]any{"head_branch": strings.TrimSpace(*branch)}
		if *pr > 0 {
			body["pr_number"] = *pr
		}
		if strings.TrimSpace(*title) != "" {
			body["pr_title"] = strings.TrimSpace(*title)
		}
		if *ttl > 0 {
			body["ttl_hours"] = *ttl
		}
		if cf.flagWasSet(fs, "db-branching") {
			body["db_branching"] = *dbBranching
		}
		key, _ := cf.idempotencyKey(deps, "prv-create")
		c, err := computeClient(fs, cf, deps, "compute:previews/*:manage")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/compute/services/"+url.PathEscape(pos[0])+"/previews", key, body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		d := asMap(resp["data"])
		_, err = fmt.Fprintf(deps.Stdout, "Created preview %s (status=%s, url=%s)\n", formatVal(d["id"]), formatVal(d["status"]), formatVal(d["preview_url"]))
		return err
	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 || validateID("service-id", pos[0]) != nil || validateID("preview-id", pos[1]) != nil {
			return errors.New("previews delete requires <service-id> <preview-id>")
		}
		key, _ := cf.idempotencyKey(deps, "prv-del")
		c, err := computeClient(fs, cf, deps, "compute:previews/*:manage")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/compute/services/"+url.PathEscape(pos[0])+"/previews/"+url.PathEscape(pos[1]), key, nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		_, err = fmt.Fprintf(deps.Stdout, "Deleting preview %s\n", pos[1])
		return err
	case "reset-db":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 || validateID("service-id", pos[0]) != nil || validateID("preview-id", pos[1]) != nil {
			return errors.New("previews reset-db requires <service-id> <preview-id>")
		}
		key, _ := cf.idempotencyKey(deps, "prv-rdb")
		c, err := computeClient(fs, cf, deps, "compute:previews/*:manage")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/compute/services/"+url.PathEscape(pos[0])+"/previews/"+url.PathEscape(pos[1])+"/reset-db", key, struct{}{}, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		d := asMap(resp["data"])
		_, err = fmt.Fprintf(deps.Stdout, "Reset DB for preview %s (db_branch=%s)\n", pos[1], formatVal(d["db_branch_instance_id"]))
		return err
	default:
		return fmt.Errorf("unknown previews subcommand %q", sub)
	}
}

func runComputeRegistryLogin(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("compute registry-login", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	repo := fs.String("repo", "", "Repository scope (<org>/<app>/<service>)")
	actions := fs.String("actions", "pull,push", "Comma-separated actions")
	printToken := fs.Bool("print-token", false, "Print token to stdout")
	dockerBin := fs.String("docker-bin", "docker", "OCI CLI binary")
	if _, err := parseFlagsInterleaved(fs, args); err != nil {
		return err
	}
	c, err := computeClient(fs, cf, deps, "compute:registry/*:write")
	if err != nil {
		return err
	}
	var resp struct {
		Data struct {
			RegistryHost string `json:"registry_host"`
			Token        string `json:"token"`
			ExpiresAt    string `json:"expires_at"`
		} `json:"data"`
	}
	if err := c.DoJSON(ctx, http.MethodPost, "/v1/compute/registry/token", "", map[string]any{
		"repository": strings.TrimSpace(*repo),
		"actions":    splitCSV(*actions),
	}, &resp); err != nil {
		return err
	}
	if resp.Data.Token == "" {
		return errors.New("api returned empty registry token")
	}
	host := nonEmpty(resp.Data.RegistryHost, defaultRegistryHost)
	if *printToken {
		_, err = fmt.Fprintln(deps.Stdout, resp.Data.Token)
		return err
	}
	if err := deps.RunCmd(ctx, strings.NewReader(resp.Data.Token+"\n"), deps.Stdout, deps.Stderr, *dockerBin, "login", host, "--username", "aether", "--password-stdin"); err != nil {
		return err
	}
	_, err = fmt.Fprintf(deps.Stdout, "Logged in to %s (expires %s)\n", host, resp.Data.ExpiresAt)
	return err
}

func runComputePush(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("compute push", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	org := fs.String("org", "", "Organization ID")
	app := fs.String("app", "", "Application ID")
	service := fs.String("service", "", "Service name")
	tag := fs.String("tag", "latest", "Image tag")
	dockerBin := fs.String("docker-bin", "docker", "OCI CLI binary")
	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || strings.TrimSpace(*org) == "" || strings.TrimSpace(*app) == "" || strings.TrimSpace(*service) == "" {
		return errors.New("push requires <local-image> --org <org> --app <app> --service <service>")
	}
	repoPath := fmt.Sprintf("%s/%s/%s", strings.TrimSpace(*org), strings.TrimSpace(*app), strings.TrimSpace(*service))
	c, err := computeClient(fs, cf, deps, "compute:registry/*:write")
	if err != nil {
		return err
	}
	var resp struct {
		Data struct {
			RegistryHost string `json:"registry_host"`
			Token        string `json:"token"`
		} `json:"data"`
	}
	if err := c.DoJSON(ctx, http.MethodPost, "/v1/compute/registry/token", "", map[string]any{
		"repository": repoPath,
		"actions":    []string{"pull", "push"},
	}, &resp); err != nil {
		return err
	}
	host := nonEmpty(resp.Data.RegistryHost, defaultRegistryHost)
	targetRef := fmt.Sprintf("%s/%s:%s", host, repoPath, strings.TrimSpace(*tag))
	if err := deps.RunCmd(ctx, strings.NewReader(resp.Data.Token+"\n"), deps.Stdout, deps.Stderr, *dockerBin, "login", host, "--username", "aether", "--password-stdin"); err != nil {
		return err
	}
	if err := deps.RunCmd(ctx, nil, deps.Stdout, deps.Stderr, *dockerBin, "tag", pos[0], targetRef); err != nil {
		return err
	}
	var pushOut bytes.Buffer
	if err := deps.RunCmd(ctx, nil, io.MultiWriter(deps.Stdout, &pushOut), deps.Stderr, *dockerBin, "push", targetRef); err != nil {
		return err
	}
	fmt.Fprintf(deps.Stdout, "Pushed %s\n", targetRef)
	if m := sha256DigestRegex.FindAllString(strings.ToLower(pushOut.String()), -1); len(m) > 0 {
		fmt.Fprintf(deps.Stdout, "Digest: %s/%s@%s\n", host, repoPath, m[len(m)-1])
	}
	return nil
}

func runComputeLogs(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("compute logs", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	follow := fs.Bool("follow", false, "Stream logs via SSE")
	limit := fs.Int("limit", 200, "Max lines")
	since := fs.String("since", "", "RFC3339 lower bound")
	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || validateID("service-id", pos[0]) != nil {
		return errors.New("compute logs requires <service-id>")
	}
	c, err := computeClient(fs, cf, deps, "compute:logs/*:read")
	if err != nil {
		return err
	}
	return c.StreamLogs(ctx, "/v1/compute/services/"+url.PathEscape(pos[0])+"/logs", *follow, *limit, *since, deps.Stdout)
}

func runComputeRuns(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether compute runs <list|trigger|cancel>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("compute runs "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	switch sub {
	case "list":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("service-id", pos[0]) != nil {
			return errors.New("runs list requires <service-id>")
		}
		c, err := computeClient(fs, cf, deps, "compute:jobs/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/compute/services/"+url.PathEscape(pos[0])+"/runs", "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		rows := [][]string{}
		for _, item := range asSlice(resp["data"]) {
			m := asMap(item)
			rows = append(rows, []string{formatVal(m["id"]), formatVal(m["status"]), formatVal(m["trigger_kind"]), formatVal(m["actual_duration_seconds"])})
		}
		return writeTable(deps.Stdout, []string{"ID", "STATUS", "TRIGGER", "SECONDS"}, rows)
	case "trigger":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("service-id", pos[0]) != nil {
			return errors.New("runs trigger requires <service-id>")
		}
		key, _ := cf.idempotencyKey(deps, "run-trig")
		c, err := computeClient(fs, cf, deps, "compute:jobs/*:execute")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/compute/services/"+url.PathEscape(pos[0])+"/runs", key, struct{}{}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	case "cancel":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 || validateID("service-id", pos[0]) != nil || validateID("run-id", pos[1]) != nil {
			return errors.New("runs cancel requires <service-id> <run-id>")
		}
		key, _ := cf.idempotencyKey(deps, "run-cancel")
		c, err := computeClient(fs, cf, deps, "compute:jobs/*:manage")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/compute/services/"+url.PathEscape(pos[0])+"/runs/"+url.PathEscape(pos[1])+"/cancel", key, struct{}{}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	default:
		return fmt.Errorf("unknown runs subcommand %q", sub)
	}
}
