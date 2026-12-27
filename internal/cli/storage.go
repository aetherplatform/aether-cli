package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/aetherplatform/aether-cli/internal/client"
)

const storageAudience = "aether-storage"

func storageClient(fs *flag.FlagSet, cf CommonFlags, deps Deps, scope string) (*client.Client, error) {
	c, _, err := buildPlatformClient(fs, cf, deps, "storage", storageAudience, scope, false)
	return c, err
}

func runStorage(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether storage <command> [flags]

Commands:
  namespaces   list, get, create
  usage        Show namespace storage usage
  upload       <file> --namespace <ns-id> --key <logical-key> [--content-type <mime>]
  download     <object-id> [--output <path>]
  objects      get <object-id>, delete <object-id>, restore <object-id>, search [--query <q>]`)
		return nil
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "namespaces":
		return runStorageNamespaces(ctx, rest, deps)
	case "usage":
		fs := flag.NewFlagSet("storage usage", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		c, err := storageClient(fs, cf, deps, "storage:usage/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/storage/usage", "", nil, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	case "upload":
		return runStorageUpload(ctx, rest, deps)
	case "download":
		return runStorageDownload(ctx, rest, deps)
	case "objects":
		return runStorageObjects(ctx, rest, deps)
	default:
		return fmt.Errorf("unknown storage subcommand %q", sub)
	}
}

func runStorageNamespaces(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether storage namespaces <list|get|create>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("storage namespaces "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	switch sub {
	case "list":
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		c, err := storageClient(fs, cf, deps, "storage:namespaces/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/storage/namespaces", "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		items := asSlice(resp["data"])
		if items == nil {
			items = asSlice(resp["namespaces"])
		}
		rows := [][]string{}
		for _, item := range items {
			m := asMap(item)
			rows = append(rows, []string{formatVal(m["id"]), formatVal(m["name"]), formatVal(m["status"])})
		}
		return writeTable(deps.Stdout, []string{"ID", "NAME", "STATUS"}, rows)
	case "get":
		return runSingleGet(ctx, fs, cf, rest, deps, "storage", storageAudience, "storage:namespaces/*:read", "namespace-id", "/v1/storage/namespaces/")
	case "create":
		name := fs.String("name", "", "Namespace name")
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		if strings.TrimSpace(*name) == "" {
			return errors.New("storage namespaces create requires --name")
		}
		key, _ := cf.idempotencyKey(deps, "st-ns")
		c, err := storageClient(fs, cf, deps, "storage:namespaces/*:manage")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/storage/namespaces", key, map[string]any{"name": strings.TrimSpace(*name)}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	default:
		return fmt.Errorf("unknown storage namespaces subcommand %q", sub)
	}
}

func runStorageUpload(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("storage upload", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	nsID := fs.String("namespace", "", "Target namespace ID")
	logicalKey := fs.String("key", "", "Logical object key")
	contentType := fs.String("content-type", "application/octet-stream", "MIME content type")
	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || strings.TrimSpace(*nsID) == "" || strings.TrimSpace(*logicalKey) == "" {
		return errors.New("storage upload requires <file> --namespace <ns-id> --key <logical-key>")
	}
	filePath := pos[0]
	data, err := os.ReadFile(filePath)
	if err != nil {
		return err
	}
	c, err := storageClient(fs, cf, deps, "storage:objects/*:create")
	if err != nil {
		return err
	}

	// Step 1: create upload intent
	intentKey, _ := cf.idempotencyKey(deps, "st-upl")
	var intentResp struct {
		UploadID  string `json:"upload_id"`
		UploadURL string `json:"upload_url"`
		Data      struct {
			UploadID  string `json:"upload_id"`
			UploadURL string `json:"upload_url"`
		} `json:"data"`
	}
	if err := c.DoJSON(ctx, http.MethodPost, "/v1/storage/upload-intents", intentKey, map[string]any{
		"namespace_id":  strings.TrimSpace(*nsID),
		"logical_key":   strings.TrimSpace(*logicalKey),
		"filename":      filepath.Base(filePath),
		"content_type":  strings.TrimSpace(*contentType),
		"expected_size": int64(len(data)),
	}, &intentResp); err != nil {
		return err
	}
	uplID := nonEmpty(intentResp.UploadID, intentResp.Data.UploadID)
	uplURL := nonEmpty(intentResp.UploadURL, intentResp.Data.UploadURL)
	if uplID == "" || uplURL == "" {
		return errors.New("upload-intents response missing upload_id or upload_url")
	}

	// Step 2: direct presigned PUT
	if err := c.PutBinary(ctx, uplURL, data, strings.TrimSpace(*contentType), nil); err != nil {
		return fmt.Errorf("presigned upload: %w", err)
	}

	// Step 3: complete upload
	completeKey, _ := cf.idempotencyKey(deps, "st-comp")
	var compResp map[string]any
	if err := c.DoJSON(ctx, http.MethodPost, "/v1/storage/uploads/"+url.PathEscape(uplID)+"/complete", completeKey, struct{}{}, &compResp); err != nil {
		return err
	}
	return writeJSON(deps.Stdout, compResp)
}

func runStorageDownload(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("storage download", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	outputPath := fs.String("output", "", "Destination file path (defaults to stdout)")
	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || validateID("object-id", pos[0]) != nil {
		return errors.New("storage download requires <object-id>")
	}
	c, err := storageClient(fs, cf, deps, "storage:objects/*:share")
	if err != nil {
		return err
	}

	var intentResp struct {
		DownloadURL string `json:"download_url"`
		URL         string `json:"url"`
		Data        struct {
			DownloadURL string `json:"download_url"`
			URL         string `json:"url"`
		} `json:"data"`
	}
	if err := c.DoJSON(ctx, http.MethodGet, "/v1/storage/objects/"+url.PathEscape(pos[0])+"/download-intent", "", nil, &intentResp); err != nil {
		return err
	}
	dlURL := nonEmpty(intentResp.DownloadURL, intentResp.URL)
	if dlURL == "" {
		dlURL = nonEmpty(intentResp.Data.DownloadURL, intentResp.Data.URL)
	}
	if dlURL == "" {
		return errors.New("download-intent response missing download_url")
	}

	if strings.TrimSpace(*outputPath) == "" {
		_, err = c.GetBinary(ctx, dlURL, deps.Stdout)
		return err
	}
	f, err := os.Create(strings.TrimSpace(*outputPath))
	if err != nil {
		return err
	}
	n, dlErr := c.GetBinary(ctx, dlURL, f)
	closeErr := f.Close()
	if dlErr != nil {
		return dlErr
	}
	if closeErr != nil {
		return closeErr
	}
	_, err = fmt.Fprintf(deps.Stdout, "Downloaded %d bytes to %s\n", n, strings.TrimSpace(*outputPath))
	return err
}

func runStorageObjects(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether storage objects <get|delete|restore|search>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("storage objects "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	switch sub {
	case "get":
		return runSingleGet(ctx, fs, cf, rest, deps, "storage", storageAudience, "storage:objects/*:read", "object-id", "/v1/storage/objects/")
	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("object-id", pos[0]) != nil {
			return errors.New("objects delete requires <object-id>")
		}
		key, _ := cf.idempotencyKey(deps, "st-del")
		c, err := storageClient(fs, cf, deps, "storage:objects/*:delete")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/storage/objects/"+url.PathEscape(pos[0]), key, nil, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	case "restore":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("object-id", pos[0]) != nil {
			return errors.New("objects restore requires <object-id>")
		}
		key, _ := cf.idempotencyKey(deps, "st-rst")
		c, err := storageClient(fs, cf, deps, "storage:objects/*:update")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/storage/objects/"+url.PathEscape(pos[0])+"/restore", key, struct{}{}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	case "search":
		q := fs.String("query", "", "Search query string")
		ns := fs.String("namespace", "", "Optional namespace ID")
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		query := url.Values{}
		if strings.TrimSpace(*q) != "" {
			query.Set("q", strings.TrimSpace(*q))
		}
		if strings.TrimSpace(*ns) != "" {
			query.Set("namespace_id", strings.TrimSpace(*ns))
		}
		path := "/v1/storage/objects/search"
		if enc := query.Encode(); enc != "" {
			path += "?" + enc
		}
		c, err := storageClient(fs, cf, deps, "storage:objects/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, path, "", nil, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	default:
		return fmt.Errorf("unknown storage objects subcommand %q", sub)
	}
}
