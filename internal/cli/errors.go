package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/aetherplatform/aether-cli/internal/client"
)

const (
	ExitOK       = 0
	ExitGeneral  = 1
	ExitUsage    = 2
	ExitAuth     = 3
	ExitNotFound = 4
	ExitConflict = 5
	ExitServer   = 6
)

// ExitError wraps an error with a deterministic process exit code and machine-readable code.
type ExitError struct {
	Code      int
	ErrorCode string
	Err       error
}

func (e *ExitError) Error() string {
	if e == nil || e.Err == nil {
		return ""
	}
	return e.Err.Error()
}

func (e *ExitError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// UsageError constructs a deterministic ExitUsage error.
func UsageError(format string, args ...any) error {
	return &ExitError{
		Code:      ExitUsage,
		ErrorCode: "usage_error",
		Err:       fmt.Errorf(format, args...),
	}
}

func classifyError(err error) (exitCode int, errCode string, status int) {
	if err == nil {
		return ExitOK, "", 0
	}

	var exitErr *ExitError
	if errors.As(err, &exitErr) {
		code := exitErr.ErrorCode
		if code == "" {
			code = defaultErrorCode(exitErr.Code)
		}
		var apiErr *client.APIError
		if errors.As(err, &apiErr) {
			status = apiErr.Status
			if apiErr.Code != "" {
				code = apiErr.Code
			}
		}
		return exitErr.Code, code, status
	}

	var apiErr *client.APIError
	if errors.As(err, &apiErr) {
		code := apiErr.Code
		switch {
		case apiErr.Status == 400:
			if code == "" {
				code = "bad_request"
			}
			return ExitUsage, code, apiErr.Status
		case apiErr.Status == 401 || apiErr.Status == 403:
			if code == "" {
				code = "auth_error"
			}
			return ExitAuth, code, apiErr.Status
		case apiErr.Status == 404:
			if code == "" {
				code = "not_found"
			}
			return ExitNotFound, code, apiErr.Status
		case apiErr.Status == 409 || apiErr.Status == 412 || apiErr.Status == 422 || apiErr.Status == 429:
			if code == "" {
				code = "conflict_or_rate_limited"
			}
			return ExitConflict, code, apiErr.Status
		case apiErr.Status >= 500:
			if code == "" {
				code = "server_error"
			}
			return ExitServer, code, apiErr.Status
		default:
			if code == "" {
				code = "api_error"
			}
			return ExitGeneral, code, apiErr.Status
		}
	}

	var netErr net.Error
	if errors.As(err, &netErr) {
		return ExitServer, "network_error", 0
	}

	msg := strings.ToLower(strings.TrimSpace(err.Error()))
	for _, prefix := range []string{
		"usage:",
		"unknown command",
		"unknown flag",
		"unknown ",
		"flag needs an argument",
		"malformed flag",
		"cannot specify both",
	} {
		if strings.HasPrefix(msg, prefix) {
			return ExitUsage, "usage_error", 0
		}
	}
	if strings.Contains(msg, "requires ") || strings.Contains(msg, "invalid ") {
		return ExitUsage, "usage_error", 0
	}
	if strings.Contains(msg, "unauthorized") || strings.Contains(msg, "forbidden") || strings.Contains(msg, "missing credentials") {
		return ExitAuth, "auth_error", 0
	}

	return ExitGeneral, "error", 0
}

func defaultErrorCode(exitCode int) string {
	switch exitCode {
	case ExitUsage:
		return "usage_error"
	case ExitAuth:
		return "auth_error"
	case ExitNotFound:
		return "not_found"
	case ExitConflict:
		return "conflict_or_rate_limited"
	case ExitServer:
		return "server_error"
	default:
		return "error"
	}
}

// ExitCode maps any CLI error to a deterministic process exit code.
func ExitCode(err error) int {
	code, _, _ := classifyError(err)
	return code
}

// ErrorCode maps any CLI error to a machine-readable error code string.
func ErrorCode(err error) string {
	_, errCode, _ := classifyError(err)
	return errCode
}

// FormatError writes an error to stderr in either structured JSON or human-readable form.
func FormatError(out io.Writer, err error, jsonMode bool) {
	if err == nil || out == nil {
		return
	}
	exitCode, errCode, status := classifyError(err)
	if jsonMode {
		payload := map[string]any{
			"error": map[string]any{
				"code":      errCode,
				"message":   err.Error(),
				"exit_code": exitCode,
				"status":    status,
			},
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		_ = enc.Encode(payload)
		return
	}
	fmt.Fprintf(out, "error: %v\n", err)
}

// WantsJSON detects whether --json or --json=true was passed anywhere before "--".
func WantsJSON(args []string) bool {
	for _, arg := range args {
		if arg == "--" {
			return false
		}
		if arg == "--json" || arg == "-json" || arg == "--json=true" || arg == "-json=true" {
			return true
		}
	}
	return false
}
