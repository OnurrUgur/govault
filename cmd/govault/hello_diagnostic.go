package main

import (
	"errors"
	"fmt"
	"syscall"
	"time"
)

// Never format the error itself: provider and filesystem errors may include identifiers.
func helloDiagnosticLine(step string, err error) string {
	switch step {
	case "cleanup", "identity", "create-key", "publish", "unlock", "hook":
	default:
		step = "unknown"
	}
	line := time.Now().UTC().Format(time.RFC3339) + " step=" + step
	var status syscall.Errno
	if errors.As(err, &status) {
		line += fmt.Sprintf(" status=0x%08X", uint32(status))
	}
	return line + "\n"
}
