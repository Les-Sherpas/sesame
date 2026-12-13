// cmd/sesame/admin.go — replaced in Task 10
package main

import (
	"context"
	"errors"
	"io"
)

func cmdAdmin(context.Context, []string, func(string) string, io.Reader, io.Writer) error {
	return errors.New("sesame admin: not built yet")
}
