package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFileCodeSourceReportsReadErrorBeforeTimeout(t *testing.T) {
	path := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	_, err := fileCodeSource(path, 5*time.Second, io.Discard).Code(ctx)

	var pathErr *os.PathError
	if !errors.As(err, &pathErr) || pathErr.Path != path {
		t.Fatalf("want the read error for %q, got %v", path, err)
	}
	if ctx.Err() != nil {
		t.Fatalf("read error arrived after the deadline: %v", err)
	}
	if !strings.Contains(err.Error(), "verification code file") {
		t.Fatalf("error does not identify the code file: %v", err)
	}
}

func TestFileCodeSourceWaitsForFileToAppear(t *testing.T) {
	path := filepath.Join(t.TempDir(), "code")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	type result struct {
		code string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		code, err := fileCodeSource(path, 10*time.Second, io.Discard).Code(ctx)
		done <- result{code, err}
	}()

	select {
	case got := <-done:
		t.Fatalf("returned before the code file existed: %+v", got)
	case <-time.After(25 * time.Millisecond):
	}
	if err := os.WriteFile(path, []byte("123456\n"), 0600); err != nil {
		t.Fatal(err)
	}

	select {
	case got := <-done:
		if got.err != nil || got.code != "123456" {
			t.Fatalf("want the trimmed verification code, got %+v", got)
		}
	case <-ctx.Done():
		t.Fatal("code file appeared but the source did not return")
	}
}
