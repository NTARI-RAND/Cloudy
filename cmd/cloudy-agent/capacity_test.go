package main

import (
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"
)

func meminfo(s string) func() (io.ReadCloser, error) {
	return func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(s)), nil }
}

// A node must advertise its size, or the coordinator never gives it work
// (found in the server1 rehearsal: a 0-CPU listing was refused every job).
func TestCapacity_DetectedAndOverridden(t *testing.T) {
	c, err := capacity(0, 0, 0, meminfo("MemTotal:       16303512 kB\nMemFree:        12000000 kB\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.VCPUs != runtime.NumCPU() || c.MemMB != 15921 || c.DiskMB != 0 {
		t.Errorf("detected = %+v; want %d CPUs, 15921 MB, no disk", c, runtime.NumCPU())
	}
	c, _ = capacity(2, 4096, 20480, meminfo("MemTotal: 999 kB\n"))
	if c.VCPUs != 2 || c.MemMB != 4096 || c.DiskMB != 20480 {
		t.Errorf("flags = %+v; want the flags to win", c)
	}
	c, _ = capacity(0, 0, 0, func() (io.ReadCloser, error) { return nil, errors.New("no /proc") })
	if c.VCPUs == 0 || c.MemMB != 0 {
		t.Errorf("no meminfo = %+v; want CPUs detected, memory 0", c)
	}
	if _, err := capacity(-1, 0, 0, nil); err == nil {
		t.Error("negative CPUs accepted")
	}
}
