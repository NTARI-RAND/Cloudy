package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"

	"github.com/NTARI-RAND/sohocloud-protocol/listing"
)

// capacity is what the node advertises in its listing. The coordinator places
// a job only on a node whose listing is big enough, so a node that advertises
// nothing is never given work. Until the hardware-sampling port lands, the
// agent detects CPUs (all platforms) and memory (Linux, from /proc/meminfo);
// each can be set by flag, and a flag always wins. Disk is advertised only
// when set: nothing here measures free space yet.
func capacity(vcpus, memMB, diskMB int, meminfo func() (io.ReadCloser, error)) (listing.Capacity, error) {
	if vcpus < 0 || memMB < 0 || diskMB < 0 {
		return listing.Capacity{}, fmt.Errorf("-vcpus, -mem-mb and -disk-mb must not be negative")
	}
	c := listing.Capacity{VCPUs: vcpus, MemMB: memMB, DiskMB: diskMB}
	if c.VCPUs == 0 {
		c.VCPUs = runtime.NumCPU()
	}
	if c.MemMB == 0 && meminfo != nil {
		if r, err := meminfo(); err == nil {
			c.MemMB = memTotalMB(r)
			r.Close()
		}
	}
	return c, nil
}

// memTotalMB reads MemTotal (in kB) from /proc/meminfo-formatted text; 0 if
// it is not there.
func memTotalMB(r io.Reader) int {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 2 && f[0] == "MemTotal:" {
			kb, err := strconv.Atoi(f[1])
			if err != nil || kb < 0 {
				return 0
			}
			return kb / 1024
		}
	}
	return 0
}

func procMeminfo() (io.ReadCloser, error) { return os.Open("/proc/meminfo") }
