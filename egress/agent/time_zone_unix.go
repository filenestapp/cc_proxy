//go:build !windows

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
)

func systemTimeZone() string {
	if target, err := os.Readlink("/etc/localtime"); err == nil {
		_, zone, found := strings.Cut(filepath.Clean(target), "/zoneinfo/")
		if found {
			return zone
		}
	}
	// Some Linux installations copy the zone file instead of using a symlink.
	name, err := os.ReadFile("/etc/timezone")
	if err != nil {
		return ""
	}
	zone := strings.TrimSpace(string(name))
	if !filepath.IsLocal(zone) {
		return ""
	}
	local, localErr := os.ReadFile("/etc/localtime")
	known, knownErr := os.ReadFile(filepath.Join("/usr/share/zoneinfo", zone))
	if localErr == nil && knownErr == nil && bytes.Equal(local, known) {
		return zone
	}
	return ""
}
