package main

import (
	"os"
	"path/filepath"
)

type portablePaths struct {
	input         string
	tools         string
	reports       string
	legacyReports string
}

func portableDirectories(root string, overrides portablePaths) (portablePaths, error) {
	paths := portablePaths{
		input: filepath.Join(root, "input"), tools: filepath.Join(root, "tools"),
		reports: filepath.Join(root, "reports"),
	}
	if setupAudit {
		paths.input = root
		if overrides.reports == "" {
			paths.legacyReports = filepath.Join(root, "report")
		}
	}
	for _, entry := range []struct {
		fallback *string
		override string
	}{
		{&paths.input, overrides.input},
		{&paths.tools, overrides.tools},
		{&paths.reports, overrides.reports},
	} {
		if entry.override != "" {
			resolved, err := filepath.Abs(entry.override)
			if err != nil {
				return portablePaths{}, err
			}
			*entry.fallback = resolved
		}
	}
	return paths, nil
}

func locatePortable(overrides portablePaths) (portablePaths, error) {
	executable, err := os.Executable()
	if err != nil {
		return portablePaths{}, err
	}
	return portableDirectories(filepath.Dir(executable), overrides)
}
