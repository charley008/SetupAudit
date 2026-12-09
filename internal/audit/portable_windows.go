package audit

import (
	"os"
	"path/filepath"
)

type PortablePaths struct {
	Input         string
	Tools         string
	Reports       string
	LegacyReports string
}

func portableDirectories(root string, overrides PortablePaths) (PortablePaths, error) {
	paths := PortablePaths{
		Input: filepath.Join(root, "input"), Tools: filepath.Join(root, "tools"),
		Reports: filepath.Join(root, "reports"),
	}
	if IsSetupAudit {
		paths.Input = root
		if overrides.Reports == "" {
			paths.LegacyReports = filepath.Join(root, "report")
		}
	}
	for _, entry := range []struct {
		fallback *string
		override string
	}{
		{&paths.Input, overrides.Input},
		{&paths.Tools, overrides.Tools},
		{&paths.Reports, overrides.Reports},
	} {
		if entry.override != "" {
			resolved, err := filepath.Abs(entry.override)
			if err != nil {
				return PortablePaths{}, err
			}
			*entry.fallback = resolved
		}
	}
	return paths, nil
}

func LocatePortable(overrides PortablePaths) (PortablePaths, error) {
	executable, err := os.Executable()
	if err != nil {
		return PortablePaths{}, err
	}
	return portableDirectories(filepath.Dir(executable), overrides)
}
