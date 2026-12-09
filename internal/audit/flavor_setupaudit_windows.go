//go:build setupaudit || reviewsetup

package audit

import "time"

const IsSetupAudit = true
const AppName = "SetupAudit"

const legacyMetadataScript = ""

func legacySnapshots(string, string, auditMetadata, *Findings, map[string]time.Duration, func(string)) func() {
	return nil
}
