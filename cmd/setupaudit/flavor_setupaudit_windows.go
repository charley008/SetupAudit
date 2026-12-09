//go:build setupaudit || reviewsetup

package main

import "time"

const setupAudit = true
const auditAppName = "SetupAudit"

const legacyMetadataScript = ""

func legacySnapshots(string, string, auditMetadata, *Findings, map[string]time.Duration, func(string)) func() {
	return nil
}
