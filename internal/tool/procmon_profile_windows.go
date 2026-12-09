package tool

import (
	"encoding/binary"
	"unicode/utf16"
)

// Procmon's PMC option and filter record layout is described at:
// https://github.com/eronnen/procmon-parser/blob/main/docs/PMC%20Format.md
const (
	procmonColumnProcessName = 40053
	procmonColumnOperation   = 40055
	procmonColumnDetail      = 40057
	procmonColumnPath        = 40071
	procmonIs                = 0
	procmonBeginsWith        = 4
	procmonEndsWith          = 5
	procmonContains          = 6
	procmonDrop              = 0
	procmonKeep              = 1
)

var procmonRegistryMutations = []string{
	"RegCreateKey", "RegSetValue", "RegDeleteValue", "RegDeleteKey", "RegRenameKey",
	"RegSetKeySecurity", "RegSetInfoKey", "RegLoadKey", "RegUnloadKey",
}

func procmonCaptureProfile(reportDir string, legacyAutorunsc bool) []byte {
	type rule struct {
		column, relation uint32
		action           byte
		value            string
	}
	var rules []rule
	for _, op := range procmonRegistryMutations {
		rules = append(rules, rule{procmonColumnOperation, procmonIs, procmonKeep, op})
	}
	for _, op := range []string{
		"Process Create", "Process Start", "Process Exit",
		"WriteFile", "WriteFile2", "SetEndOfFileInformationFile", "SetAllocationInformationFile",
		"SetRenameInformationFile", "SetRenameInformationEx", "SetRenameInformationExBypassAccessCheck",
		"SetDispositionInformationFile", "SetDispositionInformationEx", "SetLinkInformationFile",
		"TCP Connect", "TCP Reconnect", "TCP Accept",
	} {
		rules = append(rules, rule{procmonColumnOperation, procmonIs, procmonKeep, op})
	}
	for _, name := range []string{"Procmon64.exe", "Procmon64a.exe", "Procmon.exe"} {
		rules = append(rules, rule{procmonColumnProcessName, procmonIs, procmonDrop, name})
	}
	if legacyAutorunsc {
		rules = append(rules, rule{procmonColumnProcessName, procmonIs, procmonDrop, "Autorunsc64.exe"})
	}
	rules = append(rules, rule{procmonColumnDetail, procmonContains, procmonDrop, "KeySetHandleTagsInformation"})
	for _, prefix := range []string{`\Device\NamedPipe`, `\Device\Mailslot`} {
		rules = append(rules, rule{procmonColumnPath, procmonBeginsWith, procmonDrop, prefix})
	}
	for _, suffix := range []string{`\$LogFile`, `\$Mft`, `\$Bitmap`} {
		rules = append(rules, rule{procmonColumnPath, procmonEndsWith, procmonDrop, suffix})
	}
	rules = append(rules, rule{procmonColumnPath, procmonBeginsWith, procmonDrop, reportDir + "\\"})

	number := binary.LittleEndian.AppendUint32
	encoded := number([]byte{1}, uint32(len(rules)))
	for _, rule := range rules {
		value := procmonUTF16(rule.value)
		encoded = number(encoded, rule.column)
		encoded = number(encoded, rule.relation)
		encoded = append(encoded, rule.action)
		encoded = number(encoded, uint32(len(value)))
		encoded = append(encoded, value...)
		encoded = append(encoded, 0, 0, 0, 0, 0, 0, 0, 0)
	}
	var profile []byte
	for _, option := range []struct {
		name string
		data []byte
	}{
		{"AdvancedMode", number(nil, 0)},
		{"Profiling", number(nil, 0)},
		{"DestructiveFilter", number(nil, 1)},
		{"FilterRules", encoded},
	} {
		name := procmonUTF16(option.name)
		const headerSize = 16
		offset := uint32(headerSize + len(name))
		profile = number(profile, offset+uint32(len(option.data)))
		profile = number(profile, headerSize)
		profile = number(profile, offset)
		profile = number(profile, uint32(len(option.data)))
		profile = append(profile, name...)
		profile = append(profile, option.data...)
	}
	return profile
}

func procmonUTF16(value string) []byte {
	var data []byte
	for _, unit := range utf16.Encode([]rune(value)) {
		data = binary.LittleEndian.AppendUint16(data, unit)
	}
	return append(data, 0, 0)
}
