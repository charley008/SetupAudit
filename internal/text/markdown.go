package text

import "strings"

// Literal renders paths, names and command lines as Markdown code spans.
func Literal(value string) string {
	value = strings.Join(strings.FieldsFunc(value, func(r rune) bool { return r == '\r' || r == '\n' || r < 32 }), " ")
	if value == "" {
		return "未记录"
	}
	const backtick = "`"
	maxRun, run := 0, 0
	for _, r := range value {
		if string(r) == backtick {
			run++
			maxRun = max(maxRun, run)
		} else {
			run = 0
		}
	}
	fence := strings.Repeat(backtick, maxRun+1)
	return fence + " " + value + " " + fence
}
