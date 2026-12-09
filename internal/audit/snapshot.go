package audit

import (
	"bytes"
	"encoding/binary"
	"encoding/csv"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

type Entry struct {
	Location string   `json:"location"`
	Name     string   `json:"entry"`
	Category string   `json:"category"`
	Image    string   `json:"image_path"`
	Launch   string   `json:"launch_string"`
	Signer   string   `json:"signer"`
	Enabled  string   `json:"enabled,omitempty"`
	SHA256   string   `json:"sha256,omitempty"`
	Raw      []string `json:"raw"`
}

type entryKey struct{ location, name string }
type evidence struct{ image, launch, signer, enabled, sha256 string }

func (e Entry) key() entryKey {
	return entryKey{strings.ToLower(e.Location), strings.ToLower(e.Name)}
}

func (e Entry) evidence() evidence {
	return evidence{e.Image, e.Launch, e.Signer, strings.ToLower(e.Enabled), strings.ToLower(e.SHA256)}
}

func decodeSnapshot(raw []byte) (string, error) {
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(raw, []byte{0xff, 0xfe}):
		order, raw = binary.LittleEndian, raw[2:]
	case bytes.HasPrefix(raw, []byte{0xfe, 0xff}):
		order, raw = binary.BigEndian, raw[2:]
	case len(raw) > 1 && raw[1] == 0:
		order = binary.LittleEndian
	}
	if order == nil {
		raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
		if !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 {
			return "", fmt.Errorf("CSV 编码无效，原始字节已保留")
		}
		return string(raw), nil
	}
	if len(raw)%2 != 0 {
		return "", fmt.Errorf("UTF-16 CSV 被截断，原始字节已保留")
	}
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = order.Uint16(raw[i*2:])
	}
	for i := 0; i < len(units); i++ {
		switch value := units[i]; {
		case value >= 0xd800 && value <= 0xdbff:
			if i+1 == len(units) || units[i+1] < 0xdc00 || units[i+1] > 0xdfff {
				return "", fmt.Errorf("UTF-16 CSV 第 %d 个码元无效", i+1)
			}
			i++
		case value == 0 || value >= 0xdc00 && value <= 0xdfff:
			return "", fmt.Errorf("UTF-16 CSV 第 %d 个码元无效", i+1)
		}
	}
	return string(utf16.Decode(units)), nil
}

var fields143 = []string{
	"time", "entry location", "entry", "enabled", "category", "profile",
	"description", "signer", "company", "image path", "version", "launch string",
	"md5", "sha-1", "pesha-1", "pesha-256", "sha-256", "imp",
}

func snapshotColumns(first []string) (map[string]int, bool, error) {
	columns := make(map[string]int, len(first))
	for i, value := range first {
		columns[strings.ToLower(strings.TrimSpace(value))] = i
	}
	_, location := columns["entry location"]
	_, category := columns["category"]
	_, entry := columns["entry"]
	if location || category && entry {
		for _, name := range []string{"entry location", "entry", "category", "image path", "launch string", "signer"} {
			if _, ok := columns[name]; !ok {
				return nil, true, fmt.Errorf("CSV 标题缺少列 %q", name)
			}
		}
		return columns, true, nil
	}
	if len(first) != len(fields143) || first[1] == "" || first[4] == "" {
		return nil, false, fmt.Errorf("首行与 Autorunsc 14.3 的无标题格式不符")
	}
	columns = map[string]int{}
	for i, name := range fields143 {
		columns[name] = i
	}
	return columns, false, nil
}

func parseSnapshot(raw []byte) ([]Entry, error) {
	text, err := decodeSnapshot(raw)
	if err != nil {
		return nil, err
	}
	reader := csv.NewReader(strings.NewReader(text))
	reader.FieldsPerRecord = -1
	first, err := reader.Read()
	if err != nil {
		return nil, fmt.Errorf("CSV 缺少有效首行：%w，原始记录 %q", err, text[:reader.InputOffset()])
	}
	columns, header, err := snapshotColumns(first)
	if err != nil {
		return nil, fmt.Errorf("%w，原始记录 %q", err, first)
	}
	entries := []Entry{}
	row := first
	if header {
		row = nil
	}
	for {
		if row != nil {
			if len(row) != len(first) {
				return nil, fmt.Errorf("CSV 列数异常，期望 %d，实际 %d，原始记录 %q", len(first), len(row), row)
			}
			entry := Entry{
				Location: row[columns["entry location"]], Name: row[columns["entry"]],
				Category: row[columns["category"]], Image: row[columns["image path"]],
				Launch: row[columns["launch string"]], Signer: row[columns["signer"]],
				Raw: row,
			}
			if index, ok := columns["enabled"]; ok {
				entry.Enabled = strings.TrimSpace(row[index])
			}
			if index, ok := columns["sha-256"]; ok {
				entry.SHA256 = strings.TrimSpace(row[index])
			}
			if entry.Location == "" || entry.Category == "" {
				return nil, fmt.Errorf("CSV 记录缺少位置或分类，原始记录 %q", row)
			}
			// Autorunsc emits section rows for scanned locations without an item.
			if entry.Name != "" {
				entries = append(entries, entry)
			}
		}
		offset := reader.InputOffset()
		row, err = reader.Read()
		if err == io.EOF {
			return entries, nil
		}
		if err != nil {
			return nil, fmt.Errorf("CSV 解析失败：%w，原始记录 %q", err, text[offset:reader.InputOffset()])
		}
	}
}

type Modified struct {
	Location string `json:"location"`
	Name     string `json:"entry"`
	Before   Entry  `json:"before"`
	After    Entry  `json:"after"`
}

type Counts struct {
	Added    int `json:"added"`
	Removed  int `json:"removed"`
	Modified int `json:"modified"`
}

type Diff struct {
	Summary  Counts     `json:"summary"`
	Added    []Entry    `json:"added"`
	Removed  []Entry    `json:"removed"`
	Modified []Modified `json:"modified"`
}

func compare(before, after []Entry) Diff {
	type group struct{ before, after []Entry }
	groups := map[entryKey]group{}
	for _, entry := range before {
		key := entry.key()
		value := groups[key]
		value.before = append(value.before, entry)
		groups[key] = value
	}
	for _, entry := range after {
		key := entry.key()
		value := groups[key]
		value.after = append(value.after, entry)
		groups[key] = value
	}
	keys := make([]entryKey, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].location != keys[j].location {
			return keys[i].location < keys[j].location
		}
		return keys[i].name < keys[j].name
	})
	out := Diff{Added: []Entry{}, Removed: []Entry{}, Modified: []Modified{}}
	for _, key := range keys {
		group := groups[key]
		old, newEntries := unmatched(group.before, group.after), unmatched(group.after, group.before)
		pairs := min(len(old), len(newEntries))
		for i := range pairs {
			out.Modified = append(out.Modified, Modified{newEntries[i].Location, newEntries[i].Name, old[i], newEntries[i]})
		}
		out.Removed = append(out.Removed, old[pairs:]...)
		out.Added = append(out.Added, newEntries[pairs:]...)
	}
	out.Summary = Counts{len(out.Added), len(out.Removed), len(out.Modified)}
	return out
}

func unmatched(entries, other []Entry) []Entry {
	matches := make(map[evidence]int)
	for _, entry := range other {
		matches[entry.evidence()]++
	}
	var remaining []Entry
	for _, entry := range entries {
		value := entry.evidence()
		if matches[value] > 0 {
			matches[value]--
			continue
		}
		remaining = append(remaining, entry)
	}
	sort.SliceStable(remaining, func(i, j int) bool {
		a, b := remaining[i].evidence(), remaining[j].evidence()
		if a.image != b.image {
			return a.image < b.image
		}
		if a.launch != b.launch {
			return a.launch < b.launch
		}
		if a.signer != b.signer {
			return a.signer < b.signer
		}
		if a.enabled != b.enabled {
			return a.enabled < b.enabled
		}
		return a.sha256 < b.sha256
	})
	return remaining
}
