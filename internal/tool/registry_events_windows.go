package tool

import "strings"

func recordAssociationRemoval(counts *map[string]int, path string) {
	_, rest, found := strings.Cut(strings.ToLower(path), `\explorer\fileexts\`)
	if !found {
		return
	}
	ext, tail, _ := strings.Cut(rest, "\\")
	key, _, _ := strings.Cut(tail, "\\")
	if strings.HasPrefix(ext, ".") && (key == "userchoice" || key == "userchoicelatest") {
		if *counts == nil {
			*counts = make(map[string]int)
		}
		(*counts)[ext]++
	}
}
