package main

func evidenceSize(lines []string) int {
	var total int
	for _, line := range lines {
		total += len(line) + 1
	}
	return total
}

// Split on evidence records and balance the remaining bytes across the requested batches.
func distributeEvidence(lines []string, batches int) [][]string {
	batches = min(batches, len(lines))
	total := evidenceSize(lines)
	result := make([][]string, 0, batches)
	for batches > 1 {
		target := total / batches
		n, size := 1, len(lines[0])+1
		for n < len(lines)-(batches-1) && size+len(lines[n])+1 <= target {
			size += len(lines[n]) + 1
			n++
		}
		result = append(result, lines[:n])
		lines, total, batches = lines[n:], total-size, batches-1
	}
	return append(result, lines)
}
