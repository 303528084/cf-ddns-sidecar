package engine

import (
	"fmt"
	"sort"
	"testing"
)

func BenchmarkParseNativeCandidate600(b *testing.B) {
	lines := make([]string, 600)
	for i := range lines {
		lines[i] = fmt.Sprintf("104.16.%d.%d:443#US", i/250, i%250)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, s := range lines {
			_, _ = parseNativeCandidate(s)
		}
	}
}

func BenchmarkNativeScoreSort600(b *testing.B) {
	cands := make([]nativeCandidate, 600)
	idx := make([]int, len(cands))
	for i := range cands {
		cands[i].smoothSpeed = float64(i % 700)
		cands[i].smoothDelay = float64(i % 100)
		cands[i].smoothJitter = float64(i % 5)
		cands[i].success = 2
		cands[i].samples = 2
		idx[i] = i
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sort.SliceStable(idx, func(a, b int) bool {
			return nativeScore(cands[idx[a]]) > nativeScore(cands[idx[b]])
		})
	}
}
