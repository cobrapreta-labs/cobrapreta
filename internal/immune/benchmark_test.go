package immune

import (
	"fmt"
	"testing"

	"github.com/cobrapreta-labs/cobrapreta/internal/pheromone"
)

var benchmarkAntibodyScales = []int{0, 128, 512, 1024, 2048}

func buildVerifiedBenchMemory(b *testing.B, targetN int) *Memory {
	b.Helper()
	mem := NewMemory()
	mem.SetMode(ModeEnforce)
	mem.SetMinDistinctSources(1)
	for i := 0; i < targetN; i++ {
		raw := fmt.Sprintf("/api/fuzz?k=${__ab_sig_%04d!(0x%x)}", i, i+1000)
		c := pheromone.Canonicalize(raw)
		_, _ = mem.ObserveHostileMutationFromSource("203.0.113.99", 95, c.Raw, c.Canonical, "bench")
	}
	if got := mem.ActiveCount(); got != targetN {
		b.Fatalf("benchmark antibody activation mismatch: expected %d active antibodies, got %d", targetN, got)
	}
	return mem
}

func BenchmarkImmuneIndexedMatchScalingCleanURL(b *testing.B) {
	clean := pheromone.Canonicalize("GET /api/v1/cooperatives/agua-ize/lots?harvest=2026&page=1&limit=25")
	for _, n := range benchmarkAntibodyScales {
		b.Run(fmt.Sprintf("antibodies=%d", n), func(b *testing.B) {
			mem := buildVerifiedBenchMemory(b, n)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if hit, _ := mem.Match(clean.Canonical, clean.CompactShadow); hit {
					b.Fatal("unexpected false positive")
				}
			}
		})
	}
}

func BenchmarkImmuneIndexedMatchScalingJSONCheckout(b *testing.B) {
	checkout := pheromone.Canonicalize(`POST /api/checkout {"cart_id":"cart_98123","buyer":"Sean O'Connor","items":[{"sku":"COCOA-ST-50KG","qty":4,"unit_price":245.50}]}`)
	for _, n := range benchmarkAntibodyScales {
		b.Run(fmt.Sprintf("antibodies=%d", n), func(b *testing.B) {
			mem := buildVerifiedBenchMemory(b, n)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if hit, _ := mem.Match(checkout.Canonical, checkout.CompactShadow); hit {
					b.Fatal("unexpected false positive")
				}
			}
		})
	}
}
