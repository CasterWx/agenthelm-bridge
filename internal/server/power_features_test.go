package server

import "testing"

func TestCollectTokenUsageLiveAndPricing(t *testing.T) {
	// Pricing sanity check
	cost, saved := calcUsageCost("claude-sonnet-4-5", 1_000_000, 100_000, 1_000_000, 0)
	if cost <= 4.0 || saved <= 2.0 {
		t.Fatalf("unexpected pricing: cost=%f saved=%f", cost, saved)
	}

	u30 := collectTokenUsage(30)
	if u30.WindowDays != 30 {
		t.Fatalf("expected WindowDays=30, got %d", u30.WindowDays)
	}
	if len(u30.DailySeries) != 15 {
		t.Fatalf("expected 15 two-day buckets for 30d window, got %d", len(u30.DailySeries))
	}
	u3 := collectTokenUsageHours(72)
	u7 := collectTokenUsageHours(168)
	t.Logf("3d=%d tokens (%d bars), 7d=%d tokens (%d bars)", u3.TotalTokens, len(u3.DailySeries), u7.TotalTokens, len(u7.DailySeries))
	t.Logf("30d live scan: total=%d in=%d out=%d cacheRead=%d reasoning=%d turns=%d sessions=%d tools=%d hitRate=%.1f%% usd=$%.2f saved=$%.2f models=%d harnesses=%d projects=%d",
		u30.TotalTokens, u30.InputTokens, u30.OutputTokens, u30.CacheReadTokens, u30.ReasoningTokens,
		u30.TurnsToday, u30.SessionsToday, u30.ToolCallsCount, u30.CacheHitRate, u30.EstimatedUSD, u30.CacheSavingsUSD,
		len(u30.ByModel), len(u30.ByHarness), len(u30.ByProject))
	for _, m := range u30.ByModel {
		t.Logf("  model: %s (%s) total=%d turns=%d usd=$%.2f", m.Model, m.Harness, m.TotalTokens, m.Turns, m.EstimatedUSD)
	}
}
