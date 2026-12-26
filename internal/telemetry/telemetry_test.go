package telemetry

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestTelemetryHubConcurrencyAndSSE(t *testing.T) {
	hub := NewHub(10, BrainProceduralNative)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sub := hub.Subscribe(ctx)

	// Receive initial snapshot frame.
	select {
	case initFrame := <-sub:
		if len(initFrame) == 0 {
			t.Fatal("expected non-empty initial SSE snapshot")
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for initial SSE frame")
	}

	var wg sync.WaitGroup
	for i := 0; i < 25; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			hub.RecordRequest()
			hub.RecordPoWIssued(10)
			hub.AddDecoyHashes(3)
			hub.Publish(Event{
				Type:         EventPheromoneTag,
				Module:       "pheromone",
				Severity:     "critical",
				Path:         "/test",
				TimeWastedMS: 12,
			})
		}(i)
	}
	wg.Wait()

	snap := hub.Snapshot()
	if snap.TotalRequests != 25 {
		t.Fatalf("expected 25 total requests, got %d", snap.TotalRequests)
	}
	if snap.DecoyArgon2HashesFed != 75 {
		t.Fatalf("expected 75 decoy hashes fed, got %d", snap.DecoyArgon2HashesFed)
	}
	if len(snap.RecentEvents) != 10 {
		t.Fatalf("expected ring buffer capped at 10 events, got %d", len(snap.RecentEvents))
	}
}

func TestSSEConcurrentSubscribeBroadcastDisconnectRace(t *testing.T) {
	hub := NewHub(64, BrainProceduralNative)

	// 1. Verify MaxSSESubscribers = 32 cap rejects excess subscribers cleanly without leaking slots.
	unsubs := make([]func(), 0, MaxSSESubscribers)
	for i := 0; i < MaxSSESubscribers; i++ {
		_, unsub, err := hub.SubscribeStream(context.Background())
		if err != nil {
			t.Fatalf("subscriber %d should succeed, got %v", i, err)
		}
		unsubs = append(unsubs, unsub)
	}
	if _, _, err := hub.SubscribeStream(context.Background()); err != ErrTooManySubscribers {
		t.Fatalf("expected 33rd SSE subscriber to fail with ErrTooManySubscribers, got %v", err)
	}
	for _, fn := range unsubs {
		fn()
	}
	if got := hub.ActiveSubscriberCount(); got != 0 {
		t.Fatalf("expected 0 active subscribers after unsubscribe, got %d", got)
	}

	// 2. Spawn 80 churning subscriber goroutines racing against 2,000 published events & clean pulses under -race.
	doneBroadcast := make(chan struct{})
	var subWG sync.WaitGroup
	for s := 0; s < 80; s++ {
		subWG.Add(1)
		go func(id int) {
			defer subWG.Done()
			for {
				select {
				case <-doneBroadcast:
					return
				default:
				}
				ctx, cancel := context.WithCancel(context.Background())
				ch, unsub, err := hub.SubscribeStream(ctx)
				if err == nil {
					select {
					case <-ch:
					default:
					}
				}
				cancel()
				unsub()
			}
		}(s)
	}

	var pubWG sync.WaitGroup
	for w := 0; w < 8; w++ {
		pubWG.Add(1)
		go func(worker int) {
			defer pubWG.Done()
			for i := 0; i < 250; i++ {
				hub.RecordRequest()
				if i%3 == 0 {
					hub.RecordUpstreamCompleted()
				}
				hub.Publish(Event{
					Type:         EventPheromoneTag,
					Module:       "pheromone",
					Severity:     "critical",
					Fingerprint:  "fp_race_worker",
					ClientIP:     "203.0.113.19",
					Path:         "/api/race",
					Vector:       "sqli",
					TimeWastedMS: 5,
				})
			}
		}(w)
	}
	pubWG.Wait()
	close(doneBroadcast)
	subWG.Wait()

	if got := hub.ActiveSubscriberCount(); got != 0 {
		t.Fatalf("expected 0 remaining SSE subscribers after churn race, got %d", got)
	}
	if snap := hub.Snapshot(); snap.TotalRequests != 2000 {
		t.Fatalf("expected 2000 total requests recorded, got %d", snap.TotalRequests)
	}
}
