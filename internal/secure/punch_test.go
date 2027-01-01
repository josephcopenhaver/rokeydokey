package secure

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

// TestPunchLoopSchedule checks that punches go out every 200ms for the
// first 5 seconds and every 15 seconds after that.
func TestPunchLoopSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		start := time.Now()
		var sent []time.Duration
		done := make(chan struct{})
		go func() {
			defer close(done)
			punchLoop(ctx, func() { sent = append(sent, time.Since(start)) })
		}()

		time.Sleep(50*time.Second + time.Millisecond)
		cancel()
		<-done

		var want []time.Duration
		for at := punchFastInterval; at <= punchFastPeriod; at += punchFastInterval {
			want = append(want, at)
		}
		for at := punchFastPeriod + punchSlowInterval; at <= 50*time.Second; at += punchSlowInterval {
			want = append(want, at)
		}

		if len(sent) != len(want) {
			t.Fatalf("sent %d punches, want %d: %v", len(sent), len(want), sent)
		}
		for i := range want {
			if sent[i] != want[i] {
				t.Fatalf("punch %d at %v, want %v (all: %v)", i, sent[i], want[i], sent)
			}
		}
	})
}

// TestPunchLoopStops checks that punching ends promptly when ctx is done,
// even during the slow phase.
func TestPunchLoopStops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			punchLoop(ctx, func() {})
		}()

		time.Sleep(punchFastPeriod + time.Second)
		cancel()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("punchLoop still running after cancel")
		}
	})
}
