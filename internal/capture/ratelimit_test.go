package capture

import (
	"math"
	"testing"
	"time"
)

func TestRateLimiterPreservesFractionalPacketRefill(t *testing.T) {
	limiter := NewRateLimiter(1, 1024)
	start := time.Unix(0, 0)
	if decision := limiter.Allow(start, 1); !decision.Allowed {
		t.Fatal("initial token was not available")
	}
	if decision := limiter.Allow(start.Add(500*time.Millisecond), 1); decision.Allowed || !decision.PacketLimited || decision.ByteLimited {
		t.Fatalf("half-period decision=%#v, want packet-limited", decision)
	}
	if decision := limiter.Allow(start.Add(time.Second), 1); !decision.Allowed {
		t.Fatalf("two fractional halves did not refill one packet: %#v", decision)
	}
}

func TestRateLimiterUsesIndependentByteBudget(t *testing.T) {
	limiter := NewRateLimiter(100, 10)
	start := time.Unix(0, 0)
	if decision := limiter.Allow(start, 10); !decision.Allowed {
		t.Fatal("initial byte budget was not available")
	}
	if decision := limiter.Allow(start.Add(500*time.Millisecond), 10); decision.Allowed || decision.PacketLimited || !decision.ByteLimited {
		t.Fatalf("byte-limited decision=%#v", decision)
	}
	if decision := limiter.Allow(start.Add(time.Second), 10); !decision.Allowed {
		t.Fatalf("fractional byte refill did not recover: %#v", decision)
	}
}

func TestRateLimiterCheckedRefillSaturatesWithoutWrapping(t *testing.T) {
	limiter := NewRateLimiter(math.MaxUint64, math.MaxUint64)
	start := time.Unix(0, 0)
	if decision := limiter.Allow(start, 1); !decision.Allowed {
		t.Fatal("initial maximal budget was not available")
	}
	if decision := limiter.Allow(start.Add(999999999), math.MaxUint64); !decision.Allowed {
		t.Fatalf("checked near-second refill wrapped instead of saturating: %#v", decision)
	}
	if decision := limiter.Allow(start.Add(999999999), 1); decision.Allowed || decision.PacketLimited || !decision.ByteLimited {
		t.Fatalf("consumed maximal byte bucket wrapped: %#v", decision)
	}
	if decision := limiter.Allow(start.Add(2*time.Second), math.MaxUint64); !decision.Allowed {
		t.Fatalf("full checked refill did not recover: %#v", decision)
	}
}
