package capture

import (
	"math/bits"
	"time"
)

const tokenRefillDenominator = uint64(time.Second)

// RateDecision reports which independent bucket prevented emission. A packet is
// consumed only when both budgets permit it.
type RateDecision struct {
	Allowed       bool
	PacketLimited bool
	ByteLimited   bool
}

// RateLimiter is a fractional, checked token bucket. It is not concurrency-safe;
// capture engines call it only from their packet-reader goroutine.
type RateLimiter struct {
	packetRate, byteRate           uint64
	packetTokens, byteTokens       uint64
	packetRemainder, byteRemainder uint64
	last                           time.Time
	initialized                    bool
}

func NewRateLimiter(packetRate, byteRate uint64) *RateLimiter {
	return &RateLimiter{packetRate: packetRate, byteRate: byteRate, packetTokens: packetRate, byteTokens: byteRate}
}

func (l *RateLimiter) Allow(now time.Time, octets uint64) RateDecision {
	if !l.initialized {
		l.last = now
		l.initialized = true
	} else if now.After(l.last) {
		elapsed := uint64(now.Sub(l.last))
		l.packetTokens, l.packetRemainder = refillTokens(l.packetRate, l.packetTokens, l.packetRemainder, elapsed)
		l.byteTokens, l.byteRemainder = refillTokens(l.byteRate, l.byteTokens, l.byteRemainder, elapsed)
		l.last = now
	}
	decision := RateDecision{
		PacketLimited: l.packetRate != 0 && l.packetTokens == 0,
		ByteLimited:   l.byteRate != 0 && l.byteTokens < octets,
	}
	decision.Allowed = !decision.PacketLimited && !decision.ByteLimited
	if decision.Allowed {
		if l.packetRate != 0 {
			l.packetTokens--
		}
		if l.byteRate != 0 {
			l.byteTokens -= octets
		}
	}
	return decision
}

func refillTokens(rate, tokens, remainder, elapsed uint64) (uint64, uint64) {
	if rate == 0 {
		return 0, 0
	}
	if elapsed >= tokenRefillDenominator {
		return rate, 0
	}
	if tokens > rate {
		tokens = rate
	}
	hi, lo := bits.Mul64(elapsed, rate)
	// Div64 requires hi < denominator. A larger high word already proves the
	// quotient exceeds uint64, so the finite bucket is necessarily full.
	if hi >= tokenRefillDenominator {
		return rate, 0
	}
	whole, fractional := bits.Div64(hi, lo, tokenRefillDenominator)
	fractional += remainder
	if fractional >= tokenRefillDenominator {
		whole++
		fractional -= tokenRefillDenominator
	}
	if whole >= rate-tokens {
		return rate, 0
	}
	return tokens + whole, fractional
}
