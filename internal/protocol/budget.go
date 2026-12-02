package protocol

import "sync"

// ReservationMetrics is implemented by the production platform Metrics. The
// callbacks contain only aggregate values and bounded resource labels.
type ReservationMetrics interface {
	SetReassemblyMemory(bytes int64)
	ReassemblyLimit(resource string)
}

// ReservationBudget is one concurrency-safe, Server-owned memory reservation
// ledger. Reassemblers retain Session-qualified flow maps and reserve here.
type ReservationBudget struct {
	mu      sync.Mutex
	limit   int64
	used    int64
	metrics ReservationMetrics
}

func NewReservationBudget(limit int, metrics ReservationMetrics) *ReservationBudget {
	budget := &ReservationBudget{limit: int64(limit), metrics: metrics}
	if metrics != nil {
		metrics.SetReassemblyMemory(0)
	}
	return budget
}

func (b *ReservationBudget) Limit() int { return int(b.limit) }

func (b *ReservationBudget) Used() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

func (b *ReservationBudget) Reserve(count int) bool {
	if count < 0 {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	amount := int64(count)
	if amount > b.limit-b.used {
		if b.metrics != nil {
			b.metrics.ReassemblyLimit("memory")
		}
		return false
	}
	b.used += amount
	if b.metrics != nil {
		b.metrics.SetReassemblyMemory(b.used)
	}
	return true
}

func (b *ReservationBudget) Release(count int) {
	if count <= 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	amount := int64(count)
	if amount > b.used {
		b.used = 0
	} else {
		b.used -= amount
	}
	if b.metrics != nil {
		b.metrics.SetReassemblyMemory(b.used)
	}
}

func (b *ReservationBudget) ReportLimit(resource string) {
	if b.metrics != nil {
		b.metrics.ReassemblyLimit(resource)
	}
}
