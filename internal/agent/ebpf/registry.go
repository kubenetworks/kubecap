package ebpf

import "sync"

// GenerationRegistry records the latest generation registered for each session.
type GenerationRegistry struct {
	mu          sync.Mutex
	generations map[string]uint64
}

func NewGenerationRegistry() *GenerationRegistry {
	return &GenerationRegistry{generations: make(map[string]uint64)}
}

func (r *GenerationRegistry) Replace(session string, next uint64) uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	old := r.generations[session]
	r.generations[session] = next
	return old
}

func (r *GenerationRegistry) Remove(session string, generation uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.generations[session] == generation {
		delete(r.generations, session)
	}
}
