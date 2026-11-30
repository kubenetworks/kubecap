package ebpf

import "testing"

func TestGenerationReplacesGeneration(t *testing.T) {
	registry := NewGenerationRegistry()
	if old := registry.Replace("session", 2); old != 0 {
		t.Fatalf("first Replace() = %d; want 0", old)
	}
	if old := registry.Replace("session", 3); old != 2 {
		t.Fatalf("second Replace() = %d; want 2", old)
	}
	if old := registry.Replace("other", 8); old != 0 {
		t.Fatalf("unrelated session Replace() = %d; want 0", old)
	}
}

func TestGenerationRemovalDoesNotEraseReplacement(t *testing.T) {
	registry := NewGenerationRegistry()
	registry.Replace("session", 2)
	registry.Replace("session", 3)
	registry.Remove("session", 2)
	if old := registry.Replace("session", 4); old != 3 {
		t.Fatalf("Replace() after stale removal = old %d; want 3", old)
	}
	registry.Remove("session", 4)
	if old := registry.Replace("session", 5); old != 0 {
		t.Fatalf("Replace() after current removal = old %d; want 0", old)
	}
}
