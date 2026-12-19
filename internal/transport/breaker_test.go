package transport

import (
	"testing"
	"time"
)

func TestCircuitBreaker_StateTransitions(t *testing.T) {
	cb := NewCircuitBreaker(2, 40*time.Millisecond)
	if !cb.Allow() {
		t.Fatal("expected closed breaker to allow")
	}
	cb.RecordFailure()
	if !cb.Allow() {
		t.Fatal("expected breaker still closed after 1 failure")
	}
	cb.RecordFailure()
	if cb.Allow() {
		t.Fatal("expected breaker open after threshold failures")
	}
	time.Sleep(55 * time.Millisecond)
	if !cb.Allow() {
		t.Fatal("expected breaker half-open after cooldown")
	}
	// Failure in half-open immediately re-opens.
	cb.RecordFailure()
	if cb.Allow() {
		t.Fatal("expected breaker re-opened after half-open failure")
	}
	time.Sleep(55 * time.Millisecond)
	if !cb.Allow() {
		t.Fatal("expected breaker half-open again after cooldown")
	}
	cb.RecordSuccess()
	if !cb.Allow() {
		t.Fatal("expected breaker closed after success")
	}
}
