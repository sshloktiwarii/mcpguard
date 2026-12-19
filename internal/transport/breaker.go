package transport

import (
	"errors"
	"sync"
	"time"
)

// ErrCircuitOpen is returned when the upstream circuit breaker is open.
var ErrCircuitOpen = errors.New("upstream circuit breaker is open")

// CircuitBreaker is a lightweight 3-state (closed/open/half-open) breaker inspired by Argus.
type CircuitBreaker struct {
	mu          sync.Mutex
	threshold   int
	cooldown    time.Duration
	failures    int
	openUntil   time.Time
	halfOpen    bool
}

// NewCircuitBreaker creates a breaker that opens after threshold consecutive failures.
func NewCircuitBreaker(threshold int, cooldown time.Duration) *CircuitBreaker {
	if threshold <= 0 {
		threshold = 5
	}
	if cooldown <= 0 {
		cooldown = 15 * time.Second
	}
	return &CircuitBreaker{
		threshold: threshold,
		cooldown:  cooldown,
	}
}

// Allow reports whether a request may proceed to the upstream server.
func (cb *CircuitBreaker) Allow() bool {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if cb.openUntil.IsZero() {
		return true
	}
	if time.Now().After(cb.openUntil) {
		cb.halfOpen = true
		return true
	}
	return false
}

// RecordSuccess resets the breaker to closed.
func (cb *CircuitBreaker) RecordSuccess() {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.failures = 0
	cb.openUntil = time.Time{}
	cb.halfOpen = false
}

// RecordFailure increments failure count and opens the breaker once threshold is reached.
func (cb *CircuitBreaker) RecordFailure() {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.failures++
	if cb.halfOpen || cb.failures >= cb.threshold {
		cb.openUntil = time.Now().Add(cb.cooldown)
		cb.halfOpen = false
	}
}
