package svchttp

import (
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// RetryPolicy bounds retries and backoff. MaxAttempts includes the first
// attempt. A zero value is equivalent to a single attempt.
type RetryPolicy struct {
	MaxAttempts            int
	MinBackoff, MaxBackoff time.Duration
}

func (p RetryPolicy) valid() bool {
	if p == (RetryPolicy{}) {
		return true
	}
	if p.MaxAttempts < 1 || p.MaxAttempts > 8 || p.MaxBackoff > time.Minute || p.MaxBackoff < p.MinBackoff {
		return false
	}
	return p.MinBackoff > 0 || (p.MaxAttempts == 1 && p.MinBackoff == 0 && p.MaxBackoff == 0)
}

func retryStatus(status int) bool {
	switch status {
	case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

// delay obtains the delay after the given completed attempt (1-based).
// A valid Retry-After is a server-specified minimum, not a jitter ceiling.
// If it exceeds the configured cap we stop rather than retrying early.
func (p RetryPolicy) delay(attempt int, after string, now time.Time) (time.Duration, bool) {
	if delay, valid := retryAfter(after, now); valid {
		return delay, delay <= p.MaxBackoff
	}
	limit := p.MinBackoff
	for i := 1; i < attempt && limit > 0 && limit < p.MaxBackoff; i++ {
		if limit > p.MaxBackoff/2 {
			limit = p.MaxBackoff
			break
		}
		limit *= 2
	}
	if limit <= 0 {
		return 0, true
	}
	return time.Duration(rand.Int64N(int64(limit) + 1)), true
}

// Retry-After is either a non-negative decimal seconds value or an HTTP-date.
func retryAfter(value string, now time.Time) (time.Duration, bool) {
	value = strings.Trim(value, " \t")
	if value == "" {
		return 0, false
	}
	digits := true
	for i := range len(value) {
		if value[i] < '0' || value[i] > '9' {
			digits = false
			break
		}
	}
	if digits {
		seconds, err := strconv.ParseUint(value, 10, 64)
		const maxDelay time.Duration = 1<<63 - 1
		if err != nil || seconds > uint64(maxDelay/time.Second) {
			return maxDelay, true // A valid but enormous delay must never fall back to jitter.
		}
		return time.Duration(seconds) * time.Second, true
	}
	if date, err := http.ParseTime(value); err == nil {
		return max(0, date.Sub(now)), true
	}
	return 0, false
}
