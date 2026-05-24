package httpclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSetMaxConcurrentEnforcesCap(t *testing.T) {
	var inflight int32
	var maxSeen int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := atomic.AddInt32(&inflight, 1)
		for {
			seen := atomic.LoadInt32(&maxSeen)
			if cur <= seen || atomic.CompareAndSwapInt32(&maxSeen, seen, cur) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		atomic.AddInt32(&inflight, -1)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	c := New()
	c.SetMaxConcurrent(3)

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.Do(context.Background(), Request{URL: srv.URL})
		}()
	}
	wg.Wait()

	if got := atomic.LoadInt32(&maxSeen); got > 3 {
		t.Errorf("max in-flight = %d; expected ≤ 3", got)
	}
}

func TestSetMaxConcurrentZeroDisables(t *testing.T) {
	c := New()
	c.SetMaxConcurrent(0)
	// No semaphore installed; this call must complete without
	// blocking. (A panic / deadlock would hang the test.)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()

	done := make(chan struct{})
	go func() {
		c.Do(context.Background(), Request{URL: srv.URL})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Do blocked with no concurrency cap set")
	}
}

func TestDoContextCancelledWhileWaitingForSlot(t *testing.T) {
	c := New()
	c.SetMaxConcurrent(1)

	// Fill the single slot with a request that won't return until we
	// release the test server.
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
	}))
	defer srv.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		c.Do(context.Background(), Request{URL: srv.URL})
	}()

	// Give the goroutine a tick to take the slot.
	time.Sleep(50 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	resp := c.Do(ctx, Request{URL: srv.URL})
	if resp.Err == nil {
		t.Error("expected ctx-cancelled error while waiting for slot")
	}

	close(release)
	wg.Wait()
}
