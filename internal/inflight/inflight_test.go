package inflight

import (
	"testing"
	"time"
)

func TestWaitReturnsAtOnceWhenNothingRuns(t *testing.T) {
	var c Counter
	if n := c.Wait(time.Now().Add(time.Minute)); n != 0 {
		t.Errorf("Wait = %d, want 0", n)
	}
}

func TestWaitReturnsWhenTheLastOneEnds(t *testing.T) {
	var c Counter
	c.Begin()
	c.Begin()
	done := make(chan int, 1)
	go func() { done <- c.Wait(time.Now().Add(time.Minute)) }()
	c.End()
	select {
	case n := <-done:
		t.Fatalf("Wait returned %d with one still running", n)
	case <-time.After(30 * time.Millisecond):
	}
	c.End()
	select {
	case n := <-done:
		if n != 0 {
			t.Errorf("Wait = %d, want 0", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Wait did not return after the last one ended")
	}
}

func TestWaitGivesUpAtTheLimit(t *testing.T) {
	var c Counter
	c.Begin()
	c.Begin()
	if n := c.Wait(time.Now().Add(10 * time.Millisecond)); n != 2 {
		t.Errorf("Wait = %d, want 2", n)
	}
}

func TestWaitOnlyCountsAfterTheDeadline(t *testing.T) {
	var c Counter
	c.Begin()
	start := time.Now()
	if n := c.Wait(start.Add(-time.Second)); n != 1 {
		t.Errorf("Wait = %d, want 1", n)
	}
	if time.Since(start) > time.Second {
		t.Error("Wait waited although the deadline had passed")
	}
}

// A thing may begin between the count dropping to zero and the waiter waking
// up. Wait must not report it as the state at which it gave up.
func TestWaitKeepsWaitingWhenSomethingBeginsAsTheCountDropsToZero(t *testing.T) {
	var c Counter
	c.Begin()
	done := make(chan int, 1)
	go func() { done <- c.Wait(time.Now().Add(time.Minute)) }()
	for {
		c.mu.Lock()
		waiting := c.idle != nil
		c.mu.Unlock()
		if waiting {
			break
		}
		time.Sleep(time.Millisecond)
	}
	// End followed by Begin, with no chance for the waiter to look in between.
	c.mu.Lock()
	c.n--
	close(c.idle)
	c.idle = nil
	c.n++
	c.mu.Unlock()
	select {
	case n := <-done:
		t.Fatalf("Wait returned %d with one still running and time left", n)
	case <-time.After(50 * time.Millisecond):
	}
	c.End()
	select {
	case n := <-done:
		if n != 0 {
			t.Errorf("Wait = %d, want 0", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Wait did not return after the last one ended")
	}
}
