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
