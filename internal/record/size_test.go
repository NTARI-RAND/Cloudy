package record

import "testing"

// Size reports the same count as Checkpoint without computing a tree head.
func TestLogSizeMatchesCheckpoint(t *testing.T) {
	op, a, b := newParty(t), newParty(t), newParty(t)
	l, _, _ := buildLog(t, op, a, b, 0)
	id := LogID(op.pub)
	for i := 0; i <= 5; i++ {
		if got, want := l.Size(), l.Checkpoint(testInstant).Size; got != want || got != uint64(i) {
			t.Fatalf("after %d appends: Size() = %d, Checkpoint().Size = %d", i, got, want)
		}
		if _, err := l.Append(sealedEntry(t, id, a, b, contentN(byte(i)), Hash{}, testInstant)); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
}

func TestLifecycleLogSizeMatchesCheckpoint(t *testing.T) {
	op := newParty(t)
	id := LifecycleLogID(op.pub)
	l, err := OpenLifecycleLog(op.pub, NewMemTransitionStore())
	if err != nil {
		t.Fatalf("OpenLifecycleLog: %v", err)
	}
	for i := 0; i <= 5; i++ {
		if got, want := l.Size(), l.Checkpoint(lifeInstant).Size; got != want || got != uint64(i) {
			t.Fatalf("after %d appends: Size() = %d, Checkpoint().Size = %d", i, got, want)
		}
		if _, err := l.Append(lifeTransition(id, byte(i+1), KindFiled, lifeInstant)); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
}
