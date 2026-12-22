package archive

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// FuzzWalk: whatever the bytes, a walk ends, within its limits, without a
// panic.
func FuzzWalk(f *testing.F) {
	names, err := filepath.Glob("testdata/*.*")
	if err != nil {
		f.Fatal(err)
	}
	for _, n := range names {
		if b, err := os.ReadFile(n); err == nil && filepath.Ext(n) != ".sh" {
			f.Add(b)
		}
	}
	limits := Limits{Members: 500, Bytes: 8 << 20, Depth: 2}
	f.Fuzz(func(t *testing.T, data []byte) {
		a, ok := Open(bytes.NewReader(data), int64(len(data)), Options{Limits: &limits})
		if !ok {
			return
		}
		members := 0
		if _, err := a.Walk(func(it *Item) error {
			members++
			if n, r, err := it.Content(); err == nil {
				if got, _ := io.Copy(io.Discard, r); got != n {
					t.Errorf("%s: %d bytes behind a count of %d", it.Path, got, n)
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if members > limits.Members {
			t.Errorf("%d members", members)
		}
	})
}
