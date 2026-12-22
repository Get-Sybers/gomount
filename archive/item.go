package archive

import (
	"bytes"
	"fmt"
	"io"

	"github.com/Get-Sybers/gopinfo/fileformat"
)

// Item is a member during its visit. Its bytes read once, and only until the
// visitor returns.
type Item struct {
	Member
	w      *walker
	src    io.Reader
	exact  bool
	failed bool
}

// fail records why the member's bytes do not read, once.
func (it *Item) fail(err error) {
	if it.failed {
		return
	}
	it.failed = true
	it.Outcome, it.Detail = OutcomeOf(err), err.Error()
	it.w.problem(Problem{Path: it.Path, Format: it.Format}, err)
}

// Readable reports whether the member has bytes to read, all of them or not.
func (it *Item) Readable() bool { return it.src != nil }

// Open reads the member's bytes as they come: an error ends them early, and is
// in the Report.
func (it *Item) Open() (io.ReadCloser, error) {
	if it.src == nil {
		return nil, it.unreadable()
	}
	return io.NopCloser(it.src), nil
}

func (it *Item) unreadable() error {
	if it.Outcome != "" {
		return &outcomeError{outcome: it.Outcome, msg: fmt.Sprintf("%s: %s", it.Path, it.Detail)}
	}
	return fmt.Errorf("%s: a %s has no content", it.Path, it.Type)
}

// Measure fills in the size of a member whose format does not declare it, by
// reading it out.
func (it *Item) Measure() {
	if it.Size < 0 && it.src != nil {
		it.Size, _ = io.Copy(io.Discard, it.src)
	}
	it.Size = max(it.Size, 0)
}

// Content is the member's bytes behind their exact count, which a tar header
// needs first. Up to memoryCap the count is what the decoder delivered, so a
// damaged member gives the bytes before the damage and a false declared size
// hides nothing. Past it a declared size is trusted and the reader holds to
// it (zeros stand in for bytes lost to damage), and an unknown or understated
// one is counted in a walk of its own first.
func (it *Item) Content() (int64, io.Reader, error) {
	if it.src == nil {
		return 0, nil, it.unreadable()
	}
	head, err := io.ReadAll(io.LimitReader(it.src, memoryCap))
	n := int64(len(head))
	if err != nil {
		it.fail(err)
		if n == 0 {
			return 0, nil, it.unreadable()
		}
	}
	if err != nil || n < memoryCap {
		return n, bytes.NewReader(head), nil
	}
	size := it.Size
	if size < n {
		if size, err = it.count(); err != nil {
			return 0, nil, err
		}
		if it.w.counted.spent() {
			it.fail(failf(fileformat.Limit, "of undeclared length, and too long to count; the first %d bytes are delivered", n))
			size = n
		}
	}
	if size-n > it.w.budget.left {
		it.fail(failf(fileformat.Limit, "%d bytes long: more than the %d left to unpack; the first %d are delivered", size, it.w.budget.left, n))
		size = n
	}
	if size <= n {
		return n, bytes.NewReader(head), nil
	}
	return size, io.MultiReader(bytes.NewReader(head), &framedReader{it: it, left: size - n}), nil
}

// count walks to the member again and reads it out. The count falls short when
// the walker's counted budget is spent.
func (it *Item) count() (n int64, err error) {
	_, err = it.w.a.walk(func(same *Item) error {
		if same.src != nil {
			n, _ = io.Copy(io.Discard, same.src)
		}
		return errStop
	}, it.chain, &it.w.counted)
	return n, err
}

// framedReader delivers exactly left bytes of a member.
type framedReader struct {
	it    *Item
	left  int64
	short bool // the member ended early: zeros from here
}

func (f *framedReader) Read(p []byte) (int, error) {
	if f.left == 0 {
		var one [1]byte
		if n, _ := io.ReadFull(f.it.src, one[:]); n > 0 && !f.short {
			f.it.fail(failf(fileformat.Corrupt, "longer than the %d bytes it declares", f.it.Size))
		}
		return 0, io.EOF
	}
	p = p[:min(int64(len(p)), f.left)]
	if !f.short {
		n, err := f.it.src.Read(p)
		f.left -= int64(n)
		if err != nil {
			f.short = true
			if f.left > 0 {
				if isEOF(err) {
					err = io.ErrUnexpectedEOF
				}
				f.it.fail(err)
			}
		}
		return n, nil
	}
	clear(p)
	f.left -= int64(len(p))
	_ = f.it.w.budget.charge(int64(len(p))) // zeros are output too
	return len(p), nil
}
