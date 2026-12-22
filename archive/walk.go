package archive

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/Get-Sybers/gopinfo/fileformat"
)

// Type is what a member is.
type Type string

// The member types.
const (
	File     Type = "file"
	Dir      Type = "dir"
	Symlink  Type = "symlink"
	Hardlink Type = "hardlink" // another name for a member of the same archive
	Special  Type = "special"  // a device, fifo or socket: a name with no bytes
)

// Member is what an archive records about one entry. Fields a format does not
// carry stay zero.
type Member struct {
	Path       string            // "/"-rooted; a nested archive's members sit under "<its path>!/"
	StoredName string            // the recorded name, when Path had to depart from it (absolute, "..", NUL, empty)
	Type       Type              //
	Size       int64             // declared unpacked size; -1 when the format does not say
	Format     fileformat.Format // the archive that holds the member
	Nesting    []string          // the paths of the nested archives around it, outermost first; nil at the top
	LinkTarget string            // of a symlink, verbatim; of a hardlink, the other member's Path
	Nested     fileformat.Format // set when the member is an archive itself
	Outcome    fileformat.Kind   // why its bytes do not read, as far as its header and head tell
	Detail     string

	Mode                       uint32 // permission bits
	UID, GID                   uint32
	Mtime, Atime, Ctime, Btime time.Time

	chain []int // its position in each archive on the way down: how a later walk finds it
}

// entry is one member as a format reader hands it over.
type entry struct {
	Member
	name string // as recorded
	// open starts the member's bytes; nil when it has none. The reader is
	// valid until yield returns.
	open func() (io.Reader, error)
	// at is the member's bytes in place, when the container stores them so.
	at *io.SectionReader
	// err says from the header alone that the bytes cannot be read.
	err error
	// exact: the size frames the data in the format, so only damage makes the
	// content shorter. Elsewhere it is a claim.
	exact bool
	// chained: the format reaches its next member only through the bytes of
	// this one, so the walk reads them out where the budget sees them.
	chained bool
}

// source is one archive to read: the whole file, or a nested archive's bytes.
type source struct {
	ra   io.ReaderAt
	size int64
	name string      // the file or member name
	dir  *neighbours // the directory the file is in; nil for a member
}

func (s source) reader() *io.SectionReader { return io.NewSectionReader(s.ra, 0, s.size) }

// NestedArchive is one archive found inside another.
type NestedArchive struct {
	Path    string
	Format  fileformat.Format
	Members int // its own members, not those of archives inside it
}

// maxProblems bounds the problems a Report keeps; Outcomes counts them all.
const maxProblems = 1000

// Report is what one walk found.
type Report struct {
	Format   fileformat.Format
	Volumes  []string // the files read, when the archive is a set of them
	Members  int      // nested ones included
	Files    int      // the regular files among them
	Bytes    int64    // the sizes those files declare
	Nested   []NestedArchive
	Problems []Problem // the first maxProblems
	Outcomes map[fileformat.Kind]int
}

func (r *Report) add(p Problem) {
	if r.Outcomes == nil {
		r.Outcomes = map[fileformat.Kind]int{}
	}
	r.Outcomes[p.Outcome]++
	if len(r.Problems) < maxProblems {
		r.Problems = append(r.Problems, p)
	}
}

// Count is the number of problems, those past the kept ones included.
func (r *Report) Count() int {
	n := 0
	for _, c := range r.Outcomes {
		n += c
	}
	return n
}

// budget meters the bytes a walk unpacks.
type budget struct {
	left, limit int64
	reported    bool
}

func (b *budget) spent() bool { return b.left < 0 }

func (b *budget) charge(n int64) error {
	if b.left -= n; b.left < 0 {
		return failf(fileformat.Limit, "more than %d bytes unpacked", b.limit)
	}
	return nil
}

// meter counts what r delivers against the budget.
func (b *budget) meter(r io.Reader) io.Reader { return &meteredReader{r: r, b: b} }

type meteredReader struct {
	r io.Reader
	b *budget
}

func (m *meteredReader) Read(p []byte) (int, error) {
	if m.b.spent() {
		return 0, m.b.charge(0)
	}
	n, err := m.r.Read(p)
	if cerr := m.b.charge(int64(n)); cerr != nil {
		return n, cerr
	}
	return n, err
}

// errStop ends a walk that has what it came for.
var errStop = errors.New("stop")

// fatalError is a failure that is not the evidence's: the visitor's own, or a
// spool that cannot be written. It ends the walk and is Walk's error.
type fatalError struct{ err error }

func (e *fatalError) Error() string { return e.err.Error() }
func (e *fatalError) Unwrap() error { return e.err }

type walker struct {
	a       *Archive
	rep     *Report
	budget  *budget
	visit   func(*Item) error
	inVisit bool
	// target, when set, is the chain of the one member wanted: everything
	// else is passed over unread, and the visitor returns errStop.
	target []int
	// counted meters the walks Item.count makes on the side, all together:
	// they are held to the limit too, whatever number of members ask for one
	counted budget
}

// Walk visits every member in archive order, descending into each nested
// archive right after the member that is it. The Report says what could not
// be read; the error is the visitor's own, or a spool that failed.
func (a *Archive) Walk(visit func(*Item) error) (*Report, error) {
	return a.walk(visit, nil, &budget{left: a.limits.Bytes, limit: a.limits.Bytes})
}

func (a *Archive) walk(visit func(*Item) error, target []int, b *budget) (*Report, error) {
	w := &walker{a: a, visit: visit, target: target, rep: &Report{Format: a.format}, budget: b,
		counted: budget{left: a.limits.Bytes, limit: a.limits.Bytes}}
	dir := newNeighbours(a.dir)
	err := w.archive(a.format, source{ra: a.ra, size: a.size, name: a.name, dir: dir}, "", nil, nil, -1)
	if dir != nil {
		w.rep.Volumes = dir.used
	}
	if errors.Is(err, errStop) {
		err = nil
	}
	var fatal *fatalError
	if errors.As(err, &fatal) {
		err = fatal.err
	}
	return w.rep, err
}

// archive walks one archive. prefix goes in front of its members' paths;
// nested is its row in the report, -1 for the outermost. The error ends the
// whole walk; an archive that does not read is a Problem instead.
func (w *walker) archive(f fileformat.Format, src source, prefix string, nesting []string, chain []int, nested int) error {
	n := 0
	var end error // what ended the walk from inside yield
	err := w.read(f, src, func(e *entry) error {
		if end = w.member(e, f, prefix, nesting, chain, n); end != nil {
			return end
		}
		n++
		if nested >= 0 {
			w.rep.Nested[nested].Members = n
		}
		return nil
	})
	if end != nil {
		return end
	}
	if err != nil {
		w.problem(Problem{Path: archivePath(prefix), Format: f, Archive: true}, err)
	}
	if w.budget.spent() {
		return errStop
	}
	return nil
}

// archivePath is the path of the archive whose members carry prefix.
func archivePath(prefix string) string {
	if prefix == "" {
		return "/"
	}
	return strings.TrimSuffix(prefix, "!")
}

// problem records err, a spent byte budget only the first time.
func (w *walker) problem(p Problem, err error) {
	if w.budget.spent() && OutcomeOf(err) == fileformat.Limit {
		if w.budget.reported {
			return
		}
		w.budget.reported = true
	}
	p.Outcome, p.Detail = OutcomeOf(err), err.Error()
	w.rep.add(p)
}

// read runs the format's reader. A malformed archive is an error, never a
// crash: a panic in a decoder is that archive's corruption.
func (w *walker) read(f fileformat.Format, src source, yield func(*entry) error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			if w.inVisit {
				panic(r)
			}
			err = failf(fileformat.Corrupt, "%s decoder failed: %v", f, r)
		}
	}()
	switch f {
	case fileformat.ZIP:
		return readZip(src, w.budget, yield)
	case fileformat.RAR, fileformat.RAR5:
		return readRAR(src, f, w.budget, yield)
	case fileformat.SevenZip:
		return read7z(src, w.budget, yield)
	case fileformat.ISO9660, fileformat.UDF:
		return readISO(src, w.budget, yield)
	case fileformat.CAB:
		return readCAB(src, w.budget, yield)
	case fileformat.Tar:
		return readTar(src, w.budget, yield)
	default:
		return readCompressed(f, src, w.budget, yield)
	}
}

// member handles one entry: name it, look at its head, hand it to the
// visitor, and descend when it is an archive.
func (w *walker) member(e *entry, f fileformat.Format, prefix string, nesting []string, chain []int, pos int) error {
	e.chain = append(slices.Clone(chain), pos)
	wanted, final := w.wants(e.chain)
	if !wanted {
		return nil
	}
	if w.target == nil && w.rep.Members >= w.a.limits.Members {
		w.problem(Problem{Path: archivePath(prefix), Format: f, Archive: true}, failf(fileformat.Limit, "more than %d members", w.a.limits.Members))
		return errStop
	}
	w.rep.Members++
	e.Format, e.Nesting = f, nesting
	clean, odd := cleanName(e.name)
	if clean == "" {
		if e.Type == Dir {
			return nil // the root itself
		}
		clean, odd = fmt.Sprintf("unnamed-%d", pos), true
	}
	e.Path = prefix + "/" + clean
	if odd {
		e.StoredName = e.name
	}
	if e.Type == Hardlink {
		target, _ := cleanName(e.LinkTarget)
		e.LinkTarget = prefix + "/" + target
	}

	it := &Item{Member: e.Member, w: w, exact: e.exact}
	if e.Type != File {
		return w.call(it)
	}
	w.rep.Files++

	var held *blob
	defer func() { held.close() }()
	switch {
	case e.err != nil:
		it.fail(e.err)
	case e.open != nil:
		r, err := e.open()
		if err != nil {
			it.fail(err)
			break
		}
		it.src = bufio.NewReaderSize(&guardedReader{r: r, it: it}, fileformat.SniffLen)
		head, _ := it.src.(*bufio.Reader).Peek(fileformat.SniffLen)
		it.Nested = fileformat.Sniff(head).Container()
	}
	if it.Nested == "" {
		err := w.call(it)
		w.rep.Bytes += max(it.Size, 0)
		if err == nil && e.chained && it.src != nil {
			_, _ = io.Copy(io.Discard, it.src) // a read error is its own problem
			if w.budget.spent() {
				return errStop
			}
		}
		return err
	}

	in := source{ra: e.at, name: path.Base(clean)}
	if e.at != nil {
		in.size = e.at.Size()
	} else {
		var err error
		if held, err = hold(it.src); err != nil {
			return &fatalError{err}
		}
		in.ra, in.size = held, held.size
		it.src = io.NewSectionReader(held, 0, held.size)
		it.Size, it.exact = held.size, true
	}
	w.rep.Bytes += it.Size
	if w.target == nil || final {
		if err := w.call(it); err != nil {
			return err
		}
	}
	if w.budget.spent() || final {
		return errStop
	}
	if len(nesting) >= w.a.limits.Depth {
		w.problem(Problem{Path: e.Path, Format: it.Nested, Archive: true}, failf(fileformat.Limit, "nested more than %d deep", w.a.limits.Depth))
		return nil
	}
	inner := it.Nested
	if t := inner.Tarred(); t != "" && holdsTar(inner, in.ra, in.size) {
		inner = t
	}
	w.rep.Nested = append(w.rep.Nested, NestedArchive{Path: e.Path, Format: inner})
	return w.archive(inner, in, e.Path+"!", append(slices.Clone(nesting), e.Path), e.chain, len(w.rep.Nested)-1)
}

// wants reports whether a targeted walk goes through the member at chain, and
// whether it is the target. An untargeted walk wants everything.
func (w *walker) wants(chain []int) (wanted, final bool) {
	if w.target == nil {
		return true, false
	}
	if len(chain) > len(w.target) {
		return false, false
	}
	for i, c := range chain {
		if w.target[i] != c {
			return false, false
		}
	}
	return true, len(chain) == len(w.target)
}

func (w *walker) call(it *Item) error {
	w.inVisit = true
	err := w.visit(it)
	w.inVisit = false
	if errors.Is(err, errStop) {
		return err
	}
	if err != nil {
		return &fatalError{err}
	}
	if w.budget.spent() {
		return errStop
	}
	return nil
}

// cleanName folds a recorded name to a slash path with no leading slash and
// no way out of the tree. odd reports that the result says something else
// than the name did.
func cleanName(name string) (clean string, odd bool) {
	plain := strings.TrimSuffix(strings.TrimPrefix(strings.ReplaceAll(name, "\\", "/"), "./"), "/")
	clean = strings.ReplaceAll(plain, "\x00", "%00")
	clean = strings.TrimPrefix(path.Clean("/"+clean), "/")
	return clean, clean != plain && plain != "."
}

// guardedReader is a member's byte stream: the first error it ends in is the
// member's problem, and a decoder's panic is an error.
type guardedReader struct {
	r   io.Reader
	it  *Item
	err error
}

func (g *guardedReader) Read(p []byte) (n int, err error) {
	if g.err != nil {
		return 0, g.err
	}
	defer func() {
		if r := recover(); r != nil {
			n, err = 0, failf(fileformat.Corrupt, "decoder failed: %v", r)
		}
		if err != nil {
			g.err = err
			if !isEOF(err) {
				g.it.fail(err)
			}
		}
	}()
	return g.r.Read(p)
}

// isEOF reports the plain end of a stream: a decoder that wraps io.EOF in an
// error of its own met it in the wrong place.
func isEOF(err error) bool { return err == io.EOF } //nolint:errorlint // identity is the point

// memoryCap is what a nested archive, or a member on its way into a tar, may
// take of memory.
const memoryCap = 32 << 20

// blob is a nested archive's bytes, still packed.
type blob struct {
	mem  *bytes.Reader
	f    *os.File
	name string // set when the spool could not be unlinked at creation
	size int64
}

// spoolTemp opens a spool file; a test hands in one that fails.
var spoolTemp = func() (*os.File, error) { return os.CreateTemp("", "gomount-archive-*") }

// hold takes in r. A read error is the member's, recorded on the way through
// guardedReader, and what came before it is kept; the error is the spool's.
func hold(r io.Reader) (*blob, error) {
	buf, rerr := io.ReadAll(io.LimitReader(r, memoryCap))
	if rerr != nil || len(buf) < memoryCap {
		return &blob{mem: bytes.NewReader(buf), size: int64(len(buf))}, nil
	}
	f, err := spoolTemp()
	if err != nil {
		return nil, fmt.Errorf("archive: spool: %w", err)
	}
	b := &blob{f: f}
	if os.Remove(f.Name()) != nil {
		b.name = f.Name()
	}
	sink := &spoolWriter{f: f}
	_, _ = sink.Write(buf)
	_, _ = io.Copy(sink, r)
	if sink.err != nil {
		b.close()
		return nil, fmt.Errorf("archive: spool: %w", sink.err)
	}
	b.size = sink.n
	return b, nil
}

// spoolWriter keeps the write error apart from the read errors io.Copy folds
// it with.
type spoolWriter struct {
	f   *os.File
	n   int64
	err error
}

func (s *spoolWriter) Write(p []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	n, err := s.f.Write(p)
	s.n += int64(n)
	s.err = err
	return n, err
}

func (b *blob) ReadAt(p []byte, off int64) (int, error) {
	if b.mem != nil {
		return b.mem.ReadAt(p, off)
	}
	return b.f.ReadAt(p, off)
}

func (b *blob) close() {
	if b == nil || b.f == nil {
		return
	}
	_ = b.f.Close()
	if b.name != "" {
		_ = os.Remove(b.name)
	}
}
