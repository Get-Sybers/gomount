package archive

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/Get-Sybers/gomount/fsx"
)

// FSType is what the volume stack and the timeline call an archive.
const FSType = "archive"

// index is the listing one walk makes: the tree the path verbs look names up
// in. Of two members with one name the tree shows the later; a walk shows
// both.
type index struct {
	root   *node
	report *Report
}

type node struct {
	name     string
	path     string
	m        *Member // nil for a directory no member declares
	children map[string]*node
}

func (n *node) child(name string) *node {
	c := n.children[name]
	if c == nil {
		if n.children == nil {
			n.children = map[string]*node{}
		}
		c = &node{name: name, path: path.Join(n.path, name)}
		n.children[name] = c
	}
	return c
}

func (n *node) isDir() bool { return n.m == nil || n.m.Type == Dir || len(n.children) > 0 }

func (n *node) entry() fsx.Entry {
	if n.m == nil {
		return fsx.Entry{Name: n.name, Path: n.path, IsDir: true, Mode: 0o040000, Allocated: true, Nlink: 1}
	}
	e := n.m.fsxEntry()
	if n.isDir() && !e.IsDir { // a file with members beneath it: the way to them wins
		e.IsDir, e.Size, e.LinkTarget, e.Mode = true, 0, "", e.Mode&0o7777|0o040000
	}
	return e
}

func (m *Member) fsxEntry() fsx.Entry {
	e := fsx.Entry{
		Name: path.Base(m.Path), Path: m.Path, Allocated: true, Nlink: 1,
		Size: max(m.Size, 0), Mode: m.Mode, UID: m.UID, GID: m.GID,
		Mtime: m.Mtime, Atime: m.Atime, Ctime: m.Ctime, Btime: m.Btime,
	}
	switch m.Type {
	case Dir:
		e.IsDir = true
		e.Mode |= 0o040000
	case Symlink:
		e.LinkTarget, e.Size = m.LinkTarget, int64(len(m.LinkTarget))
		e.Mode |= 0o120000
	case File, Hardlink:
		e.Mode |= 0o100000
	}
	return e
}

// Index lists the archive: one walk that reads the head of each member, and
// the whole of those whose format does not declare a size. The Report of a
// listing holds what headers and heads tell; damage further in shows when the
// bytes are read.
func (a *Archive) Index() (*Report, error) {
	ix, err := a.load()
	if err != nil {
		return nil, err
	}
	return ix.report, nil
}

func (a *Archive) load() (*index, error) {
	if a.index != nil {
		return a.index, nil
	}
	root := &node{path: "/"}
	rep, err := a.Walk(func(it *Item) error {
		it.Measure()
		cur := root
		for c := range strings.SplitSeq(it.Path[1:], "/") {
			cur = cur.child(c)
		}
		m := it.Member
		cur.m = &m
		return nil
	})
	if err != nil {
		return nil, err
	}
	a.index = &index{root: root, report: rep}
	return a.index, nil
}

func (a *Archive) lookup(p string) (*node, error) {
	ix, err := a.load()
	if err != nil {
		return nil, err
	}
	cur := ix.root
	clean := strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(p, "\\", "/")), "/")
	if clean == "" {
		if len(cur.children) == 0 && len(ix.report.Problems) > 0 {
			return nil, errors.New(ix.report.Problems[0].String())
		}
		return cur, nil
	}
	for c := range strings.SplitSeq(clean, "/") {
		if cur = cur.children[c]; cur == nil {
			return nil, fmt.Errorf("%s: %w", p, fs.ErrNotExist)
		}
	}
	return cur, nil
}

// FS is the archive as a read-only fsx.FS.
type FS struct{ a *Archive }

// FS is the archive's tree, nested archives beside themselves as "<name>!".
func (a *Archive) FS() *FS { return &FS{a: a} }

// Archive is the archive behind the tree, for a caller that can use a walk.
func (f *FS) Archive() *Archive { return f.a }

// Info names the backend; an archive has no volume identity.
func (f *FS) Info() fsx.Info { return fsx.Info{Type: FSType} }

// ReadDir lists a directory, sorted by name.
func (f *FS) ReadDir(dir string) ([]fsx.Entry, error) {
	n, err := f.a.lookup(dir)
	if err != nil {
		return nil, err
	}
	if !n.isDir() {
		return nil, fmt.Errorf("%s: not a directory: %w", dir, fs.ErrNotExist)
	}
	out := make([]fsx.Entry, 0, len(n.children))
	for _, c := range n.children {
		out = append(out, c.entry())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Stat returns one entry, a symlink unfollowed.
func (f *FS) Stat(p string) (fsx.Entry, error) {
	n, err := f.a.lookup(p)
	if err != nil {
		return fsx.Entry{}, err
	}
	return n.entry(), nil
}

// Open reads a member's bytes, or a symlink's target text. It walks to the
// member, unpacking what the format puts in front of it.
func (f *FS) Open(p string) (io.ReadCloser, error) {
	n, err := f.a.lookup(p)
	if err != nil {
		return nil, err
	}
	for hops := 0; n.m != nil && n.m.Type == Hardlink; hops++ {
		if hops == 8 {
			return nil, fmt.Errorf("%s: too many levels of hard links", p)
		}
		if n, err = f.a.lookup(n.m.LinkTarget); err != nil {
			return nil, fmt.Errorf("%s: hard link: %w", p, err)
		}
	}
	switch {
	case n.isDir():
		return nil, fmt.Errorf("%s: is a directory", p)
	case n.m.Type == Symlink:
		return io.NopCloser(strings.NewReader(n.m.LinkTarget)), nil
	case n.m.Type != File:
		return nil, fmt.Errorf("%s: a %s has no content", p, n.m.Type)
	}
	pr, pw := io.Pipe()
	go func() {
		found := false
		rep, err := f.a.walk(func(it *Item) error {
			found = true
			r, err := it.Open()
			if err == nil {
				_, err = io.Copy(pw, r)
			}
			_ = pw.CloseWithError(err)
			return errStop
		}, n.m.chain, &budget{left: f.a.limits.Bytes, limit: f.a.limits.Bytes})
		if err == nil && !found {
			err = fmt.Errorf("%s: not reached again", p)
			if len(rep.Problems) > 0 {
				err = errors.New(rep.Problems[0].String())
			}
		}
		_ = pw.CloseWithError(err)
	}()
	return pr, nil
}

// Walk visits the members in archive order; open is good until fn returns.
// What the walk could not read comes back as one error at its end, after
// every member it could.
func (f *FS) Walk(fn func(e fsx.Entry, open func() (io.ReadCloser, error)) error) error {
	rep, err := f.a.Walk(func(it *Item) error {
		var open func() (io.ReadCloser, error)
		if it.Type == File {
			open = it.Open
			if it.Size < 0 { // the caller wants the size, and may want the bytes after it
				n, err := it.count()
				if err != nil {
					return err
				}
				if it.Size = n; it.w.counted.spent() {
					it.fail(it.w.counted.charge(0))
				}
			}
		}
		return fn(it.fsxEntry(), open)
	})
	if err != nil {
		return err
	}
	return rep.Err()
}

// Err is the report's problems as one error, nil when there are none.
func (r *Report) Err() error {
	n := r.Count()
	if n == 0 {
		return nil
	}
	return fmt.Errorf("%d problem(s) in the archive, the first: %s", n, r.Problems[0])
}
