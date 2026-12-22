package archive

import (
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"strconv"
	"strings"

	"github.com/Get-Sybers/gopinfo/fileformat"
)

// neighbours is the directory an archive lies in, where the other parts of a
// set are found: RAR volumes, the pieces of a split zip, the cabinets of a
// set. That an archive is a part is read from the archive; only then do names
// matter, and they match whatever their case.
type neighbours struct {
	dir   fs.FS
	names map[string]string // the files' names by their lower case
	used  []string          // those opened, in order
	lacks error             // the part last looked for and not found
}

// missingPart is a part of a set that is not where it should be.
type missingPart struct{ name string }

func (m *missingPart) Error() string {
	return fmt.Sprintf("the set goes on in %s, which is not beside the archive", m.name)
}
func (m *missingPart) Is(err error) bool { return err == fs.ErrNotExist }

func newNeighbours(dir fs.FS) *neighbours {
	if dir == nil {
		return nil
	}
	return &neighbours{dir: dir}
}

// list reads the directory once.
func (n *neighbours) list() map[string]string {
	if n.names == nil {
		n.names = map[string]string{}
		entries, _ := fs.ReadDir(n.dir, ".") // one that does not list has no parts to offer
		for _, e := range entries {
			n.names[strings.ToLower(e.Name())] = e.Name()
		}
	}
	return n.names
}

// Open is fs.FS over the files of the directory, for rardecode.
func (n *neighbours) Open(name string) (fs.File, error) {
	p, err := n.open(name)
	if err != nil {
		return nil, err
	}
	return p, nil
}

// part is an open part of a set.
type part struct {
	fs.File
	io.ReaderAt
	name string
	size int64
}

func (p *part) source() source { return source{ra: p.ReaderAt, size: p.size, name: p.name} }

// open opens a regular file beside the archive.
func (n *neighbours) open(name string) (*part, error) {
	found, ok := n.list()[strings.ToLower(name)]
	if !ok {
		n.lacks = &missingPart{name}
		return nil, n.lacks
	}
	if st, err := fs.Stat(n.dir, found); err != nil || !st.Mode().IsRegular() { // nothing that blocks
		return nil, &missingPart{name}
	}
	f, err := n.dir.Open(found)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	ra, ok := f.(io.ReaderAt)
	if err != nil || !ok {
		_ = f.Close()
		return nil, failf(fileformat.Unsupported, "%s cannot be read at random", name)
	}
	seen := false
	for _, u := range n.used {
		seen = seen || u == found
	}
	if !seen {
		n.used = append(n.used, found)
	}
	return &part{File: f, ReaderAt: ra, name: found, size: st.Size()}, nil
}

var (
	oldVolume = regexp.MustCompile(`(?i)^(.*\.)(?:[r-z][0-9]{2}|[0-9]{3})$`)
	newVolume = regexp.MustCompile(`^(.*?)([0-9]+)([^0-9]*)$`)
)

// firstVolume names the first volume of the RAR set that name is a volume of.
// numbered says the set counts in the name, x.part1.rar, and not in the
// extension.
func (n *neighbours) firstVolume(name string, numbered bool) (string, error) {
	if m := oldVolume.FindStringSubmatch(name); m != nil {
		for _, ext := range []string{"rar", "exe", "sfx"} {
			if found, ok := n.list()[strings.ToLower(m[1]+ext)]; ok {
				return found, nil
			}
		}
		return "", &missingPart{m[1] + "rar"}
	}
	m := newVolume.FindStringSubmatch(name)
	if !numbered || m == nil {
		return name, nil
	}
	first := m[1] + fmt.Sprintf("%0*d", len(m[2]), 1) + m[3]
	if found, ok := n.list()[strings.ToLower(first)]; ok {
		return found, nil
	}
	for low, found := range n.list() { // the same count in another width
		if f := newVolume.FindStringSubmatch(low); f != nil && f[1] == strings.ToLower(m[1]) && f[3] == strings.ToLower(m[3]) {
			if k, err := strconv.Atoi(f[2]); err == nil && k == 1 {
				return found, nil
			}
		}
	}
	return "", &missingPart{first}
}

// nextOldVolume counts in the extension: x.rar, x.r00 … x.r99, x.s00.
func nextOldVolume(name string) string {
	i := strings.LastIndexByte(name, '.') + 1
	if !oldVolume.MatchString(name) {
		return name[:i] + "r00"
	}
	b := []byte(name[i:])
	for j := 2; j >= 0; j-- {
		if j == 0 || b[j] != '9' {
			b[j]++
			break
		}
		b[j] = '0'
	}
	return name[:i] + string(b)
}
