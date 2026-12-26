// Package ntfsfs reads one NTFS volume entirely in-process with Velociraptor's
// go-ntfs (Apache-2.0, the same parser the sibling GoDFIR tools use) and exposes
// a small read-only filesystem API — ReadDir, Stat, Open/OpenStream and Walk —
// that gomount's userspace verbs (ls, cat, stat, tree, browse, stream) consume
// through the ntfsbind adapter.
//
// This is gomount's USERSPACE backend: pure user-space NTFS parsing with no
// mount, no FUSE, no kernel driver, no loop device and no privilege. A parser
// bug is a Go panic in this process, never host code execution, so it is the
// maximum-security path and the only one that runs end-to-end in an unprivileged
// LXC with no /dev/fuse. The volume is read through ntfsguard, which takes out of
// a record what go-ntfs would not survive. It consumes exactly what the rest of gomount already
// produces: the NTFS volume as an io.ReaderAt plus the partition's byte offset
// (image.OpenImage -> partition.SelectNTFSVolume -> ntfsvol.VolumeReader).
//
// Everything is read-only: the API never writes, and the volume ReaderAt is
// opened O_RDONLY upstream. Paths are POSIX-style with "/" separators; a Windows
// "\\" is accepted on input. A file has the name that its folder has for it, and
// one with several names (hard links) is there under each of them. A name that
// would lead to another place, such as "..", has "_" for what is special in it.
// A named alternate data stream is listed in an
// entry's Streams field and read with the NTFS ADS syntax "path:stream" (Open)
// or an explicit stream (OpenStream). Timestamps are the $STANDARD_INFORMATION
// MACB times in UTC.
package ntfsfs

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"path"
	"slices"
	"sort"
	"strings"
	"time"

	ntfs "www.velocidex.com/golang/go-ntfs/parser"

	"github.com/Get-Sybers/gomount/ntfsguard"
	"github.com/Get-Sybers/gomount/wof"
)

const (
	// rootMFT is the fixed record number of the NTFS root directory (".").
	rootMFT = 5

	// pageSize / cachePages configure the PagedReader wrapped around the volume
	// so random MFT and cluster reads (expensive over an E01's zlib chunks) are
	// cached. 4 KiB pages, ~16 MiB of cache.
	pageSize   = 0x1000
	cachePages = 4096

	// maxDirDepth bounds full-path resolution and the Walk recursion so a
	// corrupt or maliciously cyclic directory tree cannot loop forever. It is
	// deeper than go-ntfs's own default to avoid truncating legitimate paths.
	maxDirDepth = 128

	// maxListed is how many names stay listed: a path is looked up from the root
	// for every file, through the same few folders.
	maxListed = 1 << 17
)

// FS is a read-only view of one NTFS volume. It is safe for sequential use by a
// single operator or tool; go-ntfs's caches are internally locked.
type FS struct {
	ctx     *ntfs.NTFSContext
	folders map[int64]folder // by record number, the last ones listed
	listed  int              // how many names are in them
}

// Entry describes one NTFS filesystem object (a file, a directory, or the
// volume root). It is what ReadDir, Stat and Walk return.
type Entry struct {
	Name    string   // leaf name in the folder of Path, long (Win32/POSIX) name preferred over the 8.3 short name
	Path    string   // full path from the volume root, "/"-separated (e.g. "/Users/test/f.txt")
	IsDir   bool     // a directory (has an $INDEX_ROOT / $I30)
	Size    int64    // logical byte length of the default unnamed $DATA stream (0 for a directory)
	MFTID   int64    // MFT record number of this entry
	Deleted bool     // the MFT entry is not ALLOCATED (unlinked/deleted)
	Streams []string // names of the named alternate data streams ($DATA:name), if any
	Links   int      // how many names the file has, without the 8.3 ones
	LinkOf  string   // the path under which Walk has told of this file before, for every further name of it
	Err     error    // why the record cannot be read; only Name, Path, IsDir and MFTID are known then

	Btime time.Time // $STANDARD_INFORMATION creation (birth) time, UTC
	Mtime time.Time // $STANDARD_INFORMATION file-altered (modified) time, UTC
	Ctime time.Time // $STANDARD_INFORMATION MFT-altered (metadata-changed) time, UTC
	Atime time.Time // $STANDARD_INFORMATION file-accessed time, UTC
}

// Open builds an in-process NTFS filesystem over the volume in r whose boot
// sector begins at offset. r is any read-only random-access view of the media;
// offset is the volume's byte offset within it (0 when r is already bounded to
// the volume, as ntfsvol.VolumeReader returns it). The reader is wrapped in a
// cached PagedReader and handed to go-ntfs, which bootstraps the $MFT from the
// boot sector.
//
// It fails if the bytes at offset are not a valid NTFS boot sector.
func Open(r io.ReaderAt, offset int64) (*FS, error) {
	if r == nil {
		return nil, errors.New("ntfsfs: nil reader")
	}
	if offset < 0 {
		return nil, fmt.Errorf("ntfsfs: negative volume offset %d", offset)
	}

	// Present the volume to go-ntfs at offset 0: NTFS cluster addresses are
	// relative to the volume start, and go-ntfs reads clusters from the disk
	// reader without re-adding the boot-sector offset, so a non-zero offset must
	// be folded into the reader itself.
	base := r
	if offset != 0 {
		base = io.NewSectionReader(r, offset, math.MaxInt64-offset)
	}

	paged, err := ntfs.NewPagedReader(base, pageSize, cachePages)
	if err != nil {
		return nil, fmt.Errorf("ntfsfs: page cache: %w", err)
	}

	ctx, err := ntfsguard.Open(paged)
	if err != nil {
		return nil, fmt.Errorf("ntfsfs: open NTFS volume: %w", err)
	}
	return &FS{ctx: ctx, folders: map[int64]folder{}}, nil
}

// Close releases the parser's caches. The FS is unusable afterwards.
func (v *FS) Close() {
	if v != nil && v.ctx != nil {
		v.ctx.Close()
	}
}

// ReadDir lists the immediate children of the directory at path. The root is
// named "", "/" or ".". Each child is there once for every name that it has in
// this directory, sorted by name. The 8.3 name of a file is left out where it
// has another. One whose record cannot be read has Err set. The error of a
// *WalkErrors comes with what could be listed all the same.
func (v *FS) ReadDir(p string) ([]Entry, error) {
	dir, parent, err := v.resolve(p)
	if err != nil {
		return nil, err
	}
	if parent != "" && !dir.Flags().IsSet("DIRECTORY") {
		return nil, fmt.Errorf("ntfsfs: %q is not a directory", p)
	}
	in := v.list(dir)
	out := make([]Entry, 0, len(in.names))
	for _, c := range in.names {
		if c.short {
			continue
		}
		file, err := v.file(dir, c)
		if errors.Is(err, errGone) {
			continue
		}
		e := Entry{IsDir: c.folder, MFTID: c.id, Err: err}
		if err == nil {
			e = v.entry(file)
		}
		e.Name, e.Path = c.name, parent+"/"+c.name
		out = append(out, e)
	}
	if in.err != nil {
		return out, &WalkErrors{Count: 1, Sample: []error{fmt.Errorf("ntfsfs: %q: %w", p, in.err)}}
	}
	return out, nil
}

// Stat returns the entry at path. An ADS suffix ("path:stream") is ignored; the
// entry describes the underlying file, and its Streams field lists the named
// streams. Its Path is the one given, with the names as the volume has them.
func (v *FS) Stat(p string) (Entry, error) {
	file, at, err := v.resolve(p)
	if err != nil {
		return Entry{}, err
	}
	e := v.entry(file)
	if at == "" {
		e.Name, e.Path, e.IsDir = "/", "/", true
		return e, nil
	}
	e.Name, e.Path = at[strings.LastIndexByte(at, '/')+1:], at
	return e, nil
}

// Open opens the default unnamed $DATA stream of the file at path for reading,
// unless path carries an ADS suffix ("path:stream"), in which case that named
// stream is opened. The returned ReadCloser streams the (resident or
// non-resident) content; Close is a no-op that satisfies io.ReadCloser.
func (v *FS) Open(p string) (io.ReadCloser, error) {
	return v.OpenStream(p, adsFromPath(p))
}

// OpenStream opens a named data stream of the file at path. An empty stream name
// selects the default unnamed $DATA. Any ADS suffix on path is ignored in favour
// of the explicit stream argument.
func (v *FS) OpenStream(p, stream string) (io.ReadCloser, error) {
	mft, _, err := v.resolve(p)
	if err != nil {
		return nil, err
	}
	if stream == "" && mft.Flags().IsSet("DIRECTORY") {
		return nil, fmt.Errorf("ntfsfs: %q is a directory", p)
	}
	return v.openStream(mft, stream)
}

// Walk streams every regular (non-directory) file in the volume, depth-first
// from the root and by name, to fn. Each call receives the file's Entry and an
// open closure that opens the file's default $DATA stream on demand — so a
// consumer that only needs metadata never touches the content. A file with
// several names comes once for each of them; from the second on its LinkOf is
// the path it came under first.
//
// Per-entry failures (an unreadable MFT record, a cyclic or too-deep branch) are
// counted and skipped so a single bad record cannot abort a whole-volume walk.
// If fn returns an error the walk stops and returns it. Otherwise the walk runs
// to completion and returns nil on a clean pass, or a *WalkErrors reporting how
// many entries were skipped.
func (v *FS) Walk(fn func(e Entry, open func() (io.ReadCloser, error)) error) error {
	root, err := v.record(rootMFT)
	if err != nil {
		return fmt.Errorf("ntfsfs: read root directory: %w", err)
	}
	w := &walker{v: v, fn: fn, seen: map[int64]bool{rootMFT: true}, first: map[int64]string{}}
	if err := w.descend(root, "", 0); err != nil {
		return err // an error returned by fn
	}
	if w.errCount > 0 {
		return &WalkErrors{Count: w.errCount, Sample: w.sample}
	}
	return nil
}

// ---- walk internals ---------------------------------------------------------

// walker carries the state of one Walk: the callback, the folders already visited
// (cycle break), the first path of each file with several names, and the running
// count and sample of skipped entries.
type walker struct {
	v        *FS
	fn       func(e Entry, open func() (io.ReadCloser, error)) error
	seen     map[int64]bool
	first    map[int64]string
	errCount int
	sample   []error
}

const maxWalkErrSamples = 16

func (w *walker) note(err error) {
	w.errCount++
	if len(w.sample) < maxWalkErrSamples {
		w.sample = append(w.sample, err)
	}
}

// descend visits every child of dir, emitting files to fn and recursing into
// subdirectories. A returned error is only ever fn's own error (which stops the
// walk); per-entry problems are recorded via note and skipped.
func (w *walker) descend(dir record, at string, depth int) error {
	if depth > maxDirDepth {
		w.note(fmt.Errorf("ntfsfs: %s: directory nesting exceeds %d", at, maxDirDepth))
		return nil
	}
	in := w.v.list(dir)
	if in.err != nil {
		w.note(fmt.Errorf("ntfsfs: %s/: %w", at, in.err))
	}
	for _, c := range in.names {
		if c.short || c.folder && w.seen[c.id] {
			continue
		}
		name := at + "/" + c.name
		child, err := w.v.file(dir, c)
		if errors.Is(err, errGone) {
			continue
		}
		if err != nil {
			w.note(fmt.Errorf("ntfsfs: %s: %w", name, err))
			continue
		}
		if child.Flags().IsSet("DIRECTORY") {
			if w.seen[c.id] {
				continue
			}
			w.seen[c.id] = true
			if err := w.descend(child, name, depth+1); err != nil {
				return err
			}
			continue
		}

		e := w.v.entry(child)
		e.Name, e.Path = c.name, name
		if e.Links > 1 {
			if e.LinkOf = w.first[c.id]; e.LinkOf == "" {
				w.first[c.id] = name
			}
		}
		open := func() (io.ReadCloser, error) { return w.v.openStream(child, "") }
		if err := w.fn(e, open); err != nil {
			return err
		}
	}
	return nil
}

// WalkErrors reports that a Walk completed but skipped some unreadable entries.
// It is returned by Walk (as an error) only when at least one entry was skipped;
// the walk itself still visited every entry it could read.
type WalkErrors struct {
	Count  int     // number of entries skipped
	Sample []error // up to the first maxWalkErrSamples skip reasons
}

func (e *WalkErrors) Error() string {
	if len(e.Sample) > 0 {
		return fmt.Sprintf("ntfsfs: walk completed, %d entr%s skipped (e.g. %v)",
			e.Count, plural(e.Count), e.Sample[0])
	}
	return fmt.Sprintf("ntfsfs: walk completed, %d entr%s skipped", e.Count, plural(e.Count))
}

func plural(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}

// ---- shared helpers ---------------------------------------------------------

// record is the MFT record of a file, with its number: what the record itself says of
// that is up to whoever made it, and before Windows XP it said nothing.
type record struct {
	*ntfs.MFT_ENTRY
	id int64
}

func (v *FS) record(id int64) (record, error) {
	r, err := v.ctx.GetMFT(id)
	return record{r, id}, err
}

// folder is what the index of a directory says of its children.
type folder struct {
	names []child // sorted by name
	err   error   // what of the index could not be read
}

// child is a file as its folder names it.
type child struct {
	name   string
	id     int64  // the number of its record
	seq    uint16 // of the file among those that had this record
	raw    string // the name as it is on the volume
	short  bool   // an 8.3 name beside another one in the same folder
	folder bool
	gone   bool // it is in a part of the index that is not in use any more
}

// list reads the index of a directory. The names in use come first when two files have
// the same one; the other gets the number of its record behind it.
func (v *FS) list(dir record) folder {
	if in, ok := v.folders[dir.id]; ok {
		return in
	}
	var in folder
	var live, gone []ntfsguard.Name
	known := map[ntfsguard.Name]bool{}
	in.err = ntfsguard.Names(v.ctx, dir.MFT_ENTRY, func(n ntfsguard.Name) {
		switch {
		case n.File == dir.id || known[n]: // the root has itself in its index
		case n.Gone:
			gone = append(gone, n)
		default:
			live = append(live, n)
		}
		known[n] = true
	})
	gone = slices.DeleteFunc(gone, func(n ntfsguard.Name) bool { n.Gone = false; return known[n] })
	long, taken := map[int64]bool{}, map[string]bool{}
	for _, n := range slices.Concat(live, gone) {
		long[n.File] = long[n.File] || !n.Short
	}
	for _, n := range slices.Concat(live, gone) {
		c := child{
			name: leaf(n.Text, n.File), id: n.File, seq: n.Sequence, raw: n.Text,
			short: n.Short && long[n.File], folder: n.Folder, gone: n.Gone,
		}
		for !c.short && taken[c.name] {
			c.name = fmt.Sprintf("%s#%d", c.name, c.id)
		}
		taken[c.name] = taken[c.name] || !c.short
		in.names = append(in.names, c)
	}
	slices.SortStableFunc(in.names, func(a, b child) int { return cmp.Compare(a.name, b.name) })
	if v.listed += len(in.names); v.listed > maxListed {
		clear(v.folders)
		v.listed = len(in.names)
	}
	v.folders[dir.id] = in
	return in
}

// leaf makes a name for a path of one on the volume. NTFS stores any, and a volume
// that is made to harm can have some that lead out of their folder.
func leaf(name string, id int64) string {
	safe := strings.Map(func(r rune) rune {
		if r == '/' || r == '\\' || r == ':' || r == 0 {
			return '_'
		}
		return r
	}, name)
	if safe != name || name == "" || name == "." || name == ".." {
		return fmt.Sprintf("%s#%d", safe, id)
	}
	return name
}

// errGone tells of a name that is not in use any more, and whose record has another file
// now or cannot be read.
var errGone = errors.New("the file is gone")

// file reads the record of a child of dir.
func (v *FS) file(dir record, c child) (record, error) {
	file, err := v.record(c.id)
	if err == nil && c.seq != 0 && c.seq != file.Sequence_value() && !v.has(file, dir, c.raw) {
		err = errors.New("it belongs to another file now")
	}
	if err != nil && c.gone {
		return record{}, errGone
	}
	if err != nil {
		return record{}, fmt.Errorf("file record %d cannot be read: %w", c.id, err)
	}
	return file, nil
}

// has tells whether a file has a name in dir. The record of one that was deleted has a
// higher sequence number than its folder knows of, and its names still.
func (v *FS) has(file, dir record, name string) bool {
	for _, n := range file.FileName(v.ctx) {
		if int64(n.MftReference()) == dir.id && n.Name() == name {
			return true
		}
	}
	return false
}

// find looks a name up in a directory: as it is, then without regard to large and
// small letters, as Windows does. An 8.3 name counts as well.
func (v *FS) find(dir record, name string) (child, record, error) {
	in := v.list(dir)
	at, _ := slices.BinarySearchFunc(in.names, name, func(c child, name string) int { return cmp.Compare(c.name, name) })
	exact := in.names[at:]
	for i, c := range exact {
		if c.name != name {
			exact = exact[:i]
			break
		}
	}
	for _, names := range [][]child{exact, in.names} {
		for _, c := range names {
			if !strings.EqualFold(c.name, name) {
				continue
			}
			file, err := v.file(dir, c)
			if errors.Is(err, errGone) {
				continue
			}
			return c, file, err
		}
	}
	if in.err != nil {
		return child{}, record{}, in.err // it may be in the part that cannot be read
	}
	return child{}, record{}, fs.ErrNotExist
}

// resolve walks the directory indexes to the MFT entry named by path, and gives the
// path as the volume has it, "" for the root. "", "/" and "." are the volume root.
// Any ADS suffix is dropped (the underlying file is resolved). The error is
// fs.ErrNotExist where there is no such name.
func (v *FS) resolve(p string) (record, string, error) {
	file, err := v.record(rootMFT)
	if err != nil {
		return record{}, "", fmt.Errorf("ntfsfs: read root directory: %w", err)
	}
	at := ""
	for _, part := range strings.Split(cleanPath(p), "/") {
		if part == "" {
			continue // the root
		}
		if at != "" && !file.Flags().IsSet("DIRECTORY") {
			return record{}, "", fmt.Errorf("ntfsfs: %q: %s is not a directory: %w", p, at, fs.ErrNotExist)
		}
		c, next, err := v.find(file, part)
		if err != nil {
			return record{}, "", fmt.Errorf("ntfsfs: %q: %w", p, err)
		}
		name := c.name
		if c.short { // the path has the longer name
			for _, o := range v.list(file).names {
				if o.id == c.id && !o.short {
					name = o.name
					break
				}
			}
		}
		file, at = next, at+"/"+name
	}
	return file, at, nil
}

// entry reads one MFT record into an Entry: its kind, default $DATA size, named
// streams, deletion state, number of names and MACB timestamps. Name and Path are
// left for the caller, who knows under which of its names the file was found.
func (v *FS) entry(mft record) Entry {
	flags := mft.Flags()
	e := Entry{
		MFTID:   mft.id,
		IsDir:   flags.IsSet("DIRECTORY"),
		Deleted: !flags.IsSet("ALLOCATED"),
	}

	seenStream := make(map[string]bool)
	var sized, inside bool // whether Size is set, and from a content in the record

	for _, attr := range mft.EnumerateAttributes(v.ctx) {
		switch attr.Type().Value {
		case ntfs.ATTR_TYPE_STANDARD_INFORMATION:
			si := v.ctx.Profile.STANDARD_INFORMATION(attr.Data(v.ctx), 0)
			e.Btime = si.Create_time().Time
			e.Mtime = si.File_altered_time().Time
			e.Ctime = si.Mft_altered_time().Time
			e.Atime = si.File_accessed_time().Time

		case ntfs.ATTR_TYPE_FILE_NAME:
			if v.ctx.Profile.FILE_NAME(attr.Data(v.ctx), 0).NameType().Name != "DOS" {
				e.Links++
			}

		case ntfs.ATTR_TYPE_DATA:
			// Only the first fragment of a stream carries its size; later VCN
			// fragments of the same stream repeat the type and are skipped.
			if !attr.IsResident() && attr.Runlist_vcn_start() != 0 {
				continue
			}
			name := attr.Name()
			if name == "" {
				// the default unnamed $DATA; of several, the one that openStream takes
				if !sized || attr.IsResident() && !inside {
					e.Size, sized, inside = attr.DataSize(), true, attr.IsResident()
				}
			} else if !seenStream[name] {
				seenStream[name] = true
				e.Streams = append(e.Streams, name)
			}
		}
	}

	sort.Strings(e.Streams)
	return e
}

// openStream opens a data stream of mft as a bounded, read-only stream. An empty
// name selects the default unnamed $DATA; a non-empty name selects that ADS. That a
// part of a compressed file is damaged comes as the error at the end, once all the
// rest has been read.
func (v *FS) openStream(mft record, name string) (io.ReadCloser, error) {
	s, err := ntfsguard.OpenStream(v.ctx, mft.MFT_ENTRY, ntfs.ATTR_TYPE_DATA, name)
	if err != nil {
		if name == "" {
			return nil, fmt.Errorf("ntfsfs: no $DATA stream: %w", err)
		}
		return nil, fmt.Errorf("ntfsfs: no data stream %q: %w", name, err)
	}
	var from content = s
	if name == "" {
		if from, err = v.unpacked(mft, s); err != nil {
			return nil, fmt.Errorf("ntfsfs: %w", err)
		}
	}
	return reader{io.NewSectionReader(from, 0, from.Size()), from}, nil
}

// content is what a file holds.
type content interface {
	io.ReaderAt
	Size() int64
	Damaged() int // how many parts could not be unpacked
}

// unpacked gives the content of a file that Windows has packed (package wof) in the place
// of the zeros that it has for it, and that of any other file as it is.
func (v *FS) unpacked(mft record, s *ntfsguard.Stream) (content, error) {
	const reparsePoint, longest = 0xC0, 16 << 10
	point, err := ntfsguard.OpenStream(v.ctx, mft.MFT_ENTRY, reparsePoint, "")
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("its reparse point: %w", err)
	}
	b, err := io.ReadAll(io.NewSectionReader(point, 0, min(point.Size(), longest)))
	if err != nil {
		return nil, fmt.Errorf("its reparse point: %w", err)
	}
	how, ok, err := wof.Parse(b)
	if !ok || err != nil {
		return s, err
	}
	packed, err := ntfsguard.OpenStream(v.ctx, mft.MFT_ENTRY, ntfs.ATTR_TYPE_DATA, wof.Stream)
	if err != nil {
		return nil, fmt.Errorf("it is packed, and the packed content: %w", err)
	}
	return wof.New(packed, packed.Size(), s.Size(), how)
}

type reader struct {
	io.Reader
	from content
}

func (r reader) Read(b []byte) (int, error) {
	n, err := r.Reader.Read(b)
	if lost := r.from.Damaged(); lost > 0 && errors.Is(err, io.EOF) {
		err = fmt.Errorf("ntfsfs: %d parts of it are damaged, and have zeros for what is lost", lost)
	}
	return n, err
}

// Close does nothing: the volume belongs to the FS.
func (reader) Close() error { return nil }

// cleanPath normalises a path to "/"-separated, ADS-stripped, slash-trimmed
// form. The volume root ("", "/", ".", "\\") becomes "".
func cleanPath(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	if i := strings.IndexByte(p, ':'); i >= 0 {
		p = p[:i] // drop any ADS suffix
	}
	return strings.Trim(path.Clean("/"+p), "/")
}

// adsFromPath returns the alternate-data-stream name in a "path:stream" path, or
// "" when there is none. A volume-relative path has no drive letter, so the
// first ':' delimits the stream.
func adsFromPath(p string) string {
	if i := strings.IndexByte(p, ':'); i >= 0 {
		return p[i+1:]
	}
	return ""
}
