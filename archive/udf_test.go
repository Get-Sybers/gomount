package archive

import (
	"bytes"
	"encoding/binary"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/Get-Sybers/gopinfo/fileformat"
)

// udfLayout is a way to write a UDF volume. No tool at hand writes most of
// them, so the test does; GOMOUNT_UDF_DIR keeps the images, to hold them
// against another reader.
type udfLayout struct {
	name     string
	bs       int
	kind     string // of the partition: "", "virtual", "virtual150", "sparable", "metadata", "mirror"
	ad       uint16 // allocation descriptors: 0 short, 1 long, 2 extended, 3 in the entry where it fits
	extended bool   // extended file entries
	chained  bool   // extent lists go on in another block, and entries are pointed to
	streams  bool
	noLink   bool // 7-Zip reads no volume with a symlink
}

type udfImage struct {
	udfLayout
	b     []byte
	next  int      // the next free block of the partition
	vat   []uint32 // the virtual partition's
	meta  []uint32 // where the metadata partition's blocks are
	moved map[int]int
}

const udfStart = 300 // the partition's first block

func (u *udfImage) block(n int) []byte {
	if need := (n + 1) * u.bs; need > len(u.b) {
		u.b = append(u.b, make([]byte, need-len(u.b))...)
	}
	return u.b[n*u.bs : (n+1)*u.bs]
}

// at is where a partition block is: a sparable partition has packets moved.
func (u *udfImage) at(n int) []byte {
	if to, ok := u.moved[n/32]; ok {
		return u.block(to + n%32)
	}
	return u.block(udfStart + n)
}

func (u *udfImage) take(n int) int {
	u.next += n
	return u.next - n
}

// tag fills in the tag of a descriptor of n bytes.
func udfPutTag(b []byte, id uint16, n int, at uint32) {
	le := binary.LittleEndian
	le.PutUint16(b, id)
	le.PutUint16(b[2:], 3)
	le.PutUint16(b[8:], udfCRC(b[16:n]))
	le.PutUint16(b[10:], uint16(n-16))
	le.PutUint32(b[12:], at)
	b[4] = 0
	for i, c := range b[:16] {
		if i != 4 {
			b[4] += c
		}
	}
}

func udfPutLong(b []byte, size int, at uint32, part uint16) {
	le := binary.LittleEndian
	le.PutUint32(b, uint32(size))
	le.PutUint32(b[4:], at)
	le.PutUint16(b[8:], part)
}

// record puts a descriptor where the volume keeps its metadata, and returns
// its address there.
func (u *udfImage) record(id uint16, body []byte) (uint32, uint16) {
	n := 0
	if u.kind == "metadata" { // in one piece, the mirrored one in several
		if n = len(u.meta); n == 0 {
			u.take(40)
		}
	} else {
		n = u.take(1)
	}
	at, part := uint32(n), uint16(0)
	switch u.kind {
	case "virtual", "virtual150":
		u.vat = append(u.vat, uint32(n))
		at, part = uint32(len(u.vat)-1), 1
	case "metadata", "mirror":
		u.meta = append(u.meta, uint32(n))
		at, part = uint32(len(u.meta)-1), 1
	}
	copy(u.at(n), body)
	udfPutTag(u.at(n), id, len(body), at)
	return at, part
}

// file writes content and its entry. hole leaves the middle unwritten.
func (u *udfImage) file(kind byte, content []byte, hole bool, streams []byte) []byte {
	body := u.fileEntry(kind, content, hole, streams)
	id := uint16(udfFile)
	if u.extended {
		id = udfFileExt
	}
	icb := make([]byte, 16)
	at, part := u.record(id, body)
	if u.chained && u.kind == "" { // an entry behind another one's pointer
		binary.LittleEndian.PutUint16(body[20:], 4096)
		ind := make([]byte, 52)
		udfPutLong(ind[36:], u.bs, at, part)
		at, part = u.record(udfFile, make([]byte, 176)) // the version it replaced
		old := u.at(int(at))
		binary.LittleEndian.PutUint16(old[20:], 4096)
		udfPutTag(old, udfFile, 176, at)
		_, _ = u.record(udfIndirect, ind)
	}
	udfPutLong(icb, u.bs, at, part)
	return icb
}

func (u *udfImage) fileEntry(kind byte, content []byte, hole bool, streams []byte) []byte {
	le := binary.LittleEndian
	head := 176
	if u.extended {
		head = 216
	}
	e := make([]byte, head, u.bs)
	le.PutUint16(e[20:], 4)
	le.PutUint16(e[24:], 1)
	e[27] = kind
	le.PutUint32(e[36:], 1000)
	le.PutUint32(e[40:], 100)
	le.PutUint32(e[44:], 7<<10|5<<5|4) // rwx r-x r--
	le.PutUint16(e[48:], 1)
	le.PutUint64(e[56:], uint64(len(content)))
	stamp := []byte{0x3c, 0x10, 0xe8, 0x07, 5, 6, 7, 8, 9, 50, 0, 0} // 2024-05-06 07:08:09.5 +01:00
	eaAt, adAt := 168, 172
	if u.extended {
		eaAt, adAt = 208, 212
		for _, at := range []int{80, 92, 104, 116} {
			copy(e[at:], stamp)
		}
		copy(e[152:], streams)
	} else {
		for _, at := range []int{72, 84, 96} {
			copy(e[at:], stamp)
		}
	}
	const ea = 24 // the attributes in between have to be passed over
	e = append(e, make([]byte, ea)...)
	le.PutUint32(e[eaAt:], ea)

	if u.ad == 3 && len(content) <= u.bs-len(e) {
		le.PutUint16(e[34:], 3)
		le.PutUint32(e[adAt:], uint32(len(content)))
		return append(e, content...)
	}
	form := u.ad
	if form == 3 {
		form = 0
	}
	onlyLong := u.kind != "" // the entry sits in another partition than the data
	if onlyLong && form == 0 {
		form = 1
	}
	le.PutUint16(e[34:], form)
	var list [][]byte
	add := func(kind uint32, size, at int) {
		switch form {
		case 0:
			d := le.AppendUint32(nil, kind<<30|uint32(size))
			list = append(list, le.AppendUint32(d, uint32(at)))
		case 1:
			d := make([]byte, 16)
			udfPutLong(d, size, uint32(at), 0)
			le.PutUint32(d, kind<<30|uint32(size))
			list = append(list, d)
		default:
			d := make([]byte, 20)
			le.PutUint32(d, kind<<30|uint32(size))
			le.PutUint32(d[4:], uint32(size))
			le.PutUint32(d[8:], uint32(size))
			le.PutUint32(d[12:], uint32(at))
			list = append(list, d)
		}
	}
	for off := 0; off < len(content); { // in pieces that do not touch
		size := min(3*u.bs, len(content)-off)
		n := (size + u.bs - 1) / u.bs
		if hole && off == 3*u.bs {
			add(1, size, u.take(n))
			off += size
			continue
		}
		u.take(1)
		at := u.take(n)
		for i := range n {
			copy(u.at(at+i), content[off+i*u.bs:min(off+(i+1)*u.bs, len(content))])
		}
		add(0, size, at)
		off += size
	}
	inEntry := list
	var more [][]byte
	if u.chained && len(list) > 2 {
		inEntry, more = list[:1], list[1:]
	}
	d := bytes.Join(inEntry, nil)
	if more != nil {
		aed := make([]byte, 24)
		rest := bytes.Join(more, nil)
		le.PutUint32(aed[20:], uint32(len(rest)))
		aed = append(aed, rest...)
		n := u.take(1)
		copy(u.at(n), aed)
		udfPutTag(u.at(n), udfMoreExtent, len(aed), uint32(n))
		list = nil
		add(3, u.bs, n)
		d = append(d, list[0]...)
	}
	le.PutUint32(e[adAt:], uint32(len(d)))
	return append(e, d...)
}

func udfPutName(s string) []byte {
	if s == "" {
		return nil
	}
	wide := false
	for _, r := range s {
		wide = wide || r > 255
	}
	if !wide {
		b := []byte{8}
		for _, r := range s {
			b = append(b, byte(r))
		}
		return b
	}
	b := []byte{16}
	for _, c := range utf16.Encode([]rune(s)) {
		b = binary.BigEndian.AppendUint16(b, c)
	}
	return b
}

type udfNamed struct {
	name  string
	icb   []byte
	flags byte // 2 a directory, 4 deleted
}

func udfDirectory(entries []udfNamed) []byte {
	out := []byte{}
	// the parent, for which any entry will do
	for _, e := range append([]udfNamed{{"", entries[0].icb, 0x0a}}, entries...) {
		name := udfPutName(e.name)
		f := make([]byte, 38, 38+len(name)+3)
		binary.LittleEndian.PutUint16(f[16:], 1)
		f[18], f[19] = e.flags, byte(len(name))
		copy(f[20:], e.icb)
		f = append(f, name...)
		for len(f)%4 != 0 {
			f = append(f, 0)
		}
		udfPutTag(f, udfFileID, len(f), 0)
		out = append(out, f...)
	}
	return out
}

func buildUDF(l udfLayout) (image []byte, want map[string]string) {
	le := binary.LittleEndian
	u := &udfImage{udfLayout: l, moved: map[int]int{}}
	if l.kind == "sparable" { // the second packet is elsewhere
		u.moved[1] = 264 // inside the lead-in, past everything there
	}
	big := bytes.Repeat([]byte("0123456789abcde\n"), 20*l.bs/16)
	big = big[:len(big)-5]
	holed := bytes.Clone(big)
	clear(holed[3*l.bs : 6*l.bs])

	fsd := make([]byte, 512)
	fsdAt, fsdPart := u.record(udfFileSet, fsd)
	var streams []byte
	if l.streams {
		s := u.file(5, []byte("a named stream"), false, nil)
		streams = u.file(13, udfDirectory([]udfNamed{{"fork", s, 0}}), false, nil)
	}
	sub := u.file(4, udfDirectory([]udfNamed{
		{"日本語.txt", u.file(5, []byte("wide name"), false, nil), 0},
		{"holed", u.file(5, big, true, nil), 0},
	}), false, nil)
	entries := []udfNamed{
		{"small.txt", u.file(5, []byte("small"), false, streams), 0},
		{"gone.txt", make([]byte, 16), 4},
		{"empty", u.file(5, nil, false, nil), 0},
		{"big", u.file(5, big, false, nil), 0},
		{"dir", sub, 2},
	}
	if !l.noLink {
		target := append([]byte{3, 0, 0, 0, 5, 6, 0, 0}, udfPutName("small")...)
		entries = append(entries, udfNamed{"link", u.file(12, target, false, nil), 0})
	}
	root := u.file(4, udfDirectory(entries), false, nil)
	copy(fsd[400:], root)
	fsdBlock := int(fsdAt)
	switch {
	case u.meta != nil:
		fsdBlock = int(u.meta[fsdAt])
	case u.vat != nil:
		fsdBlock = int(u.vat[fsdAt])
	}
	copy(u.at(fsdBlock), fsd)
	udfPutTag(u.at(fsdBlock), udfFileSet, 512, fsdAt)

	// the partition maps
	maps := []byte{1, 6, 1, 0, 0, 0}
	type2 := func(id string) []byte {
		m := make([]byte, 64)
		m[0], m[1] = 2, 64
		copy(m[5:], id)
		m[36] = 1
		return m
	}
	switch l.kind {
	case "virtual", "virtual150":
		maps = append(maps, type2("*UDF Virtual Partition")...)
	case "sparable":
		maps = type2("*UDF Sparable Partition")
		le.PutUint16(maps[40:], 32)
		maps[42] = 1
		le.PutUint32(maps[44:], 512)
		le.PutUint32(maps[48:], 262)
		t := make([]byte, 64)
		copy(t[17:], "*UDF Sparing Table")
		le.PutUint16(t[48:], 1)
		le.PutUint32(t[56:], 32)
		le.PutUint32(t[60:], 264)
		copy(u.block(262), t)
		udfPutTag(u.block(262), 0, 64, 262)
	case "metadata", "mirror":
		m := type2("*UDF Metadata Partition")
		x := make([]byte, 216, u.bs)
		x[27] = 250
		le.PutUint16(x[20:], 4)
		le.PutUint64(x[56:], uint64(len(u.meta)*u.bs))
		var d []byte
		for i := 0; i < len(u.meta); { // runs of blocks
			j := i
			for j < len(u.meta) && u.meta[j] == u.meta[i]+uint32(j-i) {
				j++
			}
			d = le.AppendUint32(d, uint32((j-i)*u.bs))
			d = le.AppendUint32(d, u.meta[i])
			i = j
		}
		le.PutUint32(x[212:], uint32(len(d)))
		x = append(x, d...)
		n := u.take(1)
		copy(u.at(n), x)
		udfPutTag(u.at(n), udfFileExt, len(x), uint32(n))
		le.PutUint32(m[40:], uint32(n))
		if l.kind == "mirror" { // the main copy is gone
			le.PutUint32(m[40:], uint32(u.take(1)))
		}
		le.PutUint32(m[44:], uint32(n))
		le.PutUint32(m[48:], 0xffffffff)
		maps = append(maps, m...)
	}

	total := u.next
	// the volume descriptors
	for i, id := range []string{"BEA01", "NSR03", "TEA01"} {
		at := isoDescriptors + i*max(isoSector, u.bs)
		u.block(at/u.bs + 8)
		copy(u.b[at+1:], id+"\x01")
	}
	desc := func(at int, id uint16, fill func(b []byte)) {
		b := u.block(at)
		fill(b)
		udfPutTag(b, id, 512, uint32(at))
	}
	copies := []int{257 - 200, 257 - 180}
	if u.bs < 2048 {
		copies = []int{200, 220}
	}
	for _, at := range copies {
		desc(at, 1, func(b []byte) { copy(b[24:], "\x08TEST") })
		desc(at+1, udfPartition, func(b []byte) {
			le.PutUint32(b[16:], 1)
			le.PutUint16(b[20:], 1)
			copy(b[25:], "+NSR03")
			le.PutUint32(b[184:], 1)
			le.PutUint32(b[188:], udfStart)
			le.PutUint32(b[192:], uint32(total+8))
		})
		desc(at+2, udfLogical, func(b []byte) {
			le.PutUint32(b[16:], 2)
			copy(b[84:], "\x08TEST")
			b[84+127] = 5
			le.PutUint32(b[212:], uint32(u.bs))
			copy(b[217:], "*OSTA UDF Compliant")
			b[240], b[241] = 0x50, 0x02
			udfPutLong(b[248:], u.bs, fsdAt, fsdPart)
			le.PutUint32(b[264:], uint32(len(maps)))
			n := uint32(1)
			if len(maps) > 64 {
				n = 2
			}
			le.PutUint32(b[268:], n)
			copy(b[440:], maps)
		})
		desc(at+3, udfTerminator, func([]byte) {})
	}
	desc(256, udfAnchor, func(b []byte) {
		for i, at := range copies {
			le.PutUint32(b[16+8*i:], uint32(16*u.bs))
			le.PutUint32(b[20+8*i:], uint32(at))
		}
	})
	u.block(udfStart + total + 8)

	if u.vat != nil { // last of all
		var t []byte
		kind := byte(248)
		if l.kind == "virtual" {
			t = make([]byte, 152)
			le.PutUint16(t, 152)
		} else {
			kind = 0
		}
		for _, n := range u.vat {
			t = le.AppendUint32(t, n)
		}
		if kind == 0 {
			id := make([]byte, 36)
			copy(id[1:], "*UDF Virtual Alloc Tbl")
			t = append(t, id...)
		}
		u.next = total + 9
		plain := *u
		plain.kind, plain.ad, plain.chained, plain.extended = "", 3, false, false
		body := plain.fileEntry(kind, t, false, nil)
		n := plain.take(1)
		copy(plain.at(n), body)
		udfPutTag(plain.at(n), udfFile, len(body), uint32(n))
		u.b = plain.b
	}

	want = map[string]string{"/small.txt": "small", "/empty": "", "/big": string(big),
		"/dir/日本語.txt": "wide name", "/dir/holed": string(holed)}
	if l.streams {
		want["/small.txt:fork"] = "a named stream"
	}
	return u.b, want
}

func TestUDF(t *testing.T) {
	keep := os.Getenv("GOMOUNT_UDF_DIR")
	for _, l := range []udfLayout{
		{name: "short", bs: 2048},
		{name: "long", bs: 2048, ad: 1},
		{name: "extended-ad", bs: 2048, ad: 2},
		{name: "in-entry", bs: 2048, ad: 3},
		{name: "extended-entries", bs: 2048, ad: 3, extended: true},
		{name: "streams", bs: 2048, extended: true, streams: true},
		{name: "chained", bs: 2048, chained: true},
		{name: "chained-long", bs: 2048, ad: 1, chained: true},
		{name: "sector512", bs: 512, ad: 3},
		{name: "sector4096", bs: 4096, ad: 1},
		{name: "virtual", bs: 2048, kind: "virtual"},
		{name: "virtual150", bs: 2048, kind: "virtual150", ad: 3},
		{name: "sparable", bs: 2048, kind: "sparable"},
		{name: "metadata", bs: 2048, kind: "metadata", extended: true},
		{name: "mirror", bs: 2048, kind: "mirror", extended: true, ad: 3},
	} {
		t.Run(l.name, func(t *testing.T) {
			b, want := buildUDF(l)
			if keep != "" {
				l.noLink = true
				b, _ := buildUDF(l)
				if err := os.WriteFile(filepath.Join(keep, l.name+".udf"), b, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			a := open(t, b, nil)
			if a.Format() != fileformat.UDF {
				t.Fatalf("format = %s", a.Format())
			}
			gs, rep := walkAll(t, a)
			wantOutcomes(t, rep, nil)
			got := map[string]string{}
			for _, g := range gs {
				switch g.m.Type {
				case File:
					got[g.m.Path] = g.body
				case Symlink:
					if g.m.LinkTarget != "../small" {
						t.Errorf("link to %q", g.m.LinkTarget)
					}
				}
				if m := g.m; m.Mode != 0o754 || m.UID != 1000 || m.GID != 100 || m.Mtime.Unix() != 1714975689 {
					t.Errorf("%s: mode %o owner %d:%d mtime %s", m.Path, m.Mode, m.UID, m.GID, m.Mtime)
				}
			}
			if !maps.Equal(got, want) {
				for p, s := range want {
					if got[p] != s {
						t.Errorf("%s: %d bytes, want %d", p, len(got[p]), len(s))
					}
				}
				t.Errorf("%d files, want %d", len(got), len(want))
			}
		})
	}
}

// Damage and loops end in an outcome.
func TestUDFDamage(t *testing.T) {
	b, _ := buildUDF(udfLayout{bs: 2048})
	_, rep := walkAll(t, open(t, b[:260*2048], nil))
	wantOutcomes(t, rep, map[fileformat.Kind]int{fileformat.Truncated: 1})
	_, rep = walkAll(t, open(t, b[:40*2048], nil))
	wantOutcomes(t, rep, map[fileformat.Kind]int{fileformat.Truncated: 1})

	b, _ = buildUDF(udfLayout{bs: 2048, kind: "virtual"})
	_, rep = walkAll(t, open(t, b[:len(b)-2048], nil))
	wantOutcomes(t, rep, map[fileformat.Kind]int{fileformat.Truncated: 1})
	if !strings.Contains(rep.Problems[0].Detail, "virtual allocation table") {
		t.Errorf("detail = %q", rep.Problems[0].Detail)
	}
}
