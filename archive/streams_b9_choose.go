package archive

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"io"
	"slices"
	"strings"

	"github.com/Get-Sybers/gopinfo/fileformat"
	"github.com/Get-Sybers/gopinfo/plist"
)

// A small file with checksums of its own can say which of its readings it is,
// and so can a property list, which few of them decode as. All are tried, and
// one is taken when it alone holds. When two do, in bytes that nothing covers,
// or none, the file stays in doubt. The members of a tar are not tried: its
// headers settle nearly all of the small ones.

const (
	nineWhole = 16 << 10 // content held to be tried; more has too many readings
	nineTries = 1 << 12  // readings tried
	nineTried = 32 << 20 // bytes tried and unpacked for all of one file
)

// nineJudge reports whether content is whole by its own account. What it
// unpacks is charged to b.
type nineJudge func(content []byte, b *budget) bool

// judgeOf is the judge for content that starts with head, nil when none is
// fit. head is certain, so the choice does not hang on what is in doubt.
//
// A ZIP has none: no checksum covers its directory, and one that was damaged
// before it was compressed can have a reading that holds. Nor has a binary
// property list: most of its readings decode, so hardly any would be settled.
func judgeOf(head []byte) nineJudge {
	switch {
	case bytes.HasPrefix(head, []byte(pngMagic)):
		return wholePNG
	case bytes.HasPrefix(head, []byte("<?xml")) && bytes.Contains(head, []byte("<!DOCTYPE plist")):
		return wholePlist
	case fileformat.Sniff(head) == fileformat.Gzip:
		return wholeGzip
	}
	return nil
}

func wholeGzip(content []byte, b *budget) bool {
	r, _, err := openGzip(bytes.NewReader(content))
	if err != nil {
		return false
	}
	_, err = io.Copy(io.Discard, b.meter(r))
	return err == nil
}

func wholePlist(content []byte, _ *budget) bool {
	_, err := plist.DecodeXML(content)
	return err == nil
}

const pngMagic = "\x89PNG\r\n\x1a\n"

func wholePNG(content []byte, _ *budget) bool {
	for c := content[len(pngMagic):]; len(c) >= 12; {
		size := int64(binary.BigEndian.Uint32(c))
		if size > int64(len(c)-12) || crc32.ChecksumIEEE(c[4:8+size]) != binary.BigEndian.Uint32(c[8+size:]) {
			return false
		}
		if string(c[4:8]) == "IEND" {
			return len(c) == 12
		}
		c = c[12+size:]
	}
	return false
}

// nineChoice is a stretch of the output from from on, and all that it may be.
type nineChoice struct {
	from int64
	all  []string
}

// strings is all that the readings have past what is settled, nil when that is
// too much.
func (n *nineBits) strings() []string {
	ways := make([]int, len(n.nodes))
	for i := range n.nodes {
		for e := n.nodes[i].edge; e >= 0; e = n.edges[e].next {
			if f := n.edges[e].from; f >= 0 {
				ways[i] = min(ways[i]+ways[f], nineTries+1)
			} else {
				ways[i]++
			}
		}
	}
	total := 0
	for _, node := range n.liveN {
		if node >= 0 {
			total += ways[node]
		}
	}
	if total > nineTries || total*int(n.live[0].in-n.settledTo) > nineTried {
		return nil
	}
	var all []string
	var back func(node int32, after []string)
	back = func(node int32, after []string) {
		if node < 0 {
			s := slices.Clone(after)
			slices.Reverse(s)
			all = append(all, strings.Join(s, ""))
			return
		}
		after = append(after, n.nodes[node].s)
		for e := n.nodes[node].edge; e >= 0; e = n.edges[e].next {
			back(n.edges[e].from, after)
		}
	}
	for _, node := range n.liveN {
		if node >= 0 {
			back(node, nil)
		}
	}
	return all
}

// chosen tries every way to read content, whose first byte in doubt is at
// first, and returns the one that holds, nil when that is not one alone.
func chosen(content []byte, first int, choices []nineChoice) []byte {
	judge, b := judgeOf(content[:first]), &budget{left: nineTried, limit: nineTried}
	ways, at := 1, int64(0)
	var parts [][]string // certain bytes and choices by turns
	for _, c := range choices {
		if ways *= len(c.all); ways > nineTries {
			return nil
		}
		parts = append(parts, []string{string(content[at:c.from])}, c.all)
		at = c.from + int64(len(c.all[0]))
	}
	parts = append(parts, []string{string(content[at:])})
	var found []byte
	for i := range ways {
		var try []byte
		for _, p := range parts {
			try, i = append(try, p[i%len(p)]...), i/len(p)
		}
		if b.charge(int64(len(try))) != nil {
			return nil
		}
		holds := judge(try, b)
		if b.spent() || holds && found != nil && !bytes.Equal(found, try) {
			return nil
		}
		if holds {
			found = try
		}
	}
	return found
}

// nineSingle is the one file of a .Z. One that starts as something with checks
// of its own, and is small, is read as a whole before any of it is put out.
type nineSingle struct {
	z    *lzwReader
	r    io.Reader // z, metered
	head []byte    // what is read of it, and not put out
	err  error     // what comes after head
	read bool
}

func (s *nineSingle) Read(p []byte) (int, error) {
	if !s.read {
		s.read = true
		s.begin()
	}
	if len(s.head) > 0 {
		n := copy(p, s.head)
		s.head = s.head[n:]
		return n, nil
	}
	if s.err != nil {
		return 0, s.err
	}
	return s.r.Read(p)
}

func (s *nineSingle) begin() {
	s.more(256) // the first that many codes are never in doubt
	if s.err != nil || judgeOf(s.head) == nil || s.z.nine == nil {
		return
	}
	var choices []nineChoice
	s.z.choices, s.z.nine.limits = &choices, nineSmall
	first := s.more(nineWhole)
	s.z.choices, s.z.nine.limits = nil, ninePlain
	if first < 0 {
		return
	}
	if isEOF(s.err) {
		if content := chosen(s.head, first, choices); content != nil {
			s.head = content
			return
		}
	}
	if s.head = s.head[:first]; s.err == nil || isEOF(s.err) {
		s.err = errNineBits
	}
}

// more reads on up to size, and returns where the first byte in doubt is, -1
// for nowhere.
func (s *nineSingle) more(size int) int {
	first := -1
	for s.err == nil && len(s.head) < size {
		s.head = slices.Grow(s.head, 512)
		before, at := s.z.at, len(s.head)
		var n int
		n, s.err = s.r.Read(s.head[at:min(cap(s.head), size)])
		if first < 0 && s.z.doubted > before {
			first = at
		}
		s.head = s.head[:at+n]
	}
	return first
}
