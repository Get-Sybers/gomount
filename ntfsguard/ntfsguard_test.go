package ntfsguard

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	ntfs "www.velocidex.com/golang/go-ntfs/parser"

	nt "github.com/Get-Sybers/gomount/internal/ntfstest"
)

// The live package tests Open and OpenStream, on a volume.

func TestTable(t *testing.T) {
	name := nt.Resident(nt.FileName, "", nt.Name(5, "a.txt", nt.Win32))
	short := bytes.Clone(name)
	short[4] = 8 // shorter than the header of an attribute
	torn := nt.Record(2, 1, name)
	torn[511]++ // the end of a sector without the mark of its record
	table := NewTable(bytes.NewReader(bytes.Join([][]byte{
		nt.Record(0, 1, name, nt.NonResident(nt.Data, "", 0, 1<<20, 4, nt.Runs(10, 64, 6, -1))),
		nt.Record(1, 1, name, nt.NonResident(nt.Data, "", 0, 1<<20, 63, nt.Runs(1, 1, 1, 2))),
		torn,
		nt.Record(3, 1, name, short, name),
		make([]byte, nt.RecordSize),
	}, nil)), nt.RecordSize)
	ctx := ntfs.GetNTFSContextFromRawMFT(table, 4096, nt.RecordSize)

	const fileName, data = nt.FileName, nt.Data
	for n, want := range map[int64][]uint64{
		0: {fileName, data}, 1: {fileName, damaged | data}, 2: nil, 3: {fileName}, 4: nil, 5: nil,
	} {
		entry, err := ctx.GetMFT(n)
		if err != nil {
			if want != nil {
				t.Errorf("record %d: %v", n, err)
			}
			continue
		}
		var got []uint64
		for _, a := range entry.EnumerateAttributes(ctx) {
			got = append(got, a.Type().Value)
		}
		if len(got) != len(want) {
			t.Errorf("record %d has attributes %x, want %x", n, got, want)
			continue
		}
		for i := range got {
			if got[i] != want[i] {
				t.Errorf("record %d has attributes %x, want %x", n, got, want)
			}
		}
	}
	if table.Damaged() != 2 {
		t.Errorf("%d damaged records, want those with a unit of 2^63 and with an attribute of 8 bytes", table.Damaged())
	}
	// a record is all that a read gets
	b := make([]byte, 2*nt.RecordSize)
	if n, err := table.ReadAt(b, 0); n != nt.RecordSize || !errors.Is(err, io.EOF) {
		t.Errorf("%d bytes of one record (%v)", n, err)
	}
	if n, err := table.ReadAt(b, -1); n != 0 || !errors.Is(err, io.EOF) {
		t.Errorf("%d bytes before the first record (%v)", n, err)
	}
}

func TestStreamReadAt(t *testing.T) {
	const cluster = 1024
	disk := make([]byte, 4*cluster)
	copy(disk[cluster:], []byte{0x03, 0xB0, 0x02, 'x', 0xFC, 0x0F}) // an x and 4095 more
	copy(disk[2*cluster:], []byte{0xFE, 0xB3})                      // a block that ends a byte after its cluster
	copy(disk[3*cluster:], "plain")
	s := &Stream{size: 40 * cluster, valid: 36 * cluster, disk: bytes.NewReader(disk), cluster: cluster, unit: 4,
		runs: []run{{0, 1, 1}, {1, hole, 3}, {4, 2, 1}, {5, hole, 3}, {8, hole, 4}, {12, 3, 1}, {13, 0, 3}, {16, 9, 1}}}
	for _, tc := range []struct {
		off, n int64
		want   string
	}{
		{0, 4 * cluster, strings.Repeat("x", 4*cluster)},
		{8 * cluster, 4 * cluster, strings.Repeat("\x00", 4*cluster)},
		{12 * cluster, 5, "plain"},                               // all four clusters are there, so it is not compressed
		{39 * cluster, cluster, strings.Repeat("\x00", cluster)}, // never written
	} {
		b := make([]byte, tc.n)
		if n, err := s.ReadAt(b, tc.off); err != nil || string(b[:n]) != tc.want {
			t.Errorf("from %d: %d bytes %.20q (%v)", tc.off, n, b, err)
		}
	}
	b := make([]byte, cluster)
	if n, err := s.ReadAt(b, 4*cluster); n != cluster || err != nil {
		t.Errorf("a block that breaks off: %d bytes (%v)", n, err)
	}
	// a cluster that the volume does not have, one of no run, the end, and before all
	for _, off := range []int64{16 * cluster, 20 * cluster, 40 * cluster, -1} {
		if n, err := s.ReadAt(b, off); n != 0 || err == nil {
			t.Errorf("from %d: %d bytes without an error", off, n)
		}
	}
}
