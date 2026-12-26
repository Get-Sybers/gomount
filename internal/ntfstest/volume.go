package ntfstest

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
)

// Cluster is the size of a cluster of the volume that Volume builds.
const Cluster = 1024

const (
	table  = 4   // the cluster of the first 16 file records
	table2 = 32  // and that of the others
	lists  = 200 // of what a file has outside of its record; the content follows
	total  = 520 // go-ntfs takes no volume of less than 512 KB
)

// Volume builds an NTFS volume with a file of every kind of storage and of name, and
// tells what is on it: the content of every file by its path. A folder has a "/" at its
// end. What NTFS describes in one piece for a small file is in several here.
func Volume() (volume []byte, files map[string]string) {
	v := make([]byte, total*Cluster)
	copy(v[3:], "NTFS    ")
	le := binary.LittleEndian
	le.PutUint16(v[11:], 512)
	v[13] = Cluster / 512
	le.PutUint64(v[40:], total*Cluster/512-1)
	le.PutUint64(v[48:], table)
	v[64], v[68] = 0xF6, 4 // a file record has 2^10 bytes, a part of an index four clusters
	v[510], v[511] = 0x55, 0xAA

	files = map[string]string{}
	record := func(n int, flags uint16, attributes ...[]byte) {
		copy(v[at(n):], Record(n, flags, append([][]byte{Standard(Filetime)}, attributes...)...))
	}
	// more is a record with what has no room in that of the file it belongs to
	more := func(n, file int, attribute []byte) {
		copy(v[at(n):], Record(n, 1, attribute))
		le.PutUint64(v[at(n)+32:], uint64(file)|1<<48)
	}
	next := lists
	place := func(b []byte) int { // puts b into clusters of its own
		first := next
		next += (copy(v[next*Cluster:], b) + Cluster - 1) / Cluster
		return first
	}
	name := func(parent uint64, name string) []byte { return Resident(FileName, "", Name(parent, name, Win32)) }
	entry := func(file, parent uint64, name string) []byte { return Entry(file, Name(parent, name, Win32)) }
	text := func(s string) []byte { return Resident(Data, "", []byte(s)) }

	// $MFT itself has two pieces, the second told of in a record of its own.
	record(0, 1, Resident(AttributeList, "", ListEntry(Data, 16, 1, 0)), name(5, "$MFT"),
		NonResident(Data, "", 0, 144*RecordSize, 0, Runs(16, table)))
	more(1, 0, NonResident(Data, "", 16, 0, 0, Runs(128, table2)))

	record(5, 3, name(5, "."), Folder(
		entry(5, 5, "."), entry(0, 5, "$MFT"),
		entry(20, 5, "plain.txt"), entry(21, 5, "Twin.txt"), entry(22, 5, "twin.txt"),
		entry(6, 5, "Windows"), entry(7, 5, "many")))
	files["/plain.txt"], files["/Twin.txt"], files["/twin.txt"] = "in the record", "large", "small"
	record(20, 1, name(5, "plain.txt"), text(files["/plain.txt"]), Resident(Data, "Zone.Identifier", []byte("[ZoneTransfer]")))
	record(21, 1, name(5, "Twin.txt"), text("large"))
	record(22, 1, name(5, "twin.txt"), text("small"))

	record(6, 3, name(5, "Windows"), Folder(
		entry(23, 6, "hosts"), Entry(24, Name(6, "LONGNA~1.TXT", DOS)), entry(24, 6, "Long name.txt"),
		entry(25, 6, `..\..\a`), entry(26, 6, "sparse.bin"), entry(27, 6, "packed.bin")))
	files["/Windows/"] = ""

	// hosts has two names. NTFS puts the one in the folder with the lower number first.
	record(23, 1, name(6, "hosts"), name(7, "other"), text("127.0.0.1"))
	files["/Windows/hosts"], files["/many/other"] = "127.0.0.1", "127.0.0.1"
	record(24, 1, Resident(FileName, "", Name(6, "LONGNA~1.TXT", DOS)), name(6, "Long name.txt"), text("8.3"))
	files["/Windows/Long name.txt"] = "8.3"
	record(25, 1, name(6, `..\..\a`), text("out of its folder"))
	files["/Windows/.._.._a#25"] = "out of its folder"

	// two clusters apart from each other, a hole behind them, and an end never written
	b := place(bytes.Repeat([]byte("2"), Cluster))
	a := place(bytes.Repeat([]byte("1"), Cluster))
	sparse := NonResident(Data, "", 0, 4*Cluster+100, 0, Runs(1, a, 1, b, 2, -1, 1, place(bytes.Repeat([]byte("old"), 341))))
	sparse[13] = 0x80
	le.PutUint64(sparse[56:], 4*Cluster+10)
	record(26, 1, name(6, "sparse.bin"), sparse)
	files["/Windows/sparse.bin"] = strings.Repeat("1", Cluster) + strings.Repeat("2", Cluster) +
		strings.Repeat("\x00", 2*Cluster) + "oldoldoldo" + strings.Repeat("\x00", 90)

	// three times 16 clusters: packed to one, none at all, and all there because packing did not help
	x := place(bytes.Repeat([]byte{0x03, 0xB0, 0x02, 'x', 0xFC, 0x0F}, 4))
	whole := place(bytes.Repeat([]byte("w"), 16*Cluster))
	record(27, 1, name(6, "packed.bin"), NonResident(Data, "", 0, 48*Cluster, 4, Runs(1, x, 15, -1, 16, -1, 16, whole)))
	files["/Windows/packed.bin"] = strings.Repeat("x", 16*Cluster) + strings.Repeat("\x00", 16*Cluster) + strings.Repeat("w", 16*Cluster)

	// compact.exe was packed by Windows itself: its content is a hole, and what is packed is
	// in a stream of its own. Here packing helped with none of its two parts.
	exe := strings.Repeat("c", 4096) + "ompact"
	files["/many/compact.exe"] = exe
	zeros := NonResident(Data, "", 0, uint64(len(exe)), 0, Runs(5, -1))
	zeros[13] = 0x80
	point := le.AppendUint32(le.AppendUint32(nil, 0x80000017), 16) // its tag, and the length of the rest
	for _, v := range []uint32{1, 2, 1, 0} {                       // version and provider, version and algorithm
		point = le.AppendUint32(point, v)
	}
	parts := append(le.AppendUint32(nil, 4096), exe...) // where the second part begins, then both
	record(29, 1, name(7, "compact.exe"), zeros,
		NonResident(Data, "WofCompressedData", 0, uint64(len(parts)), 0, Runs(5, place(parts))), Resident(ReparsePoint, "", point))

	// pieces.bin has 25 pieces of one or two clusters, each told of in a record of its own, and
	// the list of those has no room in the record either
	const pieces = 25
	var list []byte
	content := ""
	clusters := 0
	for i := range pieces {
		n := 1 + i%2
		part := strings.Repeat(string(rune('A'+i)), n*Cluster)
		list = append(list, ListEntry(Data, uint64(clusters), uint64(40+i), 0)...)
		size := uint64(0) // only the first piece tells that of the whole
		if i == 0 {
			size = (pieces + pieces/2) * Cluster
		}
		more(40+i, 28, NonResident(Data, "", uint64(clusters), size, 0, Runs(n, place([]byte(part)))))
		next++ // so that no piece goes on where the last one ends
		clusters += n
		content += part
	}
	record(28, 1, NonResident(AttributeList, "", 0, uint64(len(list)), 0, Runs(1, place(list))), name(7, "pieces.bin"))
	files["/many/pieces.bin"] = content

	// many has an index in four parts, of which the last two are in another piece, and the very
	// last is not in use any more. That one has a file that is gone, one whose record has another
	// file now, and an older one of a name that is there again.
	first := [][]byte{entry(28, 7, "pieces.bin"), entry(23, 7, "other"), entry(29, 7, "compact.exe")}
	var second, third [][]byte
	for i := range 8 {
		title := fmt.Sprintf("file%d.txt", i)
		record(80+i, 1, name(7, title), text(title))
		files["/many/"+title] = title
		if e := entry(uint64(80+i), 7, title); i < 4 {
			second = append(second, e)
		} else {
			third = append(third, e)
		}
	}
	again := entry(90, 7, "file0.txt")
	reused := entry(20, 7, "reused.txt")
	reused[6] = 9
	record(90, 0, name(7, "file0.txt"), text("the one before"))
	record(91, 0, name(7, "gone.txt"), text("deleted"))
	files["/many/file0.txt#90"], files["/many/gone.txt"] = "the one before", "deleted"
	p1 := place(append(FolderNode(first...), FolderNode(second...)...))
	p3 := place(FolderNode(entry(91, 7, "gone.txt"), again, reused))
	p2 := place(FolderNode(third...))
	record(7, 3, Resident(AttributeList, "", append(ListEntry(IndexAllocation, 0, 30, 0), ListEntry(IndexAllocation, 8, 31, 0)...)),
		name(5, "many"), Folder(), Resident(Bitmap, "$I30", []byte{7, 0, 0, 0, 0, 0, 0, 0}))
	more(30, 7, NonResident(IndexAllocation, "$I30", 0, 4*4096, 0, Runs(8, p1)))
	more(31, 7, NonResident(IndexAllocation, "$I30", 8, 0, 0, Runs(4, p2, 4, p3)))
	files["/many/"] = ""
	files["/$MFT"] = string(v[table*Cluster:(table+16)*Cluster]) + string(v[table2*Cluster:(table2+128)*Cluster])
	return v, files
}

// at is where a record of the volume begins.
func at(n int) int {
	if n >= 16 {
		n += table2 - table - 16
	}
	return (table + n) * Cluster
}

// Tear changes the mark at the end of a sector of a record, which says that it is whole.
func Tear(volume []byte, record int) { volume[at(record)+510]++ }

// Replace gives a file of the root another attribute in the place of its content.
func Replace(volume []byte, record int, attribute []byte) {
	name := "twin.txt"
	copy(volume[at(record):], Record(record, 1, Standard(Filetime), Resident(FileName, "", Name(5, name, Win32)), attribute))
}

// Parts are the places of a volume that say what is where: the boot sector, the file
// records and the parts of indexes and lists outside of them.
func Parts(volume []byte) (parts [][2]int) {
	le := binary.LittleEndian
	parts = append(parts, [2]int{11, 72})
	for b := 0; b < len(volume); b += Cluster {
		switch c := volume[b:]; {
		case string(c[:4]) == "FILE":
			parts = append(parts, [2]int{b, b + int(le.Uint16(c[24:]))})
		case string(c[:4]) == "INDX":
			parts = append(parts, [2]int{b, b + 24 + int(le.Uint32(c[28:]))})
		case le.Uint64(c) == 0x1A000020<<32|Data: // the first entry of a list
			parts = append(parts, [2]int{b, b + Cluster})
		}
	}
	return parts
}

// Patch writes changes over a copy of the volume. Each is a byte, whose low two bits make it
// 1, 2, 4 or 8 bytes long, three bytes of offset through the parts, which starts over behind
// the last one, and what is written there. Go shrinks each input that reaches new code before
// it goes on, which takes the square of its length: a few bytes are shrunk at once, a volume
// never is.
func Patch(volume, changes []byte, parts [][2]int) []byte {
	out := bytes.Clone(volume)
	size := 0
	for _, p := range parts {
		size += p[1] - p[0]
	}
	for len(changes) > 4 {
		n := min(1<<(changes[0]&3), len(changes)-4)
		off := (int(changes[1]) | int(changes[2])<<8 | int(changes[3])<<16) % size
		for _, p := range parts {
			if off < p[1]-p[0] {
				copy(out[p[0]+off:p[1]], changes[4:4+n])
				break
			}
			off -= p[1] - p[0]
		}
		changes = changes[4+n:]
	}
	return out
}
