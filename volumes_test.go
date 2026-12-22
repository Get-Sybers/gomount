package main

// volumes_test drives the resolved stack end-to-end over the committed
// fixtures: a partitionless ext4 image through the generic verbs, the
// LVM image down to a file inside its linear LV, and the stack listing
// itself.

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/Get-Sybers/gomount/archive"
	"github.com/Get-Sybers/gomount/fsx/fsxtest"
	"github.com/Get-Sybers/gomount/image"
)

func fixturePath(t *testing.T, name string) string {
	t.Helper()
	f, _ := fsxtest.Open(t, "fsx/testdata", name)
	p := f.Name()
	f.Close()
	return p
}

func TestOpenVolumeFSWholeDiskExt4(t *testing.T) {
	img := fixturePath(t, "ext4")
	fsys, closer, err := openVolumeFS(img, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	defer closer()
	e, err := fsys.Stat("/etc/hostname")
	if err != nil {
		t.Fatal(err)
	}
	if e.Size != 6 || e.Inode == 0 || e.MFTID == "" {
		t.Fatalf("stat through the stack: %+v", e)
	}
	r, err := fsys.Open("/etc/hostname")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r)
	r.Close()
	if string(b) != "web01\n" {
		t.Fatalf("content: %q", b)
	}
}

func TestOpenVolumeFSLVMByName(t *testing.T) {
	img := fixturePath(t, "lvm")
	fsys, closer, err := openVolumeFS(img, 0, "vg0/root")
	if err != nil {
		t.Fatal(err)
	}
	defer closer()
	r, err := fsys.Open("/inside-lv.txt")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r)
	r.Close()
	if string(b) != "hello from inside the lv\n" {
		t.Fatalf("lv content: %q", b)
	}

	// auto-select on the same image lands on the recognised LV too
	auto, closer2, err := openVolumeFS(img, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	defer closer2()
	if _, err := auto.Stat("/inside-lv.txt"); err != nil {
		t.Fatalf("auto-select did not reach vg0/root: %v", err)
	}
}

func TestResolveVolumesStack(t *testing.T) {
	img := fixturePath(t, "lvm")
	ra, size, closeImage, err := image.OpenImage(img)
	if err != nil {
		t.Fatal(err)
	}
	defer closeImage()
	vols, vgs, err := resolveVolumes(ra, size, archive.Options{})
	if err != nil {
		t.Fatal(err)
	}
	// p1 + p2 (PVs) + vg0/root + vg0/stripey
	if len(vols) != 4 || len(vgs) != 1 {
		t.Fatalf("stack: %d vols %d vgs: %+v", len(vols), len(vgs), vols)
	}
	if vols[0].FSType != "lvm2-pv" || vols[1].FSType != "lvm2-pv" {
		t.Fatalf("pv volumes: %+v", vols[:2])
	}
	if vols[2].Source != "vg0/root" || vols[2].FSType != "ext4" {
		t.Fatalf("lv volume: %+v", vols[2])
	}
	if vols[3].Source != "vg0/stripey" || vols[3].FSType != "" {
		t.Fatalf("stripey (patterned, no fs): %+v", vols[3])
	}
	// --volume indexing counts through the same order
	if _, err := selectVolume(vols, 3, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := selectVolume(vols, 9, ""); err == nil {
		t.Fatal("out-of-range volume accepted")
	}
	// a PV itself is not openable, with a pointed error
	if _, _, _, err := openRef(vols[0]); err == nil {
		t.Fatal("opening a bare PV must fail")
	}
}

func TestResolveVolumesNotesFailedPVMetadata(t *testing.T) {
	f, size := fsxtest.Open(t, "fsx/testdata", "lvm")
	data, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(data)) != size {
		t.Fatalf("fixture read: %d, want %d", len(data), size)
	}
	data = bytes.ReplaceAll(data, []byte("vg0 {"), []byte("\"g0 {"))
	vols, vgs, err := resolveVolumes(bytes.NewReader(data), int64(len(data)), archive.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(vgs) != 0 {
		t.Fatalf("corrupt metadata assembled VGs: %+v", vgs)
	}
	var noted int
	for _, v := range vols {
		if v.FSType != "lvm2-pv" {
			continue
		}
		noted++
		if !strings.Contains(v.Note, "LVM2 PV metadata probe failed: lvm: metadata text:") {
			t.Fatalf("PV note: %q", v.Note)
		}
	}
	if noted != 2 {
		t.Fatalf("noted PVs: %d in %+v", noted, vols)
	}
}

// TestDiskIDOf pins the disk-level aggregation materialise and identify
// share: an LV (which carries no DiskID of its own) still reports the disk
// id its partition-backed PVs carry, so the two verbs never diverge (PR #22
// review).
func TestDiskIDOf(t *testing.T) {
	const guid = "12345678-9abc-def0-1122-334455667788"
	vols := []volumeRef{
		{Source: "p1", FSType: "lvm2-pv", DiskID: guid},
		{Source: "p2", FSType: "lvm2-pv", DiskID: guid},
		{Source: "vg0/root", FSType: "ext4"}, // an LV: no DiskID of its own
	}
	if got := diskIDOf(vols); got != guid {
		t.Errorf("diskIDOf = %q, want the disk GUID the PVs carry", got)
	}
	if got := diskIDOf([]volumeRef{{Source: "disk", FSType: "ext4"}}); got != "" {
		t.Errorf("diskIDOf(no disk id) = %q, want empty", got)
	}
}

func TestOpenVolumeFSXFSAndVfat(t *testing.T) {
	for name, probe := range map[string]string{
		"xfs":   "/etc/hostname",
		"fat12": "/HOSTNAME.TXT",
	} {
		fsys, closer, err := openVolumeFS(fixturePath(t, name), 0, "")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		r, err := fsys.Open(probe)
		if err != nil {
			closer()
			t.Fatalf("%s open: %v", name, err)
		}
		b, _ := io.ReadAll(r)
		r.Close()
		closer()
		if string(b) != "web01\n" {
			t.Fatalf("%s content: %q", name, b)
		}
	}
}
