// identify — print the whole resolved volume stack as ONE JSON document
// (docs/linux §5.2): image format, partitions, LVM findings, every
// addressable volume with its filesystem type, UUID, label and an OS
// guess, plus the snapshot inventory (which lands with P3 and is an
// honest empty list until then). It is the lane's routing and reporting
// input.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"strings"

	"github.com/Get-Sybers/gomount/archive"
	"github.com/Get-Sybers/gomount/fsx"
	"github.com/Get-Sybers/gomount/image"
	"github.com/Get-Sybers/gomount/lvm"
	"github.com/Get-Sybers/gomount/uac"
	"github.com/Get-Sybers/gopinfo/fileformat"
	"github.com/Get-Sybers/gopinfo/tstamp"
)

// identifyDoc is the one JSON document.
type identifyDoc struct {
	Image      identifyImage       `json:"image"`
	Collection *identifyCollection `json:"collection,omitempty"` // the image is a UAC collection
	Archive    *identifyArchive    `json:"archive,omitempty"`    // the image is an ordinary archive
	Partitions []identifyPart      `json:"partitions"`
	LVM        *identifyLVM        `json:"lvm,omitempty"`
	Volumes    []identifyVolume    `json:"volumes"`
	Snapshots  []any               `json:"snapshots"` // P3: LVM-cow + Btrfs inventory
}

type identifyImage struct {
	Path   string `json:"path"`
	Format string `json:"format"` // "e01" | "dmg" | "sparseimage" | "sparsebundle" | "vmdk" | "vhdx" | "vhd" | "qcow2" | "vdi" | an archive container (image.Format) | "raw"
	Size   int64  `json:"size"`
	// Evidence-asset identity (the manifest's image-level keys):
	// disk_serial = drive serial (EWF sn) / virtual-disk container uuid;
	// disk_id = GPT disk GUID / MBR disk signature; sha256 = the container
	// bytes as delivered, only with --hash. Omitted when absent.
	DiskSerial string `json:"disk_serial,omitempty"`
	DiskID     string `json:"disk_id,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
}

// identifyCollection describes a UAC collection: what the collector's own
// run log (uac.log) says about the host and the acquisition, and how the
// archive indexed. The host's files are the stack's volume 1 ([root]).
type identifyCollection struct {
	Tool        string `json:"tool"` // "uac"
	Version     string `json:"version,omitempty"`
	Container   string `json:"container"` // zip | tar | tar.gz
	Hostname    string `json:"hostname,omitempty"`
	OS          string `json:"os,omitempty"`
	Arch        string `json:"arch,omitempty"`
	Timezone    string `json:"timezone,omitempty"`
	MountPoint  string `json:"mount_point,omitempty"`
	Started     string `json:"started,omitempty"`
	Finished    string `json:"finished,omitempty"`
	CommandLine string `json:"command_line,omitempty"`
	RootMembers int    `json:"root_members"` // members under [root]/
	MetaMembers int    `json:"meta_members"` // the collector's own files
	Truncated   string `json:"truncated,omitempty"`
}

// identifyArchive describes an ordinary archive: what one listing walk of it
// found, nested archives included. Outcomes counts what could not be read, by
// kind, and is absent when nothing was; the members themselves are `stream
// --jsonl`.
type identifyArchive struct {
	Format   string                  `json:"format"`            // zip | rar | rar5 | 7z | tar | tar.gz | … | iso9660 | cab
	Volumes  []string                `json:"volumes,omitempty"` // the files of a set, whichever of them was named
	Members  int                     `json:"members"`
	Files    int                     `json:"files"`
	Bytes    int64                   `json:"bytes"` // the files' declared sizes
	Nested   []identifyNested        `json:"nested,omitempty"`
	Outcomes map[fileformat.Kind]int `json:"outcomes,omitempty"` // encrypted | truncated | corrupt | unsupported | limit
	Problems []identifyProblem       `json:"problems,omitempty"` // the first of them
}

type identifyNested struct {
	Path    string `json:"path"`
	Format  string `json:"format"`
	Members int    `json:"members"`
}

type identifyProblem struct {
	Path    string `json:"path"` // "/" is the archive itself
	Format  string `json:"format"`
	Outcome string `json:"outcome"`
	Detail  string `json:"detail"`
}

type identifyPart struct {
	Index    int    `json:"index"`
	Offset   int64  `json:"offset"`
	Size     int64  `json:"size"`
	Type     string `json:"type"`
	PartGUID string `json:"part_guid,omitempty"` // GPT unique partition GUID (empty on MBR/APM)
}

type identifyLVM struct {
	VGs []identifyVG `json:"vgs"`
}

type identifyVG struct {
	Name       string       `json:"name"`
	UUID       string       `json:"uuid"`
	ExtentSize int64        `json:"extent_size"`
	MissingPVs []string     `json:"missing_pvs,omitempty"`
	ShortPVs   []string     `json:"short_pvs,omitempty"` // PVs the image holds less of than the metadata declares (a truncated capture)
	LVs        []identifyLV `json:"lvs"`
}

type identifyLV struct {
	Name     string   `json:"name"`
	Size     int64    `json:"size"`
	Segments []string `json:"segments"` // "linear(pv0)" / "striped2x64KiB(pv0,pv1)"
}

type identifyVolume struct {
	Volume int    `json:"volume"` // the --volume index
	Source string `json:"source"` // "p1" | "vg0/root" | "disk"
	Offset int64  `json:"offset,omitempty"`
	Size   int64  `json:"size"`
	FSType string `json:"fstype,omitempty"`
	UUID   string `json:"uuid,omitempty"` // FS UUID (ext/XFS/APFS/HFS+), vfat serial, or the NTFS $Boot serial (hex)
	Label  string `json:"label,omitempty"`
	OS     string `json:"os,omitempty"` // "linux (debian)" | "windows" | ""
	// Volume-scoped evidence-asset keys: volume_guid = UUID when it is a
	// canonical 128-bit UUID; part_guid = GPT unique partition GUID of this
	// volume; part_offset is the offset field above.
	VolumeGUID string `json:"volume_guid,omitempty"`
	PartGUID   string `json:"part_guid,omitempty"`
	Note       string `json:"note,omitempty"`
}

func runIdentify(argv []string) int {
	fs := flag.NewFlagSet("identify", flag.ExitOnError)
	withHash := fs.Bool("hash", false, "stream sha256 over the container bytes as delivered and report it as image.sha256")
	limits := limitFlags(fs)
	fs.Usage = usage
	_ = fs.Parse(argv)
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "gomount identify: usage: identify [--hash] [--max-members N] [--max-unpacked BYTES] [--max-depth N] <image>")
		return 1
	}
	if err := checkLimits(limits); err != nil {
		fmt.Fprintf(os.Stderr, "gomount identify: %v\n", err)
		return 1
	}
	doc, err := identifyImageFile(fs.Arg(0), *withHash, limits)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gomount: %v\n", err)
		return 1
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		fmt.Fprintf(os.Stderr, "gomount: %v\n", err)
		return 1
	}
	return 0
}

func identifyImageFile(imgPath string, withHash bool, limits *archive.Limits) (*identifyDoc, error) {
	ra, size, closeImage, err := image.OpenImage(imgPath)
	if err != nil {
		return nil, fmt.Errorf("open image: %w", err)
	}
	defer func() { _ = closeImage() }()

	doc := &identifyDoc{
		Image:     identifyImage{Path: imgPath, Format: sniffFormat(imgPath), Size: size, DiskSerial: image.DiskSerial(ra)},
		Snapshots: []any{},
	}
	if withHash {
		if h, herr := image.HashContainer(imgPath); herr != nil {
			fmt.Fprintf(os.Stderr, "gomount identify: --hash: %v\n", herr)
		} else {
			doc.Image.SHA256 = h
		}
	}
	vols, vgs, err := resolveVolumes(ra, size, archiveOptions(imgPath, limits))
	if err != nil {
		return nil, err
	}
	// disk_id is disk-level: the same helper materialise uses, so both report
	// the same id for an image (an LV-selected manifest included).
	doc.Image.DiskID = diskIDOf(vols)
	defer closeCollections(vols)
	if len(vols) > 0 && vols[0].collection != nil {
		doc.Collection = describeCollection(vols[0].collection)
	}
	if len(vols) > 0 && vols[0].archive != nil {
		if doc.Archive, err = describeArchive(vols[0].archive); err != nil {
			return nil, err
		}
	}
	for _, v := range vols {
		if strings.HasPrefix(v.Source, "p") && !strings.Contains(v.Source, "/") {
			doc.Partitions = append(doc.Partitions, identifyPart{
				Index: v.Index, Offset: v.Offset, Size: v.Size, Type: v.TypeName,
				PartGUID: v.PartGUID,
			})
		}
		iv := identifyVolume{
			Volume: v.Index, Source: v.Source, Offset: v.Offset, Size: v.Size,
			FSType:   v.FSType,
			PartGUID: v.PartGUID,
			Note:     v.Note,
		}
		if v.FSType != "" && v.FSType != "lvm2-pv" && v.FSType != "ntfs" && v.FSType != "apfs-container" && v.archive == nil && v.ra != nil {
			if _, raw, release, ferr := openRef(v); ferr == nil && raw != nil {
				info := raw.Info()
				iv.UUID, iv.Label = info.UUID, info.Label
				iv.VolumeGUID = canonicalVolumeGUID(info.UUID)
				iv.OS = osGuess(raw)
				if release != nil {
					release()
				}
			}
		}
		if v.FSType == "apfs-container" || v.FSType == "apfs" || v.collection != nil || v.archive != nil {
			iv.Note = v.TypeName
		}
		if v.FSType == "ntfs" {
			iv.OS = "windows"
			iv.UUID = v.NTFSSerial // the $Boot serial stands in for an FSUUID
		}
		if v.FSType == "" && v.ra != nil {
			// beside the stack's own note (a truncated capture, a failed
			// PV probe), never over it
			iv.Note = joinNotes("no recognised filesystem", v.Note)
		}
		doc.Volumes = append(doc.Volumes, iv)
	}
	if len(vgs) > 0 {
		l := &identifyLVM{}
		for _, vg := range vgs {
			ivg := identifyVG{
				Name: vg.Name, UUID: vg.UUID, ExtentSize: vg.ExtentSize,
				MissingPVs: vg.Missing, ShortPVs: vg.Short,
			}
			for _, lv := range vg.LVs {
				ivg.LVs = append(ivg.LVs, identifyLV{
					Name: lv.Name, Size: lv.Extents * vg.ExtentSize,
					Segments: describeSegments(lv),
				})
			}
			l.VGs = append(l.VGs, ivg)
		}
		doc.LVM = l
	}
	return doc, nil
}

func describeSegments(lv lvm.LV) []string {
	var out []string
	for _, s := range lv.Segments {
		var pvs []string
		for _, st := range s.Stripes {
			pvs = append(pvs, st.PVName)
		}
		if len(s.Stripes) <= 1 {
			out = append(out, "linear("+strings.Join(pvs, ",")+")")
			continue
		}
		out = append(out, fmt.Sprintf("striped%dx%d(%s)", len(s.Stripes), s.StripeSize, strings.Join(pvs, ",")))
	}
	return out
}

// describeArchive renders an archive's listing walk.
func describeArchive(a *archive.Archive) (*identifyArchive, error) {
	rep, err := a.Index()
	if err != nil {
		return nil, err
	}
	d := &identifyArchive{Format: string(rep.Format), Volumes: rep.Volumes, Members: rep.Members, Files: rep.Files, Bytes: rep.Bytes, Outcomes: rep.Outcomes}
	for _, n := range rep.Nested {
		d.Nested = append(d.Nested, identifyNested{Path: n.Path, Format: string(n.Format), Members: n.Members})
	}
	for _, p := range rep.Problems {
		d.Problems = append(d.Problems, identifyProblem{Path: p.Path, Format: string(p.Format), Outcome: string(p.Outcome), Detail: p.Detail})
	}
	return d, nil
}

// describeCollection renders a UAC collection's uac.log facts.
func describeCollection(a *uac.Archive) *identifyCollection {
	lg := a.Log()
	c := &identifyCollection{
		Tool: "uac", Version: lg.Version, Container: string(a.Kind()),
		Hostname: lg.Hostname, OS: lg.OS, Arch: lg.Arch, Timezone: lg.Timezone, MountPoint: lg.MountPoint,
		CommandLine: lg.CommandLine,
		RootMembers: a.Root().Members(), MetaMembers: a.Meta().Members(),
	}
	if !lg.Started.IsZero() {
		c.Started = tstamp.ISO8601(lg.Started)
	}
	if !lg.Finished.IsZero() {
		c.Finished = tstamp.ISO8601(lg.Finished)
	}
	if err := a.Truncated(); err != nil {
		c.Truncated = err.Error()
	}
	return c
}

// openFollowing opens p, following a symlink (relative to its directory)
// up to a few levels — /etc/os-release is a link into /usr/lib on every
// modern distribution, and its target is what identifies the OS.
func openFollowing(fsys fsx.FS, p string) (io.ReadCloser, error) {
	for hop := 0; hop < 8; hop++ {
		e, err := fsys.Stat(p)
		if err != nil {
			return nil, err
		}
		if e.LinkTarget == "" {
			return fsys.Open(p)
		}
		target := e.LinkTarget
		if !strings.HasPrefix(target, "/") {
			target = path.Join(path.Dir(p), target)
		}
		p = target
	}
	return nil, fmt.Errorf("%s: too many levels of symbolic links", p)
}

// osGuess reads the identity files a root filesystem carries.
func osGuess(fsys fsx.FS) string {
	if r, err := openFollowing(fsys, "/etc/os-release"); err == nil {
		b, _ := io.ReadAll(io.LimitReader(r, 4096))
		r.Close()
		for _, line := range strings.Split(string(b), "\n") {
			if id, ok := strings.CutPrefix(line, "ID="); ok {
				return "linux (" + strings.Trim(id, `"`) + ")"
			}
		}
		return "linux"
	}
	if _, err := fsys.Stat("/Windows/System32"); err == nil {
		return "windows"
	}
	if _, err := fsys.Stat("/System/Library/CoreServices/SystemVersion.plist"); err == nil {
		return "macos (system)"
	}
	if _, err := fsys.Stat("/private/var/db/dslocal"); err == nil {
		return "macos (data)"
	}
	return ""
}

// sniffFormat labels the image container by its content (image.Format).
func sniffFormat(path string) string { return image.Format(path) }

// joinNotes puts two notes on one line; an empty one is dropped.
func joinNotes(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + "; " + b
}
