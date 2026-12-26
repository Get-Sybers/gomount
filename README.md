# `get-sybers/gomount` — read a disk image's volumes, read-only, unprivileged

## Backends

gomount reads the volumes of a disk image in-process, and can additionally
FUSE-mount an NTFS volume. The image container is detected by content, never
by name: E01/Ex01 (segmented), raw/dd/img, **VMDK** (monolithic and split
sparse extents, streamOptimized, text descriptors with flat/zero extents,
snapshot chains through `parentFileNameHint`), **VHDX** and **VHD** (fixed,
dynamic, differencing), **QCOW2** (with backing files and compressed
clusters) and **VDI** (dynamic and differencing). The VM-disk decoders are
ported from [VMkatz](https://github.com/nikaiw/VMkatz) (MIT, Nicolas
Devillers) — see `image/`. Apple's disk images are read by gomount's own
clean-room [`image/dmg.go`](image/dmg.go) and [`image/sparse.go`](image/sparse.go):
a **DMG** (UDIF — the `koly` trailer in the last 512 bytes, its `mish` block
tables from the XML plist or the classic resource fork) is presented as the
raw disk it holds, its chunks decoded on demand — zero-fill, raw, **ADC**,
**zlib** (UDZO), **bzip2** (UDBZ) and **LZFSE** (ULFO) — so the partition
layer and the HFS+/APFS backends read it unchanged; an **LZMA** (ULMO) chunk
is refused with a clear error (no LZMA decoder is carried), as are
segmented `.dmgpart` sets and encrypted (`encrcdsa`) images. A
**.sparseimage** (`sprs` band table) and a **.sparsebundle** directory
(`Info.plist` + `bands/<hex>`; pass the directory as `<image>`) read the
same way, unwritten bands as zeros. An uncompressed `.dmg` without a
trailer is simply a raw image.

The **userspace backend** parses filesystems in-process and mounts nothing:
no FUSE, no kernel driver, no privilege. NTFS is read with
[go-ntfs](https://www.velocidex.com/golang/go-ntfs) behind
[`ntfsguard`](ntfsguard) ([below](#ntfs)); the Linux filesystems —
**ext2/3/4, XFS v5 and vfat** — and the Mac filesystems — **APFS** and
**HFS+/HFSX** — with gomount's own clean-room [`fsx`](fsx) backends
(docs/linux §5.1), and every verb resolves ONE volume stack first
(docs/linux §5.2): partitions (MBR, GPT, **Apple Partition Map**), **LVM2
volume groups** (linear and striped LVs, addressed as `--lv vg/lv`), the
volumes of an **APFS container** (`identify` lists each as
`<partition>/apfsN` with its name, role and UUID; `--volume 0` prefers the
Data volume), or a bare whole-disk filesystem. The HFS+ backend
([`fsx/hfsplus`](fsx/hfsplus)) reads the volume header — directly or
through the classic HFS wrapper Apple's tools always wrote — the catalog,
extents-overflow and attributes B-trees, file and directory hard links
through the private metadata directories, symlinks, extended attributes
and decmpfs content; its fixtures are built by
[`fsx/hfsplus/hfstest`](fsx/hfsplus/hfstest) (`go run
./fsx/hfsplus/hfstest/mkhfs -o hfs.img [-hfsx] [-wrapper] [-apm]`), since
no Linux build host can format one, and both Mac backends are also tested
against volumes Apple's tools wrote (Homebrew's cask fixtures, reassembled
under `fsx/testdata/`). The APFS backend ([`fsx/apfs`](fsx/apfs)) reads the newest
checkpoint, the object maps, the fixed and variable B-trees, the sealed
(hashed, headerless) file-system tree of a System volume with its extents
in the fext tree, and file content including **decmpfs** compression —
zlib, LZVN and LZFSE (Apple's compressors ported in [`lzfse`](lzfse),
BSD-3), inline or in the resource fork. A FileVault volume lists but its
content does not read; snapshots, Fusion containers and LZBITMAP are out of
scope. It serves
the volume's contents straight from the parser through read verbs — `ls`,
`cat`, `stat`, `tree`, and `browse` for an operator, `stream` and
`materialise` for tools, `identify` for the lane's routing document, and
`timeline` for the fs:stat rows (allocation state on every row; `--residue`
adds the recovered rows of §5.5, `--hash` content digests). A malformed
filesystem surfaces as a Go error rather than a kernel fault, and the
backend runs anywhere a Go binary runs, including containers with no
`/dev/fuse`.

A **UAC collection** reads as an image too. The Unix-like Artifacts
Collector ([tclahr/uac](https://github.com/tclahr/uac)) writes one archive
per host — `uac-<hostname>-<os>-<timestamp>.tar.gz` (a plain `.tar` where
the host has no gzip) or `.zip` — holding the host's files under `[root]/`
with their paths intact and the collector's own output beside them
(`uac.log`, `bodyfile/`, `hash_executables/`, `live_response/`, …). gomount
detects the collection by content (the container's magic, then UAC's layout:
`uac.log` among the first members or a `[root]/` member — never by name)
and resolves it as a two-volume stack: volume 1, `[root]`, is the host's
files at their own paths, so `--volume 0` picks it and every read verb and
artefact set that reads a disk image's root volume reads the collection
unchanged (`materialise --set linux-core` stages `/etc/passwd`, `/var/log/**`
and the rest exactly as off an ext4 root; `identify` adds a `collection`
block from `uac.log` — UAC version, hostname, OS, time zone, mount point,
acquisition start/finish, the command line — and names the volumes); volume
2, `uac`, is the collector's output. A zip and a plain tar read in place; a
gzip'd tar is decompressed once into an unlinked spool under the temp dir
(`TMPDIR`), so point that at a disk-backed directory for a large collection.
Symlinks keep their targets in a tar collection (`gomount stat` shows them,
`cat` returns the target text, the icat precedent); UAC's zip output
dereferences symlinks at collection time (Info-ZIP without `-y`), so a zip
collection carries their targets' content, or nothing where a target lay
outside the mount point. An interrupted collection indexes as far as it
goes, and `identify` says so (`collection.truncated`). The package is
[`uac`](uac).

### NTFS

go-ntfs takes the numbers in a file record as they are, and reads only part of
what NTFS had to describe in many pieces. [`ntfsguard`](ntfsguard) stands between
the two. It takes out of a record what no volume can hold, reads every piece of a
file and of a folder's index, and unpacks compressed files with
[`lznt1`](lznt1). Files that Windows has packed one by one (CompactOS, or
`compact.exe /exe`) read as they were, by [`wof`](wof) with [`xpress`](xpress) and
[`lzx`](lzx); the packed form is still there as `<file>:WofCompressedData`. Other
programs that read NTFS can use all of these packages.

- A file with several names (hard links) is there under each of them. `stream`
  sends its content once: a further name is a hard link in the tar, and has
  `link_of` in its row with `--jsonl`.
- What cannot be read is told for the file it belongs to: by `ls` beside the name,
  by `stream` in the count of errors (exit 2), by `materialise` as `partial`
  (exit 3). A file that is damaged in the middle has zeros there in the tar.
- A name that would lead out of its folder, such as `..\..\a`, has `_` for what is
  special in it and the number of its record behind it: `.._.._a#25`. So has the
  second of two files to which a folder gives one name.

### Archives

An **ordinary archive** reads as a volume as well, detected by content like
everything else (the package is [`archive`](archive)):

| Format | Read | Not read (`unsupported`) |
| --- | --- | --- |
| ZIP: EPUB, CBZ, OOXML, ODF, JAR, … | stored, deflate, Deflate64, bzip2, LZMA, PPMd, zstd, xz; split archives (`.z01`, …, `.zip`) | the methods of PKZIP 1 (shrink, reduce, implode), and those for media files |
| RAR 1.5–4.x and RAR5, CBR | every method from RAR 1.5 to 7, solid too; volume sets (`.part1.rar`, …; `.rar`, `.r00`, …) | |
| 7z | LZMA, LZMA2, PPMd, bzip2, deflate, Deflate64, zstd, brotli, LZ4, the executable filters; solid too | volume sets (`.7z.001`); the RISC-V filter |
| tar | bare, gzip, bzip2, xz, zstd, lzip, LZMA, LZ4, compress (`.Z`) | |
| a single file in any of those | one member, named by the gzip header or after the archive | in xz, the RISC-V filter |
| ISO 9660, UDF | Joliet, Rock Ridge; UDF 1.02 to 2.60, alone or on the same disc, named streams (`<file>:<stream>`) and write-once and rewritable discs included | |
| CAB | stored, MSZIP, LZX, Quantum; cabinet sets | |

Self-extracting executables are not opened.

A **set** — RAR volumes, a split ZIP, cabinets that continue one another — reads
whole from any one of its files, with the others found beside it by name,
whatever their case. `identify` lists the files it took in as
`archive.volumes`, so a scan over a directory can pass over the rest. A part
that is missing is named, and everything it cuts off is `truncated`. The parts
of a set that lies inside another archive are not put together: they are
`unsupported`.

ncompress (up to 5.0 at least) loses a bit of some codes when it writes with
`-b 9`, and then cannot read its own file. gomount works out the original where
only one fits. Where several do, which is common past a few KiB, it gives the
bytes that are certain and reports `corrupt`. In a `.tar.Z` the headers prove
more: each has a checksum and stands where the member before it ends. So the
read goes on past a lost bit, the members no lost bit touches read as usual,
and those one does are each `corrupt`. A small file that can vouch for itself, a
gzip or PNG by its checksums and an XML property list by being the one reading
that decodes, is read whole when exactly one reading holds.

```sh
gomount stream sample.rar | goyara --rules rules/     # every member's bytes, nothing unpacked to disk
gomount stream --jsonl sample.rar                     # every member's name, size and type, no bytes
```

An archive inside an archive is opened in turn. The nested archive is itself a
member, and its own members follow it at `<its path>!/<member>`:
`/in/books.rar!/a.epub!/mimetype`. It is held still packed while they are read:
in memory up to 32 MiB, in an unlinked spool under `TMPDIR` beyond that.

What cannot be read is reported, never dropped. Every problem carries one of
five outcomes:

| Outcome | Meaning |
| --- | --- |
| `encrypted` | the member, or the archive's own directory, needs a password |
| `truncated` | the archive ends early, or a part of its set is missing (a ZIP cut short has lost its directory, so none of its members list) |
| `corrupt` | its structure or a checksum does not hold |
| `unsupported` | a method gomount does not read, or a part of a set inside another archive |
| `limit` | a limit below stopped the walk, or a decoder asked for more than 256 MiB of window |

- `stream` prints each problem on stderr and counts them by outcome in its
  closing summary line (`{"files":…,"bytes":…,"errors":…,"format":"rar",
  "members":…,"outcomes":{"encrypted":2}}`), and exits 2 when there is any. A
  damaged member's bytes up to the damage are in the tar; an encrypted one has
  no entry.
- `stream --jsonl` has a row for every member of every type: `path`, `size`,
  `mtime`, `type` (absent on a regular file; `dir`, `symlink`, `hardlink`,
  `special`), `link_target`, the `format` of the archive holding it, `nesting`
  (the paths of the nested archives around it), and `outcome` and `detail` when
  its bytes do not read. A recorded name that would leave the tree (`../x`,
  `/x`) is folded into it and kept in `stored_name`. An archive that could not
  be read to its end adds a row of `type` `archive`.
- `identify` has an `archive` block: `format`, `members`, `files`, `bytes`,
  `nested`, `outcomes` and the first `problems`.

`identify` and `stream --jsonl` read headers and the head of each member, so
damage deeper in a member shows only when `stream` reads its bytes.

Three limits bound what one archive can cost, on `stream` and `identify`:
`--max-members` (500,000, nested ones included), `--max-unpacked` (32 GiB of
bytes unpacked) and `--max-depth` (5 archives inside each other). What was read
before a limit is still delivered.

An ISO 9660 image that also carries recognised partitions (a hybrid image)
lists them as further volumes. A file more than 16 MiB longer than the ISO
9660 image it starts with, and with recognised partitions, is read as the disk
it is. RAR 1.5–4.x and CAB record local times without a zone; they are reported
as if UTC.

```text
gomount ls     <image> [path]      list a directory (default: the volume root)
gomount cat    <image> <path>      write a file's bytes to stdout
gomount stat   <image> <path>      print one entry's metadata
gomount tree   <image> [path]      list a subtree
gomount browse <image>             navigate the volume interactively
gomount identify [--hash] <image>  print the resolved volume stack as JSON
gomount timeline <image>           one JSONL row per (file, timestamp kind)
gomount stream [--jsonl] [--all] <image>   walk the whole filesystem, or archive, for tools
gomount materialise --out DIR [--set NAME]... [--select GLOB]... [--siblings] [--manifest] [--hash] <image>
```

`stream` writes one tar entry per regular file (mode `0400`, the mtime
alone) — the pipe the go* tools' `--tar` mode consumes. `stream --all`
writes the **whole tree**: directories and symlinks too, every entry
carrying the volume's own uid, gid, mode and access/change times (PAX),
so `gomount stream --all image | tar -x` extracts into a browsable root the
way a mount would present it — what an offline collector such as UAC's
`--mount-point` mode is pointed at (DX_DFIR builds its UAC collections this
way). The Linux and Mac filesystems carry the identity; NTFS, which has no
POSIX identity, refuses `--all` rather than pretend. A `--filter` under
`--all` narrows the files and never the directories they hang in.

`materialise` copies targeted artefacts out of the volume into a real directory,
so a downstream tool consumes them from a plain `-d <dir>`. `--set` names a
built-in artefact set (`windows-core` — every Windows set in one —
`registry-core`, `amcache`, `shimcache`, `ntuser`, `usrclass`, `srum`, `sum`,
`timeline`, `winevt`, `prefetch`, `mft`, `recent`, `recyclebin`, and
`linux-core`, `macos-core` — what godaemonhunter reads off a Mac's Data volume — and `macos-system`, the sealed System volume's version plist and Apple's launchd jobs); `--select` adds an ad-hoc volume-path glob. Each file lands at `<out>/<volume-path>` at mode `0400`. `--siblings`
(default `true`) also copies each artefact's named siblings — a hive's
`.LOG1`/`.LOG2`, a SQLite `-wal`/`-shm` — from the same directory. `--manifest`
writes `<out>/materialise.jsonl` when `--manifest` is given — each row an
**origin record** (docs/linux §5.4): `path/size/mtime` plus the image, the
volume's place in the stack (`p1` | `vg/lv` | `disk`), the filesystem UUID
and label, the inode/mftid, a `staged` path when it differs, a `skip`
reason for files held back by `--max-file-size`, and the residue
kind/detail on `--residue` rows.
Every row also carries the volume-scoped **evidence-asset identity** so a
consumer can key a row to a resolved asset: `volume_guid` (the filesystem
UUID when it is a canonical 128-bit id), `part_guid` (the GPT unique
partition GUID) and `part_offset` (the partition byte offset). The
image-level identity rides a single **path-less metadata row**:
`disk_serial` (the drive serial from an EWF header, or a virtual disk's
container uuid), `disk_id` (the GPT disk GUID or MBR disk signature) and,
with `--hash`, `image_sha256` (sha256 of the container bytes as delivered).
An NTFS volume has no filesystem UUID, so its `$Boot` serial (hex) stands in
as `fsuuid`; its Windows `\\?\Volume{GUID}` is derived downstream from
`disk_id`/`part_guid`/`part_offset`. Fields a format or filesystem does not
carry are omitted (honest nulls): raw/dd and QCOW2 have no `disk_serial`.
The artefact sets are defined in `materialise-sets.yml`, embedded at build
time (`go:embed`) — adding a set or a sibling suffix is a data edit, never a
Go change. Each named set lists one or more **primary** artefacts to copy
out of a volume, plus the **sibling** suffixes that must travel with each
primary (registry transaction logs, SQLite WAL/SHM) so the downstream go*
tool sees a complete artefact. Paths are volume-relative; `\` and `/`
separators are both accepted and matching is case-insensitive. A `*` path
component matches every immediate child (a profile under `\Users`, a
`*.mdb` leaf); `**` pulls a whole tree (the `linux-core` set of docs/linux
§5.4 uses it for the daemon parsers' artefact surface).
A selector that matches nothing copies nothing and is not an error.

The **direct backend** is the `mount` subcommand: it exports the volume as one
regular file over FUSE and execs the distro `ntfs-3g -o ro` onto that file,
producing a real, browsable, read-only mount at a mountpoint. It needs `/dev/fuse`
and unprivileged user namespaces; the rest of this document describes it.

Standalone Go binary that presents a single NTFS volume from a disk image as a
real, browsable, read-only mount without any elevated privilege. It opens the
image `O_RDONLY`, decodes it (raw/dd/img directly, or E01/Ex01 through the
pure-Go [go-ewf](https://github.com/Velocidex/go-ewf) reader), parses the MBR or
GPT partition table clean-room to select the NTFS volume (a partitionless
superfloppy is the whole image), reads the NTFS boot sector via
[go-ntfs](https://www.velocidex.com/golang/go-ntfs) for the exact volume byte
length, and exports that volume as one regular file `volume.img` over FUSE
([go-fuse](https://github.com/hanwen/go-fuse)). `volume.img` reports the exact
volume size in `Getattr`, serves reads straight from the bounded `io.ReaderAt`,
and rejects every write with `EROFS`.

The distro `ntfs-3g` binary then mounts that regular file `-o ro`. `ntfs-3g`
runs as a separate process; gomount execs it and never links `libntfs-3g`, so
gomount stays permissively licensed. Because the backing object is a regular
file rather than a block or loop device, the kernel mount type is `fuse`
(`FS_USERNS_MOUNT`), not `fuseblk`. gomount runs root-inside-a-user-namespace —
it re-execs itself with `CLONE_NEWUSER|CLONE_NEWNS` (the pure-Go equivalent of
`unshare -U -m -r`), or honours a user namespace it is already running inside.
No `CAP_SYS_ADMIN`, no loop device, no `--privileged`; the mount needs only
`/dev/fuse` and a kernel that permits unprivileged user namespaces.
In a namespace that an ordinary user made, the kernel forbids `ntfs-3g` to drop its
supplementary groups, and `ntfs-3g` does not mount without that. So gomount starts it
there under a seccomp filter that answers this one call with success. The groups it
keeps are the caller's own.

The Go binary is static (CGO off). The `mount` verb execs the host's `ntfs-3g`
and its `fusermount3` helper (it never links `libntfs-3g`), so a host running
the `mount` verb needs `fuse3` and `ntfs-3g` installed; the read/stream verbs
need neither. The hardened container image that ships those helpers (a declared
`debian:trixie-slim` deviation from the `FROM scratch` sibling images) is built
and documented in [GoDFIR-toolz](https://github.com/Get-Sybers/GoDFIR-toolz).

```sh
go install github.com/Get-Sybers/gomount@latest   # -> $(go env GOPATH)/bin/gomount

# the `mount` verb execs the host's ntfs-3g + fusermount3 and needs /dev/fuse
# plus unprivileged user namespaces, so install the helpers first, e.g.:
#   sudo apt-get install -y fuse3 ntfs-3g
# gomount self-bootstraps the user namespace (no sudo, no CAP_SYS_ADMIN):
gomount mount --mount-point /mnt/ntfs ./evidence/disk.E01
```

```text
gomount mount   [--read-only] [--mount-point PATH] [--volume N] [--work PATH] \
                [--no-self-unshare] [--foreground] <image>
gomount umount  [--mount-point PATH] [--work PATH]
```

`--volume` is 1-based; `0` auto-selects the largest NTFS volume (the
userspace verbs then prefer a Mac's APFS Data volume, then an HFS+ system
volume, then the Linux root).
`--no-self-unshare` assumes the caller already established the user namespace.

## Contract

gomount is driven by argv, not by an environment batch loop
([`contract.yml`](contract.yml): `entrypoint: argv`, a declared deviation —
its verbs are streaming and interactive). It reads no `GOMOUNT_*` variables.

## Input

The disk image named in argv, mounted read-only (`/evidence` by convention);
the `mount` verb additionally needs `--device /dev/fuse`.

## Output

- `stream`: a tar archive on stdout, one regular-file entry per volume file (entry name = the file's volume path; on NTFS a further name of a file that is in the tar already is a hard link to it), or one JSON object per file with `--jsonl` (per member, whatever its type, for an [archive](#archives)); one JSON summary line on stderr.
- `materialise`: `<out>/<volume-path>` at mode `0400` per pulled file, `residue/<kind>/<id>/<volume-path>` with `--residue`, plus `<out>/materialise.jsonl` with `--manifest`; ONE JSON summary line on stdout (`tool, subtool, version, status, inputs, processed, skipped, failed, records, outputs, exit, started, duration_s`, the batch contract every DX_DFIR lane gates on).
- `mount`: a read-only NTFS mount at `--mount-point` held in the foreground until `umount`.
- `ls`/`cat`/`stat`/`tree`/`browse`: the listing or bytes on stdout.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | success |
| 1 | read/stream verbs: usage or fatal error (unknown verb, missing image, unreadable volume, mount failure); `materialise`: nothing pulled (no artefact of the sets on the volume) |
| 2 | `stream`: finished, but some of it could not be read (stderr says what, the summary's `errors` and `outcomes` how much); `materialise`: config error (usage, unknown `--set`, bad `--select`, unwritable `--out`) |
| 3 | `materialise`: partial — the image could not be opened, or some files failed to copy (see stderr and the summary's `failures`) |

## Run

```sh
go install github.com/Get-Sybers/gomount@latest   # -> $(go env GOPATH)/bin/gomount

# stream a filtered set of files out of an image and pipe them into a parser
gomount stream --filter '*.pf' ./evidence/disk.E01 | gowindowlicker goprefetch --tar
```

Merging a pull request that adds a version section to `CHANGELOG.md` tags and
releases that version, once CI has passed on `main`.

`go test ./...` covers the decoders and userspace verbs; `test/mount-test.sh`
and `test/userspace-test.sh` exercise the mount and userspace verbs end-to-end
on a host that provides `/dev/fuse` and `mkntfs`.

Both integration tests build their NTFS fixture with `mkntfs` (a
partitionless superfloppy in a plain file), so no real evidence image is
ever needed, and both prove the source image's sha256 unchanged across every
operation (the read-only proof). `GOMOUNT_BIN` overrides the binary under
test; otherwise the scripts use `gomount` on PATH or build it from the
checkout.

- **`mount-test.sh`** proves the whole unprivileged mount stack: decode →
  volume ReaderAt → single-file FUSE export → exec'd `ntfs-3g -o ro` → a
  real, browsable, read-only mount. It asserts the mount appears as fs type
  `fuse`/`fuse.ntfs-3g` and **not** `fuseblk` (fuseblk = block/loop device =
  privileged; fuse over a regular file is what `FS_USERNS_MOUNT` allows
  unprivileged), that the seeded file lists and reads through the mount, and
  the sha256 proof. The container's default caps exclude `CAP_SYS_ADMIN`,
  so the script re-execs its mount phase inside one fresh user+mount
  namespace (`unshare -U -m -r`) where the process holds `CAP_SYS_ADMIN`
  over its own mount namespace (kernel ≥ 4.18); owning ONE namespace for the
  whole phase keeps the mount visible to the `ls`/`stat`/`umount` that
  follow. `--no-self-unshare` tells gomount the script already owns a
  suitable userns. Exit 3 = the environment cannot provide unprivileged
  FUSE (an environment report says why — not a gomount bug). It needs a host
  with `/dev/fuse`, `fuse3` and `ntfs-3g`, and a mountpoint the caller may write
  to: `MNT="$HOME/ntfs" bash test/mount-test.sh`. CI runs it, every week too:
  a new `ntfs-3g` can break the mount without any change here.
- **`userspace-test.sh`** proves the pure-userspace path (`ls`/`cat`/`stat`/
  `stream` straight from the in-process parser): no mount, no FUSE, no
  separate process, no privilege — a parser bug is a Go panic, never host
  RCE. Because it runs anywhere a Go program runs, it has **no environment
  SKIP path**: given `ntfs-3g` (for the fixture builders) it must reach a
  verdict, in CI included. It asserts `ls -l` (exact size), byte-identical
  `cat`, sane `stat`, `stream --jsonl` records, and the sha256 proof.

## Licence

gomount is released under the [MIT licence](LICENSE). The code and fixtures it carries from VMkatz
(MIT), Apple's lzfse (BSD-3), Homebrew's test fixtures (BSD-2) and the rarfile project's (ISC) keep
their own licences, and the RAR 1.5 decoder comes with a term of UnRAR's: all are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
