# Changelog

All notable changes are documented here, following
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.7.1] - 2026-12-26

### Changed

- gopinfo is v0.8.1 (was v0.8.0). `identify` no longer gives a time for a UAC collection
  whose log names a year beyond 9999: such a text sorts wrong, and nothing reads it back.
- CI calls BalrogsGate v0.8.0 (was v0.5.0).

## [0.7.0] - 2026-12-26

**Read the disk images of Windows systems again.** Files that Windows compresses came out
wrong or as zeros, and it does that by itself: with event logs, registry snapshots and
crash dumps, and with its own programs. On a public sample disk of a Windows 10 laptop 107
of 141 event logs were empty and 30,562 files, 9.8 GB, were nothing but zeros. Nothing said
so. The Linux and Mac filesystems are not affected.

### Added

- **A file with several names is there under each of them**, on NTFS as on the other
  filesystems. It was there under the one that its record has first, so a hard link could
  take an artefact out of the place where a set looks for it. In the tar of `stream` a
  further name is a hard link, and its row in `--jsonl` has `link_of`; the summary counts
  them as `links`. `stat` tells how many names a file has.
- Packages for other programs: [`ntfsguard`](ntfsguard), which reads NTFS through go-ntfs
  safely and whole, [`wof`](wof) for the files that Windows has packed one by one, and the
  decompressors [`lznt1`](lznt1), [`xpress`](xpress) and [`lzx`](lzx), the last of which was
  a part of the cabinet reader.
- **Fuzz tests** for each of them, and for a whole volume with changes in what says where
  things are: the walk ends, every file has a path of its own that leads to it, and content
  of the size that is told, or an error.
- **The practices of the [OpenSSF](https://openssf.org/).** Its Scorecard runs every
  week and shows what it finds under *Security, Code scanning*. `SECURITY.md` says by
  when a report is answered, and GitHub's form for a private report is switched on. The
  scan reads a clone, because GitHub's archive of this repository leaves out `.github/`.

### Changed

- **`materialise` tells when an artefact is there and cannot be read**, and ends as
  `partial` (exit 3). A set passed over it as if it were not there.
- gopinfo is v0.8.0 (was v0.7.1). Nothing gomount uses of it changed.

### Fixed

What was missing from an NTFS volume, without a word:

- **Files that Windows has packed one by one were zeros** from the first byte to the last:
  its own programs (CompactOS), those of some installers, and whatever a user gives to
  `compact.exe /c /exe:lzx`. That needs no rights beyond the file's, and no YARA rule found
  such a program.
- **Compressed files came out wrong where 64 KB or more of them are empty.** The empty
  stretch was left out, and what came behind it was in the wrong place. A file with nothing
  but such a stretch behind its first 64 KB, as most event logs are, was empty.
- A file in more than 21 pieces ended after those, or after the first piece that was one
  cluster long.
- Of a large folder whose index is in several pieces only the names in the first were
  listed.
- Of two files whose names differ only in large and small letters, one could not be opened.

What a damaged or crafted volume could do:

- **One file record of 1 KB ended gomount** with all memory gone, or with a panic.
- A file that could not be read in the middle broke the tar of `stream`: no file behind it
  was in it. It has zeros now for what could not be read, and is counted as an error.
- A name such as `..\..\a` led out of its folder. It has `_` for what is special in it now,
  and the number of its record behind it: `.._.._a#25`. So has the second of two files that
  a folder gives one name.

## [0.6.2] - 2026-12-26

### Fixed

- **`gomount mount` works in a user namespace that an ordinary user made**, which is how it is meant
  to be used. `ntfs-3g` drops its supplementary groups once it has mounted. The kernel forbids that
  there, and `ntfs-3g` 2022.10.3 (Debian 12 and 13, Ubuntu 24.04) then gave the mount up: the
  mountpoint answered "Transport endpoint is not connected". gomount starts `ntfs-3g` under a seccomp
  filter there that answers this one call with success. 0.4.0, 0.6.0 and 0.6.1 all fail. No other
  verb uses `ntfs-3g`.
- The two integration tests ran nowhere: they wrote to `/work`, which no ordinary user can create.
  They write below `/tmp` now, and CI runs both.

## [0.6.1] - 2026-12-26

### Changed

- gopinfo is v0.7.1 (was v0.5.1). Nothing gomount uses of it changed.
- CI calls BalrogsGate v0.5.0, which holds this repository to BalrogsGate's latest release.
  Dependabot takes that release the next day, and the modules of Get-Sybers without its
  seven days of waiting.

## [0.6.0] - 2026-12-25

### Added

- More files of ncompress `-b 9` read: a small gzip or PNG whose own checksums hold for exactly one
  reading, and a small XML property list that decodes in exactly one, by gopinfo's `plist`. It helps
  gzip up to some 4 KiB and PNG up to some 1 KiB; larger ones have too many readings to try.

### Changed

- The work one `-b 9` file may cause has a ceiling, some fifteen seconds' worth, whatever its size.
- Dependency: `github.com/Get-Sybers/gopinfo` v0.5.0 to v0.5.1.
- Dependency: `golang.org/x/sys` v0.48.0 to v0.51.0.
- **CI is a caller of BalrogsGate.** `.github/workflows/ci.yml` calls BalrogsGate's reusable
  workflows at a pinned release: the lint and docs tiers, the Go gate (structure, gofmt, vet, tidy,
  golangci-lint, build and test on two platforms, the `go generate` check, govulncheck),
  the verdict behind `all_green` and the release of a
  raised version. The release job reads the newest version section of this file, so
  `scripts/release.sh` is gone. `make conform` stays as the gate on a developer's
  machine. The configuration the lint and docs tiers read is new under `.github/`.
- **A weekly "Update pins" workflow.** `.github/workflows/update.yml` calls BalrogsGate's update
  workflow every Monday: the hook revisions in `.github/.pre-commit-config.yaml` move to the newest
  release at least seven days old and the `go` directive to the newest Go, in one signed pull
  request that the gate then judges.

### Fixed

- **`scripts/go-conform.sh` could skip the `go generate` drift check.** It tested for a directive
  with a pipe that ended in `grep -q`, which under `pipefail` is a race: a module with a directive
  could be taken for one without. The files are listed first now and the list is tested.
  `scripts/structlint.sh` reads `go.mod`'s JSON from a here-string for the same reason. shellcheck
  0.12 reports both, and the weekly pin raise brings that version.
- `test/mount-test.sh` and `test/userspace-test.sh` no longer close a pipe with `grep -q` either,
  and compare strings with `==` inside `[[ ]]`: the other two things shellcheck 0.12 reports here.

### Security

- `golang.org/x/text` v0.40.0 to v0.45.0, which fixes CVE-2026-56851 (a denial of service in a
  profile gomount does not use). GoDFIR-toolz's image scan refuses every image that carries the
  old one.
- **The `go` directive is 1.27.5.** Go 1.27.1's standard library carries seven vulnerabilities that
  this module reaches, in `net/http`, its HTTP/2 code and `encoding/json` (GO-2026-6603,
  GO-2026-6611, GO-2026-6613, GO-2026-6617, GO-2026-6859, GO-2026-7038 and GO-2026-7052). Go 1.27.5
  has every fix. The vulnerability job that was here ran on the newest Go whatever `go.mod` named,
  so it never saw this. BalrogsGate's Go gate checks with the Go that `go.mod` names.

## [0.5.0] - 2026-12-22

### Added

- **Ordinary archives open as a container** (#28), as one volume of fstype `archive` through every
  userspace verb, detected by content and never by name. `gomount stream <archive>` hands every
  member's bytes to a scanner with nothing unpacked to disk. Read are:
  - ZIP outside UAC's layout, and what is built on it: EPUB, CBZ, OOXML, ODF, JAR (stored, deflate,
    Deflate64, bzip2, LZMA, PPMd, zstd, xz);
  - RAR 1.5–4.x and RAR5, CBR and solid archives included, RAR 1.5's own compression too;
  - 7z, solid archives included;
  - tar, bare or in gzip, bzip2, xz, zstd, lzip, LZMA (`.lzma`), LZ4 or compress (`.Z`), and a single
    file in any of those eight; `.xz` with its branch and delta filters;
  - ISO 9660 (Joliet, Rock Ridge) and UDF 1.02 to 2.60, alone or on one disc, as a standalone file;
  - CAB (stored, MSZIP, LZX, Quantum).
- **Sets of files** read whole from any of them: RAR volumes (`.part1.rar`, …, and `.rar`, `.r00`, …),
  split ZIPs (`.z01`, …, `.zip`) and cabinet sets. `identify` lists the files taken in
  (`archive.volumes`). A missing part is named, and what it cuts off is `truncated`.
- **Nested archives** are opened in turn, their members at `<archive path>!/<member>`. A nested
  archive is held still packed while it is read: in memory up to 32 MiB, in an unlinked spool under
  `TMPDIR` beyond that.
- **What could not be read is told apart**: `encrypted`, `truncated`, `corrupt`, `unsupported` or
  `limit`, for a member and for an archive as a whole. `stream --jsonl` has it per row (`outcome`,
  `detail`), `stream`'s stderr summary counts it (`outcomes`, beside the new `format` and
  `members`), and `identify` lists it. `stream` exits 2 when there is any; a damaged member still
  gives the bytes before the damage.
- **Limits** on the work an archive can cause, on `stream` and `identify`: `--max-members` (500,000),
  `--max-unpacked` (32 GiB) and `--max-depth` (5). Reaching one is the outcome `limit`. A decoder
  gets at most 256 MiB of window, and a 7z header is checked for false counts before it is parsed.
- **Members without their bytes.** `stream --jsonl` over an archive lists every member of every type,
  encrypted ones included, with its path, declared size, `type`, the `format` of the archive holding
  it, its `nesting` path, and `stored_name` where the recorded name would have left the tree.
- `identify` has an `archive` block: format, member and file counts, declared bytes, nested archives,
  outcomes and the first problems.
- **Files of ncompress `-b 9`**, which ncompress itself cannot read back, read where the original can
  be worked out. The program loses a bit on the way, and two different files can compress to the same
  bytes; then the certain bytes come out and the outcome is `corrupt`. In a `.tar.Z` the tar's own
  headers prove where each member lies, so only the members a lost bit touches are `corrupt`.
- **Not read, and said so** (`unsupported`): ZIP members packed by PKZIP 1's methods (shrink, reduce,
  implode) or those for media files, the RISC-V filter of xz and 7z, and a set of volumes inside
  another archive. A ZIP cut short has lost its directory, so it is `truncated` and lists no members.
  `identify` and `stream --jsonl` read headers and the head of each member, so damage deeper in shows
  when `stream` reads the bytes. Self-extracting executables and `.7z.001` sets are not recognised.
- CI releases a new version by itself: once every check has passed on `main`, a version at the top of
  this file that has no tag yet gets its tag and its GitHub release (`scripts/release.sh`).

### Changed

- An archive that is no UAC collection is a volume, where `stream` and the read verbs refused it with
  "no volumes found on image" and `identify` listed none. A UAC collection reads as before.
- `identify` names more containers in `image.format`: `rar`, `rar5`, `7z`, `bzip2`, `xz`, `zstd`,
  `lzip`, `lzma`, `lz4`, `compress` and `cab`.
- Formats are named, and the outcomes worded, by gopinfo's `fileformat` package (gopinfo v0.3.0 to
  v0.5.0), so every tool that imports it says the same of a file. gomount keeps no detection of its
  own but for a split ZIP, which shows at its end and by the parts beside it.
- New dependencies, all pure Go, so the binary stays static with CGO off: `nwaples/rardecode/v2`,
  `bodgit/sevenzip`, `ulikunitz/xz`, `klauspost/compress`, `stangelandcl/ppmd` and
  `pierrec/lz4/v4`. The RAR 1.5 decoder comes with a condition of UnRAR's (`THIRD_PARTY_NOTICES.md`).

## [0.4.1] - 2026-12-16

### Added

- **MIT licence.** `LICENSE` (MIT, Copyright (c) 2026 Get-Sybers), a licence section in the README
  and `THIRD_PARTY_NOTICES.md`, which reproduces the licences of VMkatz (MIT), Apple's lzfse
  (BSD-3-Clause) and Homebrew's test fixtures (BSD-2-Clause). The `structlint` warning for a
  missing `LICENSE` clears.

### Changed

- Dependencies: `github.com/Get-Sybers/gopinfo` v0.2.1 to v0.3.0 and `github.com/hanwen/go-fuse/v2`
  v2.11.0 to v2.12.1.

## [0.4.0] - 2026-10-19

### Added

- **Evidence-asset identity in the manifest and `identify`.** gomount already
  read, but dropped, several disk/volume/image identifiers; they now surface so
  a downstream row can be keyed to a resolved asset (the producer half of a
  lockstep change with gopinfo's `Origin`). `materialise --manifest` emits the
  volume-scoped keys `volume_guid`, `part_guid` and `part_offset` on every
  per-file row (like `fsuuid`), and the image-level keys `disk_serial`,
  `disk_id` and — with the new opt-in `--hash` — `image_sha256` on a leading
  path-less metadata row; `identify` surfaces the same fields, and gains its own
  `--hash`. All keys are additive `lower_snake`, omitted when absent (honest
  nulls). Coverage by format/filesystem:
  - `disk_serial`: E01 (EWF `sn` header), VMDK (`ddb.uuid.image` / `CID`),
    VHDX (Virtual Disk ID), VHD (footer Unique Id), VDI (image uuid); raw/dd,
    QCOW2 and the Apple images carry none.
  - `disk_id` / `part_guid`: a GPT disk carries both (disk GUID, per-partition
    unique GUID); an MBR disk carries `disk_id` only (the disk signature, hex);
    a superfloppy / APM disk carries neither.
  - `volume_guid`: the filesystem UUID of an ext/XFS/APFS/HFS+ volume (a
    canonical 128-bit id); empty for vfat's 32-bit serial and for NTFS.
  - NTFS volumes, which have no filesystem UUID, now carry their `$Boot` serial
    (hex) as `fsuuid` in the manifest and as `uuid` in `identify`.

## [0.3.1] - 2026-10-15

### Fixed

- **A hard link to a symlink is that symlink.** On a merged-usr host
  `/usr/lib/systemd/system/x.service` and `/lib/systemd/system/x.service`
  are one symlink inode; GNU tar stores the first and links the second, so a
  UAC collection carries hard links whose target is a symlink (89 of the 400
  hard links in a real LS24 collection, every one a systemd unit). The `uac`
  package resolved a hard link to its target's *bytes* alone, so those came
  out as empty regular files — `stat` said a file, `materialise` staged an
  empty unit and gounit parsed nothing. They now come out as the symlink,
  target and all (a hard link to a directory stays a directory).

## [0.3.0] - 2026-10-15

### Fixed

- **Fedora/RHEL volume groups assemble.** The LVM2 metadata text parser
  honours the two escapes LVM writes inside quoted strings (`\"` and `\\`),
  so a VG whose `description` carries an escaped `--config` argument — every
  anaconda-made VG — parses instead of stopping at the first `\"`
  (`expected identifier`), and its LVs appear in `identify` and the volume
  stack (#7).
- **A PV whose metadata fails to parse is no longer dropped silently.** The
  volume stays in the resolved stack as `lvm2-pv` and `identify` carries the
  probe error on its `note`, where the stack used to look healthy with the
  root volume missing.

### Added

- **UAC collections read as images.** The archive the Unix-like Artifacts
  Collector ([tclahr/uac](https://github.com/tclahr/uac)) writes —
  `uac-<host>-<os>-<ts>.tar.gz`, `.tar` or `.zip` — is detected by content
  (container magic, then UAC's own layout: `uac.log` among the first members
  or a `[root]/` member) and resolved as a two-volume stack by the new
  [`uac`](uac) package: volume 1 `[root]` is the host's files at their own
  paths (auto-selected, so `ls`/`cat`/`stat`/`tree`/`browse`, `stream`,
  `timeline` and `materialise --set linux-core` read a collection exactly as
  they read a disk image's root volume, origin rows naming the archive and
  `[root]`), volume 2 `uac` is the collector's output (`uac.log`,
  `bodyfile/`, `hash_executables/`, `live_response/`, …). `identify` adds a
  `collection` block from `uac.log` (version, hostname, OS, time zone, mount
  point, acquisition start/finish, command line, member counts, a
  `truncated` note for an interrupted collection) and labels the container
  (`image.format`: `zip`, `gzip` or `tar`). Symlinks keep their targets
  (`stat` now prints `Type: symlink` and the `Target:`), hard links read
  their target's bytes, and a gzip'd tar is spooled once into an unlinked
  temp file under `TMPDIR`. The archive's members carry no inode, so the
  `MFTId`/`mftid` column is left empty for them instead of a fabricated 0.
- **`stream --all`: the whole tree.** Beside the default stream (regular
  files, mode `0400`, the mtime alone — the go* tools' `--tar` pipe), `--all`
  emits every entry of the Linux and Mac filesystems — directories and
  symlinks too — with the volume's own uid, gid, mode and access/change
  times in PAX headers, so `gomount stream --all image | tar -x` extracts
  into a browsable root tree: what an offline collector such as UAC's
  `--mount-point` mode is pointed at. A `--filter` narrows the files, never
  the directories; NTFS (no POSIX identity) refuses the flag. `--jsonl`
  rows gain `type` and `link_target` on the non-file entries.
- The `linux-core` artefact set pulls `etc/lsb-release` too: the LSB identity
  Debian and Ubuntu keep beside `os-release`, and the OS identity a UAC
  collection still carries when its `etc/os-release` is a dangling symlink
  into `/usr/lib` (the collector copied `/etc` alone).
- `identify`'s OS guess follows `/etc/os-release` when it is a symlink (every
  modern distribution links it into `/usr/lib`), so a Linux root reports
  `linux (ubuntu)` rather than a bare `linux`.
- **`identify` names a truncated capture.** When a VG's metadata places more
  extents on a PV than the image holds (the Fedora image of #7 is 2.9 GB of a
  15 GB disk), the VG reports the PV under `lvm.vgs[].short_pvs`, each of its
  LVs carries a `note` saying reads past the present bytes will fail, and the
  read error itself says so (`… PV holds N: a truncated capture?`) instead of
  a bare "mapped read outside its PV". The LVs still assemble: what the image
  holds reads. An LV of such a VG that does not probe as a filesystem keeps
  that note beside `no recognised filesystem` in `identify`, not under it.
- The conformance gate of the get-sybers standard (DX_DFIR
  `docs/reference/build-and-test.md`): `make conform` (gofmt, vet, build,
  shuffled tests with coverage, `go mod tidy -diff`, a `go:generate` drift
  check and `scripts/structlint.sh`), `make lint` (golangci-lint v2,
  `.golangci.yml`) and `make vuln` (govulncheck), run by the `CI` workflow on
  pull requests and `main` — on amd64 and arm64 — with `all_green` as the
  one required status check.
- Repository hygiene: `.editorconfig`, `.gitattributes`, `.shellcheckrc`,
  Dependabot (actions and Go modules, weekly, grouped), `CODEOWNERS`, a
  security policy and a pull-request template.

### Changed

- The findings the new lint gate surfaced, none of which changes behaviour:
  `errors.Is` for the `io.EOF` comparisons and `errors.As` for the
  `*WalkErrors` assertion; deferred and error-path closers explicitly
  discarded; local names that shadowed the `min` and `max` builtins renamed;
  the HFS+ volume-label lookup flattened out of its `else`; the filesystem
  registries pass their `probe`/`Open` functions directly instead of through
  wrapping closures; test fixtures built with `slices.Concat`.

### Removed

- Dead code the gate's `unused` check found: the HFS+ `xattr.size`,
  `xattr.readerAt`, `bytesReaderAt`, `btree.first` and `FS.readAt` helpers,
  the `treeNode` type of the HFS+ test builder, the unused VHDX `head`
  signature and `vhdxParentBasename`.

## [0.2.1] - 2026-10-03

The last release before this changelog was started; see the git history for
this and the earlier tags.

## [0.2.0] - 2026-10-03

## [0.1.0] - 2026-09-28

[Unreleased]: https://github.com/Get-Sybers/gomount/compare/v0.7.1...HEAD
[0.7.1]: https://github.com/Get-Sybers/gomount/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/Get-Sybers/gomount/compare/v0.6.2...v0.7.0
[0.6.2]: https://github.com/Get-Sybers/gomount/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/Get-Sybers/gomount/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/Get-Sybers/gomount/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/Get-Sybers/gomount/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/Get-Sybers/gomount/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/Get-Sybers/gomount/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/Get-Sybers/gomount/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/Get-Sybers/gomount/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/Get-Sybers/gomount/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/Get-Sybers/gomount/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Get-Sybers/gomount/releases/tag/v0.1.0
