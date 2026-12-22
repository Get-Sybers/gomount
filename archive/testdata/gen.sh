#!/usr/bin/env bash
# Regenerates the committed archive fixtures with the formats' own tools
# (7zip, gcab, xorriso, genisoimage, zip, xz, zstd, lzip, bzip2, ncompress, lz4): the readers
# under test never write what they read. Every fixture holds the same small
# tree, so one table of expectations serves them all.
#
#   cd gomount/archive/testdata && ./gen.sh
#
# The rar*.rar fixtures are not generated here — no free tool writes RAR. They
# are test files of the rarfile project (ISC, THIRD_PARTY_NOTICES.md), under
# their upstream names.
#
# Nor are the ones for decoders no free packer exists for: lzx.cab,
# quantum.cab and rar15-solid.rar hold random streams, valid ones, whose
# content cabextract, 7-Zip and unrar agree on. filters.xz is eight streams of
# the same bytes, dense with branches, one for each filter xz has.
#
# Archives of other shapes (RAR 2.0 with an e-book and
# shortcuts, nested and damaged ones, bombs) are built by the tests.
set -euo pipefail
cd "$(dirname "$0")"
here="$PWD"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export TZ=UTC

mkdir -p "$work/tree/docs"
cd "$work/tree"
printf 'hello from the archive\n' >hello.txt
printf '[InternetShortcut]\r\nURL=http://example.invalid/\r\n' >docs/link.url
awk 'BEGIN { for (i = 0; i < 1500; i++) printf "line %d of a longer member\n", i }' >docs/long.txt
find . -exec touch -h -d '2026-01-02T03:04:06Z' {} +

files=(hello.txt docs/link.url docs/long.txt)
rm -f "$here"/tree.* "$here"/long.txt.* "$here"/solid.7z "$here"/encrypted* "$here"/*.iso
7z a -bd -y -ms=on -m0=lzma2 "$here/solid.7z" "${files[@]}" >/dev/null
7z a -bd -y -m0=PPMd "$here/tree.ppmd.7z" "${files[@]}" >/dev/null
7z a -bd -y -psecret "$here/encrypted.7z" "${files[@]}" >/dev/null
7z a -bd -y -m0=Copy -psecret "$here/encrypted-stored.7z" "${files[@]}" >/dev/null
7z a -bd -y -psecret -mhe=on "$here/encrypted-names.7z" "${files[@]}" >/dev/null
zip -q -X -P secret "$here/encrypted.zip" "${files[@]}"
for m in BZip2 LZMA ZSTD XZ Deflate64 PPMd; do
  # a 7z without the method leaves that one out
  7z a -bd -y -tzip -mm="$m" "$here/tree.${m,,}.zip" "${files[@]}" >/dev/null || rm -f "$here/tree.${m,,}.zip"
done
gcab -c -z "$here/tree.cab" "${files[@]}" >/dev/null
gcab -c "$here/tree.stored.cab" "${files[@]}" >/dev/null

tar --format=ustar --owner=0 --group=0 -cf "$work/tree.tar" "${files[@]}"
gzip -9nc "$work/tree.tar" >"$here/tree.tar.gz"
bzip2 -9c "$work/tree.tar" >"$here/tree.tar.bz2"
xz -9c "$work/tree.tar" >"$here/tree.tar.xz"
zstd -q -19c "$work/tree.tar" >"$here/tree.tar.zst"
lzip -9c "$work/tree.tar" >"$here/tree.tar.lz"
gzip -9nc docs/long.txt >"$here/long.txt.gz"
bzip2 -9c docs/long.txt >"$here/long.txt.bz2"
xz -9c docs/long.txt >"$here/long.txt.xz"
zstd -q -19c docs/long.txt >"$here/long.txt.zst"
lzip -9c docs/long.txt >"$here/long.txt.lz"
for f in docs/long.txt "$work/tree.tar"; do
  n="$here/$(basename "$f")"
  compress -f -c "$f" >"$n.Z"
  lz4 -q -9c "$f" >"$n.lz4"
  xz --format=lzma -9c "$f" >"$n.lzma"
done
seq 100 100 400000 | compress -c -b 9 >"$here/seq.b9.Z"
head -c 33300 /dev/zero | compress -c -b 9 >"$here/zeros.b9.Z"

ln -s ../hello.txt docs/hello-link
touch -h -d '2026-01-02T03:04:06Z' docs/hello-link docs .
xorriso -as mkisofs -quiet -R -o "$here/rockridge.iso" . 2>/dev/null
rm docs/hello-link
genisoimage -quiet -J -o "$here/joliet.iso" . 2>/dev/null
genisoimage -quiet -o "$here/plain.iso" . 2>/dev/null
genisoimage -quiet -J -udf -o "$here/udf.iso" . 2>/dev/null
gzip -9nf "$here"/*.iso
