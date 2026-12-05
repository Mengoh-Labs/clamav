# macOS engine integration

This fork keeps ClamAV's engine separate from the native macOS service/UI.
ClamAV is a file-scanning toolkit; a running daemon alone does not establish
real-time endpoint protection.

## FAT64 universal binaries

The 2026-12-05 integration adds FAT_MAGIC_64 (0xcafebabf) and its byte-swapped
form (0xbfbafeca), following the fat_arch_64 on-disk layout documented in
[Apple's fat.h](https://github.com/apple-oss-distributions/cctools/blob/main/include/mach-o/fat.h).
The existing classic FAT parser and its Java-class collision rule remain.
Both forms of FAT64 dispatch to CL_TYPE_MACHO_UNIBIN independently of an
external daily.ftm. Updating only the fallback filetypes_int table would leave
engines using an older downloaded daily.ftm without the new dispatch.

The parser keeps 64-bit offsets and sizes until checking size_t representability
and the mapped-file bounds. Subtraction checks prevent offset+size overflow.
It bounds the complete architecture table, rejects slices that overlap that
table, rejects empty slices, checks FAT64 alignment exponents and alignment,
and rejects nonzero FAT64 reserved words. The existing limit of 32 architecture
records remains. Valid classic FAT slices still take the original nested-scan
path; malformed classic ranges now receive the same explicit bounds checks.

FAT64 support is wrapper support. It does not promise that every Mach-O load
command, code signature, architecture, packer, or container variant is understood.

## Verification

Run the focused Python unittest suite from the repository root:

    CC=/usr/bin/clang python3 unit_tests/macho_universal_test.py

This compiles the actual universal parser and root magic-comparison function
against small bounded fmap/nested-scan adapters. It checks both byte orders,
64-bit values above 4 GiB, exact EOF boundaries, malformed/truncated tables,
overflow, table overlap, alignment, architecture counts, heuristic handling,
classic FAT controls, Java collision behavior, and dispatch with and without
a populated external magic table. Values above 4 GiB are tested with a logical
map length; this does not read a multi-gigabyte file.

To exercise the complete engine, supply a newly built scanner:

    CLAMSCAN="$PWD/build-macos/clamscan/clamscan" CC=/usr/bin/clang \
        python3 unit_tests/macho_universal_test.py

The full-engine control registers a whole-file hash for a benign inner Mach-O
header, wraps it in each FAT64 byte order, and expects detection of that inner
hash. The outer file's hash differs, so raw scanning alone cannot pass. A clean
control must also pass. Fixtures are parsed as data and are never executed.
The suite is registered as the UNIX CTest target macho_universal.

Verification on 2026-12-05 (AppleClang 21, arm64 macOS, RelWithDebInfo):
the complete engine/application build succeeded, the focused CTest target passed
all 14 unittest methods (including real recursive hash detection), and all eight
configured CTest targets passed in 32.50 seconds. The stock Homebrew ClamAV 1.5.5
returned clean for the FAT64 inner-hash fixture before this change. The built
fork identifies itself as 1.6.0-devel; it has not been installed into production.
The full build emitted upstream warnings in unrelated sources and duplicate
system-library linker warnings; neither changed C translation unit warned.

Record both focused and full-suite results for the build being shipped.
Source inspection and adapter tests alone do not establish complete coverage.

## Remaining macOS coverage and product boundaries

Upstream already supplies 32/64-bit Mach-O, classic universal binaries, DMG,
PKG/XAR, HFS+/HFSX and partition scanning. Preserve that implementation rather
than replacing it with extension-based matching.
[Supported formats](https://docs.clamav.net/).

The inspected DMG implementation handles stored, zero, ADC, deflate and bzip
stripes. Unknown stripe types can be skipped; no LZFSE decoder or APFS filesystem
handler was found in this source. FAT64 work does not change those paths.
Modern APFS/LZFSE/encrypted disk-image coverage needs separate fixtures and
verification. Expose incomplete/unsupported coverage instead of treating it as
a clean verdict. Scan-size/recursion/time limits can also prevent full inspection.

ClamOnAcc is Linux-only. macOS prevention needs a separate Endpoint Security
client, Apple's entitlement, signing/approval and appropriate filesystem
access. FSEvents notifications are useful for scan scheduling but do not prove
execution blocking. Keep AUTH deadline handling, scan caching, failure policy,
and extension lifecycle separate from parser work.
[ClamAV scanning](https://docs.clamav.net/manual/Usage/Scanning.html),
[Apple Endpoint Security](https://developer.apple.com/documentation/endpointsecurity).

## Licensing and signature updates

Keep upstream GPLv2 notices and third-party licenses. Distribution requires a
GPL-compliant corresponding-source path, including applicable build/install
scripts and notices identifying modified files. Direct libclamav linkage
requires GPL-compliant software. UnRAR has separate restrictions and is loaded
separately by upstream.
[Library licensing](https://docs.clamav.net/manual/Development/libclamav.html),
[GPLv2](https://www.gnu.org/licenses/old-licenses/gpl-2.0.en.html).

The fork is engine source; Talos's signature research, signing and distribution
service remains an external dependency. Use FreshClam's signed CVD update flow,
retain signature provenance/functionality compatibility, and report failed or
stale updates. Custom databases do not automatically have the same signed trust
properties.
[Signature architecture](https://docs.clamav.net/manual/Signatures.html).
