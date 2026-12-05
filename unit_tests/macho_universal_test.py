# Copyright (C) 2026 Mengoh Labs. All rights reserved.
# SPDX-License-Identifier: GPL-2.0-only
"""Focused universal Mach-O parser/dispatch regressions, without full build deps.

Compiles the actual production functions against bounded fmap and nested-scan
adapters. No executable fixture is run. Run: python3 unit_tests/macho_universal_test.py
Set CLAMSCAN to a built scanner to also verify the real engine's recursive hash
matching through its normal root file-type dispatch.
"""
import ctypes
import hashlib
import os
from pathlib import Path
import shlex
import struct
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SUCCESS, VIRUS, EFORMAT = 0, 1, 2


def container(bits=64, endian=">", entries=None, count=None):
    if entries is None:
        entries = [(64, 4, 0, 0)]
    result = struct.pack(endian + "II", 0xCAFEBABF if bits == 64 else 0xCAFEBABE,
                         len(entries) if count is None else count)
    for offset, size, align, reserved in entries:
        result += struct.pack(endian + ("iiQQII" if bits == 64 else "iiIII"),
                              0x1000007, 3, offset, size, align,
                              *([reserved] if bits == 64 else []))
    return result


class UniversalMachO(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.TemporaryDirectory(prefix=".macho-parser-test-", dir=ROOT)
        cls.addClassCleanup(cls.build.cleanup)
        build = Path(cls.build.name)
        macho = (ROOT / "libclamav/macho.c").read_text()
        definitions = macho[macho.index("struct macho_fat_header {"):macho.index("static uint32_t cli_rawaddr(")]
        parser = macho[macho.index("cl_error_t cli_scanmacho_unibin("):macho.index("cl_error_t cli_unpackmacho(")]
        types = (ROOT / "libclamav/filetypes.c").read_text()
        compare = types[types.index("cli_file_t cli_compare_ftm_file("):types.index("/* organize by length")]
        prefix = r"""
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <inttypes.h>
#include <limits.h>
typedef int cl_error_t;
typedef int cli_file_t;
#define CL_SUCCESS 0
#define CL_CLEAN 0
#define CL_VIRUS 1
#define CL_EFORMAT 2
#define CL_TYPE_ANY 0
#define CL_TYPE_BINARY_DATA 77
#define CL_TYPE_MACHO_UNIBIN 113
#define LAYER_ATTRIBUTES_NONE 0
#define cli_dbgmsg(...) ((void)0)
#define cbswap32(v) __builtin_bswap32(v)
#define cbswap64(v) __builtin_bswap64(v)
#define EC32(v, conv) (conv ? cbswap32(v) : v)
#define EC64(v, conv) (conv ? cbswap64(v) : v)
#define SCAN_HEURISTIC_BROKEN (ctx->heuristic)
#define STDu64 PRIu64
struct cli_ftype { size_t offset, length; const char *magic, *tname; int type; struct cli_ftype *next; };
struct cl_engine { struct cli_ftype *ftypes; };
typedef struct { const unsigned char *bytes; size_t bytes_len, len; } fmap_t;
typedef struct { fmap_t *fmap; int heuristic; } cli_ctx;
static size_t offsets[32], sizes[32];
static unsigned int scans;
static int nested_result;
static ssize_t fmap_readn(fmap_t *map, void *dst, size_t at, size_t len) {
    if (at > map->bytes_len || len > map->bytes_len - at) return 0;
    memcpy(dst, map->bytes + at, len); return (ssize_t)len;
}
static int cli_append_potentially_unwanted(cli_ctx *ctx, const char *name) { (void)ctx; (void)name; return CL_VIRUS; }
static int cli_texttype(const unsigned char *buf, size_t len) { (void)buf; (void)len; return CL_TYPE_BINARY_DATA; }
static int cli_magic_scan_nested_fmap_type(fmap_t *map, size_t offset, size_t length, cli_ctx *ctx,
                                          int type, const char *name, uint32_t attributes) {
    (void)map; (void)ctx; (void)type; (void)name; (void)attributes;
    if (scans >= 32) abort();
    offsets[scans] = offset; sizes[scans++] = length; return nested_result;
}
"""
        suffix = r"""
int probe_type(const unsigned char *bytes, size_t len, int loaded_ftm) {
    struct cli_ftype other = {0, 4, "TEST", "control", 42, NULL};
    struct cl_engine engine = {loaded_ftm ? &other : NULL};
    return cli_compare_ftm_file(bytes, len, &engine);
}
int probe(const unsigned char *bytes, size_t len, size_t logical_len, int heuristic, int nested) {
    fmap_t map = {bytes, len, logical_len}; cli_ctx ctx = {&map, heuristic};
    scans = 0; nested_result = nested; return cli_scanmacho_unibin(&ctx);
}
size_t scan_count(void) { return scans; }
size_t scan_offset(unsigned int i) { return offsets[i]; }
size_t scan_size(unsigned int i) { return sizes[i]; }
"""
        source = build / "universal.c"
        source.write_text(prefix + definitions + parser + compare + suffix)
        library = build / "universal.so"
        compiler = shlex.split(os.environ.get("CC", "cc"))
        subprocess.run(compiler + ["-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                                  "-shared", "-fPIC", str(source), "-o", str(library)], check=True)
        cls.lib = ctypes.CDLL(str(library))
        cls.lib.probe.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_size_t, ctypes.c_int, ctypes.c_int]
        cls.lib.probe_type.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
        cls.lib.scan_count.restype = ctypes.c_size_t
        cls.lib.scan_offset.argtypes = cls.lib.scan_size.argtypes = [ctypes.c_uint]
        cls.lib.scan_offset.restype = cls.lib.scan_size.restype = ctypes.c_size_t

    def run_parser(self, blob, logical_len=128, heuristic=0, nested=SUCCESS):
        if not 0 <= logical_len <= ctypes.c_size_t(-1).value:
            raise ValueError("logical map length must fit native size_t")
        return self.lib.probe(blob, len(blob), logical_len, heuristic, nested)

    def test_fat64_endian_slices_reach_scanner(self):
        for endian in (">", "<"):
            with self.subTest(endian=endian):
                self.assertEqual(SUCCESS, self.run_parser(container(endian=endian)))
                self.assertEqual(1, self.lib.scan_count())
                self.assertEqual((64, 4), (self.lib.scan_offset(0), self.lib.scan_size(0)))

    def test_classic_endian_behavior(self):
        for endian in (">", "<"):
            with self.subTest(endian=endian):
                self.assertEqual(SUCCESS, self.run_parser(container(32, endian)))
                self.assertEqual(1, self.lib.scan_count())
                self.assertEqual((64, 4), (self.lib.scan_offset(0), self.lib.scan_size(0)))

    def test_fat64_high_offsets_and_sizes_not_truncated(self):
        for endian in (">", "<"):
            with self.subTest(endian=endian):
                blob = container(endian=endian, entries=[(0x100000040, 0x100000004, 0, 0)])
                if ctypes.sizeof(ctypes.c_size_t) >= 8:
                    self.assertEqual(SUCCESS, self.run_parser(blob, logical_len=0x200000044))
                    self.assertEqual((0x100000040, 0x100000004), (self.lib.scan_offset(0), self.lib.scan_size(0)))
                else:
                    self.assertEqual(EFORMAT, self.run_parser(blob, logical_len=ctypes.c_size_t(-1).value))
                    self.assertEqual(0, self.lib.scan_count())

    def test_harness_refuses_logical_length_truncation(self):
        with self.assertRaises(ValueError):
            self.run_parser(container(), logical_len=ctypes.c_size_t(-1).value + 1)

    def test_entire_arch_table_precedes_every_slice(self):
        for bits in (32, 64):
            blob = container(bits, entries=[(40, 4, 0, 0), (100, 4, 0, 0)])
            self.assertEqual(EFORMAT, self.run_parser(blob))
            self.assertEqual(0, self.lib.scan_count())

    def test_fat64_range_and_alignment_validation(self):
        cases = [(64, 0, 0, 0), (128, 1, 0, 0), (127, 2, 0, 0),
                 (0xfffffffffffffff0, 0x40, 0, 0), (65, 4, 4, 0),
                 (64, 4, 64, 0), (64, 4, 0, 1)]
        for entry in cases:
            with self.subTest(entry=entry):
                self.assertEqual(EFORMAT, self.run_parser(container(entries=[entry])))
                self.assertEqual(0, self.lib.scan_count())

    def test_fat64_exact_eof_slice_accepted(self):
        self.assertEqual(SUCCESS, self.run_parser(container(entries=[(124, 4, 2, 0)])))
        self.assertEqual((124, 4), (self.lib.scan_offset(0), self.lib.scan_size(0)))

    def test_truncated_header_and_table(self):
        for blob in (b"", b"\xca\xfe\xba\xbf", container()[:-1], container(count=2)):
            with self.subTest(length=len(blob)):
                self.assertEqual(EFORMAT, self.run_parser(blob))
                self.assertEqual(0, self.lib.scan_count())

    def test_fat64_arch_count_limit_not_confused_with_java(self):
        for count in (0, 33, 39, 0xffffffff):
            with self.subTest(count=count):
                self.assertEqual(EFORMAT, self.run_parser(container(entries=[], count=count)))
                self.assertEqual(0, self.lib.scan_count())

    def test_classic_java_collision_still_skipped(self):
        self.assertEqual(SUCCESS, self.run_parser(container(32, count=52, entries=[])))
        self.assertEqual(0, self.lib.scan_count())

    def test_broken_heuristic_preserved(self):
        self.assertEqual(VIRUS, self.run_parser(container(entries=[(0, 4, 0, 0)]), heuristic=1))
        self.assertEqual(0, self.lib.scan_count())

    def test_nested_detection_stops_remaining_slices(self):
        blob = container(entries=[(80, 4, 0, 0), (100, 4, 0, 0)])
        self.assertEqual(VIRUS, self.run_parser(blob, nested=VIRUS))
        self.assertEqual(1, self.lib.scan_count())

    def test_root_magic_dispatch_independent_of_loaded_ftm(self):
        for endian in (">", "<"):
            for loaded in (0, 1):
                with self.subTest(endian=endian, loaded_ftm=loaded):
                    blob = container(endian=endian)
                    self.assertEqual(113, self.lib.probe_type(blob, len(blob), loaded))

    def test_root_magic_negative_and_other_type_controls(self):
        for blob in (b"\xca\xfe\xba\xbf", b"\xca\xfe\xba\xbe\x00\x00\x00\x34", b"clean control"):
            self.assertEqual(77, self.lib.probe_type(blob, len(blob), 1))
        self.assertEqual(42, self.lib.probe_type(b"TESTxxxx", 8, 1))

    @unittest.skipUnless(os.environ.get("CLAMSCAN"), "set CLAMSCAN to verify full-engine root dispatch")
    def test_full_engine_nested_hash_detection(self):
        # Hash only the inner benign header: raw scanning the outer wrapper cannot
        # match this whole-file hash. Detection proves recursion through dispatch.
        root = Path(self.build.name)
        child = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x1000007, 3, 2, 0, 0, 0, 0)
        db = root / "child.hdb"
        db.write_text(f"{hashlib.md5(child).hexdigest()}:{len(child)}:Test.FAT64.Child\n")
        ftm = root / "unrelated.ftm"
        ftm.write_text("0:0:54455354:Test control:CL_TYPE_ANY:CL_TYPE_BINARY_DATA" + chr(10))
        # The external FTM case must not rely on fallback filetypes_int entries.
        for external_ftm in (False, True):
            for bits, endian in ((32, ">"), (64, ">"), (64, "<")):
                with self.subTest(bits=bits, endian=endian, external_ftm=external_ftm):
                    blob = container(bits, endian, [(64, len(child), 0, 0)]).ljust(64, bytes(1)) + child
                    path = root / ("big" if endian == ">" else "little")
                    path.write_bytes(blob)
                    command = [os.environ["CLAMSCAN"], "-d", str(db)]
                    if external_ftm:
                        command += ["-d", str(ftm)]
                    # An unrelated external FTM intentionally has no classic FAT
                    # entry; only test classic's baseline built-in dispatch.
                    if bits == 32 and external_ftm:
                        continue
                    out = subprocess.run(command + [str(path)], text=True, capture_output=True)
                    self.assertEqual(1, out.returncode, out.stdout + out.stderr)
                    self.assertIn("Test.FAT64.Child.UNOFFICIAL FOUND", out.stdout)
        clean = root / "clean.bin"
        clean.write_bytes(b"clean control")
        out = subprocess.run([os.environ["CLAMSCAN"], "-d", str(db), str(clean)], text=True, capture_output=True)
        self.assertEqual(0, out.returncode, out.stdout + out.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
