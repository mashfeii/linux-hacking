from __future__ import annotations

import argparse
import pathlib
import re
import shutil
import sys

PATCHES = [
    (
        0x159E,
        b"\x75\x07",
        b"\x90\x90",
        "xattr re-validation path: jne after strncmp(md5decode, xattrValue, 0x21)",
    ),
    (
        0x15FC,
        b"\x75\x33",
        b"\x90\x90",
        "activation path: jne after strncmp(md5decode, userInput, 0x21)",
    ),
]

SCAN_RE = re.compile(rb"\xe8.{4}\x85\xc0[\x74\x75].", re.DOTALL)

def apply_patches(src: pathlib.Path, dst: pathlib.Path) -> None:
    data = bytearray(src.read_bytes())
    for off, want, new, desc in PATCHES:
        if len(want) != len(new):
            raise AssertionError(f"patch length mismatch at {off:#x}")
        actual = bytes(data[off : off + len(want)])
        if actual != want:
            raise SystemExit(
                f"refusing to patch: at {off:#x} expected {want.hex()} "
                f"({desc}) but found {actual.hex()}.\n"
                f"Re-run with --scan to locate the right offsets."
            )
        data[off : off + len(new)] = new
        print(f"  patched {off:#06x}: {want.hex()} -> {new.hex()}  ({desc})")
    dst.write_bytes(bytes(data))
    shutil.copymode(src, dst)
    dst.chmod(dst.stat().st_mode | 0o111)
    print(f"wrote {dst} ({len(data)} bytes)")


def scan(src: pathlib.Path) -> None:
    data = src.read_bytes()
    hits = list(SCAN_RE.finditer(data))
    if not hits:
        print("no candidate `call ...; test eax,eax; jcc` sites found")
        return
    print(f"found {len(hits)} candidate site(s):")
    for m in hits:
        call_off = m.start()
        jcc_off = call_off + 7
        jcc = data[jcc_off]
        rel = data[jcc_off + 1]
        mnem = "je" if jcc == 0x74 else "jne"
        print(f"  call@{call_off:#06x}  {mnem} {rel:#04x} at {jcc_off:#06x}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("--src", default="hack_app", type=pathlib.Path)
    ap.add_argument("--dst", default="hack_app.patched", type=pathlib.Path)
    ap.add_argument("--scan", action="store_true",
                    help="print all `test;jcc` after `call` sites and exit")
    args = ap.parse_args()

    if not args.src.is_file():
        print(f"error: {args.src} not found", file=sys.stderr)
        return 2

    if args.scan:
        scan(args.src)
        return 0

    apply_patches(args.src, args.dst)
    return 0


if __name__ == "__main__":
    sys.exit(main())
