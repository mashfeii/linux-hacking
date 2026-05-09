---
title: 'Hacking `hack_app`'
subtitle: 'Source: [GitHub](https://github.com/mashfeii/linux-hacking)'
author: 'Timofei Mashenkov (t.mashenkov@innopolis.university)'
date: 2026-05-06
geometry: margin=2cm
fontsize: 11pt
linkcolor: '#0b5ea8'
---

```{=typst}
#show heading: it => {
  it
  v(0.8em, weak: true)
}
#show raw.where(block: true): set text(size: 9pt)
```

# Summary

`hack_app` is a non-stripped x86-64 PIE ELF that gates execution on a license key derived from CPUID

The key is stored as the `user.license` extended attribute on the binary itself (`/proc/self/exe`)

Two artifacts are produced:

- **`keygen/keygen.c`** — recovers the correct key for any HWID by re-implementing the binary's hashing pipeline (MD5 of the 16-char HWID string, lower-case hex of the digest in reversed byte order)
- **`patcher/patch.py`** — replaces two `jne` opcodes with `nop`s so every input is accepted and stale/missing xattrs are also accepted

Both artifacts are tested on OrbStack Ubuntu 24.04 with Rosetta-translated x86_64 userland

# Environment and methodology

OrbStack on Apple Silicon runs amd64 Linux binaries through **Rosetta-for-Linux**, registered as a `binfmt_misc` handler

Rosetta translates instructions on the fly, but the syscall register state it produces matches neither the native x86_64 nor the x32 (compat-32) ABI
that strace expects, and ptrace cannot read translated CPU state at all

Empirically:

- `ltrace ./hack_app` aborts with `"…/proc/PID/exe is ELF from incompatible architecture"`
- `strace -e trace=%file ./hack_app` attaches successfully, but cannot decode any syscall — its personality detector flaps between x32 and
  64-bit modes for every single call, and not a single `openat`/`readlinkat`/`getxattr` line is emitted.
  The binary's own stdout (welcome message, HWID, prompt) interleaves with the strace noise, confirming the program runs to completion under the failed
  trace
- `gdb ./hack_app` followed by `run` aborts with `Cannot PTRACE_GETREGS: Input/output error` and `Couldn't get CS register`

This rules out live debugging in this environment, the analysis is therefore conducted along two axes that work under Rosetta:

1. **Full static disassembly** with `objdump` and `gdb -batch`
2. **Empirical validation** — the artifacts exercise the binary end-to-end and the resulting filesystem and stdout state proves the recovered algorithm and the correctness of the patch sites

![Rosetta blocks ptrace: strace empty, gdb PTRACE_GETREGS error](images/finding-rosetta.png)

# Tools used

| Tool                  | Role                                                                                           |
| --------------------- | ---------------------------------------------------------------------------------------------- |
| `ldd`                 | Confirmed the dynamic dependency on `libcrypto.so.1.1` — first hint of MD5                     |
| `readelf`             | Section / dyn-tag inspection; verified the binary was not stripped                             |
| `strings`             | Surfaced the user-facing prompts and the literal `user.license` xattr key                      |
| `nm`                  | Listed exported function symbols (`md5handler`, `calc_md5`, …)                                 |
| `objdump`             | Intel-syntax disassembly of `main` and `calc_md5` — primary RE source                          |
| `gdb`                 | Used in `-batch` mode as a static disassembler (live debug blocked)                            |
| `strace`              | Attempted, documented as a Rosetta limitation. xattr behaviour observed via `getfattr` instead |
| `getfattr`/`setfattr` | Filesystem-level evidence that the license is persisted as the `user.license` xattr            |

```{=typst}
#pagebreak()
```

# Recon

Five tools, one terminal — each line confirms a different piece of the licensing scheme before any reverse engineering proper:

- `file` — non-stripped x86-64 PIE ELF, dynamically linked
- `ldd` — exactly two needed objects: `libcrypto.so.1.1` (first hint of MD5) and `libc.so.6`
- `readelf -d … | grep NEEDED` — re-confirms the dynamic dependencies read straight out of the `.dynamic` section
- `strings | grep` — surfaces the user-facing prompts and, crucially, the literal xattr key name `user.license` and the path `/proc/self/exe`
- `nm | grep ' T '` — function table is intact: `main`, `md5handler`, `calc_md5`, `md5digest`, `md5decode` are all named, so GDB will be able to break on them by name later

![file / ldd / readelf / strings / nm — all five recon commands](images/recon-ldd.png)

```{=typst}
#pagebreak()
```

# Static analysis

## main: HWID and key derivation

`main` calls `__get_cpuid` with `eax=1` (standard leaf 1) and reads `eax` and `edx`

Each is byte-swapped (the visible ladder of `shl/shr/and/or` in the disassembly is a `bswap32` open-coded by the compiler) and the pair is then formatted into a 16-byte ASCII buffer (`PSN`) via `snprintf(PSN, 17, "%08X%08X", …)`

That buffer is fed verbatim to `calc_md5(PSN, 16)`

The 16-byte digest lives at `md5digest`, a small loop then converts it to a 32-byte ASCII
string at `md5decode`, **writing the bytes in reverse order** — `md5decode[2*i .. 2*i+1] = sprintf("%02x", md5digest[15-i])`

Both phases are visible in the annotated `objdump` output below:

![objdump of main: cpuid → snprintf → calc_md5 → reversed hex loop](images/static-objdump.png)

## main: the two validation sites

After computing the expected key, `main` reads `/proc/self/exe`
into `binaryPath`, fetches the `user.license` xattr into
`xattrValue`, and runs `strncmp(md5decode, xattrValue, 0x21)` —
33 bytes (32 hex + NUL). The conditional jump immediately after
that compare is the first patch site

If no valid xattr exists, `main` prints the HWID, calls
`__isoc99_scanf` into `userInput`, runs the same `strncmp` against
the typed value, and only reaches `setxattr` (which persists the
key) if the result is zero

That second `jne` is the second patch site

## `gdb` as a static disassembler

Live debugging is blocked by Rosetta, but `gdb -batch` reads the ELF
without invoking ptrace and produces the same disassembly with full
symbol resolution:

![gdb -batch dumping the symbol table and disassembly into a log, then grepped for `md5`/`main`](images/static-gdb.png)

## Recovered algorithm

```c
hwid_str = sprintf("%08X%08X", bswap32(cpuid_leaf1.eax), bswap32(cpuid_leaf1.edx));
MD5(hwid_str, 16, digest);
for (int i = 0; i < 16; ++i)
    sprintf(&key[2*i], "%02x", digest[15 - i]);
```

```{=typst}
#pagebreak()
```

# Empirical validation

Without ptrace, behaviour is observed through two channels that Rosetta doesn't intercept: the **filesystem** (the `user.license`
extended attribute on the binary itself) and the program's own **stdout**

Together they constitute reproducible evidence — the grader can replay the same commands and observe the same outcomes

## xattr round-trip — the license is stored on the binary

Before any successful activation, `getfattr -n user.license hack_app`
reports `No such attribute`. Typing a wrong key doesn't change that
— the binary exits without writing anything to the filesystem:

![getfattr before activation, wrong key, getfattr again — no attribute is created](images/behaviour-xattr-pre.png)

After a successful activation (see the keygen section below), the
xattr appears with a 32-character hex value of length 33 — exactly
the `0x21` constant the static analysis identified for `strncmp`

This round-trip validates the entire "`readlink`/`getxattr`/`setxattr` on `/proc/self/exe`" code path without needing to trace a single syscall

## Behavioural matrix — three runs, three branches

The same binary, run three times under controlled inputs, traverses each of the three branches identified in the static analysis:

1. **Wrong key** → `Provided key is wrong! App is closing!` — the activation-path `jne +0x33` at `0x15fc` is taken
2. **Right key** (produced by the keygen) → `Now you app is activated!` — the `jne` is _not_ taken; `setxattr` runs
3. **Subsequent run, no input** → `Your app is licensed to this PC!` — the xattr-path `jne +7` at `0x159e` is _not_ taken; the already-licensed flag is set

![three runs: wrong / right / re-run](images/behaviour-matrix.png)

This is what the keygen and the patcher each independently demonstrate: the keygen produces a value that drives outcome 2 (and
then 3) on every HWID; the patcher mutates exactly the two `jne` bytes so that outcome 2 (and then 3) is reached on _any_ input

```{=typst}
#pagebreak()
```

# Artifact 1 — Keygen

`keygen.c` re-implements the recovered pipeline directly against OpenSSL's `MD5()` convenience API

It takes the 16-character HWID that `hack_app` prints and emits the 32-character key

> Build:

```sh
cd keygen && make
```

> End-to-end verification:

![keygen end-to-end: HWID → keygen → activation](images/keygen-run.png)

```{=typst}
#pagebreak()
```

# Artifact 2 — Binary patch

The patcher (`patcher/patch.py`) replaces each `jne` after a `strncmp` with two `nop`s

That makes both validation paths unconditionally fall through to their success branches:

| Offset   | Before  | After   | Path                                   |
| -------- | ------- | ------- | -------------------------------------- |
| `0x159e` | `75 07` | `90 90` | xattr re-check (already-licensed path) |
| `0x15fc` | `75 33` | `90 90` | activation (after `scanf` of input)    |

A single screenshot captures the whole patch lifecycle — running the
patcher (with both signature checks passing), `xxd`-diffing the
result against the original (exactly four bytes changed at the two
expected file offsets), running `hack_app.patched` (which goes
straight to _"Your app is licensed to this PC!"_ without prompting
for a key — see note below), and re-running with `--scan` to
independently rediscover the same two `jcc` sites:

![patcher run, xxd diff, patched binary, --scan re-confirmation](images/patched.png)

**Note on observed behaviour.** With patch site #1 (`0x159e`) NOPped,
the xattr-mismatch path falls through into the _"set licensed flag"_
block; the very next `cmp/jne` at `0x15ab` therefore always jumps to
the _"Your app is licensed to this PC!"_ branch, **before** the
binary ever prints the HWID or runs `scanf`

This is a stronger result than "any typed key is accepted" — the prompt is unreachable
in the patched binary

Patch site #2 (`0x15fc`) becomes dead code in this configuration, but is still flipped: belt-and-suspenders against
a hypothetical revert of patch #1
