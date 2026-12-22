# Physical iOS device results — 2026-12-21

These are measurements from a normal, non-jailbroken iPhone 17 Pro (`iPhone18,1`) running
iOS 27.2.1 (`24B156`), 16 KiB pages. The app was a Release arm64 build (Xcode 26.6,
iOS 26.5 SDK) signed with a development identity and using only the standard development
entitlements. It was launched with
`xcrun devicectl device process launch --terminate-existing` without an attached debugger;
each probe session records `simulator=0` and `traced=no` in its log.

Only synthetic code bundled with the app was executed. There is no JIT, no runtime code
modification, no private code-signing API and no deliberate dereference of a guard.

This file records what these probes observed on this device and OS. It is not a complete LFI
implementation, an isolation claim, or an App Store acceptance claim. Code:
`9ba395f`, `0238cee`, `8a21d81` (the device probes and diagnostics under `Sources/`).

## Signed frameworks and large Mach-O layouts

Seven signed frameworks loaded through dyld on the device; each `lfi_probe_return()` call
returned 42.

| Fixture | arena total (`__LFI_VM*`) | image base 4 GiB aligned |
| --- | --- | --- |
| `Baseline` | 0 | no |
| `LayoutSmall` | `0x4000000` | no |
| `Layout4G` | `0x100000000` | yes |
| `Layout4GPlain` | `0x100000000` | no |
| `LayoutChunks` | `0x100000000` | no |
| `LayoutAlmost4G` | `0xffffc000` | no |
| `LayoutFit4G` | `0xfffc0000` | no |

For the guarded fixtures, both single-page guard segments were **RW after dyld loaded
them** despite `init/max` being 0 in the load command. An explicit
`mprotect(PROT_NONE)` succeeded (`GUARD_MPROTECT_OK`), the region then reported `---`,
and the original protection was restored. This does not establish that the guard size
needed by LFI is sufficient.

A sparse `mmap` reservation of 4 GiB + two pages succeeded (base `0x7000000000`,
one page touched); 8 GiB + two pages failed with `ENOMEM`.

## Signed text-page alias in a Runtime-controlled window

- `alias-compact`: a four-page window (`0x10000`) was reserved and a page from the
  already dyld-loaded signed `Baseline` framework was mapped into it as `r-x`; executing
  the test function returned 42. In one run the window was at `0x105304000`, text page at
  `0x105308000`, first/last pages `---`.
- `alias-aligned`: a **4 GiB** window at `0x7000000000` (4 GiB aligned) was reserved with
  `vm_map`; the same signed text page was mapped at `0x7000004000` (`r-x`), the first and
  last pages of the window reported `---`, and the function returned 42.

No code bytes were changed at runtime. The file-backed page came from the signed framework
that dyld had already loaded. This is a single-page, single-function prototype, not a
loader.

## Per-process VM map ceiling

The final diagnostic reads `task_vm_info` from inside the app:

```text
max=0x7180000000  virtual_size≈0x6e88e00000  region_count≈131–137
```

`0x7180000000` is 454 GiB. The large-region listing contains, among other mappings:

```text
REGION addr=0xfc0000000   size=0x40000000   prot=0 tag=31
REGION addr=0x1000000000  size=0x6000000000 prot=0 tag=31
```

`tag=31` is `VM_MEMORY_GUARD`. The 384 GiB range `[0x1000000000, 0x7000000000)`
(64 GiB–448 GiB) is therefore an unmapped guard region in the task map, and the remaining
space above it ends at 454 GiB. There are also large read-only shared ranges with
`tag=32` (`VM_MEMORY_SHARED_PMAP`) below that guard.

The app's security configuration reads 0 (`os_security_config_get()`); `vm.malloc_ranges`
is absent, so the process has no "user ranges"; `mach_vm_range_create` returns
`KERN_NOT_SUPPORTED` (46).

Large-reservation experiments on this device:

| Request | Result |
| --- | --- |
| one 4 GiB, 4 GiB aligned | succeeds at `0x7000000000` |
| two 4 GiB, 4 GiB aligned | first succeeds; second `KERN_NO_SPACE` |
| one 8 GiB span, 4 GiB aligned | `KERN_NO_SPACE` (plain, guard-object-optout, 4 GiB-chunk variants) |
| one 6 GiB, 4 GiB aligned | succeeds at `0x7000000000` |
| one 7 GiB, 4 GiB aligned | `KERN_NO_SPACE` |
| two 3 GiB, 4 GiB aligned | second `KERN_NO_SPACE` |
| two 3 GiB, 2 GiB aligned | succeeds (`0x7000000000`, `0x70c0000000`) |
| two 2 GiB, 4 GiB aligned | succeeds (`0x7000000000`, `0x7100000000`) |
| fixed 4 GiB at `0x400000000` or `0x1000000000` | fails (`KERN_NO_SPACE`) |
| two 4 GiB via `mach_vm_range_create` | `KERN_NOT_SUPPORTED` (no user ranges) |

Two 4 GiB windows need 8 GiB. Even at the top of the map, the only 4 GiB-aligned pair
would require addresses through `0x7200000000`, which is 2 GiB beyond the 454 GiB map
maximum. Within the current task permissions the pair cannot exist. The reason for the
454 GiB maximum itself is platform policy; it was not changed here.

## Dual-instance fallback

Using two 2 GiB windows that are each 4 GiB aligned (`0x7000000000` and `0x7100000000`),
the app mapped the **same signed text page** into both windows and gave each instance its
own zeroed RW state page. The function's first `ADRP` was checked to target the state
page (PC-relative, no GOT rebinding). Results:

- `add(5) → 5` in instance 0, `add(7) → 7` in instance 1;
- `add(1) → 6` in instance 0, `add(2) → 9` in instance 1;
- the two state pages held 6 and 9; the host image's own state stayed 0;
- text pages reported `r-x`, state pages `rw-`, first/last pages of both windows `---`.

This satisfies "two non-overlapping windows, each 4 GiB aligned" but **not** "a 4 GiB
arena per instance". It does not test guard outside the windows, physical page sharing,
TLS, host calls, or full LFI code.

## ELF on iOS

The unsigned-ELF mapping/execution probes have **not** been run on this device yet, so
the question in
[lfi-project/lfi-runtime#31](https://github.com/lfi-project/lfi-runtime/issues/31)
about keeping the ELF loader on iOS remains open. macOS controls: the 2026-12-18 CI run
(macOS 15 / Xcode 16.4) recorded both a file-backed `r-x` mapping and an anonymous
RW → `mprotect` RX mapping executing the 42 stub. A 2026-12-22 retest on macOS 26.4 had
the file-backed `mmap(PROT_EXEC)` fail with `EPERM`, while the anonymous RW → `mprotect`
RX path still mapped and returned 42. These are macOS results, not iOS results.

## What this does not establish

- Not a complete LFI implementation: no LFI machine code, register/ABI constraints, TLS,
  host-call dispatch, or verification.
- No guard-size analysis and no deliberate access to guards; the windows only check their
  first and last pages.
- No two 4 GiB windows and no proof of physical-page sharing (or independence of the
  shared code mapping).
- No POSIX/process semantics, App Store acceptance, or security claim.

## Reproduce

The probe app writes its persistent log to `Documents/probe.log`. Probes are selected at
launch through environment variables (for example
`LFI_DEVICE_PROBE=alias-aligned`, `LFI_DEVICE_PROBE=dual`,
`LFI_DEVICE_PROBE=diag` with `LFI_DIAG=map|regions-big|range-create|...`); logs were
retrieved with `xcrun devicectl device copy from`. CLI equivalents for most probes exist
under `Sources/cli.c`. Device logs and detailed local reports are kept outside this
repository because they can contain build-machine and device identifiers.
