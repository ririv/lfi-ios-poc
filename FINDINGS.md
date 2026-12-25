# Findings: signed-code LFI experiments on iOS

This is the maintainer-facing summary for
[lfi-runtime #31](https://github.com/lfi-project/lfi-runtime/issues/31). It is based on
measurements on a non-jailbroken iPhone 17 Pro (`iPhone18,1`) running iOS 27.2.1
(`24B156`) with 16 KiB pages. The test app was a Release arm64 build (Xcode 26.6,
iOS 26.5 SDK), development-signed, and launched without an attached debugger
(`simulator=0`, `traced=no`). It executed only synthetic, app-bundled code with no JIT,
no runtime code modification, and no private code-signing APIs.

Detailed readings are in [DEVICE-RESULTS.md](DEVICE-RESULTS.md). Build, install, run, and
log-retrieval instructions are in [DEVICE-VERIFICATION.md](DEVICE-VERIFICATION.md).

## Short answers to the two questions

### 1. Can the existing ELF loader be kept on iOS?

**Not under ordinary development signing (no JIT/dynamic-code entitlement).**

The current ELF loader depends on making pages executable at load time. The synthetic
unsigned-ELF probes measured that this is not allowed:

- File-backed `mmap(fd, PROT_READ | PROT_EXEC)` of an unsigned ELF page failed with
  `EPERM` (`errno=1`). The `file` and `file-exec` probes both recorded
  `MMAP_RX_FAIL errno=1 Operation not permitted`; execution was never reached.
- Anonymous RW memory copied from an ELF page and then changed with
  `mprotect(PROT_READ | PROT_EXEC)` returned success, but the resulting VM mapping was
  still `prot=r-- max=rw-`: execute permission was not granted.
- Jumping to that page terminated the app. The device crash report recorded
  `EXC_BAD_ACCESS`, subtype `KERN_PROTECTION_FAILURE at 0x100ad4000` (the ELF code page),
  signal `SIGKILL`, termination namespace `CODESIGNING`, indicator `Invalid Page`.

The limitation is a kernel code-signing/page-permission policy, not something an LLVM
compiler change can fix. A JIT/dynamic-code entitlement might change the policy, but this
app did not have one and that configuration was not tested.

### 2. Is a signed Mach-O `.dylib`/framework viable instead?

**Yes at the OS/loading level, with an important address-space constraint (below).**

The experiments demonstrated:

- Seven app-bundled, development-signed framework fixtures were loaded by dyld and their
  probe functions executed and returned 42. An eighth signed framework (`InstanceState`)
  was used for the dual-instance probe.
- Large Mach-O images with multi-GiB zero-fill segments were accepted by the linker, code
  signing, and dyld. Large-layout fixtures had `__LFI_VM` arena totals of 4 GiB,
  `0xffffc000`, and `0xfffc0000`; the `Layout4G` image base was 4 GiB aligned.
- Guard segments loaded by dyld were actually RW despite `init/max = 0` in the load
  command. An explicit `mprotect(PROT_NONE)` on a dedicated guard page succeeded and
  could be restored. This does not establish that the guard size required by LFI is
  sufficient.
- A page of an already dyld-loaded signed framework could be mapped RX into a
  Runtime-owned window and executed without JIT or code modification: both a compact
  four-page window and a **4 GiB-aligned 4 GiB window** returned 42.
- A dual-instance probe placed the same signed text page in two separate 4 GiB-aligned
  windows, each with its own RW state page. It exercised independent state in both
  instances (`add(5)`/`add(7)` then `add(1)`/`add(2)` produced 5/7 then 6/9) with the host
  image's own state untouched.

This is a packaging/loading feasibility result for synthetic fixtures. It is not yet a
demonstration of real LFI-instrumented code running from a signed Mach-O container.
Guard-size requirements, TLS/host-call ABI, full code/data layout, and verification are
still open.

## New platform constraint: the per-process VM map ceiling

The task's `task_vm_info` reports:

```text
max address = 0x7180000000   (454 GiB)
```

A 384 GiB region at `[0x1000000000, 0x7000000000)` (64 GiB–448 GiB) is mapped
`PROT_NONE` with `VM_MEMORY_GUARD` tag 31, and another 1 GiB guard sits at
`[0xfc0000000, 0x1000000000)`. Only **6 GiB** remains between 448 GiB and the 454 GiB map
maximum. A second large reservation above that point is rejected.

Consequences observed on this device/OS:

| Request | Result |
| --- | --- |
| one 4 GiB, 4 GiB-aligned window | succeeds at `0x7000000000` |
| two 4 GiB, 4 GiB-aligned windows | first succeeds; second `KERN_NO_SPACE` |
| one 8 GiB span | `KERN_NO_SPACE` |
| one 6 GiB reservation | succeeds |
| two 2 GiB, each 4 GiB-aligned | succeeds (`0x7000000000`, `0x7100000000`) |
| two 3 GiB, 2 GiB-aligned | succeeds |
| two 3 GiB, 4 GiB-aligned | second `KERN_NO_SPACE` |
| two 4 GiB via `mach_vm_range_create` | `KERN_NOT_SUPPORTED` |

Two 4 GiB-aligned 4 GiB windows need at least 8 GiB and would have to reach
`0x7200000000`, which is 2 GiB beyond the map maximum. The app has
`os_security_config_get() = 0`, no user ranges (`vm.malloc_ranges` is absent and
`mach_vm_range_create` returns `KERN_NOT_SUPPORTED`), so registering extra fixed ranges
inside the process is not available.

**Design consequence:** in this app/process on this device and OS, at most one full 4 GiB
sandbox window or two 2 GiB windows (both 4 GiB-aligned) can coexist. Multiple 4 GiB
sandboxes inside one host process are blocked unless the task's VA map is enlarged by a
platform entitlement/configuration, a different OS/device is used, or the sandbox layout
changes. This limit is independent of LLVM and of the Mach-O loader code.

## Implications for LLVM

The current LFI compiler is an `aarch64_lfi` sub-architecture with a Linux/ELF-facing
toolchain (`aarch64_lfi-unknown-linux-musl`, musl and Linux ABI libs). See the
[LLVM LFI RFC](https://discourse.llvm.org/t/rfc-lightweight-fault-isolation-lfi-efficient-native-code-sandboxing-upstream-lfi-target-and-compiler-changes/88380)
and [lfi-llvm-toolchain](https://github.com/lfi-project/lfi-llvm-toolchain). The LFI
instruction rewrites are done in the MC layer (`MCLFIExpander`) and are not tied to ELF
as a format, but the target triple currently ties LFI codegen to Linux ABI and ELF.

Two approaches are possible:

1. **Add Mach-O support to LLVM.** Make the LFI target emit Mach-O (and define the
   Darwin/Linux ABI boundary), including target/triple handling, object format, ELF-only
   metadata and relocations, Darwin ABI/register/TLS details, driver and linker/verifier
   integration. The MC rewriter can be reused; this is still a significant change and is
   the clean upstream path.
2. **Keep the current ELF/Linux ABI toolchain and repackage at build time.** Convert the
   LFI payload into a signed Mach-O container (or executable Mach-O segment) in the app
   build pipeline, and have the Runtime map the signed pages into its 4 GiB window. This
   could defer LLVM changes for a prototype, but requires custom layout/relocation/code
   signing/loading work and is not upstream-friendly.

The OS results in this repository do not yet prove either compiler route. Our suggested
next step is to validate one **real LFI-instrumented payload** (compiled with
`aarch64_lfi`) packaged in a signed Mach-O container and entered from a 4 GiB window on
the device. That result will show whether the build-time packaging route is viable or
whether Mach-O support in LLVM is required. Before investing in LLVM work, also decide
whether the iOS design can live with one 4 GiB sandbox per process (or two 2 GiB
windows); if it needs multiple 4 GiB sandboxes in one process, the VM ceiling above is
the first blocker.

## Limitations

- The device tests executed only synthetic probe functions and fixtures. They are not a
  complete LFI implementation, an isolation claim, or an App Store acceptance claim.
- No guard outside the windows, guard-size sufficiency, TLS, host-call dispatch, or full
  LFI runtime integration was tested.
- Whether a special JIT/dynamic-code entitlement would change the ELF result was not
  tested.
- The VM map layout is specific to this device/OS and app permissions; other iOS versions,
  devices, or platform entitlements may differ.
