# LFI iOS PoC

Independent experiments for [lfi-runtime #31](https://github.com/lfi-project/lfi-runtime/issues/31).
The goal is to determine if ahead-of-time compiled, code-signed AArch64 LFI sandboxes can work on iOS without JIT. **This is not an LFI implementation, a sandbox security claim, or an App Store approval claim.** It uses only bundled, synthetic probe code. No Linux guest or downloaded executable is required.

**Read first:** [Findings](FINDINGS.md) (answers and LLVM implications) · [Device results](DEVICE-RESULTS.md) (detailed measurements) · [Device verification guide](DEVICE-VERIFICATION.md) (build, install, run, and collect evidence).

## Why these probes?

The maintainer identified two questions: can the current ELF loader's executable-page mapping work on an ordinary iOS device, or is Mach-O support required? If Mach-O is required, can an app dynamically load a signed image with a sufficiently large virtual layout and guard regions?

Apple documents mandatory code signing for executable code and support for embedded frameworks signed by the same team. Standalone third-party dylibs are not a supported iOS bundle layout, so the baseline uses a dynamic library **inside a framework**, delivered with the app, and calls it with `dlopen`/ `dlsym`. This is a question about pre-signed code, not disabling security or obtaining JIT privileges.

- [Apple Platform Security: app code signing](https://support.apple.com/guide/security/app-code-signing-process-sec7c917bf14/web)
- [Apple: runtime process security](https://support.apple.com/guide/security/sec15bfe098e/web)
- [Apple: placing content in a bundle](https://developer.apple.com/documentation/bundleresources/placing-content-in-a-bundle)
- [LLVM LFI RFC](https://discourse.llvm.org/t/rfc-lightweight-fault-isolation-lfi-efficient-native-code-sandboxing-upstream-lfi-target-and-compiler-changes/88380)

## Device verification

The complete procedure—requirements, signing, Xcode and command-line builds, detached
launches, probe modes, log retrieval, and crash-report capture—is in
[DEVICE-VERIFICATION.md](DEVICE-VERIFICATION.md). In short:

1. Open `LFIProbe.xcodeproj`, select your development team, and set a unique bundle
   identifier. No special entitlements are needed.
2. Build and install on a physical device. The build phase generates and signs the
   frameworks, generates the ELF fixture, and writes `fixture-build.log`; app signing
   seals the resources.
3. Launch without an attached debugger; debugging can change code-signing behavior.
   Tap the app's probe buttons or use a detached `devicectl` launch with the guide's
   environment variables (for example `DEVICECTL_CHILD_LFI_DEVICE_PROBE=layout`; the
   app-side name is `LFI_DEVICE_PROBE`).
4. Retrieve `Documents/probe.log` and `fixture-build.log` (Share buttons or `devicectl`),
   plus the `systemCrashLogs` `.ips` report for any terminated run. Automated launches
   record `traced=no` when detached.

### Probe families (overview)

The exact current buttons and environment triggers are listed in
[DEVICE-VERIFICATION.md](DEVICE-VERIFICATION.md). The table below summarizes what the
probe families test.


| Probe | Meaning | Evidence |
|---|---|---|
| Baseline signed framework | Can dyld load a bundled, signed image at runtime? | `DLOPEN_OK ... result=42` |
| VM reservation | Can a 4 GiB+guards reservation fit, and can an aligned 4 GiB window fit within a sparse 8 GiB+ reservation? | returned address, one-page RW test, actual VM protections |
| Small layout | Control for custom Mach-O segments with guard protections | build log, dlopen, actual sizes/protections |
| 4 GiB layout + guards | Does assembler/linker/signing/loader accept multi-GiB zerofill and no-access segment requests? | build/sign/dlopen diagnostics, segment VM sizes/file sizes, mapped protections and alignment |
| 4 GiB plain | Distinguishes large layout failures from guard protection flags | same data; not a guard or isolation result |
| 4 × 1 GiB chunks | Tests whether a large aggregate layout survives when each section is below the 32-bit size edge | segment sizes and runtime mappings |
| Almost 4 GiB | Distinguishes the exact 2^32 boundary from general large-segment limits | segment sizes and runtime mappings |
| Fit below 4 GiB | Leaves 256 KiB for code, guards and linker metadata; tests aggregate image offset limits | static and mapped segment sizes and export lookup |
| ELF file-backed RX | Can a PT_LOAD page of a tiny bundled unsigned ELF resource be mapped executable? | raw mmap result/errno; actual VM protections |
| ELF anonymous RW → RX | Does the copy + mprotect approach work? | raw mmap/mprotect result/errno |
| Signed code page alias, explicit | Can a page of our already signed, dyld-loaded baseline image be mapped RX into our own aligned reservation and actually execute? | mmap result, VM permissions, return 42 or app termination |
| Dual-instance signed-page alias | Can the same signed text page execute in two separate 4 GiB-aligned windows with independent state? | window addresses/sizes, code return values, independent state values, `DUAL_INDEPENDENT_STATE yes` (or the 2 GiB fallback) |
| ELF execution, explicit | Does a mapping that appeared executable actually run? | function returns 42 or app termination, with flushed marker |
| VM map diagnostics | What VM map ceiling, guard regions, and simultaneous large reservations does the task permit? | `DIAG_MAP`, region rows, `DIAG_RESULT ...` |

Frameworks are deliberately built separately: baseline is required, while an optional variant failing to link or sign is recorded and skipped. The Mach-O candidates use custom zerofill segments; the linker is free to reorder them. The probe prints the actual segments, ASLR addresses, modulo 4 GiB, and first/last-page VM permissions. No physical 4 GiB allocation is attempted. For the dedicated single-page guard segments only, the runtime also records whether mprotect(PROT_NONE) can establish a guard after loading, then restores the previous permission. The initial mapping is always logged before any change. A success with an ordinary guard-sized page does not prove that the guard size required by LFI is sufficient.

The ELF fixture is generated deterministically by Python, contains one 16 KiB-aligned executable PT_LOAD with a two-instruction function returning 42, and has no libc, relocations, or syscalls. This is a minimal positive/negative policy test, not the current LFI ELF loader. It distinguishes a mapping success from actual execution; a code-signing fault may happen only on execution. The app persists a marker before calling the function. On the device, the ELF probes are selected with `LFI_DEVICE_PROBE=file|copy|file-exec|copy-exec` (see [DEVICE-VERIFICATION.md](DEVICE-VERIFICATION.md)).

## macOS controls and CI

On a Mac with Xcode command line tools:

```sh
mkdir -p output/mac/Frameworks output/mac/Resources
bash tools/build-fixtures.sh macosx "$PWD/output/mac/Frameworks" "$PWD/output/mac/Resources" "$(uname -m)" "-"
xcrun --sdk macosx clang -O2 Sources/cli.c Sources/probe.c -o output/mac/cli
codesign --force --sign - output/mac/cli
for test in baseline vm small 4g plain chunks almost fit file copy; do
  output/mac/cli "$PWD/output/mac/Frameworks" "$PWD/output/mac/Resources/return42.elf" "$test"
done
```

Each CLI invocation is a separate process. `file-exec` and `copy-exec` are opt-in and only execute the bundled fixture on non-arm64e AArch64. They may terminate the CLI.

GitHub Actions builds macOS controls and compiles iOS simulator/device targets without a development identity. **Neither macOS nor an unsigned build nor a simulator can establish iOS device code-signing behavior.** The logged outcomes are observations, not an expectation that all probes succeed.

## Findings

See [FINDINGS.md](FINDINGS.md) for the maintainer-facing summary and [DEVICE-RESULTS.md](DEVICE-RESULTS.md) for the detailed measurements. In brief, on the reference iPhone 17 Pro / iOS 27.2.1 with standard development signing:

- **ELF:** file-backed `mmap(PROT_EXEC)` returned `EPERM`; anonymous RW → RX reported success but remained `r--` with `max=rw-`; executing the page terminated the app with `CODESIGNING / Invalid Page`. The current arbitrary-executable-page ELF loader is not viable as-is without a dynamic-code/JIT entitlement.
- **Signed Mach-O:** seven signed, dyld-loaded frameworks executed; 4 GiB-scale layouts and guard segments loaded; a signed text page could be mapped RX into a Runtime-owned 4 GiB-aligned window and executed; and two 2 GiB, 4 GiB-aligned dual-instance windows ran the same signed code with independent RW state.
- **VM ceiling:** the task's map maximum is `0x7180000000` (454 GiB) and a 384 GiB guard region leaves only 6 GiB above it. Two 4 GiB windows cannot coexist in one task; one 4 GiB window or two 2 GiB windows can. No user ranges are available (`mach_vm_range_create` returns `KERN_NOT_SUPPORTED`).
- These device results establish OS-level feasibility, not compiler or full-LFI feasibility. Before investing in LLVM Mach-O work, validate a real LFI-instrumented payload in a signed Mach-O container and settle the single-vs-multiple 4 GiB sandbox requirement.

## Status

- Synthetic ELF structure: deterministic fixture, testable without an Apple toolchain.
- Apple build and macOS results: see Actions and logs; the later macOS 26.4 retest is noted in [DEVICE-RESULTS.md](DEVICE-RESULTS.md).
- Physical iOS device results and verification instructions: [DEVICE-RESULTS.md](DEVICE-RESULTS.md) and [DEVICE-VERIFICATION.md](DEVICE-VERIFICATION.md).
- Summary for upstream discussion: [FINDINGS.md](FINDINGS.md).
- No changes submitted to upstream LLVM or LFI yet.
