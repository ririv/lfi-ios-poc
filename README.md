# LFI iOS PoC

Independent experiments for [lfi-runtime #31](https://github.com/lfi-project/lfi-runtime/issues/31).
The goal is to determine if ahead-of-time compiled, code-signed AArch64 LFI sandboxes can work on iOS without JIT. **This is not an LFI implementation, a sandbox security claim, or an App Store approval claim.** It uses only bundled, synthetic probe code. No Linux guest or downloaded executable is required.

## Why these probes?

The maintainer identified two questions: can the current ELF loader's executable-page mapping work on an ordinary iOS device, or is Mach-O support required? If Mach-O is required, can an app dynamically load a signed image with a sufficiently large virtual layout and guard regions?

Apple documents mandatory code signing for executable code and support for embedded frameworks signed by the same team. Standalone third-party dylibs are not a supported iOS bundle layout, so the baseline uses a dynamic library **inside a framework**, delivered with the app, and calls it with `dlopen`/ `dlsym`. This is a question about pre-signed code, not disabling security or obtaining JIT privileges.

- [Apple Platform Security: app code signing](https://support.apple.com/guide/security/app-code-signing-process-sec7c917bf14/web)
- [Apple: runtime process security](https://support.apple.com/guide/security/sec15bfe098e/web)
- [Apple: placing content in a bundle](https://developer.apple.com/documentation/bundleresources/placing-content-in-a-bundle)
- [LLVM LFI RFC](https://discourse.llvm.org/t/rfc-lightweight-fault-isolation-lfi-efficient-native-code-sandboxing-upstream-lfi-target-and-compiler-changes/88380)

## Device experiment (primary evidence)

1. Clone this repo and open `LFIProbe.xcodeproj` in Xcode. Select the **LFIProbe** scheme and an actual iPhone/iPad.
2. Under Signing & Capabilities select your development team, and if needed change the app's bundle identifier to a unique identifier. This project has no special entitlements.
3. Build and install from Xcode. Stop the debugger and **launch the app again from the Home Screen**, without an attached debugger. Debugging may change code-signing behavior. Record OS, device model, signing configuration, debugger detached (yes/no), and commit SHA; no device UDID or account identifiers are needed.
4. Run buttons 1–10 individually, then 11–13 only if you wish to test execution. Those last three attempts may terminate the **test app**, which is an experimental result; relaunch and inspect the saved log. Do not retry repeatedly. No guard is deliberately dereferenced.
5. Use **Share persistent log** and **Share fixture build report**. The report includes linker diagnostics and `otool -l` output. Share those logs, redacting any local identifiers/paths if desired.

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
| ELF execution, explicit | Does a mapping that appeared executable actually run? | function returns 42 or app termination, with flushed marker |

Frameworks are deliberately built separately: baseline is required, while an optional variant failing to link or sign is recorded and skipped. The Mach-O candidates use custom zerofill segments; the linker is free to reorder them. The probe prints the actual segments, ASLR addresses, modulo 4 GiB, and first/last-page VM permissions. No physical 4 GiB allocation is attempted. For the dedicated single-page guard segments only, the runtime also records whether mprotect(PROT_NONE) can establish a guard after loading, then restores the previous permission. The initial mapping is always logged before any change. A success with an ordinary guard-sized page does not prove that the guard size required by LFI is sufficient.

The ELF fixture is generated deterministically by Python, contains one 16 KiB-aligned executable PT_LOAD with a two-instruction function returning 42, and has no libc, relocations, or syscalls. This is a minimal positive/negative policy test, not the current LFI ELF loader. It distinguishes a mapping success from actual execution; a code-signing fault may happen only on execution. The app persists a marker before calling the function.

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

## Interpretation and follow-up

If file-backed/anonymous ELF execution fails on detached non-jailbroken iOS, the current arbitrary ELF executable-page loader is not viable as-is. We might still preserve the Linux syscall ABI and compile/package executable code as pre-signed Mach-O instead. A signed-framework pass establishes a packaging/loading baseline only.

For LFI, the actual code and data must fit the addressing model, runtime trampoline design, reserved registers, TLS and host call ABI; the required 4 GiB base alignment and appropriate guard regions must be guaranteed, not merely observed once. The exploratory Mach-O layout probes measure address ranges and permissions, including code, but do not yet place LFI-rewritten code in an aligned sandbox nor prove isolation. The optional signed-page alias probe explores a way to control code placement without generating or modifying code at runtime. It uses only an already dyld-loaded signed framework and an owned VM reservation: no private code-signing APIs or security exceptions. If dyld cannot guarantee a layout, a two-part approach (signed code image plus separately reserved data region) deserves investigation, but may need changes to the LFI address model. Do not conclude feasibility until these constraints are measured.

## Status

- Synthetic ELF structure: deterministic fixture, testable without an Apple toolchain.
- Apple build and macOS results: see Actions and logs.
- Physical iOS device results: see [DEVICE-RESULTS.md](DEVICE-RESULTS.md) for the debugger-detached device runs, including the ELF executable-mapping result and the VM-layout limits.
- No changes submitted to upstream LLVM or LFI yet.
