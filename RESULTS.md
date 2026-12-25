# Initial observations — 2026-12-18

Later physical-device measurements are recorded in [DEVICE-RESULTS.md](DEVICE-RESULTS.md), with a summary in [FINDINGS.md](FINDINGS.md) and reproduction steps in [DEVICE-VERIFICATION.md](DEVICE-VERIFICATION.md).

Source: [GitHub Actions run 4](https://github.com/ririv/lfi-ios-poc/actions/runs/50212238070), code commit [de2e038](https://github.com/ririv/lfi-ios-poc/commit/de2e038cfd30c9a0ab184cb8c5aa60737e04a333). The macOS arm64 runner used Xcode 16.4 / iOS 18.5 SDK. All workflow steps completed successfully; individual exploratory outcomes are distinguished below.

## macOS (actual execution, ad-hoc-signed controls)

| Probe | Observation |
| --- | --- |
| Baseline signed framework | dlopen and dlsym succeeded; function returned 42. |
| Anonymous sparse VM reserve | 4 GiB + guards and 8 GiB + guards succeeded, with the latter yielding a 4 GiB-aligned window at 0x400000000; one RW page touched. |
| 64 MiB custom segment | dyld loaded the image and the function returned 42. |
| Exact 4 GiB single zerofill | The resulting LC_SEGMENT_64 vmsize was **0**, not 4 GiB. Successful link/dlopen here does not mean the requested arena exists. The build report now includes assembler-object and linked-image load commands to distinguish stages; the precise cause is not yet isolated. |
| 4 x 1 GiB chunks | Static and mapped arena total 0x100000000, image span 0x100014000. dyld returned a handle and the registered image had 4 GiB-aligned base 0x300000000, but dlsym failed (symbol not found). |
| Single arena 4 GiB - 16 KiB | Static and mapped arena 0xffffc000, total image span 0x100010000, aligned base 0x300000000; dlsym failed. |
| Image fitting within 4 GiB | Arena 0xfffc0000, image span 0xfffd4000, aligned base 0x300000000; dlopen/dlsym succeeded and returned 42. This is one observed alignment, not an API guarantee. |
| Guard segments | LC_SEGMENT_64 recorded init/max protection 0 for requested zero-fill guards; actual VM mapping was initially RW. Explicit mprotect(PROT_NONE) succeeded on the dedicated single pages. The original protection was restored after the test. This does not establish a secure guard policy. |
| Unsigned ELF PT_LOAD RX mapping and copy+RX | Both mappings succeeded and each minimal function executed and returned 42. This is a macOS control, not an iOS result. |
| Signed Mach-O page alias | After dlopen of the baseline framework, a file-backed RX alias of its own pre-signed text page was mapped inside an aligned reservation at base 0x400000000, code 0x4000042e8; the function returned 42. No runtime code modification or private signing API was used. This is only a single page/function on macOS, not a complete loader. |

The large-layout experiments suggest a possible **aggregate image span** boundary near 4 GiB, rather than proving that a 4 GiB virtual sandbox is impossible. The single-section size wrapping and failed export lookup are different observations. The underlying causes require further investigation (the static build logs are preserved as an Actions artifact).

## iOS build-only (not execution)

- Native simulator and arm64 device targets compiled successfully with code signing disabled in CI.
- The linked iOS device fixtures exhibit the same static size observations: 0 for the exact 4 GiB single zerofill, four 1 GiB segments for the chunks, 0xffffc000 for the almost-4-GiB variant, and 0xfffc0000 for the fit variant.
- The initial physical-device run has since been performed; see [DEVICE-RESULTS.md](DEVICE-RESULTS.md). Neither the iOS linker output nor macOS execution establishes iOS's code-signing, dyld behavior or sandbox isolation on its own.

## Next: physical device

Use the instructions in [README.md](README.md), choose a development team, install the app, stop the debugger, and launch from the Home Screen. Run independent probes, share persistent runtime and fixture-build logs. If a large image prevents installation, save the installation diagnostic, then temporarily disable the optional `build Layout...` lines at the bottom of `tools/build-fixtures.sh`, clean the Xcode build folder, install the baseline-only app, and investigate optional fixtures separately. If a probe terminates the app, keep the last marker and any crash report rather than inferring the cause from termination alone.

These results do not prove full LFI memory isolation, secure host calls, actual POSIX process semantics, multi-instance support, or App Store acceptance. They justify testing pre-signed Mach-O layout and/or signed-page placement on a normal iOS device before deciding whether an LLVM Mach-O target is necessary.
