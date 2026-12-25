# Device verification guide

This guide describes how to build, sign, install, and run the LFIProbe test app on a
physical iPhone or iPad, and how to capture its evidence. The app runs only synthetic,
bundled probe code; it is not an LFI implementation and makes no security or App Store
claim.

- Summary of results and implications: [FINDINGS.md](FINDINGS.md)
- Detailed readings from the reference device: [DEVICE-RESULTS.md](DEVICE-RESULTS.md)

The reference runs used a non-jailbroken iPhone 17 Pro (`iPhone18,1`) on iOS 27.2.1
(`24B156`) with 16 KiB pages, Xcode 26.6 / iOS 26.5 SDK, a Release arm64 build, and
standard development signing. Other devices and OS versions may give different layout
numbers, but the procedure is the same.

## 1. Prerequisites

- macOS with Xcode and its command-line tools installed (`xcodebuild`, `xcrun`,
  `codesign`, `otool`, `python3`).
- A physical iPhone or iPad, unlocked, with **Developer Mode** enabled and the Mac
  trusted. Simulators do not reproduce device code-signing behavior.
- An Apple ID/development team configured in Xcode (**Xcode > Settings > Accounts**).
  The app requires no special entitlements, capabilities, or JIT permission.
- If you use a free Personal Team: its provisioning profiles expire after about seven
  days and a device is limited to a small number of development apps. A paid team avoids
  most of those limits.

`xcrun devicectl` is used below for detached runs and log retrieval. You can also use
Xcode's Run button and the app's share buttons, but a debugger-attached run is not
suitable for the execution probes (see Section 4).

## 2. Signing and bundle identifier

The project's default bundle identifier is `org.lfipoc.probe`. Choose a **unique** bundle
identifier for your team, for example `com.example.lfiprobe`, and select your development
team. Do not reuse an identifier already used by an installed app or app extension; iOS
will reject the install with a bundle-identifier conflict.

The Xcode project's device target is `LFIProbe` (display name "LFI Probe", iOS 15.0
deployment target, arm64). No capabilities need to be added.

## 3. Build and install

The Xcode build phase runs `tools/build-fixtures.sh`. It generates and signs the
frameworks, generates the ELF fixture, and writes `fixture-build.log` inside the app
bundle before app signing (which seals the resources). The device build must have a valid
development signature; do not disable code signing for device runs.

### Option A: Xcode

1. Open `LFIProbe.xcodeproj` and select the **LFIProbe** scheme.
2. Under **Signing & Capabilities**, select your team and set a unique bundle identifier.
3. Select the connected device, then build and install the app (Run).

Xcode installs the app on the device. For detached tests, press **Stop** in Xcode and
launch the app from the Home Screen, or use the command-line procedure below.

### Option B: command line

Set these variables. `DEVICE_ID` is the `Identifier` value shown by
`xcrun devicectl list devices` for the connected device.

```sh
DEVICE_ID=<devicectl-identifier>
BUNDLE_ID=com.example.lfiprobe
TEAM_ID=<your-development-team-id>
DERIVED="$PWD/output/device"
mkdir -p "$DERIVED"
```

Build the app:

```sh
xcodebuild -project LFIProbe.xcodeproj -scheme LFIProbe -configuration Release \
  -destination 'generic/platform=iOS' -derivedDataPath "$DERIVED" \
  DEVELOPMENT_TEAM="$TEAM_ID" PRODUCT_BUNDLE_IDENTIFIER="$BUNDLE_ID" \
  CODE_SIGN_STYLE=Automatic ARCHS=arm64 ONLY_ACTIVE_ARCH=NO build
```

Add `-allowProvisioningUpdates` if Xcode needs to register/refresh a profile. This
requires Xcode to be signed in with your Apple ID.

Install it:

```sh
xcrun devicectl device install app --device "$DEVICE_ID" --timeout 240 \
  "$DERIVED/Build/Products/Release-iphoneos/LFIProbe.app"
```

The device must be connected, unlocked, and listed as available by `devicectl`. If you
are using `devicectl` for the first time, enable Developer Mode on the device and trust
the Mac.

Useful artifacts:

- The fixture/link report is at
  `"$DERIVED/Build/Products/Release-iphoneos/LFIProbe.app/fixture-build.log"`. The app
  can also share it with its **Share fixture build report** button.
- The app's runtime log is `Documents/probe.log` inside the app's data container.

## 4. Run probes

There are two ways to run a probe:

1. Launch the app and tap buttons in its user interface.
2. Launch the app with an environment variable through `devicectl`. This is the
   automated, debugger-detached mode and is what the reference runs used.

Environment variable names:

- `LFI_DEVICE_PROBE` selects the probe.
- `LFI_DIAG` selects the `diag` variant.

`devicectl` passes environment variables to the launched app only when they are prefixed
with `DEVICECTL_CHILD_`; the prefix is removed before the app sees them. For example:

```sh
DEVICECTL_CHILD_LFI_DEVICE_PROBE=layout \
  xcrun devicectl device process launch --device "$DEVICE_ID" \
    --terminate-existing "$BUNDLE_ID"
```

```sh
DEVICECTL_CHILD_LFI_DEVICE_PROBE=diag DEVICECTL_CHILD_LFI_DIAG=regions-big \
  xcrun devicectl device process launch --device "$DEVICE_ID" \
    --terminate-existing "$BUNDLE_ID"
```

Notes:

- `--terminate-existing` stops the previous probe instance before launching a new one.
- The device must be unlocked. If a launch fails with
  `FBSOpenApplicationErrorDomain error 7` / "device was not ... unlocked", unlock the
  device and retry.
- Wait a few seconds after launch before copying the log. The app appends evidence as it
  runs.
- In environment mode the app checks whether it is being traced and records
  `DEVICE_PROBE <name> traced=no` or `traced=yes`. If it is traced, it does not run the
  probe. Use a detached launch (not Xcode's debugger) for execution probes.
- The probe runs once when the view appears. Relaunch to run it again.

### App UI

The UI buttons, in order, are:

| Button label | Action |
| --- | --- |
| Signed framework (baseline) | Load and call the signed `Baseline.framework` |
| VM reservation / alignment | Reserve 4 GiB and 8 GiB spans and check alignment/touching |
| Small Mach-O layout | Load `LayoutSmall.framework` |
| 4 GiB Mach-O + guards | Load `Layout4G.framework` (4 GiB arena plus guards) |
| 4 GiB Mach-O (plain) | Load `Layout4GPlain.framework` |
| 4 × 1 GiB Mach-O chunks | Load `LayoutChunks.framework` |
| Almost 4 GiB single segment | Load `LayoutAlmost4G.framework` |
| Mach-O layout just below 4 GiB | Load `LayoutFit4G.framework` |
| Signed Mach-O page alias (execute) | Alias a signed text page and execute it |
| Dual-instance signed-page alias (execute) | Run the dual-instance alias probe |
| Share persistent log | Share `Documents/probe.log` |
| Share fixture build report | Share `fixture-build.log` |

The two execution buttons run a signed function, show a confirmation alert, and may
terminate the test app. The log is flushed before execution, so relaunch and
inspect/share it if the app disappears. If any other probe unexpectedly terminates the
app, save the log and crash report rather than retrying blindly.

### Environment-selected probes

| `LFI_DEVICE_PROBE` value | Runs |
| --- | --- |
| `layout` | The baseline framework, VM reservation probe, and all six layout fixtures (the first eight UI buttons) |
| `alias` | Signed text-page alias (`probe_signed_alias`, same as the first execution button) |
| `alias-compact` | Signed text-page alias in a compact four-page window |
| `alias-aligned` | Signed text-page alias in a 4 GiB-aligned 4 GiB window |
| `dual` | Dual-instance signed-page alias (same as the second execution button) |
| `file` | File-backed unsigned ELF mapping, no execution |
| `copy` | Anonymous RW → RX mapping of the unsigned ELF stub, no execution |
| `file-exec` | File-backed unsigned ELF mapping, then execution if the mapping succeeds |
| `copy-exec` | Anonymous RW → RX mapping, then execution if the mapping succeeds |
| `diag` | VM diagnostics, selected further by `LFI_DIAG` |

`LFI_DEVICE_PROBE` values are case-sensitive. An unrecognized value writes
`DEVICE_PROBE_ABORT unrecognized probe`.

#### `diag` variants

Every `diag` launch first prints `task_vm_info`/map information, `os_security_config_get()`,
and the guard-objects/malloc-ranges checks. `LFI_DIAG` then selects one additional test.
The recognized values in `probe_vm_diag()` are:

```text
two-4g-align          two-4g-noalign        two-2g-align         two-1g-align
two-4g-mach           one-8g                one-8g-noalign       one-6g
fixed-710             fixed-710-optout      fixed-400            fixed-100
first-then-710        first-then-710-optout first-offset-optout
two-2g-align4g        two-3g-align4g        two-3g-align1g
one-7g                six-plus-two          regions-high         regions
regions-big           range-create          two-4g-optout
```

An unrecognized `LFI_DIAG` still prints the initial map information and then reports
`DIAG_UNKNOWN_VARIANT`. There is no separate `map` variant; use any variant (for example
`regions-big`) or read the map lines at the start of every `diag` run.

### Automating the ELF probes

Use a new destination filename for each capture. If a file already exists, remove it or
choose another name.

```sh
for p in file copy file-exec copy-exec; do
  DEVICECTL_CHILD_LFI_DEVICE_PROBE="$p" \
    xcrun devicectl device process launch --device "$DEVICE_ID" \
      --terminate-existing "$BUNDLE_ID"
  sleep 5
  xcrun devicectl device copy from --device "$DEVICE_ID" \
    --source Documents/probe.log \
    --destination "$PWD/output/device/probe-$p.log" \
    --domain-type appDataContainer --domain-identifier "$BUNDLE_ID" --timeout 120
done
```

An execution probe may terminate the app; the next iteration relaunches it. The
persistent log is the evidence; no screen recording is needed.

## 5. Collect logs and crash reports

### Persistent probe log

The app appends to `Documents/probe.log`. You can get it by:

- Tapping **Share persistent log** in the app, or
- Copying it from the host:

```sh
xcrun devicectl device copy from --device "$DEVICE_ID" \
  --source Documents/probe.log \
  --destination "$PWD/output/device/probe.log" \
  --domain-type appDataContainer --domain-identifier "$BUNDLE_ID" --timeout 120
```

Each app launch starts a new block beginning with:

```text
SESSION <date> OS=<version> machine=<machine> simulator=0 page=<page size>
```

The log is append-only across launches and persists across app terminations. To isolate
one run, split the file on lines starting with `SESSION`; to start fresh, uninstall and
reinstall the app (this deletes the log). Before sharing publicly, redact any local paths
or identifiers you do not want to disclose.

### Fixture build log

`fixture-build.log` contains the fixture linker/assembler and `otool -l` diagnostics. It is
in the built app bundle at

```text
$DERIVED/Build/Products/Release-iphoneos/LFIProbe.app/fixture-build.log
```

and is also shareable from the app with **Share fixture build report**.

### Crash reports for terminated runs

If an execution probe terminates the app, a crash report is normally added to the
device's `systemCrashLogs` domain. List and copy the newest report:

```sh
xcrun devicectl device info files --device "$DEVICE_ID" \
  --domain-type systemCrashLogs --json-output "$PWD/output/device/crashfiles.json"

xcrun devicectl device copy from --device "$DEVICE_ID" \
  --source "LFIProbe-YYYY-MM-DD-HHMMSS.ips" \
  --destination "$PWD/output/device/LFIProbe.ips" \
  --domain-type systemCrashLogs --timeout 120
```

Use the exact filename from the listing. In an `.ips` crash report, look at the exception
and termination fields. The expected failure in the `copy-exec` probe on the reference
device was:

```text
exception: EXC_BAD_ACCESS, KERN_PROTECTION_FAILURE at <ELF code page>
signal: SIGKILL
termination: namespace=CODESIGNING, indicator=Invalid Page
```

Give the report a few seconds to appear after the termination.

## 6. Reference observations

The following is what the reference device (iPhone 17 Pro, iOS 27.2.1, standard
development signing, no JIT entitlement) recorded. It is not a prediction for every OS
version, device, or entitlement.

| Probe | Reference observation |
| --- | --- |
| `layout` | All seven signed frameworks loaded and returned 42; `Layout4G` had a 4 GiB-aligned base. Guard segments loaded RW, `GUARD_MPROTECT_OK` succeeded, and protection was restored. A 4 GiB + 2-page reservation succeeded; 8 GiB + 2 pages failed with `ENOMEM`. |
| `alias-compact` | Compact four-page window; signed text page mapped `r-x`; `ALIAS_EXEC_RETURN 42`. |
| `alias-aligned` | 4 GiB window at `0x7000000000`, signed page at `0x7000004000` (`r-x`); `ALIAS_EXEC_RETURN 42`. |
| `dual` | Two 4 GiB windows failed (`KERN_NO_SPACE`); fallback used two 2 GiB, 4 GiB-aligned windows at `0x7000000000` and `0x7100000000`, ran the same signed text page in both, and ended with `DUAL_INDEPENDENT_STATE yes`. |
| `file`, `file-exec` | `MMAP_RX_FAIL errno=1 Operation not permitted` (`EPERM`); execution never reached. |
| `copy` | `RX_MAPPING_OK`, but the mapping reported `prot=r-- max=rw-` (execute not granted). |
| `copy-exec` | Same `prot=r-- max=rw-`; log ended at `ABOUT_TO_EXECUTE`; app terminated with the `CODESIGNING / Invalid Page` crash above. |
| `diag` | `task_vm_info` map maximum `0x7180000000` (454 GiB); 384 GiB `VM_MEMORY_GUARD` at `[0x1000000000, 0x7000000000)`; `DIAG_SECURITY_CONFIG=0x0`; `vm.malloc_ranges` absent (`ENOENT`); `mach_vm_range_create` returned `KERN_NOT_SUPPORTED` (46). |

For the full values and raw excerpts see [DEVICE-RESULTS.md](DEVICE-RESULTS.md). Platform
behavior can change between OS releases; keep the exact log and crash report for each run.

## 7. Troubleshooting

| Symptom | Resolution |
| --- | --- |
| `device was not, or could not be, unlocked` / `FBSOpenApplicationErrorDomain error 7` | Unlock the device and retry. Keep it unlocked while probes run. |
| `DEVICE_PROBE ... traced=yes` and no probe result | The process is being traced (for example, launched under Xcode's debugger). Stop the debugger; launch from the Home Screen for UI probes or use `devicectl` environment mode. |
| `devicectl` cannot find the device | Check `xcrun devicectl list devices`; reconnect/unlock the device and trust the Mac. |
| Install fails with a bundle-identifier conflict | Pick a new, unique bundle identifier. Do not use the ID of an installed app or app extension. |
| Provisioning/profile error | Set your development team, sign in to Xcode with your Apple ID, and let Xcode create/refresh the profile. Add `-allowProvisioningUpdates` to the command-line build if needed. Free-team profiles expire. |
| Build phase fails or fixtures are missing | Inspect `fixture-build.log` and the Xcode build log. The build phase needs Xcode's `xcrun`, `clang`, `otool`, `nm`, and `python3`. |
| `ELF resource missing` | Rebuild; the build phase generates `return42.elf`. |
| `SKIP fixture absent` | The named framework was not built. Inspect `fixture-build.log`; `tools/build-fixtures.sh` builds `Baseline` plus the optional layouts and `InstanceState`. |
| `devicectl` copy fails | Ensure the app has been launched at least once and `Documents/probe.log` exists; verify the bundle identifier, device unlock state, and that the destination path does not already exist. |
| App terminates during an execution or alias probe | Save `probe.log` and the crash report. Termination is a recorded result, not a reason to retry blindly. The app is a test harness; do not repeatedly retry on the same launch. |

## 8. Scope and safety

- The app executes only the synthetic functions in its bundled frameworks and ELF fixture.
  No Linux guest, downloaded binary, JIT, runtime code generation, or private code-signing
  API is involved.
- No guard page is deliberately dereferenced. The probes read VM protections and, only for
  dedicated single-page guard segments they own, call `mprotect(PROT_NONE)` and restore
  the previous protection.
- The execution probes can terminate the test app. Run them on a device you control and
  keep the app's logs before uninstalling it.
- These probes do not establish full LFI isolation, LFI ABI/runtime correctness, guard
  size sufficiency, or App Store acceptance.
