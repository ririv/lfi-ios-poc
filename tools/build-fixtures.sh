#!/bin/bash
# Called by Xcode build phase or the CLI. All modifications occur before signing.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
platform="$1"; frameworks="$2"; resources="$3"; arch="$4"
identity="${5:-}"
case "$platform" in
 iphoneos) triple="$arch-apple-ios15.0"; supported=iPhoneOS ;;
 iphonesimulator) triple="$arch-apple-ios15.0-simulator"; supported=iPhoneSimulator ;;
 macosx) triple="$arch-apple-macos12.0"; supported=MacOSX ;;
 *) echo "Unsupported platform: $platform" >&2; exit 1 ;;
esac
mkdir -p "$frameworks" "$resources"
report="$resources/fixture-build.log"
: > "$report"
echo "platform=$platform target=$triple" | tee -a "$report"
sdk="$(xcrun --sdk "$platform" --show-sdk-path)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
if [[ "$platform" == macosx ]]; then
  python3 "$root/tools/make_elf.py" "$resources/return42.elf"
fi

build() {
  local name="$1" size="$2" guards="$3" source="${4:-$root/Sources/fixture.c}" f="$frameworks/$1.framework"
  # This is our own generated destination only.
  rm -rf "$f"; mkdir -p "$f"
  local -a args=("$source")
  if [[ "$size" != 0 ]]; then
    echo '.zerofill __LFI_LOW,__guard,_probe_guard_low,0x4000,14' > "$tmp/layout.s"
    if [[ "$size" == chunks ]]; then
      # Four distinct <=1 GiB segments, so no individual section-size field
      # needs to represent 2^32. Whether dyld accepts the total is the test.
      for n in 0 1 2 3; do
        echo ".zerofill __LFI_VM$n,__arena,_probe_arena$n,0x40000000,14" >> "$tmp/layout.s"
      done
    else
      echo ".zerofill __LFI_VM,__arena,_probe_arena,$size,14" >> "$tmp/layout.s"
    fi
    echo '.zerofill __LFI_HIGH,__guard,_probe_guard_high,0x4000,14' >> "$tmp/layout.s"
    echo "OBJECT_LAYOUT $name" >> "$report"
    if ! xcrun --sdk "$platform" clang -target "$triple" -isysroot "$sdk" -c "$tmp/layout.s" -o "$tmp/layout.o" >>"$report" 2>&1; then
      echo "ASSEMBLE_FAIL $name" | tee -a "$report"; tail -n 15 "$report" >&2; rm -rf "$f"; return 1
    fi
    xcrun otool -l "$tmp/layout.o" >> "$report"
    args+=("$tmp/layout.o")
    if [[ "$guards" == yes ]]; then
      args+=("-Wl,-segprot,__LFI_LOW,---,---" "-Wl,-segprot,__LFI_HIGH,---,---")
    fi
  fi
  echo "BEGIN $name size=$size guards=$guards" | tee -a "$report"
  if ! xcrun --sdk "$platform" clang -target "$triple" -isysroot "$sdk" -dynamiclib \
      -O2 -Wl,-install_name,"@rpath/$name.framework/$name" \
      "${args[@]}" -o "$f/$name" >>"$report" 2>&1; then
    echo "BUILD_FAIL $name" | tee -a "$report"; tail -n 15 "$report" >&2; rm -rf "$f"; return 1
  fi
  cat > "$f/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>$name</string>
<key>CFBundleIdentifier</key><string>org.lfipoc.probe.$name</string>
<key>CFBundleName</key><string>$name</string>
<key>CFBundlePackageType</key><string>FMWK</string>
<key>CFBundleVersion</key><string>1</string>
<key>CFBundleShortVersionString</key><string>1.0</string>
<key>CFBundleSupportedPlatforms</key><array><string>$supported</string></array>
</dict></plist>
PLIST
  echo "LINKED_LAYOUT $name" >> "$report"
  xcrun otool -l "$f/$name" >>"$report"
  xcrun nm -gU "$f/$name" >>"$report" 2>&1 || true
  # Compact static diagnostics in CI stdout, including size before any dlopen.
  xcrun otool -l "$f/$name" | awk '/^ *segname / { seg=$2 } /^ *vmsize / { printf "STATIC_SEG %s %s\n",seg,$2 }' | tee -a "$report"
  if [[ -n "$identity" ]]; then
    if ! codesign --force --sign "$identity" --timestamp=none "$f" >>"$report" 2>&1 ||
       ! codesign --verify --strict "$f" >>"$report" 2>&1; then
      echo "SIGN_FAIL $name" | tee -a "$report"; tail -n 15 "$report" >&2; rm -rf "$f"; return 1
    fi
  fi
  echo "BUILD_OK $name file_bytes=$(stat -f %z "$f/$name")" | tee -a "$report"
}

# Failure of a large fixture is a valid observation, never hides the baseline.
build Baseline 0 no
build InstanceState 0 no "$root/Sources/instance.c"
build LayoutSmall 0x4000000 yes || true
build Layout4G 0x100000000 yes || true
build Layout4GPlain 0x100000000 no || true
build LayoutChunks chunks yes || true
build LayoutAlmost4G 0xffffc000 yes || true
build LayoutFit4G 0xfffc0000 yes || true
