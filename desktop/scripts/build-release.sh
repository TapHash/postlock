#!/usr/bin/env bash
# Builds Postlock release archives.
#
#   scripts/build-release.sh VERSION OUTDIR TARGET...
#   TARGET: linux-amd64 linux-arm64 windows-amd64 windows-arm64 darwin-amd64 darwin-arm64
#
# Builds are pure Go (CGO_ENABLED=0), -trimpath, with a fixed build ID and
# file timestamps taken from SOURCE_DATE_EPOCH, so the same commit produces
# the same binaries. macOS .app bundles get an icon and an ad-hoc signature
# only when run on macOS (iconutil/codesign); Windows binaries get an icon
# and manifest if rsrc_windows_*.syso files were generated beforehand.
set -euo pipefail

VERSION=${1:?version}
OUT=$(mkdir -p "${2:?outdir}" && cd "$2" && pwd)
shift 2
cd "$(dirname "$0")/.."

export CGO_ENABLED=0
export GOFLAGS="-trimpath -mod=readonly -buildvcs=false"
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || date +%s)}
LDFLAGS="-s -w -buildid= -X postlock/internal/version.Version=${VERSION}"

# Set every file's mtime to SOURCE_DATE_EPOCH (GNU and BSD date/touch).
if date -u -d "@${SOURCE_DATE_EPOCH}" >/dev/null 2>&1; then
  STAMP=$(date -u -d "@${SOURCE_DATE_EPOCH}" +%Y%m%d%H%M.%S)
else
  STAMP=$(date -u -r "${SOURCE_DATE_EPOCH}" +%Y%m%d%H%M.%S)
fi
stamp() { find "$1" -exec env TZ=UTC touch -h -t "$STAMP" {} +; }

# Concatenate the license of every module compiled into the binary.
licenses() {
  local goos=$1 dst=$2
  {
    echo "Postlock includes the following third-party software."
    echo
    GOOS=$goos go list -deps -f '{{with .Module}}{{.Path}} {{.Version}} {{.Dir}}{{end}}' ./cmd/postlock | sort -u |
      while read -r path ver dir; do
        [ "$path" = "postlock" ] && continue
        for f in LICENSE LICENSE.md LICENSE.txt COPYING; do
          if [ -f "$dir/$f" ]; then
            printf '==== %s %s ====\n\n' "$path" "$ver"
            cat "$dir/$f"
            printf '\n\n'
            break
          fi
        done
      done
  } > "$dst"
}

readme() {
  local platform=$1 dst=$2 howto
  case $platform in
    windows) howto='Getting started
  1. Double-click postlock.exe. Windows may warn that the app is from an
     unknown publisher: choose "More info", then "Run anyway".
  2. Postlock offers to add itself to your right-click menu. Then you can
     right-click files and folders and choose "Lock with Postlock", and
     double-click .plk files to unlock them.
  postlock-cli.exe is the same program for the command line (postlock-cli help).' ;;
    macos) howto='Getting started
  1. Move Postlock.app to your Applications folder.
  2. The first time, right-click Postlock.app and choose Open, then confirm.
     (On recent macOS versions: System Settings > Privacy & Security > Open Anyway.)
  3. Choose what to lock or unlock in the dialog.
  The command-line tool is "postlock" in this folder (./postlock help).' ;;
    linux) howto='Getting started
  ./postlock            opens the dialogs (needs zenity, installed on most desktops)
  ./postlock install    adds Postlock to your app menu and file manager'"'"'s
                        right-click menu, and copies it to ~/.local/bin
  ./postlock help       command-line usage' ;;
  esac
  cat > "$dst" <<EOF
Postlock ${VERSION}: post-quantum file encryption
https://github.com/TapHash/postlock

${howto}

Every file is sealed behind two independent post-quantum layers, each with
its own keys: ML-KEM-1024 + AES-256-GCM outside, ML-KEM-768 + X25519
(X-Wing) + ChaCha20-Poly1305 inside. Passwords use Argon2id and scrypt.

Before removing originals, Postlock checks that each locked copy decrypts
to exactly the original. Keep a backup of your key file: without it (or
without your password) locked files can't be recovered by anyone.

Verify this download: see "Check your download" on the website, or run
  gh attestation verify <archive> --repo TapHash/postlock
EOF
}

for target in "$@"; do
  goos=${target%-*}
  arch=${target#*-}
  stage=$(mktemp -d)
  echo "==> ${target}"
  case $goos in
    windows)
      dir="$stage/Postlock"
      mkdir -p "$dir"
      GOOS=windows GOARCH=$arch go build -ldflags "$LDFLAGS -H=windowsgui -X postlock/internal/version.GUI=1" -o "$dir/postlock.exe" ./cmd/postlock
      GOOS=windows GOARCH=$arch go build -ldflags "$LDFLAGS" -o "$dir/postlock-cli.exe" ./cmd/postlock
      readme windows "$dir/README.txt"
      licenses windows "$dir/THIRD_PARTY_LICENSES.txt"
      cp ../LICENSE "$dir/LICENSE.txt"
      stamp "$stage"
      (cd "$stage" && rm -f "$OUT/postlock-windows-$arch.zip" && find Postlock -print | LC_ALL=C sort | zip -X -q "$OUT/postlock-windows-$arch.zip" -@)
      ;;
    linux)
      dir="$stage/postlock-${VERSION}-linux-${arch}"
      mkdir -p "$dir"
      GOOS=linux GOARCH=$arch go build -ldflags "$LDFLAGS" -o "$dir/postlock" ./cmd/postlock
      cp packaging/icon.png "$dir/postlock.png"
      readme linux "$dir/README.txt"
      licenses linux "$dir/THIRD_PARTY_LICENSES.txt"
      cp ../LICENSE "$dir/LICENSE"
      stamp "$stage"
      tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@${SOURCE_DATE_EPOCH}" \
        -C "$stage" -cf - "$(basename "$dir")" | gzip -n -9 > "$OUT/postlock-linux-$arch.tar.gz"
      ;;
    darwin)
      dir="$stage/Postlock"
      app="$dir/Postlock.app"
      mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
      GOOS=darwin GOARCH=$arch go build -ldflags "$LDFLAGS" -o "$app/Contents/MacOS/postlock" ./cmd/postlock
      cp "$app/Contents/MacOS/postlock" "$dir/postlock"
      cp packaging/icon.png "$app/Contents/Resources/postlock.png"
      sed "s/__VERSION__/${VERSION#v}/g" packaging/macos/Info.plist > "$app/Contents/Info.plist"
      if command -v iconutil >/dev/null && command -v sips >/dev/null; then
        iconset="$stage/postlock.iconset"
        mkdir -p "$iconset"
        for s in 16 32 128 256 512; do
          sips -z $s $s packaging/icon.png --out "$iconset/icon_${s}x${s}.png" >/dev/null
          sips -z $((s * 2)) $((s * 2)) packaging/icon.png --out "$iconset/icon_${s}x${s}@2x.png" >/dev/null
        done
        iconutil -c icns "$iconset" -o "$app/Contents/Resources/postlock.icns"
        rm -rf "$iconset"
      fi
      readme macos "$dir/README.txt"
      licenses darwin "$dir/THIRD_PARTY_LICENSES.txt"
      cp ../LICENSE "$dir/LICENSE.txt"
      if command -v codesign >/dev/null; then
        codesign --force --sign - "$dir/postlock"
        codesign --force --deep --sign - "$app"
      fi
      stamp "$stage"
      rm -f "$OUT/postlock-macos-$arch.zip"
      if command -v ditto >/dev/null; then
        (cd "$stage" && ditto -c -k --keepParent Postlock "$OUT/postlock-macos-$arch.zip")
      else
        (cd "$stage" && find Postlock -print | LC_ALL=C sort | zip -X -q -y "$OUT/postlock-macos-$arch.zip" -@)
      fi
      ;;
    *) echo "unknown target $target" >&2; exit 2 ;;
  esac
  rm -rf "$stage"
done
ls -l "$OUT"
