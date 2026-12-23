#!/bin/bash
# Builds static Linux binaries for Docker (arm64 + amd64) using Blood + zig cc as the C compiler/linker.
# Requirements: blood 0.0.19 on PATH, zig on PATH. Outputs dist/cthun-linux-arm64 and dist/cthun-linux-amd64.
set -euo pipefail
cd "$(dirname "$0")/.."

BLOOD="${BLOOD:-blood}"
ZIG="${ZIG:-zig}"
mkdir -p dist

for arch in arm64 amd64; do
  case "$arch" in
    arm64) triple="aarch64-unknown-linux-gnu"; zigtarget="aarch64-linux-musl" ;;
    amd64) triple="x86_64-unknown-linux-gnu"; zigtarget="x86_64-linux-musl" ;;
    *) echo "unknown arch $arch" >&2; exit 1 ;;
  esac

  wrapper="$(mktemp "${TMPDIR:-/tmp}/cthun-cc.XXXXXX")"
  cat > "$wrapper" <<EOF
#!/bin/bash
out=()
for a in "\$@"; do
  case "\$a" in
    --|-Wl,--push-state|-Wl,--pop-state|-Wl,-z,nopack-relative-relocs) continue ;;
    --target=*|-target=*) continue ;;
  esac
  out+=("\$a")
done
exec "$ZIG" cc -target $zigtarget "\${out[@]}"
EOF
  chmod +x "$wrapper"
  echo "building dist/cthun-linux-$arch ($triple)"
  BLOOD_CC="$wrapper" BLOOD_CPU=generic "$BLOOD" build --release --target "$triple" -o "dist/cthun-linux-$arch"
  rm -f "$wrapper"
done

ls -lh dist/cthun-linux-*
