#!/usr/bin/env bash
# Gera dist/verkomvpn_<versao>_<arq>.deb usando so dpkg-deb (sem debhelper).
#
#   packaging/linux/build-deb.sh
#   MAINTAINER="Fulano <fulano@exemplo.com>" packaging/linux/build-deb.sh
#   TARGET=aarch64-unknown-linux-gnu packaging/linux/build-deb.sh   # arm64
#
# O binario e' o app Rust (rust/app); o helper continua em Python
# (RUST-PORT: "App Linux usando o helper Python atual"). Os caminhos,
# a politica polkit, o grupo "verkomvpn" e os scripts DEBIAN sao os
# mesmos do pacote da versao Python.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../" && pwd)"
cd "$ROOT"

# TARGET: "native" (padrao; reutiliza rust/target/release) ou um triple para
# cross-build na CI (x86_64-unknown-linux-gnu / aarch64-unknown-linux-gnu).
TARGET="${TARGET:-native}"
case "$TARGET" in
    native)                    ARCH="$(dpkg --print-architecture)" ;;
    x86_64-unknown-linux-gnu)  ARCH="amd64" ;;
    aarch64-unknown-linux-gnu) ARCH="arm64" ;;
    *) echo "TARGET nao suportado: $TARGET (use native, x86_64-unknown-linux-gnu ou aarch64-unknown-linux-gnu)" >&2
       exit 2 ;;
esac

command -v cargo >/dev/null || { echo "cargo nao encontrado (rode: source ~/.cargo/env)" >&2; exit 2; }
command -v dpkg-deb >/dev/null || { echo "dpkg-deb nao encontrado" >&2; exit 2; }

# versao do workspace (rust/Cargo.toml: [workspace.package] version)
VERSION="$(sed -n 's/^version[[:space:]]*=[[:space:]]*"\(.*\)"/\1/p' rust/Cargo.toml | head -1)"
[ -n "$VERSION" ] || { echo "versao nao encontrada em rust/Cargo.toml" >&2; exit 2; }

MAINTAINER="${MAINTAINER:-verkombr <verkombr@users.noreply.github.com>}"
HOMEPAGE="${HOMEPAGE:-https://github.com/verkombr/VerkomVPN}"
PKG="verkomvpn_${VERSION}_${ARCH}"
# STAGE_DIR: onde montar o pacote antes do dpkg-deb (padrao: build/deb no repo).
# Em sistemas onde o fs forca setgid nos diretorios (quebra o dpkg-deb),
# aponte para fora, ex.: STAGE_DIR=/tmp/verkomvpn-deb
STAGE="${STAGE_DIR:-build/deb}/$PKG"
LNX="packaging/linux"

rm -rf "$STAGE"
mkdir -p "$STAGE/DEBIAN" dist
chmod 755 "$STAGE" "$STAGE/DEBIAN"   # setgid herdado do fs quebraria o dpkg-deb

# programa: binario Rust em /usr/bin/verkomvpn + helper Python (via pkexec)
# (o workspace fica em rust/; o resto do script usa caminhos relativos a $ROOT)
cd "$ROOT/rust"
if [ "$TARGET" = native ]; then
    cargo build --release -p verkomvpn-app
    BIN="rust/target/release/verkomvpn-app"
else
    cargo build --release --target "$TARGET" -p verkomvpn-app
    BIN="rust/target/$TARGET/release/verkomvpn-app"
fi
cd "$ROOT"
install -Dm755 "$BIN" "$STAGE/usr/bin/verkomvpn"
install -Dm755 "$LNX/verkomvpn-helper" "$STAGE/usr/lib/verkomvpn/verkomvpn-helper"

# integracao com o sistema (mesmos caminhos da versao Python)
install -Dm644 "$LNX/br.verkom.VerkomVPN.desktop" "$STAGE/usr/share/applications/br.verkom.VerkomVPN.desktop"
install -Dm644 "$LNX/br.verkom.VerkomVPN.policy"  "$STAGE/usr/share/polkit-1/actions/br.verkom.VerkomVPN.policy"
install -Dm644 "$LNX/50-verkomvpn.rules"          "$STAGE/usr/share/polkit-1/rules.d/50-verkomvpn.rules"

# icones: app (hicolor) + estados da barra superior
install -Dm644 "$LNX/icons/verkomvpn.png" "$STAGE/usr/share/icons/hicolor/256x256/apps/br.verkom.VerkomVPN.png"
for f in "$LNX"/icons/*.png; do
    install -Dm644 "$f" "$STAGE/usr/share/verkomvpn/icons/$(basename "$f")"
done

# documentacao
install -Dm644 "$LNX/debian/copyright" "$STAGE/usr/share/doc/verkomvpn/copyright"
install -Dm644 README.md              "$STAGE/usr/share/doc/verkomvpn/README.md"
if [ -f CHANGELOG.md ]; then
    gzip -9n -c CHANGELOG.md > "$STAGE/usr/share/doc/verkomvpn/changelog.gz"
fi

# metadados
SIZE="$(du -sk --exclude=DEBIAN "$STAGE" | cut -f1)"
sed -e "s|@VERSION@|$VERSION|" -e "s|@MAINTAINER@|$MAINTAINER|" \
    -e "s|@HOMEPAGE@|$HOMEPAGE|" -e "s|@SIZE@|$SIZE|" -e "s|@ARCH@|$ARCH|" \
    "$LNX/debian/control.in" > "$STAGE/DEBIAN/control"
install -m755 "$LNX/debian/postinst" "$STAGE/DEBIAN/postinst"
install -m755 "$LNX/debian/postrm"   "$STAGE/DEBIAN/postrm"

dpkg-deb --root-owner-group -Zxz --build "$STAGE" "dist/$PKG.deb"
echo "Gerado: dist/$PKG.deb"
