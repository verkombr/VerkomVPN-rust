#!/usr/bin/env bash
# Pacote da VERSAO DE TESTE do app Rust, para rodar lado a lado com a versao
# Python instalada (pacote `verkomvpn`), sem conflito:
#
#   - executavel /usr/bin/verkomvpn-rust e atalho "VerkomVPN Rust (teste)";
#   - config em ~/.config/verkomvpn-rust-teste, que comeca com uma COPIA da
#     config da versao Python (o arquivo dela nunca e alterado);
#   - outra instancia unica e outro id na bandeja;
#   - sem atualizacao automatica;
#   - usa o helper, a politica polkit e os icones do pacote `verkomvpn`
#     (por isso depende dele). As senhas salvas sao as mesmas do chaveiro.
#
#   packaging/linux/build-deb-teste.sh        # gera dist/verkomvpn-rust-teste_<versao>_<arq>.deb
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../" && pwd)"
cd "$ROOT"
command -v cargo >/dev/null || { echo "cargo nao encontrado" >&2; exit 2; }
command -v dpkg-deb >/dev/null || { echo "dpkg-deb nao encontrado" >&2; exit 2; }

ARCH="$(dpkg --print-architecture)"
BASE="$(sed -n 's/^version = "\(.*\)"/\1/p' rust/Cargo.toml | head -1)"
REV="$(git rev-parse --short HEAD 2>/dev/null || echo local)"
VERSION="${BASE}+teste.${REV}"
PKG="verkomvpn-rust-teste"

(cd rust && cargo build --release -p verkomvpn-app --features teste)

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
chmod 755 "$STAGE"
install -Dm755 rust/target/release/verkomvpn-app "$STAGE/usr/bin/verkomvpn-rust"
strip --strip-unneeded "$STAGE/usr/bin/verkomvpn-rust" 2>/dev/null || true
install -d "$STAGE/usr/share/applications" "$STAGE/DEBIAN"
cat > "$STAGE/usr/share/applications/br.verkom.VerkomVPNRust.desktop" <<DESK
[Desktop Entry]
Type=Application
Name=VerkomVPN Rust (teste)
Comment=Versao de teste do VerkomVPN em Rust
Exec=verkomvpn-rust
Icon=br.verkom.VerkomVPN
Terminal=false
Categories=Network;
StartupNotify=true
DESK
cat > "$STAGE/DEBIAN/control" <<CTRL
Package: $PKG
Version: $VERSION
Architecture: $ARCH
Maintainer: verkombr <verkombr@users.noreply.github.com>
Depends: verkomvpn (>= 0.6), libc6, libxkbcommon0
Recommends: libxkbcommon-x11-0, libwayland-client0
Section: net
Priority: optional
Description: VerkomVPN em Rust (versao de teste)
 Roda lado a lado com o VerkomVPN (Python), com configuracao propria copiada
 dele na primeira vez. Usa o helper e os icones do pacote verkomvpn.
CTRL
mkdir -p dist
OUT="dist/${PKG}_${VERSION}_${ARCH}.deb"
dpkg-deb --root-owner-group --build "$STAGE" "$OUT" >/dev/null
echo "Gerado: $OUT"
