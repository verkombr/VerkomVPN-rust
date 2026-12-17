#!/usr/bin/env bash
# Alternativa ao instalador oficial: pega o openconnect.exe do MSYS2 (UCRT64 e,
# se nao houver, MINGW64) e todas as DLLs de que ele depende.
#   bash -l collect-openconnect.sh "C:\caminho\de\saida"
set -euo pipefail
out="$(cygpath -u "$1")"
mkdir -p "$out"
oc=""
# a lista de pacotes da imagem pode estar desatualizada
pacman -Sy --noconfirm >/dev/null 2>&1 || true
for env in ucrt64:mingw-w64-ucrt-x86_64-openconnect mingw64:mingw-w64-x86_64-openconnect; do
    prefix="/${env%%:*}"; pkg="${env#*:}"
    if [ ! -f "$prefix/bin/openconnect.exe" ]; then
        pacman -S --noconfirm --needed "$pkg" >/dev/null 2>&1 || continue
    fi
    if [ -f "$prefix/bin/openconnect.exe" ]; then oc="$prefix/bin/openconnect.exe"; break; fi
done
if [ -z "$oc" ]; then
    echo "OpenConnect nao encontrado no MSYS2. Pacotes disponiveis:" >&2
    pacman -Ss openconnect >&2 || true
    exit 1
fi
echo "usando $oc"
cp "$oc" "$out/"
ldd "$oc" | awk '/\/(ucrt64|mingw64)\//{print $3}' | sort -u | while read -r dll; do
    cp "$dll" "$out/"
done
script="$(find /ucrt64 /mingw64 -name 'vpnc-script-win.js' 2>/dev/null | head -1 || true)"
if [ -n "$script" ]; then
    cp "$script" "$out/vpnc-script-win.js"
    echo "vpnc-script-win.js copiado de $script"
fi
"$oc" --version 2>&1 | head -3
