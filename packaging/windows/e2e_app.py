"""Ponta a ponta do APP no Windows: a sessao Rust do app conecta pelo servico
instalado ao FortiGate falso.

    python packaging/windows/e2e_app.py

Precisa do servico instalado (o CI instala antes) e do teste ja compilado
(`cargo test --no-run`). Confere:
- a senha chegou ao FortiGate exatamente como foi digitada (acentos e simbolos);
- chegou UMA unica vez (o FortiGate falso nega o login: um app que reenviasse
  a senha em loop geraria mais tentativas e bloquearia a conta de verdade);
- o teste Rust passou (senha fora do log, certificado fixado, nada inesperado).
"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fake_fortigate import FakeFortiGate  # noqa: E402

PASSWORD = "Sénha 123!@#"
TEST = "e2e_windows::e2e_app_conecta_pelo_servico"
RUST = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "rust")


def main():
    fg = FakeFortiGate().start()
    env = dict(os.environ, VERKOMVPN_E2E_PORT=str(fg.port), VERKOMVPN_E2E_PASSWORD=PASSWORD)
    print(f"FortiGate falso em 127.0.0.1:{fg.port}", flush=True)
    try:
        r = subprocess.run(
            ["cargo", "test", "--release", "-p", "verkomvpn-app",
             "--target", "x86_64-pc-windows-msvc", "--",
             "--ignored", "--exact", TEST, "--nocapture"],
            cwd=RUST, env=env, timeout=600)
    finally:
        fg.stop()
    posts = [p for m, p, _ in fg.requests if m == "POST"]
    print("requisicoes:", [(m, p) for m, p, _ in fg.requests])
    print("senha recebida:", [repr(c) for c in fg.credentials], "| esperada:", repr(PASSWORD))
    assert r.returncode == 0, f"o teste Rust do app falhou (codigo {r.returncode})"
    assert fg.credentials, "a senha nao chegou ao FortiGate falso"
    assert fg.credentials == [PASSWORD], (
        f"a senha chegou {len(fg.credentials)} vez(es) ou diferente: {fg.credentials!r}")
    assert len(posts) >= 1
    print("e2e do app ok: senha chegou byte a byte, uma unica vez")


if __name__ == "__main__":
    main()
