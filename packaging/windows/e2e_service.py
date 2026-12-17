"""Teste de ponta a ponta do servico instalado (roda no CI do Windows, como admin).

Copiado de `packaging/windows/e2e_service.py` do repositório Python
(verkombr/VerkomVPN) e tornado autossuficiente: as poucas funções que o
original importava do pacote `verkomvpn` (protocolo, pipe e pedaços do core)
estão copiadas literalmente abaixo, pois o pacote Python não existe neste
repositório. A lógica e as asserções do teste não mudaram; só o executável
sob teste é o Rust.

Pre-requisito: VerkomVPN-Service.exe (Rust) `--install`ado a partir da pasta
montada (pasta service e pasta openconnect lado a lado).

Confere: pipe acessível, ping, recusa de opção maliciosa, porta recusada,
o OpenConnect rodando como SYSTEM (conecta num endereço que recusa a
conexão e precisa terminar com saída e código de saída), senha byte a byte
e dono do pipe SYSTEM.
"""
import base64
import hashlib
import json
import os
import re
import sys
import threading
import time

import pywintypes
import win32event
import win32file
import win32pipe
import win32security
import winerror

sys.path.insert(0, os.path.dirname(__file__))
from fake_fortigate import FakeFortiGate  # noqa: E402

PASSWORD = "Sénha 123!@#"

PIN = "pin-sha256:" + "A" * 43 + "="

# --------------------------------------------------------- protocolo ------
# (de `verkomvpn/protocol.py`, literal — as partes usadas pelo cliente)
MAX_LINE = 64 * 1024


class ProtocolError(ValueError):
    pass


def encode(msg):
    return (json.dumps(msg, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")


class LineReader:
    """Junta pedacos lidos do pipe e devolve mensagens completas."""

    def __init__(self):
        self.buf = b""

    def feed(self, data):
        self.buf += data
        if len(self.buf) > MAX_LINE and b"\n" not in self.buf:
            self.buf = b""
            raise ProtocolError("mensagem grande demais")
        msgs = []
        while b"\n" in self.buf:
            line, self.buf = self.buf.split(b"\n", 1)
            if not line.strip():
                continue
            try:
                msg = json.loads(line.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as e:
                raise ProtocolError(f"mensagem invalida: {e}") from None
            if not isinstance(msg, dict):
                raise ProtocolError("mensagem invalida")
            msgs.append(msg)
        return msgs


# ------------------------------------------------------------ core -------
# (de `verkomvpn/core.py`, literal — só o que o e2e usa)
def _der_tlv(buf, pos):
    """Le um TLV DER em buf[pos]: devolve (tag, inicio_valor, fim)."""
    tag = buf[pos]
    length = buf[pos + 1]
    pos += 2
    if length & 0x80:
        n = length & 0x7F
        if not 1 <= n <= 4:
            raise ValueError("comprimento DER invalido")
        length = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    end = pos + length
    if end > len(buf):
        raise ValueError("DER truncado")
    return tag, pos, end


def cert_spki_pin(der):
    """pin-sha256 da chave publica (formato do OpenConnect --servercert)."""
    tag, pos, _ = _der_tlv(der, 0)          # Certificate
    if tag != 0x30:
        raise ValueError("certificado invalido")
    tag, pos, tbs_end = _der_tlv(der, pos)  # tbsCertificate
    if tag != 0x30:
        raise ValueError("certificado invalido")
    if der[pos] == 0xA0:                    # [0] version (opcional)
        pos = _der_tlv(der, pos)[2]
    for _ in range(5):                      # serial, assinatura, emissor, validade, sujeito
        pos = _der_tlv(der, pos)[2]
    tag, _, spki_end = _der_tlv(der, pos)   # subjectPublicKeyInfo
    if tag != 0x30 or spki_end > tbs_end:
        raise ValueError("certificado invalido")
    digest = hashlib.sha256(der[pos:spki_end]).digest()
    return "pin-sha256:" + base64.b64encode(digest).decode()


_ANSI_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"          # CSI: cores, cursor, limpar linha
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"   # OSC: titulo da janela etc.
    r"|\x1b[@-Z\\-_]")                  # ESC de 2 bytes


def strip_ansi(text):
    """Remove sequencias de controle de terminal (o ConPTY do Windows as gera)."""
    return _ANSI_RE.sub("", text)


# ---------------------------------------------------- pipe (cliente) -----
# (de `verkomvpn/windows/pipe.py`, literal — só a parte de cliente; a parte
# de servidor existe no servico Rust)
PIPE_NAME = r"\\.\pipe\VerkomVPN"
# O servico cria o pipe com dono SYSTEM. O app confere o dono antes de enviar
# qualquer coisa: um programa comum nao consegue criar um pipe com dono SYSTEM,
# entao nao consegue se passar pelo servico para receber a senha.
SYSTEM_SID = "S-1-5-18"

FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
BUFSIZE = 65536

_EOF_ERRORS = {
    winerror.ERROR_BROKEN_PIPE,
    winerror.ERROR_PIPE_NOT_CONNECTED,
    winerror.ERROR_OPERATION_ABORTED,
    winerror.ERROR_INVALID_HANDLE,
    winerror.ERROR_NO_DATA,
}


class PipeClosed(Exception):
    pass


class ServiceUnavailable(OSError):
    pass


class OverlappedPipe:
    def __init__(self, handle):
        self.h = handle
        self._rev = win32event.CreateEvent(None, True, False, None)
        self._wev = win32event.CreateEvent(None, True, False, None)
        self._wlock = threading.Lock()
        self.closed = False

    def read(self, size=BUFSIZE):
        """Devolve bytes; b"" quando o outro lado fecha."""
        ov = pywintypes.OVERLAPPED()
        ov.hEvent = self._rev
        buf = win32file.AllocateReadBuffer(size)
        try:
            win32file.ReadFile(self.h, buf, ov)
            n = win32file.GetOverlappedResult(self.h, ov, True)
        except pywintypes.error as e:
            if e.winerror in _EOF_ERRORS or self.closed:
                return b""
            raise
        return bytes(buf[:n])

    def write(self, data):
        with self._wlock:
            if self.closed:
                raise PipeClosed()
            ov = pywintypes.OVERLAPPED()
            ov.hEvent = self._wev
            try:
                win32file.WriteFile(self.h, data, ov)
                win32file.GetOverlappedResult(self.h, ov, True)
            except pywintypes.error as e:
                if e.winerror in _EOF_ERRORS:
                    raise PipeClosed() from None
                raise

    def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            win32file.CancelIoEx(self.h, None)
        except (AttributeError, pywintypes.error):
            pass
        try:
            win32file.CloseHandle(self.h)
        except pywintypes.error:
            pass


def pipe_owner_sid(handle):
    sd = win32security.GetSecurityInfo(handle, win32security.SE_KERNEL_OBJECT,
                                       win32security.OWNER_SECURITY_INFORMATION)
    return win32security.ConvertSidToStringSid(sd.GetSecurityDescriptorOwner())


def connect_client(timeout_ms=3000, attempts=5, verify_owner=True):
    """Conecta ao servico. Entre uma sessao e outra o pipe fica ocupado por um
    instante (o servico esta se preparando para o proximo app): tenta de novo.

    Com verify_owner, recusa o pipe se o dono nao for SYSTEM (outro programa
    tentando se passar pelo servico)."""
    last = None
    for _ in range(attempts):
        try:
            win32pipe.WaitNamedPipe(PIPE_NAME, timeout_ms)
            h = win32file.CreateFile(
                PIPE_NAME, win32file.GENERIC_READ | win32file.GENERIC_WRITE, 0, None,
                win32file.OPEN_EXISTING, win32file.FILE_FLAG_OVERLAPPED, None)
            if verify_owner:
                try:
                    owner = pipe_owner_sid(h)
                except pywintypes.error:
                    owner = None
                if owner != SYSTEM_SID:
                    win32file.CloseHandle(h)
                    raise ServiceUnavailable(
                        "Por segurança, a conexão foi recusada: quem respondeu não é o "
                        f"serviço do VerkomVPN (dono {owner}). Reinicie o computador; "
                        "se continuar, reinstale o VerkomVPN.")
            return OverlappedPipe(h)
        except pywintypes.error as e:
            last = e
            if e.winerror == winerror.ERROR_FILE_NOT_FOUND:
                raise ServiceUnavailable("O serviço VerkomVPN não está em execução. "
                                         "Reinstale o VerkomVPN ou inicie o serviço.") from None
            if e.winerror not in (winerror.ERROR_PIPE_BUSY, winerror.ERROR_SEM_TIMEOUT):
                break
    if last is not None and last.winerror in (winerror.ERROR_PIPE_BUSY, winerror.ERROR_SEM_TIMEOUT):
        raise ServiceUnavailable("O serviço VerkomVPN está ocupado com outro usuário ou "
                                 "outra janela do app.") from None
    raise ServiceUnavailable(f"Não foi possível falar com o serviço: {getattr(last, 'strerror', last)}")


# ----------------------------------------------------------- o teste ------
def connect(retries=30):
    for _ in range(retries):
        try:
            return connect_client(timeout_ms=1000)
        except ServiceUnavailable as e:
            last = e
            time.sleep(1)
    raise SystemExit(f"servico nao respondeu: {last}")


def exchange(msg, until, timeout=90):
    conn = connect()
    conn.write(encode(msg))
    reader, got = LineReader(), []
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        data = conn.read()
        if not data:
            break
        for m in reader.feed(data):
            got.append(m)
            if until(m):
                conn.close()
                return got
    conn.close()
    raise SystemExit(f"sem resposta esperada; recebido: {got}")


def check_owner():
    """O pipe do servico instalado precisa ter dono SYSTEM (o app confere)."""
    conn = connect_client(timeout_ms=1000, verify_owner=True)
    conn.close()
    print("dono do pipe do servico: SYSTEM (verificado)")


def main():
    label = sys.argv[1] if len(sys.argv) > 1 else "padrao"
    print(f"===== e2e ({label}) =====")
    connect().close()  # espera o servico subir (o pipe aceita uma conexao por vez)
    check_owner()
    pong = exchange({"op": "ping"}, lambda m: m.get("ev") == "pong")[-1]
    print("ping:", pong)
    assert pong["running"] is False

    err = exchange({"op": "connect", "host": "127.0.0.1", "port": 9,
                    "user": "--script=calc.exe", "cert": PIN},
                   lambda m: m.get("ev") == "error")[-1]
    print("opcao maliciosa recusada:", err["msg"])

    msgs = exchange({"op": "connect", "host": "127.0.0.1", "port": 9, "user": "teste",
                     "cert": PIN}, lambda m: m.get("ev") == "exit")
    out = "".join(m.get("text", "") for m in msgs if m.get("ev") == "output")
    print(f"---- saida do OpenConnect ({label}) ----")
    print(out.strip())
    print("---- codigo de saida:", msgs[-1].get("code"))
    assert "127.0.0.1" in out, "o OpenConnect nao produziu a saida esperada"
    assert "\x1b" not in out, "sobraram codigos de terminal na saida"
    check_password(label)
    print(f"e2e ok ({label})")


def check_password(label):
    """A senha precisa chegar ao FortiGate exatamente como foi digitada."""
    import queue
    fg = FakeFortiGate().start()
    conn = connect()
    events = queue.Queue()

    def reader():
        r = LineReader()
        while True:
            data = conn.read()
            if not data:
                events.put({"ev": "eof"})
                return
            for m in r.feed(data):
                events.put(m)

    threading.Thread(target=reader, daemon=True).start()
    conn.write(encode({"op": "connect", "host": "127.0.0.1", "port": fg.port, "user": "teste",
                       "cert": cert_spki_pin(fg.der)}))
    out, sent, stopped, code = "", False, False, None
    end = time.monotonic() + 60
    while time.monotonic() < end:
        try:
            m = events.get(timeout=0.5)
        except queue.Empty:
            m = {}
        if m.get("ev") == "output":
            out += m["text"]
        if m.get("ev") in ("exit", "eof", "error"):
            code = m.get("code", m.get("msg"))
            break
        if not sent and "Password:" in out:
            conn.write(encode({"op": "input", "text": PASSWORD + "\n"}))
            sent = True
        if fg.credentials and not stopped:
            conn.write(encode({"op": "stop", "force": True}))
            stopped = True
    conn.close()
    fg.stop()
    print(f"---- login no FortiGate falso ({label}) ----")
    print(strip_ansi(out).strip()[-2000:])
    print("requisicoes:", [(m, p) for m, p, _ in fg.requests])
    print("senha recebida:", [repr(c) for c in fg.credentials], "| esperada:", repr(PASSWORD))
    print("codigo de saida:", code)
    assert sent, "o OpenConnect nao pediu a senha"
    assert fg.credentials, "o OpenConnect nao enviou o login"
    assert fg.credentials[0] == PASSWORD, "a senha chegou diferente ao servidor"


if __name__ == "__main__":
    main()
