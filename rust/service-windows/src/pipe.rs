//! Named pipe `\\.\pipe\VerkomVPN` (Python `windows/pipe.py`, RUST-PORT 3.3).
//!
//! O servico (LocalSystem) e o app (usuario) falam o protocolo de linhas
//! `verkomvpn_core::servicecore` atraves deste pipe de bytes. As partes
//! Win32 sao a traducao direta do `win32pipe`/`win32file` Python:
//!
//! - **SDDL** — SYSTEM e Administradores com tudo; usuario interativo (IU)
//!   com ler/gravar; rede e demais: nada. `PIPE_REJECT_REMOTE_CLIENTS`
//!   impede conexao de rede no proprio pipe.
//! - **Checagem de dono** — o app le o dono do pipe (`GetSecurityInfo` +
//!   `ConvertSidToStringSidW`) e so continua se for SYSTEM (`S-1-5-18`):
//!   um programa comum nao cria pipe com dono SYSTEM, entao nao consegue
//!   se passar pelo servico para receber a senha.
//! - **I/O sobreposto (overlapped)** com dois eventos (leitura/escrita):
//!   no Windows, I/O sincrono no mesmo handle e serializado entre threads
//!   (uma leitura bloqueada trava a escrita em outra).
//! - **Fim de conexao** — os codigos `EOF` (`_EOF_ERRORS` do Python) viram
//!   `Ok(vec![])` na leitura e erro `BrokenPipe` na escrita.
//!
//! A logica pura (SDDL, codigos de erro) compila e e testada em qualquer
//! plataforma; as chamadas Win32 ficam em `#[cfg(windows)]`.

/// Nome do pipe (Python `PIPE_NAME`).
pub const PIPE_NAME: &str = r"\\.\pipe\VerkomVPN";
/// DACL do pipe: SYSTEM e Administradores com GA; IU (usuario logado) com
/// ler/gravar (Python `PIPE_DACL`).
pub const PIPE_DACL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";
/// Dono que identifica o pipe "de verdade" (Python `SYSTEM_SID`).
pub const SYSTEM_SID: &str = "S-1-5-18";
/// Tam. do buffer de leitura/escrita (Python `BUFSIZE = 65536`).
pub const BUFSIZE: u32 = 65536;

// codigos win32 (os mesmos que o modulo `winerror` do Python usa)
/// Python `winerror.ERROR_BROKEN_PIPE`.
pub const ERROR_BROKEN_PIPE: u32 = 109;
/// Python `winerror.ERROR_PIPE_NOT_CONNECTED`.
pub const ERROR_PIPE_NOT_CONNECTED: u32 = 233;
/// Python `winerror.ERROR_OPERATION_ABORTED`.
pub const ERROR_OPERATION_ABORTED: u32 = 995;
/// Python `winerror.ERROR_INVALID_HANDLE`.
pub const ERROR_INVALID_HANDLE: u32 = 6;
/// Python `winerror.ERROR_NO_DATA`.
pub const ERROR_NO_DATA: u32 = 232;
/// "Ja ha um app na frente da fila" — Python `winerror.ERROR_PIPE_CONNECTED`.
pub const ERROR_PIPE_CONNECTED: u32 = 535;
/// I/O sobrenotificado pendente — Python `winerror.ERROR_IO_PENDING`.
pub const ERROR_IO_PENDING: u32 = 997;
/// Pipe ocupado — Python `winerror.ERROR_PIPE_BUSY`.
pub const ERROR_PIPE_BUSY: u32 = 231;
/// Pipe inexistente — Python `winerror.ERROR_FILE_NOT_FOUND`.
pub const ERROR_FILE_NOT_FOUND: u32 = 2;
/// `WaitNamedPipe` esgotou o tempo — Python `winerror.ERROR_SEM_TIMEOUT`.
pub const ERROR_SEM_TIMEOUT: u32 = 121;

/// SDDL completo do servico (Python `create_server`): com dono SYSTEM a
/// string e `O:SY` + DACL; no autoteste, que nao roda como SYSTEM, o dono
/// fica o do chamador (so a DACL).
pub fn sddl(owner_system: bool) -> String {
    let dono = if owner_system { "O:SY" } else { "" };
    format!("{dono}{PIPE_DACL}")
}

/// Python `_EOF_ERRORS`: codigos que significam "o outro lado fechou".
pub fn is_eof_error(code: u32) -> bool {
    matches!(
        code,
        ERROR_BROKEN_PIPE
            | ERROR_PIPE_NOT_CONNECTED
            | ERROR_OPERATION_ABORTED
            | ERROR_INVALID_HANDLE
            | ERROR_NO_DATA
    )
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::io;
    use std::mem::size_of;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use windows::core::{Error as WError, Free, HSTRING, PWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, LocalFree, FALSE, HANDLE, HLOCAL, TRUE, WAIT_OBJECT_0,
    };
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityInfo, SDDL_REVISION, SE_KERNEL_OBJECT,
    };
    use windows::Win32::Security::{
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_FLAGS_AND_ATTRIBUTES,
        FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_SHARE_MODE, OPEN_EXISTING,
        PIPE_ACCESS_DUPLEX,
    };
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, WaitNamedPipeW, NAMED_PIPE_MODE,
        PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows::Win32::System::Threading::{CreateEventW, WaitForMultipleObjects, INFINITE};
    use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

    // a crate `windows` 0.58 nao expoe GENERIC_*; as mascaras do
    // win32file Python valem por inteiro
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;

    /// Erros do crate `windows` chegam como HRESULT `0x8007xxxx`; os 16
    /// bits baixos sao o codigo Win32 (Python: `e.winerror`).
    fn win32_code(e: &WError) -> u32 {
        e.code().0 as u32 & 0xffff
    }

    fn io_err(e: &WError) -> io::Error {
        io::Error::other(e.to_string())
    }

    /// O app nao conseguiu falar com o servico (Python
    /// `ServiceUnavailable(OSError)`). O campo e a mensagem pronta para o
    /// usuario.
    #[derive(Debug, Clone)]
    pub struct ServiceUnavailable(pub String);

    impl std::fmt::Display for ServiceUnavailable {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.0)
        }
    }
    impl std::error::Error for ServiceUnavailable {}

    struct PipeInner {
        h: HANDLE,
        rev: HANDLE,
        wev: HANDLE,
        closed: AtomicBool,
    }

    // SAFETY: handles do kernel sao globais do processo; usar o mesmo
    // handle em varias threads e exatamente para o que o I/O sobreposto
    // existe (cada I/O tem seu proprio OVERLAPPED; a escrita e serializada
    // pelo wlock). O handle so e fechado pelo ULTIMO clone (Drop).
    unsafe impl Send for PipeInner {}
    unsafe impl Sync for PipeInner {}

    /// Um handle Win32 trafegando entre threads (o `HANDLE` do crate
    /// `windows` nao e' `Send`/`Sync`): aqui so' e' LIDO na outra thread
    /// (`WaitForMultipleObjects`, `SetEvent`, `CancelIoEx`) — quem fecha
    /// e' sempre a thread dona.
    #[derive(Clone, Copy)]
    pub struct SendHandle(pub HANDLE);
    unsafe impl Send for SendHandle {}
    unsafe impl Sync for SendHandle {}

    impl SendHandle {
        /// Move: expoe o `HANDLE` para uso ja' dentro da thread (o
        /// HANDLE bruto nao e' `Send`; o wrapper sim).
        pub fn into_raw(self) -> HANDLE {
            self.0
        }
    }

    /// Pipe com I/O sobreposto (Python `OverlappedPipe`): leitura e
    /// escrita em paralelo na mesma thread.
    pub struct OverlappedPipe {
        inner: Arc<PipeInner>,
        wlock: Mutex<()>,
    }

    impl Clone for OverlappedPipe {
        fn clone(&self) -> Self {
            // mesma instância do pipe (Arc); a escrita volta a ser
            // serializada pelo wlock novo deste objeto
            Self {
                inner: Arc::clone(&self.inner),
                wlock: Mutex::new(()),
            }
        }
    }

    impl OverlappedPipe {
        fn from_handle(h: HANDLE) -> io::Result<Self> {
            let rev = unsafe { CreateEventW(None, TRUE, FALSE, None) }.map_err(|e| io_err(&e))?;
            let wev = match unsafe { CreateEventW(None, TRUE, FALSE, None) } {
                Ok(e) => e,
                Err(e) => {
                    unsafe {
                        let _ = CloseHandle(rev);
                        let _ = CloseHandle(h);
                    }
                    return Err(io_err(&e));
                }
            };
            Ok(Self {
                inner: Arc::new(PipeInner {
                    h,
                    rev,
                    wev,
                    closed: AtomicBool::new(false),
                }),
                wlock: Mutex::new(()),
            })
        }

        /// Handle Win32 (para `wait_client`/`disconnect_client`).
        pub fn handle(&self) -> HANDLE {
            self.inner.h
        }

        /// Devolve bytes; `Vec` vazio quando o outro lado fecha
        /// (Python: `b""`).
        pub fn read(&self) -> io::Result<Vec<u8>> {
            let mut ov = OVERLAPPED {
                hEvent: self.inner.rev,
                ..Default::default()
            };
            let mut buf = vec![0u8; BUFSIZE as usize];
            let mut n = 0u32;
            // Com FILE_FLAG_OVERLAPPED o ReadFile "falha" com
            // ERROR_IO_PENDING (997) quando a operacao fica pendente:
            // quem devolve o resultado e o GetOverlappedResult (o
            // win32file Python ignora o 997 justamente por isso).
            let r = (|| -> windows::core::Result<()> {
                match unsafe { ReadFile(self.inner.h, Some(&mut buf), None, Some(&mut ov)) } {
                    Ok(()) => Ok(()),
                    Err(e) if win32_code(&e) == ERROR_IO_PENDING => Ok(()),
                    Err(e) => Err(e),
                }?;
                unsafe { GetOverlappedResult(self.inner.h, &ov, &mut n, TRUE) }
            })();
            match r {
                Ok(()) => {
                    buf.truncate(n as usize);
                    Ok(buf)
                }
                Err(e) => {
                    if is_eof_error(win32_code(&e)) || self.inner.closed.load(Ordering::SeqCst) {
                        Ok(Vec::new())
                    } else {
                        Err(io_err(&e))
                    }
                }
            }
        }

        /// Escreve todos os bytes (pipe em modo byte: um `WriteFile`).
        /// Erro `BrokenPipe` quando o outro lado fechou (Python:
        /// `PipeClosed`).
        pub fn write(&self, data: &[u8]) -> io::Result<()> {
            let _guard = self.wlock.lock().unwrap();
            if self.inner.closed.load(Ordering::SeqCst) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe fechado"));
            }
            let mut ov = OVERLAPPED {
                hEvent: self.inner.wev,
                ..Default::default()
            };
            // Mesma regra do `read`: ERROR_IO_PENDING (997) no WriteFile
            // e' o caminho normal do I/O sobreposto, nao um erro.
            let r = (|| -> windows::core::Result<()> {
                match unsafe { WriteFile(self.inner.h, Some(data), None, Some(&mut ov)) } {
                    Ok(()) => Ok(()),
                    Err(e) if win32_code(&e) == ERROR_IO_PENDING => Ok(()),
                    Err(e) => Err(e),
                }?;
                let mut n = 0u32;
                unsafe { GetOverlappedResult(self.inner.h, &ov, &mut n, TRUE) }
            })();
            match r {
                Ok(()) => Ok(()),
                Err(e) => {
                    if is_eof_error(win32_code(&e)) {
                        Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "outro lado fechou o pipe",
                        ))
                    } else {
                        Err(io_err(&e))
                    }
                }
            }
        }

        /// Fecha (idempotente, Python `close()`): destrava I/O pendente e
        /// fecha o handle quando esta e' a ultima referencia (clone); os
        /// eventos sao nossos e tambem fecham aqui.
        pub fn close(&self) {
            if Arc::strong_count(&self.inner) == 1
                && !self.inner.closed.swap(true, Ordering::SeqCst)
            {
                unsafe {
                    let _ = CancelIoEx(self.inner.h, None);
                    let _ = CloseHandle(self.inner.h);
                    let _ = CloseHandle(self.inner.rev);
                    let _ = CloseHandle(self.inner.wev);
                }
            }
        }
    }

    impl Drop for OverlappedPipe {
        fn drop(&mut self) {
            self.close();
        }
    }

    /// Cria o pipe do servico (uma instancia; recusa clientes de rede).
    ///
    /// `owner_system=false` so no autoteste, que nao roda como SYSTEM.
    pub fn create_server(owner_system: bool) -> io::Result<OverlappedPipe> {
        let sddl = sddl(owner_system);
        let sddl_h = HSTRING::from(sddl.as_str());
        let mut sd = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &sddl_h,
                SDDL_REVISION,
                &mut sd,
                None,
            )
            .map_err(|e| io_err(&e))?;
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: FALSE,
        };
        let nome = HSTRING::from(PIPE_NAME);
        let h = unsafe {
            CreateNamedPipeW(
                &nome,
                FILE_FLAGS_AND_ATTRIBUTES(
                    PIPE_ACCESS_DUPLEX.0 | FILE_FLAG_OVERLAPPED.0 | FILE_FLAG_FIRST_PIPE_INSTANCE.0,
                ),
                NAMED_PIPE_MODE(
                    PIPE_TYPE_BYTE.0
                        | PIPE_READMODE_BYTE.0
                        | PIPE_WAIT.0
                        | PIPE_REJECT_REMOTE_CLIENTS.0,
                ),
                1,
                BUFSIZE,
                BUFSIZE,
                0,
                Some(&sa),
            )
        };
        if h.is_invalid() {
            return Err(io::Error::last_os_error());
        }
        OverlappedPipe::from_handle(h)
    }

    /// Espera um app conectar. `false` se o servico estiver parando
    /// (`stop_event` foi setado antes da leitura do cliente).
    pub fn wait_client(h: HANDLE, stop_event: HANDLE) -> io::Result<bool> {
        let ev = unsafe { CreateEventW(None, TRUE, FALSE, None) }.map_err(|e| io_err(&e))?;
        let mut ov = OVERLAPPED {
            hEvent: ev,
            ..Default::default()
        };
        let resultado = match unsafe { ConnectNamedPipe(h, Some(&mut ov)) } {
            Ok(()) => true,
            Err(e) => match win32_code(&e) {
                // um app ja estava na frente da fila
                ERROR_PIPE_CONNECTED => true,
                ERROR_IO_PENDING => {
                    eprintln!("[dbg] wait_client: pendente (WaitForMultipleObjects)"); // diagnostico temporario
                    let which =
                        unsafe { WaitForMultipleObjects(&[ev, stop_event], FALSE, INFINITE) };
                    eprintln!("[dbg] wait_client: acordou which={}", which.0); // diagnostico temporario
                    if which == WAIT_OBJECT_0 {
                        // conexao completou; confere o resultado do I/O
                        let mut n = 0u32;
                        let _ = unsafe { GetOverlappedResult(h, &ov, &mut n, FALSE) };
                        true
                    } else {
                        let _ = unsafe { CancelIoEx(h, Some(&ov)) };
                        false
                    }
                }
                _ => {
                    unsafe {
                        let _ = CloseHandle(ev);
                    }
                    return Err(io_err(&e));
                }
            },
        };
        unsafe {
            let _ = CloseHandle(ev);
        }
        Ok(resultado)
    }

    /// Libera a conexao para o servico esperar o proximo app.
    pub fn disconnect_client(h: HANDLE) {
        let _ = unsafe { FlushFileBuffers(h) };
        let _ = unsafe { DisconnectNamedPipe(h) };
    }

    /// Dono do pipe em SID string (Python `pipe_owner_sid`).
    pub fn pipe_owner_sid(h: HANDLE) -> io::Result<String> {
        // Marcadores finos (diagnostico temporario): o selftest do CI morre
        // com fast-fail 0xC0000409 entre "owner_sid" e "owner_sid fim";
        // cada chamada fica isolada para achar qual dispara.
        eprintln!("[dbg] owner_sid: get_security_info");
        let mut dono = PSID(std::ptr::null_mut());
        let rc = unsafe {
            GetSecurityInfo(
                h,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                Some(&mut dono),
                None,
                None,
                None,
                None,
            )
        };
        eprintln!("[dbg] owner_sid: rc={} dono={:#x}", rc.0, dono.0 as usize);
        if rc.0 != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut psz = PWSTR(std::ptr::null_mut());
        let convert_ok = unsafe { ConvertSidToStringSidW(dono, &mut psz) }.is_ok();
        eprintln!(
            "[dbg] owner_sid: convert ok={} psz={:#x}",
            convert_ok, psz.0 as usize
        );
        let resultado = if convert_ok {
            unsafe { psz.to_string() }
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
        } else {
            Err(io::Error::other("ConvertSidToStringSidW falhou"))
        };
        eprintln!("[dbg] owner_sid: to_string fim");
        // Sanea os ponteiros ANTES de liberar: `ch0` e' o 'S' (0x53) da
        // string e `rev` e' o byte 0 do SID (1). Se estivesse corrompido,
        // ja' aparecer aqui.
        let sid_text = resultado.as_deref().unwrap_or_default();
        let (ch0, rev) = unsafe { (*psz.0, *(dono.0 as *const u8)) };
        eprintln!(
            "[dbg] owner_sid: localfree psz={p:#x} ch0={ch0:#04x} sid={sid_text}",
            p = psz.0 as usize
        );
        unsafe {
            LocalFree(HLOCAL(psz.0 as *mut std::ffi::c_void));
        }
        eprintln!(
            "[dbg] owner_sid: freesid dono={d:#x} rev={rev}",
            d = dono.0 as usize
        );
        unsafe {
            dono.free(); // FreeSid
        }
        eprintln!("[dbg] owner_sid: liberado");
        resultado
    }

    /// Resultado de uma tentativa de conexao (espelho do fluxo de
    /// `except` do Python `connect_client`).
    enum AttemptErr {
        /// Tentativa repetivel: pipe ocupado ou `WaitNamedPipe` esgotou.
        Busy(io::Error),
        /// Fim de conversa, com a mensagem para o usuario.
        Fatal(ServiceUnavailable),
        /// Outro erro: o Python faz `break` e usa o `strerror`.
        Other(io::Error),
    }

    /// Pipe ocupado ou `WaitNamedPipe` esgotou o tempo — Python: so' nesses
    /// dois codigos o laço de conexao repete a tentativa.
    fn is_busy_or_timeout(e: &io::Error) -> bool {
        matches!(
            e.raw_os_error().and_then(|c| u32::try_from(c).ok()),
            Some(ERROR_PIPE_BUSY) | Some(ERROR_SEM_TIMEOUT)
        )
    }

    fn map_err_code(code: u32) -> AttemptErr {
        match code {
            ERROR_FILE_NOT_FOUND => AttemptErr::Fatal(ServiceUnavailable(
                "O serviço VerkomVPN não está em execução. Reinstale o VerkomVPN ou inicie o serviço.".into(),
            )),
            ERROR_PIPE_BUSY | ERROR_SEM_TIMEOUT => {
                AttemptErr::Busy(io::Error::from_raw_os_error(code as i32))
            }
            c => AttemptErr::Other(io::Error::from_raw_os_error(c as i32)),
        }
    }

    fn attempt(
        nome: &HSTRING,
        timeout_ms: u32,
        verify_owner: bool,
    ) -> Result<OverlappedPipe, AttemptErr> {
        eprintln!("[dbg] attempt: wait_named_pipe ({timeout_ms}ms)"); // diagnostico temporario
        if unsafe { WaitNamedPipeW(nome, timeout_ms) }.0 == 0 {
            eprintln!("[dbg] attempt: wait_named_pipe FALHOU"); // diagnostico temporario
            return Err(map_err_code(
                io::Error::last_os_error()
                    .raw_os_error()
                    .and_then(|c| u32::try_from(c).ok())
                    .unwrap_or(0),
            ));
        }
        eprintln!("[dbg] attempt: create_file"); // diagnostico temporario
        let h = match unsafe {
            CreateFileW(
                nome,
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_MODE(0),
                None,
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                HANDLE::default(),
            )
        } {
            Ok(h) => h,
            Err(e) => {
                eprintln!("[dbg] attempt: create_file FALHOU"); // diagnostico temporario
                return Err(map_err_code(win32_code(&e)));
            }
        };
        eprintln!("[dbg] attempt: create_file ok (verify_owner={verify_owner})"); // diagnostico temporario
        if verify_owner {
            eprintln!("[dbg] attempt: owner_sid"); // diagnostico temporario
            let dono = pipe_owner_sid(h).ok(); // Python: except -> owner = None
            eprintln!("[dbg] attempt: owner_sid fim ({dono:?})"); // diagnostico temporario
            if dono.as_deref() != Some(SYSTEM_SID) {
                unsafe {
                    let _ = CloseHandle(h);
                }
                return Err(AttemptErr::Fatal(ServiceUnavailable(format!(
                    "Por segurança, a conexão foi recusada: quem respondeu não é o serviço do VerkomVPN (dono {}). Reinicie o computador; se continuar, reinstale o VerkomVPN.",
                    dono.unwrap_or_else(|| "<desconhecido>".to_string()),
                ))));
            }
        }
        OverlappedPipe::from_handle(h).map_err(AttemptErr::Other)
    }

    /// Conecta ao servico. Entre uma sessao e outra o pipe fica ocupado
    /// por um instante (o servico se preparando para o proximo app): tenta
    /// de novo.
    ///
    /// Com `verify_owner`, recusa o pipe se o dono nao for SYSTEM (outro
    /// programa tentando se passar pelo servico).
    pub fn connect_client(
        timeout_ms: u32,
        attempts: u32,
        verify_owner: bool,
    ) -> Result<OverlappedPipe, ServiceUnavailable> {
        let nome = HSTRING::from(PIPE_NAME);
        let mut last: Option<io::Error> = None;
        for _ in 0..attempts {
            match attempt(&nome, timeout_ms, verify_owner) {
                Ok(p) => return Ok(p),
                Err(AttemptErr::Fatal(e)) => return Err(e),
                Err(AttemptErr::Busy(e)) | Err(AttemptErr::Other(e)) => {
                    let repetir = is_busy_or_timeout(&e);
                    last = Some(e);
                    if !repetir {
                        break; // Python: so BUSY/SEM_TIMEOUT repete
                    }
                }
            }
        }
        match last {
            Some(e) if is_busy_or_timeout(&e) => Err(ServiceUnavailable(
                "O serviço VerkomVPN está ocupado com outro usuário ou outra janela do app.".into(),
            )),
            Some(e) => Err(ServiceUnavailable(format!(
                "Não foi possível falar com o serviço: {e}"
            ))),
            None => Err(ServiceUnavailable(
                "Não foi possível falar com o serviço.".into(),
            )),
        }
    }
}
#[cfg(windows)]
pub use imp::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sddl_owner_prefix_follows_python() {
        // `("O:SY" if owner_system else "") + PIPE_DACL`
        assert_eq!(sddl(true), format!("O:SY{PIPE_DACL}"));
        assert_eq!(sddl(false), PIPE_DACL);
    }

    #[test]
    fn pipe_dacl_is_verbatim_python() {
        assert_eq!(PIPE_DACL, "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)");
        assert_eq!(PIPE_NAME, r"\\.\pipe\VerkomVPN");
        assert_eq!(SYSTEM_SID, "S-1-5-18");
        assert_eq!(BUFSIZE, 65536);
    }

    #[test]
    fn eof_codes_match_python_tuple() {
        for c in [
            ERROR_BROKEN_PIPE,
            ERROR_PIPE_NOT_CONNECTED,
            ERROR_OPERATION_ABORTED,
            ERROR_INVALID_HANDLE,
            ERROR_NO_DATA,
        ] {
            assert!(is_eof_error(c), "codigo {c} deveria ser EOF");
        }
        for c in [
            ERROR_PIPE_CONNECTED,
            ERROR_IO_PENDING,
            ERROR_PIPE_BUSY,
            ERROR_FILE_NOT_FOUND,
            ERROR_SEM_TIMEOUT,
            0,
            1300,
        ] {
            assert!(!is_eof_error(c), "codigo {c} nao e' EOF");
        }
    }
}
