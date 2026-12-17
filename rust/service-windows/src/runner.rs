//! OpenConnect com entrada/saida por pipes comuns (Python `PipeRunner`).
//!
//! O OpenConnect le a senha/token da entrada padrao quando ela nao e um
//! console. Sem console nao ha Ctrl+C: "interromper" encerra o processo
//! (no Windows o adaptador Wintun some junto, levando rotas e DNS).
//!
//! Detalhes fiis do Python:
//! - entrada codificada na pagina de codigo ANSI do sistema (`mbcs`,
//!   `GetACP` + `WideCharToMultiByte`), com fallback para UTF-8 quando a
//!   pagina nao representa o texto (`errors="strict"` falhou);
//! - cada `"\n"` vira `"\r\r\n"` (a CRT do Windows converte para `"\r\n"`
//!   e o OpenConnect so remove o fim de linha se ele for `"\r\n"`);
//! - `kill` = `taskkill /PID <pid> /T /F` sem janela e com saida capturada.

/// Python `PIPE_NEWLINE`.
pub const PIPE_NEWLINE: &str = "\r\r\n";

/// Python `encode_pipe_input` (parte pura): conversao de fim de linha.
pub fn expand_newlines(text: &str) -> String {
    text.replace('\n', PIPE_NEWLINE)
}

/// CPython `list2cmdline`: aspa dupla quando ha espaco/tab/aspa (ou so
/// aspa), com barras duplicadas e aspas escapadas.
pub fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && arg.bytes().any(|b| matches!(b, b' ' | b'\t' | b'"')) {
        let mut out = String::with_capacity(arg.len() + 2);
        out.push('"');
        for c in arg.chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                c => out.push(c),
            }
        }
        out.push('"');
        out
    } else {
        arg.to_string()
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use crate::pipe::SendHandle;
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::mem::size_of;
    use std::os::windows::io::FromRawHandle;
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use std::thread;

    use windows::core::{HSTRING, PSTR, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, HANDLE, TRUE};
    use windows::Win32::Globalization::{GetACP, WideCharToMultiByte};
    use windows::Win32::Security::SECURITY_ATTRIBUTES;
    use windows::Win32::System::Pipes::CreatePipe;
    use windows::Win32::System::Threading::{
        CreateProcessW, GetExitCodeProcess, WaitForSingleObject, CREATE_NO_WINDOW, INFINITE,
        PROCESS_INFORMATION, STARTUPINFOW,
    };

    use verkomvpn_core::servicecore::Runner;

    /// Python: `stdout.read(4096)`.
    const PUMP_CHUNK: usize = 4096;
    /// Python: os 40 primeiros pedacos de saida vao para o log.
    const LOG_CHUNKS: u32 = 40;
    /// Python: `{data[:300]!r}`.
    const LOG_CHUNK_MAX: usize = 300;

    /// Python `encode_pipe_input`: `mbcs` estrito (a pagina ANSI do
    /// sistema); se a pagina nao representa o texto, UTF-8.
    fn encode_pipe_input(text: &str) -> Vec<u8> {
        let data = expand_newlines(text);
        let wide: Vec<u16> = data.encode_utf16().collect();
        let cp = unsafe { GetACP() };
        if cp == 0 {
            return data.into_bytes();
        }
        let mut out = vec![0u8; wide.len().saturating_mul(4) + 1];
        // `lpDefaultChar = NULL`: como o `errors="strict"` do Python, a
        // funcao devolve 0 (sem saida parcial) no primeiro caractere que a
        // pagina nao representa
        let n = unsafe {
            WideCharToMultiByte(
                cp,
                0,
                &wide,
                Some(&mut out),
                PSTR(std::ptr::null_mut()),
                None,
            )
        };
        if n == 0 {
            return data.into_bytes();
        }
        out.truncate(n as usize);
        out
    }

    /// Um par de pipes (Python: `subprocess.PIPE`). Com
    /// `bInheritHandle` nas duas pontas, como o `subprocess` do CPython
    /// (`_winapi.CreatePipe(None, True)`): sem isso, o `CreateProcessW`
    /// (`bInheritHandles=TRUE`) nao entrega as pontas ao filho e o
    /// stdin/stdout dele ficam invalidos.
    fn pipe_pair() -> io::Result<(HANDLE, HANDLE)> {
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: TRUE,
        };
        let mut r = HANDLE::default();
        let mut w = HANDLE::default();
        unsafe { CreatePipe(&mut r, &mut w, Some(&sa), 0) }
            .map_err(|e| io::Error::other(e.to_string()))?;
        Ok((r, w))
    }

    /// Handle de processo trafegando para a thread do pump: o filho ja'
    /// tem a sua propria copia, e esta e a que a gente fecha no `wait`.
    /// `WaitForSingleObject` + `GetExitCodeProcess` (Python `proc.wait()`).
    fn wait_process(h: HANDLE) -> i64 {
        unsafe {
            let _ = WaitForSingleObject(h, INFINITE);
            let mut code = 0u32;
            let ok = GetExitCodeProcess(h, &mut code).is_ok();
            let _ = CloseHandle(h);
            if ok {
                code as i64
            } else {
                -1
            }
        }
    }

    /// `taskkill /PID <pid> /T /F` sem janela e com saida capturada
    /// (Python `kill_tree`: `subprocess.run(..., capture_output=True,
    /// creationflags=CREATE_NO_WINDOW)`).
    fn kill_tree(pid: u32) {
        let pid_s = pid.to_string();
        let argv = ["taskkill", "/PID", pid_s.as_str(), "/T", "/F"];
        let cmd = argv
            .iter()
            .map(|a| quote_arg(a))
            .collect::<Vec<_>>()
            .join(" ");
        let cmd_h = HSTRING::from(cmd.as_str());
        let (out_r, out_w) = match pipe_pair() {
            Ok(p) => p,
            Err(_) => return,
        };
        let si = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            hStdOutput: out_w,
            hStdError: out_w,
            ..Default::default()
        };
        let mut pi = PROCESS_INFORMATION::default();
        let ok = unsafe {
            CreateProcessW(
                None,
                PWSTR(cmd_h.as_ptr() as _),
                None,
                None,
                TRUE,
                CREATE_NO_WINDOW,
                None,
                None,
                &si,
                &mut pi,
            )
            .is_ok()
        };
        if !ok {
            return;
        }
        let _code = wait_process(pi.hProcess);
        // a saida capturada do taskkill e descartada (Python: `capture_output`)
        unsafe {
            let _ = CloseHandle(out_r);
            let _ = CloseHandle(out_w);
        }
    }

    /// Thread que repassa a saida do OpenConnect e, ao fim, o codigo de
    /// saida (Python `_pump`).
    fn pump(
        stdout: File,
        h_process: SendHandle,
        on_output: Box<dyn Fn(&str) + Send + Sync>,
        on_exit: Box<dyn Fn(i64) + Send + Sync>,
        log: Arc<dyn Fn(&str) + Send + Sync>,
    ) {
        let mut f = stdout;
        let mut buf = [0u8; PUMP_CHUNK];
        let mut chunks: u32 = 0;
        loop {
            match f.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    chunks += 1;
                    if chunks <= LOG_CHUNKS {
                        (log)(&format!(
                            "pipe: saida {:?}",
                            String::from_utf8_lossy(&buf[..n.min(LOG_CHUNK_MAX)])
                        ));
                    }
                    (on_output)(&String::from_utf8_lossy(&buf[..n]));
                }
                Err(e) => {
                    (log)(&format!("pipe: erro lendo: {e:?}"));
                    break;
                }
            }
        }
        let code = wait_process(h_process.0);
        (log)(&format!("pipe: terminou codigo={code}"));
        (on_exit)(code);
    }

    /// OpenConnect com pipes de entrada/saida (Python `PipeRunner`).
    pub struct PipeRunner {
        pid: u32,
        stdin: Mutex<File>,
        log: Arc<dyn Fn(&str) + Send + Sync>,
    }

    impl PipeRunner {
        pub fn new(
            argv: &[String],
            on_output: Box<dyn Fn(&str) + Send + Sync>,
            on_exit: Box<dyn Fn(i64) + Send + Sync>,
            log: Box<dyn Fn(&str) + Send + Sync>,
        ) -> io::Result<Self> {
            let log: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(log);
            let (stdin_r, stdin_w) = pipe_pair()?;
            let (stdout_r, stdout_w) = pipe_pair()?;
            let si = STARTUPINFOW {
                cb: size_of::<STARTUPINFOW>() as u32,
                hStdInput: stdin_r,
                hStdOutput: stdout_w,
                hStdError: stdout_w, // Python: `stderr=subprocess.STDOUT`
                ..Default::default()
            };
            let cmd = argv
                .iter()
                .map(|a| quote_arg(a))
                .collect::<Vec<_>>()
                .join(" ");
            let cmd_h = HSTRING::from(cmd.as_str());
            // Python: `cwd=os.path.dirname(argv[0])`
            let cwd_h = Path::new(&argv[0])
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(|p| HSTRING::from(p.to_string_lossy().as_ref()));
            let cwd = cwd_h
                .as_ref()
                .map(|h| PWSTR(h.as_ptr() as *mut u16))
                .unwrap_or(PWSTR(std::ptr::null_mut()));
            let mut pi = PROCESS_INFORMATION::default();
            let ok = unsafe {
                CreateProcessW(
                    None,
                    PWSTR(cmd_h.as_ptr() as _),
                    None,
                    None,
                    TRUE,
                    CREATE_NO_WINDOW,
                    None,
                    cwd,
                    &si,
                    &mut pi,
                )
                .is_ok()
            };
            if !ok {
                unsafe {
                    let _ = CloseHandle(stdin_r);
                    let _ = CloseHandle(stdin_w);
                    let _ = CloseHandle(stdout_r);
                    let _ = CloseHandle(stdout_w);
                }
                return Err(io::Error::last_os_error());
            }
            // o filho herda as pontas contrarias; a gente guarda so' o
            // stdin de escrita e o stdout de leitura (Python: `Popen`)
            unsafe {
                let _ = CloseHandle(stdin_r);
                let _ = CloseHandle(stdout_w);
            }
            let stdin = unsafe { File::from_raw_handle(stdin_w.0) };
            let stdout = unsafe { File::from_raw_handle(stdout_r.0) };
            let h_process = SendHandle(pi.hProcess);
            (log)(&format!("pipe: iniciado pid={}", pi.dwProcessId));
            let log2 = Arc::clone(&log);
            thread::spawn(move || pump(stdout, h_process, on_output, on_exit, log2));
            Ok(Self {
                pid: pi.dwProcessId,
                stdin: Mutex::new(stdin),
                log,
            })
        }
    }

    impl Runner for PipeRunner {
        fn write(&self, text: &str) {
            // Python: `stdin.write(encode_pipe_input(text)); flush()`
            let data = encode_pipe_input(text);
            let mut g = self.stdin.lock().unwrap();
            if let Err(e) = g.write_all(&data).and_then(|()| g.flush()) {
                // Python deixaria a excecao subir (a thread morre); aqui
                // registramos e o tunel morre de EOF em seguida
                (self.log)(&format!("pipe: erro escrevendo: {e}"));
            }
        }
        /// Sem console nao ha Ctrl+C (Python: `interrupt()` = `kill()`).
        fn interrupt(&self) {
            self.kill();
        }
        fn kill(&self) {
            (self.log)("pipe: encerrando");
            kill_tree(self.pid);
        }
    }
}

#[cfg(windows)]
pub use imp::PipeRunner;
// `encode_pipe_input` e `kill_tree` ficam privados (usados so' dentro do
// servico): o app da' senha como texto puro no JSON e quem encerra o
// OpenConnect e' o servico — ver RUST-PORT 3.3 e a parte 3d do backend

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newline_expansion_matches_python() {
        assert_eq!(expand_newlines("a\nb\n"), "a\r\r\nb\r\r\n");
        assert_eq!(expand_newlines("sem quebra"), "sem quebra");
        assert_eq!(expand_newlines("\n"), "\r\r\n");
    }

    #[test]
    fn quote_arg_matches_cpython_list2cmdline() {
        // mesma regra do CPython: so' aspa com espaco/tab/aspa, barras
        // duplicadas, aspas escapadas
        assert_eq!(
            quote_arg("C:\\oc\\openconnect.exe"),
            "C:\\oc\\openconnect.exe"
        );
        assert_eq!(
            quote_arg("C:\\Meu App\\x.exe"),
            "\"C:\\\\Meu App\\\\x.exe\""
        );
        assert_eq!(quote_arg("C:\\a b\\c\\\"d"), "\"C:\\\\a b\\\\c\\\\\\\"d\"");
        assert_eq!(quote_arg("x y"), "\"x y\"");
        assert_eq!(quote_arg("a\"b"), "\"a\\\"b\"");
        assert_eq!(quote_arg("plain"), "plain");
    }
}
