//! Log de diagnostico do servico (Python `file_log`, `windows/service.py`):
//! `C:\ProgramData\VerkomVPN\service.log`, rotacionado quando passa de
//! 512 KiB (o anterior vira `service.log.1`), prefixo de data/hora local
//! `YYYY-MM-DD HH:MM:SS`, escrita em append. Erro de log NUNCA derruba o
//! servico (Python: `except OSError: pass`).
//!
//! **Nunca passa por aqui senha ou token** — os chamadores só enviam
//! dados nao secretos (RUST-PORT 3.3).

use std::fs;
use std::io::Write;
use std::path::PathBuf;

/// O log anterior vira `.1` quando passa deste tamanho (Python: `512 * 1024`).
pub const ROTATE_AT: u64 = 512 * 1024;
pub const FILE_NAME: &str = "service.log";

/// Um log em `dir/service.log`, no formato do `file_log` Python.
pub struct Log {
    dir: PathBuf,
}

impl Log {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Onde o log vai ficar (para testes e para o selftest).
    pub fn file(&self) -> PathBuf {
        self.dir.join(FILE_NAME)
    }

    /// Escreve uma linha `YYYY-MM-DD HH:MM:SS <msg>` em append; ignora
    /// qualquer erro (mesmo comportamento do `file_log` Python).
    pub fn write(&self, msg: &str) {
        let _ = self.write_result(msg);
    }

    fn write_result(&self, msg: &str) -> std::io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        let f = self.file();
        if f.metadata().map(|m| m.len() > ROTATE_AT).unwrap_or(false) {
            let _ = fs::rename(&f, self.dir.join(format!("{FILE_NAME}.1")));
        }
        let line = format!(
            "{} {}\n",
            chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
            msg.trim_end() // Python: msg.rstrip()
        );
        let mut out = fs::OpenOptions::new().create(true).append(true).open(&f)?;
        out.write_all(line.as_bytes())
    }
}

/// `%ProgramData%\VerkomVPN` (Python:
/// `os.environ.get("ProgramData", r"C:\ProgramData") + r"\VerkomVPN"`).
#[cfg(windows)]
pub fn service_dir() -> PathBuf {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join(if cfg!(feature = "teste") {
            "VerkomVPN-Rust-Teste"
        } else {
            "VerkomVPN"
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tira o prefixo de data/hora local (`YYYY-MM-DD HH:MM:SS `) e
    /// devolve a mensagem da linha.
    fn msg_of(line: &str) -> &str {
        let (ts, rest) = line.split_at(20);
        // "AAAA-MM-DD HH:MM:SS " (19 chars + espaco; a linha 20 e' a msg)
        for i in [0usize, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18] {
            assert!(
                ts.as_bytes()[i].is_ascii_digit(),
                "posicao {i} deveria ser digit (prefixo {ts:?})"
            );
        }
        assert_eq!(&ts[4..5], "-", "traco apos o ano: {ts:?}");
        assert_eq!(&ts[7..8], "-", "traco apos o mes: {ts:?}");
        assert_eq!(&ts[10..11], " ", "spaco apos o dia: {ts:?}");
        assert_eq!(&ts[13..14], ":", "dois-pontos da hora: {ts:?}");
        assert_eq!(&ts[16..17], ":", "dois-pontos dos minutos: {ts:?}");
        assert_eq!(&ts[19..20], " ", "separador antes da msg: {ts:?}");
        rest
    }

    #[test]
    fn appends_timestamped_lines() {
        let d = tempfile::tempdir().unwrap();
        let log = Log::new(d.path().join("VerkomVPN"));
        log.write("conectando a vpn.exemplo.com:4443 como joao");
        log.write("pipe: terminou codigo=0");
        let f = log.file();
        let conteudo = fs::read_to_string(&f).unwrap();
        let lines: Vec<&str> = conteudo.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            msg_of(lines[0]),
            "conectando a vpn.exemplo.com:4443 como joao"
        );
        assert_eq!(msg_of(lines[1]), "pipe: terminou codigo=0");
    }

    #[test]
    fn rotation_at_512kib_moves_old_to_dot1() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("VerkomVPN");
        let log = Log::new(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(log.file(), vec![b'x'; ROTATE_AT as usize + 1]).unwrap();
        log.write("nova linha");
        let rotated = fs::read(dir.join("service.log.1")).unwrap();
        assert_eq!(rotated.len(), ROTATE_AT as usize + 1);
        let novo = fs::read_to_string(log.file()).unwrap();
        assert_eq!(msg_of(novo.lines().next().unwrap()), "nova linha");
    }

    #[test]
    fn exactly_512kib_does_not_rotate() {
        // Python compara `> 512 * 1024` (estrito)
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("VerkomVPN");
        let log = Log::new(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(log.file(), vec![b'x'; ROTATE_AT as usize]).unwrap();
        log.write("mesma continuacao");
        let conteudo = fs::read_to_string(log.file()).unwrap();
        assert!(
            fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|n| n.ends_with(".1"))
                .count()
                == 0,
            "nao deve ter .1"
        );
        assert!(conteudo.starts_with("\u{78}")); // comecou pelo conteudo antigo
        assert!(conteudo.ends_with("mesma continuacao\n"));
    }
}
