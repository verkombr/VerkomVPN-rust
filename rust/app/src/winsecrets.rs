//! Senhas do VerkomVPN no Windows, por usuario do Windows (port de
//! `windows/secrets.py`).
//!
//! 1. Gerenciador de Credenciais (`CredWriteW`/`CredReadW` chamados direto,
//!    blob UTF-16LE, `CRED_PERSIST_LOCAL_MACHINE`). Depois de gravar, le de
//!    volta para conferir.
//! 2. Se o Windows recusar (politica da empresa, perfil temporario...), a
//!    senha vai para `%APPDATA%\VerkomVPN\senhas.dat` criptografada com DPAPI
//!    de usuario (`CryptProtectData`, entropia `VerkomVPN senha v1`): so' o
//!    mesmo usuario do Windows, nesta maquina, consegue abrir.
//!
//! Nenhuma das duas formas grava a senha em texto puro; erros e avisos nunca
//! levam a senha, e falha de salvamento nao bloqueia a conexao (o app so'
//! avisa na tela). Fora do Windows, a fachada e o `decode_blob` ficam
//! disponiveis para os testes com armazenamentos falsos (o
//! `tests/test_win_secrets.py` do Python faz o mesmo).

// Fora do Windows o modulo so' existe para os testes com fakes
#![cfg_attr(not(windows), allow(dead_code))]

use std::sync::Arc;

/// Python `PasswordError`: a mensagem esta pronta para o usuario e NUNCA
/// contem a senha (regra 7 — nada sensível no log/diagnóstico).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordError(pub String);

impl std::fmt::Display for PasswordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for PasswordError {}

/// Um armazenamento de senhas (Python `CredentialStore`/`DpapiStore`/fakes
/// dos testes).
pub trait Store: Send + Sync {
    /// Python `name` (para os logs de aviso).
    fn name(&self) -> &str;
    /// `None` quando nao ha senha salva; vazio quando ha campo vazio.
    fn get(&self, key: &str) -> Result<Option<String>, PasswordError>;
    fn set(&self, key: &str, pw: &str) -> Result<(), PasswordError>;
    fn clear(&self, key: &str) -> Result<(), PasswordError>;
}

/// Python `decode_blob`: senhas gravadas por versoes antigas (pywin32)
/// tambem sao UTF-16; tamanho impar e UTF-8.
pub fn decode_blob(raw: &[u8]) -> String {
    if raw.is_empty() {
        return String::new();
    }
    if raw.len().is_multiple_of(2) {
        // pares nao sobrepostos (o `array_windows` desliza 1 byte por vez)
        let units: Vec<u16> = (0..raw.len())
            .step_by(2)
            .map(|i| u16::from_le_bytes([raw[i], raw[i + 1]]))
            .collect();
        if let Ok(s) = String::from_utf16(&units) {
            return s;
        }
    }
    String::from_utf8_lossy(raw).into_owned()
}

/// Python `Passwords` (fachada): get/set/clear por nome da conexao.
/// `set` devolve onde guardou; senha vazia apaga em todos os lugares.
pub struct Passwords {
    pub stores: Vec<Arc<dyn Store>>,
    pub log: Box<dyn Fn(&str) + Send + Sync>,
    pub last_error: Option<String>,
}

impl Passwords {
    /// Armazenamentos padrao e log que descarta.
    pub fn new() -> Self {
        Self {
            stores: default_stores(),
            log: Box::new(|_| {}),
            last_error: None,
        }
    }

    /// Como `new`, com log para o app surfar os avisos na tela.
    pub fn with_log(log: impl Fn(&str) + Send + Sync + 'static) -> Self {
        Self {
            stores: default_stores(),
            log: Box::new(log),
            last_error: None,
        }
    }

    /// Armazenamentos explicitos (testes com fakes).
    pub fn with_stores(
        stores: Vec<Arc<dyn Store>>,
        log: impl Fn(&str) + Send + Sync + 'static,
    ) -> Self {
        Self {
            stores,
            log: Box::new(log),
            last_error: None,
        }
    }

    fn avisar(&self, msg: &str) {
        (self.log)(msg);
    }

    pub fn get(&self, profile: &str) -> Option<String> {
        for s in &self.stores {
            match s.get(profile) {
                Ok(Some(pw)) if !pw.is_empty() => return Some(pw),
                Ok(_) => {}
                Err(e) => self.avisar(&format!("Senha salva: {e}")),
            }
        }
        None
    }

    /// Salva e confere (le de volta). Falha se nenhum lugar aceitar; a
    /// mensagem leva so' os nomes dos armazenamentos e o erro, nunca a
    /// senha.
    pub fn set(&mut self, profile: &str, pw: &str) -> Result<String, PasswordError> {
        if pw.is_empty() {
            self.clear(profile);
            return Ok(String::new());
        }
        let mut errors: Vec<String> = Vec::new();
        for (i, s) in self.stores.iter().enumerate() {
            if let Err(e) = s.set(profile, pw) {
                errors.push(format!("{}: {e}", s.name()));
                continue;
            }
            match s.get(profile) {
                Ok(Some(read_back)) if read_back == pw => {}
                _ => {
                    errors.push(format!(
                        "{}: a senha gravada não confere ao ler de volta",
                        s.name()
                    ));
                    continue;
                }
            }
            // nao deixar copia antiga em outro lugar
            for other in &self.stores[i + 1..] {
                let _ = other.clear(profile);
            }
            if !errors.is_empty() {
                self.avisar(&format!(
                    "Senha salva em {} ({})",
                    s.name(),
                    errors.join("; ")
                ));
            }
            self.last_error = None;
            return Ok(s.name().to_string());
        }
        let msg = if errors.is_empty() {
            "nenhum armazenamento disponível".to_string()
        } else {
            errors.join("; ")
        };
        self.last_error = Some(msg.clone());
        Err(PasswordError(msg))
    }

    pub fn clear(&self, profile: &str) {
        for s in &self.stores {
            if let Err(e) = s.clear(profile) {
                self.avisar(&format!("Senha salva: {e}"));
            }
        }
    }
}

/// Python `Passwords._default_stores`: os dois, na ordem, tolerando a
/// indisponibilidade (fora do Windows a lista fica vazia: `get` nao
/// quebra).
#[cfg(windows)]
fn default_stores() -> Vec<Arc<dyn Store>> {
    let mut stores: Vec<Arc<dyn Store>> = Vec::new();
    if let Ok(s) = real::CredentialStore::new() {
        stores.push(Arc::new(s));
    }
    if let Ok(s) = real::DpapiStore::new() {
        stores.push(Arc::new(s));
    }
    stores
}
#[cfg(not(windows))]
fn default_stores() -> Vec<Arc<dyn Store>> {
    Vec::new()
}

#[cfg(windows)]
mod real {
    use super::{decode_blob, PasswordError, Store};
    use std::collections::BTreeMap;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::str;

    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use windows::core::{Error as WError, HSTRING, PWSTR};
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Credentials::{
        CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE,
        CRED_TYPE_GENERIC,
    };
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    /// Python `ERROR_NOT_FOUND`.
    const ERROR_NOT_FOUND: u32 = 1168;
    /// Python `ENTROPY` (DPAPI).
    const ENTROPY: &[u8] = b"VerkomVPN senha v1";

    /// Os erros do crate `windows` chegam como HRESULT `0x8007xxxx`; os 16
    /// bits baixos sao o codigo Win32 (Python: `e.winerror` /
    /// `ctypes.get_last_error()`).
    fn win32_code(e: &WError) -> u32 {
        e.code().0 as u32 & 0xffff
    }

    /// Python `_winerror(what)`: mensagem pronta para o usuario, sem senha
    /// (`FormatError(code).strip()` = `e.message()` aqui).
    fn winerr(what: &str, e: &WError) -> PasswordError {
        PasswordError(format!("{what}: erro {} ({})", win32_code(e), e.message()))
    }

    // ------------------------------------------------ Gerenciador ------
    /// Python `CredentialStore`: `CredWriteW`/`CredReadW`/`CredDeleteW`
    /// direto do advapi32, blob UTF-16LE.
    pub struct CredentialStore;

    impl CredentialStore {
        /// Python: abrir as funcoes do advapi32 (falha em ambiente sem
        /// Windows).
        pub fn new() -> io::Result<Self> {
            Ok(Self)
        }
    }

    impl Store for CredentialStore {
        fn name(&self) -> &str {
            "Gerenciador de Credenciais"
        }

        fn get(&self, key: &str) -> Result<Option<String>, PasswordError> {
            let target = HSTRING::from(format!("VerkomVPN:{key}"));
            let mut cred: *mut CREDENTIALW = std::ptr::null_mut();
            match unsafe { CredReadW(&target, CRED_TYPE_GENERIC, 0, &mut cred) } {
                Err(e) if win32_code(&e) == ERROR_NOT_FOUND => Ok(None),
                Err(e) => Err(winerr("ler a senha salva", &e)),
                Ok(()) => {
                    // Python: `string_at(blob, size)` — tamanho zero nao
                    // toca no ponteiro
                    let raw = unsafe {
                        let c = &*cred;
                        if c.CredentialBlob.is_null() || c.CredentialBlobSize == 0 {
                            Vec::new()
                        } else {
                            std::slice::from_raw_parts(
                                c.CredentialBlob,
                                c.CredentialBlobSize as usize,
                            )
                            .to_vec()
                        }
                    };
                    unsafe { CredFree(cred as *const _) };
                    Ok(Some(decode_blob(&raw)))
                }
            }
        }

        fn set(&self, key: &str, pw: &str) -> Result<(), PasswordError> {
            // blob UTF-16LE (Python: `pw.encode("utf-16-le")`)
            let data: Vec<u8> = pw.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
            let target = HSTRING::from(format!("VerkomVPN:{key}"));
            let comment = HSTRING::from("VerkomVPN");
            let user = HSTRING::from(key);
            let cred = CREDENTIALW {
                Type: CRED_TYPE_GENERIC,
                TargetName: PWSTR(target.as_ptr() as *mut u16),
                Comment: PWSTR(comment.as_ptr() as *mut u16),
                CredentialBlobSize: data.len() as u32,
                CredentialBlob: data.as_ptr() as *mut u8,
                Persist: CRED_PERSIST_LOCAL_MACHINE,
                UserName: PWSTR(user.as_ptr() as *mut u16),
                ..Default::default()
            };
            unsafe { CredWriteW(&cred as *const CREDENTIALW, 0) }
                .map_err(|e| winerr("salvar a senha", &e))
                .map(|_| ())
        }

        fn clear(&self, key: &str) -> Result<(), PasswordError> {
            let target = HSTRING::from(format!("VerkomVPN:{key}"));
            unsafe { CredDeleteW(&target, CRED_TYPE_GENERIC, 0) }
                .or_else(|e| {
                    if win32_code(&e) == ERROR_NOT_FOUND {
                        Ok(())
                    } else {
                        Err(e)
                    }
                })
                .map_err(|e| winerr("apagar a senha salva", &e))
                .map(|_| ())
        }
    }

    // ------------------------------------------------------- DPAPI ------
    /// Um `CRYPT_INTEGER_BLOB` com os bytes emprestados de `buf` (Python
    /// `_blob`).
    fn blob(data: &[u8]) -> (CRYPT_INTEGER_BLOB, Vec<u8>) {
        let buf = data.to_vec();
        (
            CRYPT_INTEGER_BLOB {
                cbData: buf.len() as u32,
                pbData: buf.as_ptr() as *mut u8,
            },
            buf,
        )
    }

    /// Python `_crypt`: `CryptProtectData`/`CryptUnprotectData` com
    /// entropia fixa e `CRYPTPROTECT_UI_FORBIDDEN` (sem caixa de dialogo).
    fn dpapi(protect: bool, data: &[u8]) -> windows::core::Result<Vec<u8>> {
        let (inp, keep_in) = blob(data);
        let (ent, keep_ent) = blob(ENTROPY);
        let mut out = CRYPT_INTEGER_BLOB::default();
        let r = if protect {
            // descricao nula (Python: `None`) — `PWSTR::null()` implementa
            // `Param<PCWSTR>`
            unsafe {
                CryptProtectData(
                    &inp as *const CRYPT_INTEGER_BLOB,
                    PWSTR::null(),
                    Some(&ent as *const CRYPT_INTEGER_BLOB),
                    None,
                    None,
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut out,
                )
            }
        } else {
            unsafe {
                CryptUnprotectData(
                    &inp as *const CRYPT_INTEGER_BLOB,
                    None,
                    Some(&ent as *const CRYPT_INTEGER_BLOB),
                    None,
                    None,
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut out,
                )
            }
        };
        r?;
        let bytes = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize) }.to_vec();
        // `LocalFree` espera `HLOCAL` (e nao o ponteiro cru): o buffer
        // sai da heap local do DPAPI
        let _ = unsafe { LocalFree(HLOCAL(out.pbData as *mut _)) };
        drop(keep_in);
        drop(keep_ent);
        Ok(bytes)
    }

    /// Python `DpapiStore`: `%APPDATA%\VerkomVPN\senhas.dat`, JSON
    /// `{nome: base64(DPAPI(utf-8))}`, gravacao atomica (.tmp + rename).
    pub struct DpapiStore {
        path: PathBuf,
    }

    impl DpapiStore {
        pub fn new() -> io::Result<Self> {
            // Python: `os.environ.get("APPDATA") or os.path.expanduser("~")`
            let base = std::env::var("APPDATA")
                .unwrap_or_else(|_| std::env::var("HOME").unwrap_or_default());
            Ok(Self {
                path: Path::new(&base).join("VerkomVPN").join("senhas.dat"),
            })
        }

        /// Python `_load`: arquivo ausente/corrompido vira mapa vazio.
        fn load(&self) -> BTreeMap<String, String> {
            match std::fs::read_to_string(&self.path) {
                Ok(txt) => serde_json::from_str(&txt).unwrap_or_default(),
                Err(_) => BTreeMap::new(),
            }
        }

        /// Python `_save`: `.tmp` + `os.replace` (atomico).
        fn save(&self, data: &BTreeMap<String, String>) -> Result<(), PasswordError> {
            if let Some(dir) = self.path.parent() {
                std::fs::create_dir_all(dir)
                    .map_err(|e| PasswordError(format!("criar a pasta de senhas: {e}")))?;
            }
            let mut tmp = self.path.as_os_str().to_os_string();
            tmp.push(".tmp");
            let txt = serde_json::to_string(data)
                .map_err(|e| PasswordError(format!("gravar a senha: {e}")))?;
            std::fs::write(&tmp, txt).map_err(|e| PasswordError(format!("gravar a senha: {e}")))?;
            std::fs::rename(&tmp, &self.path)
                .map_err(|e| PasswordError(format!("gravar a senha: {e}")))
        }
    }

    impl Store for DpapiStore {
        fn name(&self) -> &str {
            "arquivo protegido (DPAPI)"
        }

        fn get(&self, key: &str) -> Result<Option<String>, PasswordError> {
            let Some(enc) = self.load().get(key).cloned().filter(|e| !e.is_empty()) else {
                return Ok(None);
            };
            let bytes = STANDARD.decode(&enc).map_err(|e| {
                PasswordError(format!("abrir a senha protegida: base64 inválida ({e})"))
            })?;
            let raw = dpapi(false, &bytes)
                .map_err(|e| PasswordError(format!("abrir a senha protegida: {e}")))?;
            Ok(Some(str::from_utf8(&raw).unwrap_or_default().to_string()))
        }

        fn set(&self, key: &str, pw: &str) -> Result<(), PasswordError> {
            let mut data = self.load();
            let enc = dpapi(true, pw.as_bytes())
                .map_err(|e| PasswordError(format!("proteger a senha: {e}")))?;
            data.insert(key.to_string(), STANDARD.encode(&enc));
            self.save(&data)
        }

        fn clear(&self, key: &str) -> Result<(), PasswordError> {
            let mut data = self.load();
            if data.remove(key).is_some() {
                self.save(&data)
            } else {
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    /// Python `Fake` de `tests/test_win_secrets.py`.
    struct Fake {
        name: &'static str,
        fail: bool,
        corrupt: bool,
        data: Mutex<BTreeMap<String, String>>,
    }

    impl Fake {
        fn new(name: &'static str, fail: bool, corrupt: bool) -> Arc<Self> {
            Arc::new(Self {
                name,
                fail,
                corrupt,
                data: Mutex::new(BTreeMap::new()),
            })
        }
    }

    impl Store for Fake {
        fn name(&self) -> &str {
            self.name
        }
        fn get(&self, key: &str) -> Result<Option<String>, PasswordError> {
            if self.fail {
                return Err(PasswordError("recusado".to_string()));
            }
            Ok(self.data.lock().unwrap().get(key).cloned())
        }
        fn set(&self, key: &str, pw: &str) -> Result<(), PasswordError> {
            if self.fail {
                return Err(PasswordError(
                    "erro 1312 (sessão de logon não existe)".to_string(),
                ));
            }
            let mut g = self.data.lock().unwrap();
            g.insert(
                key.to_string(),
                pw.to_string() + if self.corrupt { "x" } else { "" },
            );
            Ok(())
        }
        fn clear(&self, key: &str) -> Result<(), PasswordError> {
            if self.fail {
                return Err(PasswordError("recusado".to_string()));
            }
            self.data.lock().unwrap().remove(key);
            Ok(())
        }
    }

    fn utf16le(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
    }

    fn log_lines() -> (
        Arc<Mutex<Vec<String>>>,
        impl Fn(&str) + Send + Sync + 'static,
    ) {
        let logs = Arc::new(Mutex::new(Vec::new()));
        let lg = logs.clone();
        (logs, move |m: &str| lg.lock().unwrap().push(m.to_string()))
    }

    /// Python `test_uses_credential_manager_and_removes_fallback_copy`.
    #[test]
    fn uses_credential_manager_and_removes_fallback_copy() {
        let cm = Fake::new("cm", false, false);
        let dp = Fake::new("dp", false, false);
        dp.data
            .lock()
            .unwrap()
            .insert("Cliente".to_string(), "antiga".to_string());
        let (logs, log) = log_lines();
        let stores: Vec<Arc<dyn Store>> = vec![
            Arc::clone(&cm) as Arc<dyn Store>,
            Arc::clone(&dp) as Arc<dyn Store>,
        ];
        let mut pw = Passwords::with_stores(stores, log);
        assert_eq!(pw.set("Cliente", "nova").unwrap(), "cm");
        assert_eq!(pw.get("Cliente").as_deref(), Some("nova"));
        assert!(!dp.data.lock().unwrap().contains_key("Cliente"));
        assert!(logs.lock().unwrap().is_empty());
    }

    /// Python `test_falls_back_when_credential_manager_refuses`: senha
    /// nunca aparece no log.
    #[test]
    fn falls_back_when_credential_manager_refuses() {
        let cm = Fake::new("cm", true, false);
        let dp = Fake::new("dp", false, false);
        let (logs, log) = log_lines();
        let stores: Vec<Arc<dyn Store>> = vec![cm as Arc<dyn Store>, dp as Arc<dyn Store>];
        let mut pw = Passwords::with_stores(stores, log);
        assert_eq!(pw.set("Cliente", "Sénha!").unwrap(), "dp");
        assert_eq!(pw.get("Cliente").as_deref(), Some("Sénha!"));
        let logs = logs.lock().unwrap().clone();
        assert!(logs.iter().any(|m| m.contains("1312")), "{logs:?}");
        assert!(!logs.iter().any(|m| m.contains("Sénha")), "{logs:?}");
    }

    /// Python `test_readback_mismatch_counts_as_failure`.
    #[test]
    fn readback_mismatch_counts_as_failure() {
        let cm = Fake::new("cm", false, true);
        let dp = Fake::new("dp", false, false);
        let stores: Vec<Arc<dyn Store>> = vec![cm as Arc<dyn Store>, dp as Arc<dyn Store>];
        let mut pw = Passwords::with_stores(stores, |_| {});
        assert_eq!(pw.set("C", "abc").unwrap(), "dp");
    }

    /// Python `test_all_fail_raises_without_password`.
    #[test]
    fn all_fail_raises_without_password() {
        let cm = Fake::new("cm", true, false);
        let dp = Fake::new("dp", true, false);
        let stores: Vec<Arc<dyn Store>> = vec![cm as Arc<dyn Store>, dp as Arc<dyn Store>];
        let mut pw = Passwords::with_stores(stores, |_| {});
        let err = pw.set("C", "segredo-xyz").unwrap_err();
        assert!(!err.0.contains("segredo-xyz"), "{err:?}");
        assert_eq!(pw.last_error.as_deref(), Some(err.0.as_str()));
    }

    /// Python `test_empty_password_clears_everywhere`.
    #[test]
    fn empty_password_clears_everywhere() {
        let cm = Fake::new("cm", false, false);
        let dp = Fake::new("dp", false, false);
        cm.data
            .lock()
            .unwrap()
            .insert("C".to_string(), "x".to_string());
        dp.data
            .lock()
            .unwrap()
            .insert("C".to_string(), "x".to_string());
        let stores: Vec<Arc<dyn Store>> = vec![
            Arc::clone(&cm) as Arc<dyn Store>,
            Arc::clone(&dp) as Arc<dyn Store>,
        ];
        let mut pw = Passwords::with_stores(stores, |_| {});
        assert_eq!(pw.set("C", "").unwrap(), "");
        assert!(cm.data.lock().unwrap().is_empty());
        assert!(dp.data.lock().unwrap().is_empty());
    }

    /// Python `test_decode_blob_legacy_formats`.
    #[test]
    fn decode_blob_legacy_formats() {
        assert_eq!(decode_blob(&utf16le("Sénha")), "Sénha");
        assert_eq!(decode_blob(b"abc"), "abc"); // tamanho impar: utf-8
        assert_eq!(decode_blob(b""), "");
    }

    /// Python `test_no_stores_on_linux_does_not_crash` (so' fora do
    /// Windows: la' a lista de armazenamentos fica vazia).
    #[cfg(not(windows))]
    #[test]
    fn no_stores_on_linux_does_not_crash() {
        assert_eq!(Passwords::new().get("C"), None);
    }
}
