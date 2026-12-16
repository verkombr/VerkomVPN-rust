//! Texto de diagnostico para suporte, sem dados sensiveis.
//!
//! Junta versao, sistema e os logs, trocando IPs, enderecos de gateway e
//! nomes de usuario por marcadores. Senha e token nunca estao nos logs (o app
//! so registra "********"), mas os nomes das conexoes tambem sao omitidos.

use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::sync::OnceLock;

use regex::Regex;

use serde_json::{Map, Value};

use crate::gateway::{split_gw, valid_gw};
use crate::VERSION;

fn ipv4_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
            .unwrap()
    })
}

fn ipv6_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}\b").unwrap())
}

fn sha_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b[0-9a-f]{64}\b").unwrap())
}

/// Troca segredos (gateway, usuario, nome da conexao), IPs e hashes.
pub fn redact(text: &str, profiles: &Map<String, Value>) -> String {
    let mut secrets: Vec<(String, &'static str)> = Vec::new();
    for (name, p) in profiles {
        if let Some(gws) = p.get("gateways").and_then(Value::as_array) {
            for gw in gws {
                if let Some(g) = gw.as_str() {
                    let host = match split_gw(g) {
                        Ok((h, _)) if valid_gw(g) => h,
                        _ => g.to_string(),
                    };
                    secrets.push((host, "<gateway>"));
                }
            }
        }
        if let Some(user) = p.get("user").and_then(Value::as_str) {
            secrets.push((user.to_string(), "<usuario>"));
        }
        secrets.push((name.clone(), "<conexao>"));
    }

    let mut unique: Vec<(String, &'static str)> = secrets
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    // maiores primeiro, para nao cortar no meio
    unique.sort_by_key(|(v, _)| std::cmp::Reverse(v.chars().count()));

    let mut out = text.to_string();
    for (value, mark) in &unique {
        if value.chars().count() >= 3 {
            let re = Regex::new(&format!("(?i){}", regex::escape(value))).unwrap();
            out = re.replace_all(&out, *mark).into_owned();
        }
    }
    out = ipv4_re().replace_all(&out, "x.x.x.x").into_owned();
    out = ipv6_re().replace_all(&out, "x:x:x:x").into_owned();
    out = sha_re().replace_all(&out, "<hash>").into_owned();
    out
}

fn rust_version() -> &'static str {
    // so para exibir; nos testes o ambiente controla o valor
    #[cfg(test)]
    {
        "1.100.1"
    }
    #[cfg(not(test))]
    {
        rustc_version::version()
            .map(|v| v.to_string())
            .unwrap_or_else(|_| "desconhecida".to_string())
            .leak()
    }
}

/// Monta o texto completo. `extra_logs`: [(titulo, texto)]; `settings`:
/// preferencias nao sensiveis (na ordem do map).
pub fn build(
    app_log: &str,
    profiles: &Map<String, Value>,
    extra_logs: &[(&str, &str)],
    settings: &Map<String, Value>,
    system: Option<&str>,
) -> String {
    let system = system.unwrap_or(std::env::consts::OS);
    let mut lines = vec![
        format!("VerkomVPN {VERSION}"),
        format!("Sistema: {system}"),
        format!("Rust: {}", rust_version()),
        format!("Conexões cadastradas: {}", profiles.len()),
    ];
    for (k, v) in settings {
        // como o `f"{k}: {v}"` do Python: string como esta; bool vira
        // `True`/`False` (ex.: "Bandeja disponível: True")
        let shown = match v {
            Value::String(s) => s.as_str(),
            Value::Bool(b) => {
                if *b {
                    "True"
                } else {
                    "False"
                }
            }
            _ => "",
        };
        lines.push(format!("{k}: {shown}"));
    }
    let mut out = lines.join("\n") + "\n\n===== Log do app =====\n";
    out.push_str(&{
        let t = app_log.trim();
        if t.is_empty() {
            "(vazio)".to_string()
        } else {
            t.to_string()
        }
    });
    for (title, text) in extra_logs {
        out.push_str(&format!("\n\n===== {title} =====\n"));
        let t = text.trim();
        out.push_str(if t.is_empty() { "(vazio)" } else { t });
    }
    let red = redact(&out, profiles);
    red + "\n"
}

/// Fim de um arquivo de log (ou texto explicando por que nao deu para ler).
pub fn tail(path: &str, max_bytes: u64) -> String {
    match fs::File::open(path) {
        Ok(mut f) => {
            let size = f.metadata().map(|m| m.len()).unwrap_or(0);
            let _ = f.seek(SeekFrom::Start(size.saturating_sub(max_bytes)));
            let mut buf = Vec::new();
            match f.read_to_end(&mut buf) {
                Ok(_) => String::from_utf8_lossy(&buf).into_owned(),
                Err(_) => String::new(),
            }
        }
        Err(e) => format!(
            "(não foi possível ler {path}: {})",
            e.raw_os_error().unwrap_or(-1)
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // Diagnostico nunca pode levar enderecos, usuarios, nomes de clientes ou hashes.
    const LOG: &str = "Link 1: testando vpn1.exemplo.gov.br:4443…\n\
                       Certificado de 203.0.113.30:10443 registrado: \
                       2d00b989a21de1fa5bf8eff7a928656502f609220b10e00037888a15ba0a2bc7\n\
                       conectando a vpn1.exemplo.gov.br:4443 como joao.silva\n\
                       Password: ********\n\
                       Got Legacy IP address 10.212.134.14\n\
                       Got IPv6 route 2001:db8:85a3:0:0:8a2e:370:7334\n\
                       ✅ Conectado — Prefeitura Exemplo (link 1)\n\
                       OpenConnect version v9.21-32 GnuTLS 3.8.11\n";

    fn profiles() -> Map<String, Value> {
        json!({
            "Prefeitura Exemplo": {
                "gateways": ["vpn1.exemplo.gov.br:4443", "203.0.113.30:10443"],
                "user": "joao.silva"
            },
            "EVE": {"gateways": ["eve.cliente.net"], "user": "ab"}
        })
        .as_object()
        .unwrap()
        .clone()
    }

    fn built() -> String {
        let settings = json!({"Motor padrão": "OpenConnect"});
        build(
            LOG,
            &profiles(),
            &[("service.log", "eve.cliente.net ok")],
            settings.as_object().unwrap(),
            Some("Teste 1.0"),
        )
    }

    #[test]
    fn nothing_sensitive_leaks() {
        let out = built().to_lowercase();
        for secret in [
            "vpn1.exemplo.gov.br",
            "203.0.113.30",
            "10.212.134.14",
            "joao.silva",
            "prefeitura exemplo",
            "eve.cliente.net",
            "2001:db8",
            "2d00b989a21de1fa5bf8eff7a928656502f609220b10e00037888a15ba0a2bc7",
        ] {
            assert!(!out.contains(secret), "{secret}");
        }
    }

    #[test]
    fn useful_info_kept() {
        let out = built();
        for keep in [
            "VerkomVPN",
            "Teste 1.0",
            "Conexões cadastradas: 2",
            "Motor padrão: OpenConnect",
            "<gateway>",
            "<usuario>",
            "<conexao>",
            "x.x.x.x",
            "Password: ********",
            "v9.21-32",
            "3.8.11",
            "===== service.log =====",
        ] {
            assert!(out.contains(keep), "{keep}");
        }
    }

    #[test]
    fn short_values_not_replaced_everywhere() {
        // usuario "ab" e curto demais: substituir quebraria o texto todo
        assert!(built().contains("Password"));
    }

    #[test]
    fn tail_missing_file() {
        assert!(tail("/nao/existe.log", 60_000).contains("não foi possível ler"));
    }

    #[test]
    fn bool_settings_render_like_python() {
        // Python: `f"{k}: {v}"` imprime `True`/`False` (ex.: a bandeja)
        let settings = json!({"Bandeja disponível": true, "Motor padrão": "OpenConnect"});
        let out = build("", &profiles(), &[], settings.as_object().unwrap(), None);
        assert!(out.contains("Bandeja disponível: True"));
        assert!(out.contains("Motor padrão: OpenConnect"));
    }
}
