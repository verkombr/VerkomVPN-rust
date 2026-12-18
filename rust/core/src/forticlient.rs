//! Importacao das conexoes do FortiClient (port de `core.py`, ampliado).
//!
//! Aceita:
//! - o backup XML sem senha (`<forticlient_configuration>`), em UTF-8 ou
//!   UTF-16 (com ou sem BOM — o `ET.parse` do Python aceitava os dois);
//! - o `.reg` exportado do Editor do Registro (chave
//!   `HKLM\SOFTWARE\Fortinet\FortiClient\Sslvpn\Tunnels`), que nao pede
//!   senha e serve para levar as conexoes do Windows para o Linux.
//!
//! O backup COM senha do FortiClient e' cifrado num formato proprio da
//! Fortinet: nao da' para ler; o erro explica as alternativas.

use serde_json::{Map, Value};

use crate::gateway::parse_gateway_list;

/// Mensagem do backup cifrado (com senha).
pub const ENCRYPTED_MSG: &str = "Este backup do FortiClient está protegido por senha \
     (criptografado) e não dá para ler. Alternativas: no Windows, use \
     “Importar do FortiClient instalado” no menu ☰; ou, no Editor do \
     Registro, exporte a chave HKEY_LOCAL_MACHINE\\SOFTWARE\\Fortinet\\\
     FortiClient\\Sslvpn\\Tunnels para um arquivo .reg e importe esse arquivo.";

/// Texto do arquivo: BOM UTF-8/UTF-16, UTF-16 sem BOM (ASCII intercalado
/// com zeros) ou UTF-8; o resto vira Latin-1 (nunca falha).
pub fn decode_text(bytes: &[u8]) -> String {
    fn utf16(b: &[u8], le: bool) -> String {
        let units: Vec<u16> = b
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| {
                if le {
                    u16::from_le_bytes([c[0], c[1]])
                } else {
                    u16::from_be_bytes([c[0], c[1]])
                }
            })
            .collect();
        String::from_utf16_lossy(&units)
    }
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(rest).into_owned();
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return utf16(rest, true);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return utf16(rest, false);
    }
    // UTF-16 sem BOM: "<\0?\0x\0" (LE) ou "\0<\0?" (BE)
    if bytes.len() >= 4 && bytes[0] != 0 && bytes[1] == 0 && bytes[3] == 0 {
        return utf16(bytes, true);
    }
    if bytes.len() >= 4 && bytes[0] == 0 && bytes[2] == 0 && bytes[1] != 0 {
        return utf16(bytes, false);
    }
    match std::str::from_utf8(bytes) {
        Ok(t) => t.to_string(),
        Err(_) => bytes.iter().map(|&b| b as char).collect(),
    }
}

/// O FortiClient exporta usuario cifrado ("Enc" + hex): esse nao serve.
fn clean_user(u: &str) -> String {
    let u = u.trim();
    let hex = u.len() > 16 && u.starts_with("Enc") && u[3..].chars().all(|c| c.is_ascii_hexdigit());
    if hex {
        String::new()
    } else {
        u.to_string()
    }
}

/// Conexao importada no formato da config.
fn profile(server: &str, user: &str) -> Value {
    let mut p = Map::new();
    p.insert(
        "gateways".into(),
        Value::Array(
            parse_gateway_list(server)
                .into_iter()
                .map(Value::String)
                .collect(),
        ),
    );
    p.insert("user".into(), Value::String(clean_user(user)));
    Value::Object(p)
}

/// Monta as conexoes a partir de pares (nome, servidor) — o `Server` do
/// registro do Windows, por exemplo. Sem nome ou servidor, fica de fora.
pub fn profiles_from_servers<I, N, S>(pairs: I) -> Map<String, Value>
where
    I: IntoIterator<Item = (N, S)>,
    N: AsRef<str>,
    S: AsRef<str>,
{
    let mut out = Map::new();
    for (n, srv) in pairs {
        let (n, srv) = (n.as_ref().trim(), srv.as_ref().trim());
        if !n.is_empty() && !srv.is_empty() {
            out.insert(n.to_string(), profile(srv, ""));
        }
    }
    out
}

/// `.reg` exportado do Editor do Registro: secoes
/// `[...\Sslvpn\Tunnels\<nome>]` com `"Server"="host:porta"`.
pub fn parse_reg_export(text: &str) -> Map<String, Value> {
    fn unquote(v: &str) -> Option<String> {
        let v = v.trim().strip_prefix('"')?.strip_suffix('"')?;
        Some(v.replace("\\\"", "\"").replace("\\\\", "\\"))
    }
    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut cur: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(sec) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            cur = None;
            let lower = sec.to_ascii_lowercase();
            if let Some(i) = lower.find("\\sslvpn\\tunnels\\") {
                let name = &sec[i + "\\sslvpn\\tunnels\\".len()..];
                if !name.is_empty() && !name.contains('\\') {
                    cur = Some(name.to_string());
                }
            }
            continue;
        }
        let Some(name) = cur.as_ref() else {
            continue;
        };
        if let Some((k, v)) = line.split_once('=') {
            if unquote(k).is_some_and(|k| k.eq_ignore_ascii_case("server")) {
                if let Some(v) = unquote(v) {
                    pairs.push((name.clone(), v));
                }
            }
        }
    }
    profiles_from_servers(pairs)
}

/// Le o arquivo escolhido em "Importar backup do FortiClient": XML ou
/// `.reg`, em qualquer codificacao. Erro = mensagem para o status.
pub fn parse_backup_bytes(bytes: &[u8]) -> Result<Map<String, Value>, String> {
    let text = decode_text(bytes);
    let head = text.trim_start_matches(['\u{feff}', ' ', '\t', '\r', '\n']);
    if head.starts_with("Windows Registry Editor") || head.starts_with("REGEDIT4") {
        let m = parse_reg_export(head);
        return if m.is_empty() {
            Err("Esse arquivo .reg não tem conexões SSL-VPN do FortiClient \
                 (chave …\\Sslvpn\\Tunnels)."
                .into())
        } else {
            Ok(m)
        };
    }
    if head.starts_with('<') {
        let m = parse_forticlient_backup(head);
        return if m.is_empty() {
            Err("Nenhuma conexão SSL-VPN encontrada nesse backup.".into())
        } else {
            Ok(m)
        };
    }
    Err(ENCRYPTED_MSG.into())
}

/// Le o backup XML exportado pelo FortiClient.
///
/// Devolve `{nome: {"gateways": [...], "user": ...}}`. Senhas do backup sao
/// ignoradas (vem cifradas pelo FortiClient).
pub fn parse_forticlient_backup(text: &str) -> Map<String, Value> {
    #[derive(Default)]
    struct Conn {
        name: String,
        server: String,
        user: String,
    }

    let mut profiles = Map::new();
    let mut reader = quick_xml::Reader::from_str(text);
    let mut stack: Vec<String> = Vec::new();
    let mut cur: Option<Conn> = None;
    let mut field: Option<String> = None;

    let commit = |cur: &Option<Conn>, profiles: &mut Map<String, Value>| {
        if let Some(c) = cur {
            if !c.name.trim().is_empty() && !c.server.trim().is_empty() {
                profiles.insert(c.name.trim().to_string(), profile(&c.server, &c.user));
            }
        }
    };

    let mut buf: Vec<u8> = Vec::new();
    let qn = |l: quick_xml::name::LocalName| String::from_utf8_lossy(l.into_inner()).into_owned();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(quick_xml::events::Event::Start(e)) => {
                field = None;
                let name = qn(e.local_name());
                if name == "connection"
                    && stack.iter().any(|s| s == "sslvpn")
                    && stack.last().is_some_and(|s| s == "connections")
                {
                    commit(&cur, &mut profiles);
                    cur = Some(Conn::default());
                }
                if cur.is_some() {
                    field = Some(name.clone());
                }
                stack.push(name);
            }
            Ok(quick_xml::events::Event::Text(e)) => {
                if let (Some(field), Some(c)) = (field.as_deref(), cur.as_mut()) {
                    match field {
                        "name" => c.name.push_str(&e.unescape().unwrap_or_default()),
                        "server" => c.server.push_str(&e.unescape().unwrap_or_default()),
                        "username" => c.user.push_str(&e.unescape().unwrap_or_default()),
                        _ => {}
                    }
                }
            }
            Ok(quick_xml::events::Event::End(e)) => {
                if qn(e.local_name()) == "connection" && cur.is_some() {
                    commit(&cur, &mut profiles);
                }
                field = None;
                stack.pop();
            }
            Ok(quick_xml::events::Event::Eof) => break,
            Ok(_) => {}
            Err(_) => break,
        }
    }
    profiles
}

/// Acrescenta as conexoes novas; nao altera as que ja existem.
pub fn merge_profiles(
    existing: &mut Map<String, Value>,
    imported: &Map<String, Value>,
) -> Vec<String> {
    let new: Vec<String> = imported
        .keys()
        .filter(|n| !existing.contains_key(*n))
        .cloned()
        .collect();
    for n in &new {
        existing.insert(n.clone(), imported[n].clone());
    }
    new
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn utf16le_bom(s: &str) -> Vec<u8> {
        let mut b = vec![0xFF, 0xFE];
        for u in s.encode_utf16() {
            b.extend_from_slice(&u.to_le_bytes());
        }
        b
    }

    #[test]
    fn utf16_backup_is_read_like_utf8() {
        let m8 = parse_backup_bytes(XML.as_bytes()).unwrap();
        let m16 = parse_backup_bytes(&utf16le_bom(XML)).unwrap();
        assert_eq!(m8, m16);
        // sem BOM tambem
        let nobom: Vec<u8> = XML.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        assert_eq!(parse_backup_bytes(&nobom).unwrap(), m8);
        // BOM UTF-8
        let mut b = vec![0xEF, 0xBB, 0xBF];
        b.extend_from_slice(XML.as_bytes());
        assert_eq!(parse_backup_bytes(&b).unwrap(), m8);
    }

    #[test]
    fn encrypted_backup_explains_the_alternatives() {
        let bin: Vec<u8> = (0..400u32).map(|i| (i * 97 % 251) as u8).collect();
        let e = parse_backup_bytes(&bin).unwrap_err();
        assert!(e.contains("protegido por senha"));
        assert!(e.contains(".reg"));
    }

    #[test]
    fn xml_without_connections_says_so() {
        let e = parse_backup_bytes(b"<forticlient_configuration/>").unwrap_err();
        assert!(e.contains("Nenhuma conex"));
    }

    #[test]
    fn encrypted_username_is_dropped() {
        let xml = r#"<forticlient_configuration><vpn><sslvpn><connections>
            <connection><name>C</name><server>vpn.c.com</server>
            <username>Enc9b4e1aae22c65e638aed4e47fbd2252</username></connection>
            </connections></sslvpn></vpn></forticlient_configuration>"#;
        let m = parse_backup_bytes(xml.as_bytes()).unwrap();
        assert_eq!(m["C"]["user"], json!(""));
    }

    /// `.reg` do Editor do Registro (UTF-16 LE com BOM, como o regedit
    /// grava): so' as secoes de `Sslvpn\Tunnels\<nome>` com `Server`.
    #[test]
    fn reg_export_is_imported() {
        let reg = "Windows Registry Editor Version 5.00\r\n\r\n\
            [HKEY_LOCAL_MACHINE\\SOFTWARE\\Fortinet\\FortiClient\\Sslvpn\\Tunnels]\r\n\r\n\
            [HKEY_LOCAL_MACHINE\\SOFTWARE\\Fortinet\\FortiClient\\Sslvpn\\Tunnels\\Cliente A]\r\n\
            \"Description\"=\"\"\r\n\
            \"Server\"=\"vpn1.a.com:10443;vpn2.a.com:10443\"\r\n\
            \"DATA1\"=\"Enc0011\"\r\n\r\n\
            [HKEY_LOCAL_MACHINE\\SOFTWARE\\Fortinet\\FortiClient\\Sslvpn\\Tunnels\\Cliente B]\r\n\
            \"server\"=\"203.0.113.7\"\r\n\r\n\
            [HKEY_LOCAL_MACHINE\\SOFTWARE\\Fortinet\\FortiClient\\IPSec\\Tunnels\\Outra]\r\n\
            \"Server\"=\"ipsec.c.com\"\r\n";
        let m = parse_backup_bytes(&utf16le_bom(reg)).unwrap();
        assert_eq!(m.len(), 2, "{m:?}");
        assert_eq!(
            m["Cliente A"]["gateways"],
            json!(["vpn1.a.com:10443", "vpn2.a.com:10443"])
        );
        assert_eq!(m["Cliente B"]["gateways"], json!(["203.0.113.7"]));
        let e = parse_backup_bytes(b"Windows Registry Editor Version 5.00\r\n").unwrap_err();
        assert!(e.contains(".reg"));
    }

    const XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<forticlient_configuration>
  <vpn><sslvpn><connections>
    <connection>
      <name>Cliente A</name>
      <server>vpn1.a.com:10443;vpn2.a.com:10443</server>
      <username>joao</username>
    </connection>
    <connection>
      <name>Cliente B</name>
      <server>200.1.2.3</server>
    </connection>
    <connection><name>Sem servidor</name></connection>
  </connections></sslvpn></vpn>
</forticlient_configuration>
"#;

    #[test]
    fn parse_and_merge() {
        let imported = parse_forticlient_backup(XML);
        assert_eq!(
            imported["Cliente A"],
            json!({
                "gateways": ["vpn1.a.com:10443", "vpn2.a.com:10443"],
                "user": "joao"
            })
        );
        assert_eq!(imported["Cliente B"]["user"], "");
        assert!(!imported.contains_key("Sem servidor"));

        let mut existing = json!({
            "Cliente A": {"gateways": ["editado:443"], "user": "maria"}
        })
        .as_object()
        .unwrap()
        .clone();
        let new = merge_profiles(&mut existing, &imported);
        assert_eq!(new, vec!["Cliente B".to_string()]);
        assert_eq!(existing["Cliente A"]["user"], "maria");
    }
}
