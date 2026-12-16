//! Importacao do backup XML exportado pelo FortiClient (port de `core.py`).

use serde_json::{Map, Value};

use crate::gateway::parse_gateway_list;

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
                let mut p = Map::new();
                p.insert(
                    "gateways".into(),
                    Value::Array(
                        parse_gateway_list(&c.server)
                            .into_iter()
                            .map(Value::String)
                            .collect(),
                    ),
                );
                p.insert("user".into(), Value::String(c.user.trim().to_string()));
                profiles.insert(c.name.trim().to_string(), Value::Object(p));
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
