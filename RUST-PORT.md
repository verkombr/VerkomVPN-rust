# Port do VerkomVPN para Rust: especificação

> **Para a IA que vai fazer o port:** este arquivo é a especificação. A versão em
> Python (`src/verkomvpn/`) é a referência de comportamento, e os testes em
> `tests/` dizem o que precisa continuar funcionando. Quando este documento e o
> código Python discordarem, pare e pergunte. Não invente comportamento novo.

## 1. Objetivo

Trocar o **app** (Python + GTK no Linux, Python + Qt no Windows) por Rust,
**sem que o usuário perceba nada além de um app mais leve**:

- Atualização por cima da versão Python, pelo próprio atualizador do app ou pelo
  apt, sem perder conexões, senhas salvas, certificados fixados nem preferências.
- Mesmo visual (cores em `src/verkomvpn/theme.py`, telas em
  `screenshots-windows` e `screenshots-linux` do CI).
- Mesmas garantias de segurança (seção 5).

## 2. O que NÃO muda (manter, não reescrever)

| Item | Decisão |
|---|---|
| **OpenConnect** (`openconnect`, protocolo `--protocol=fortinet`) | **Mantém.** É o programa que faz a VPN. O VerkomVPN só o controla. **Não** reimplementar o protocolo da FortiGate nem a VPN em Rust. (Não é OpenVPN: é OpenConnect.) |
| **openfortivpn** (Linux, motor opcional) | Mantém como segunda opção, com os mesmos argumentos. |
| **Wintun** 0.14.1 + `vpnc-script-win.js` (Windows) | Mantém, mesmo download e mesmo hash SHA-256 do `build.ps1`. |
| Como o OpenConnect chega ao Windows | Mantém o `build.ps1` (instalador oficial → última Release → MSYS2). |
| **Inno Setup** e `installer.iss` | Mantém. **O `AppId` `{8F1C2E5A-6B3D-4C7E-9A21-5D0B7E3F4A90}` não pode mudar**, senão o Windows instala duplicado em vez de atualizar. Só sai o PyInstaller. |
| Pacote `.deb` (nome `verkomvpn`, `Architecture` passa de `all` para `amd64`/`arm64`) | Mantém nome, caminhos, polkit, grupo `verkomvpn`, postinst/postrm, repositório apt. |
| Nomes dos arquivos das Releases | `VerkomVPN-Setup-latest.exe`, `VerkomVPN-Setup-X.Y.Z.exe`, `verkomvpn_latest_all.deb` (ou o novo nome por arquitetura, mudando também `updates.py` **antes**), `SHA256SUMS`. |
| CI, repositório apt, SignPath | Mantém. Só mudam os passos de build. |
| `fake_fortigate.py` e `e2e_service.py` | Podem continuar em Python: são testes do CI, não vão para o usuário. |

## 3. O que vira Rust

Estrutura sugerida (um workspace Cargo em `rust/`, para conviver com o Python
até a troca):

```
rust/
  Cargo.toml              # workspace
  core/                   # sem interface, sem sistema operacional: só lógica + testes
  app/                    # a janela e a bandeja (Linux e Windows)
  service-windows/        # o serviço do Windows (LocalSystem)
  helper-linux/           # o helper root do pkexec (opcional na 1ª fase, ver 3.4)
```

### 3.1 `core` (portar primeiro, com todos os testes)

Equivalente a `core.py`, `session.py`, `protocol.py`, `servicecore.py`,
`updates.py`, `diagnostics.py`, `theme.py`. Portar **junto** os testes de
`tests/test_core.py`, `test_session.py`, `test_service.py`, `test_updates.py`,
`test_diagnostics.py` (mesmos casos, mesmos dados em `tests/data/`).

- Configuração, backup do FortiClient, gateways (`split_gw`, `valid_gw`,
  `parse_host_input`, `gateway_rows`, `validate_gateway_rows`).
- Certificado: buscar o certificado do servidor **sem confiar nele** (TLS que só lê o
  certificado), `cert_sha256` (hex do DER) e `cert_spki_pin` (`pin-sha256:` +
  base64 do SHA-256 da SubjectPublicKeyInfo). Conferir com `tests/data/cert-*.der`.
- Leitura da saída do OpenConnect: `classify_prompt` (senha, token, certificado),
  `is_auth_failure`, `is_connected_line`, `strip_ansi`, `decide_after_exit`.
- A sessão (máquina de estados do `session.py`): failover, pin, senha uma vez,
  token, parar com logout e depois forçar, watchdog.
- `protocol.rs`: `validate_connect`, `validate_input` e **exatamente** a mesma
  linha de comando do OpenConnect (`openconnect_argv`).
- Atualizações e diagnóstico com as mesmas regras (seção 5).

### 3.2 `app` (interface)

- **Uma interface para os dois sistemas**, com `iced` (licença MIT), seguindo o
  tema de `theme.py`: claro, escuro e automático. Alternativa aceitável: `gtk4-rs`
  no Linux e outra no Windows, mas aí são duas interfaces para manter.
- Bandeja: `ksni` no Linux (StatusNotifierItem, como o `tray.py` atual) e
  `tray-icon` no Windows. Mesmos itens: mostrar, conectar na última, submenu
  "Conectar em", estado, desconectar, atualização, sair.
- Telas iguais às atuais: lista em duas linhas, editor de links (Principal /
  Reserva, ↑ ↓ ✕, colar `host:porta` ou URL separa a porta), token ("Insira o
  token"), confirmação de certificado alterado, menu ☰ (tema, motor padrão no
  Linux, iniciar com o sistema, esconder ao conectar, atualizações, importar
  FortiClient, copiar diagnóstico, sobre).
- Instância única: abrir de novo traz a janela existente. Fechar a janela
  esconde na bandeja. `--hidden` inicia escondido.
- **Não use licenças que impeçam o projeto de continuar Apache-2.0** (nada de GPL
  em bibliotecas ligadas ao executável; a SignPath exige licença aberta e
  coerente). Antes de adicionar uma crate, confira a licença.

### 3.3 `service-windows`

Equivalente a `windows/service.py` + `pipe.py`, com a crate `windows-service`
e a crate `windows` (API Win32):

- Nome do serviço `VerkomVPN`, LocalSystem, início automático, `--install`,
  `--stop`, `--uninstall`, `--selftest` (o `installer.iss` chama esses
  argumentos).
- Pipe `\\.\pipe\VerkomVPN`, uma instância, `FILE_FLAG_FIRST_PIPE_INSTANCE`,
  recusa clientes remotos, SDDL `O:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)`.
- Protocolo: uma mensagem JSON por linha.
  - App → serviço: `{"op":"connect","host","port","user","cert"}`,
    `{"op":"input","text"}`, `{"op":"stop","force":bool}`, `{"op":"ping"}`.
  - Serviço → app: `{"ev":"output","text"}`, `{"ev":"exit","code"}`,
    `{"ev":"error","msg"}`, `{"ev":"pong","version","running"}`.
  - O serviço monta a linha de comando sozinho (`protocol.rs`). Nunca aceitar
    caminho de programa nem argumentos vindos do app.
- Saída/entrada do OpenConnect por pipes (o `PipeRunner`). A senha é escrita com
  final `"\r\r\n"` e codificada na página de código ANSI do Windows (`mbcs`).
  ConPTY não portado de propósito (instável no serviço Python; era só
  informativo no selftest) — nem a chave `HKLM\SOFTWARE\VerkomVPN\Runner`,
  nem o `ConPtyRunner`. Somente `PipeRunner`.
- Log em `C:\ProgramData\VerkomVPN\service.log`, sem senha nem token.

### 3.4 `helper-linux`

O helper root (`packaging/linux/verkomvpn-helper`) é pequeno e já testado. **Na
primeira fase, mantenha o helper em Python** e só chame ele igual hoje. Se for
portar depois:

- Mesmo caminho (`/usr/lib/verkomvpn/verkomvpn-helper`) e mesmo contrato:
  exatamente 5 argumentos `engine host port user cert`, cada um validado com as
  mesmas regras do `test_helper.py`.
- Ambiente limpo, o filho ignora SIGQUIT, e SIGQUIT/SIGHUP/SIGTERM no helper
  levam a SIGTERM no filho e SIGKILL depois de 3 s.

## 4. Compatibilidade de dados (obrigatória)

| Dado | Onde | Formato |
|---|---|---|
| Configuração | Linux `~/.config/verkomvpn/config.json` (migrar `~/.config/vpn-verkom` se existir); Windows `%APPDATA%\VerkomVPN\config.json` | JSON, `indent=2`, UTF-8, gravação atômica (arquivo `.tmp` + rename), permissão 0600 no Linux |
| Chaves | `profiles` → `{nome: {gateways: ["host:porta"], user, persistent, engine?}}`; `certs` → `{"host:porta": sha256 hex}`; `last`, `default_engine`, `theme` (`system`/`light`/`dark`), `hide_on_connect`, `check_updates` | Ler e gravar sem perder chaves desconhecidas |
| Senha (Linux) | libsecret, esquema `br.verkom.vpn.profile`, atributo `profile` = nome. Só leitura: esquema antigo `br.verkom.vpn`, atributo `user` | Com a crate `secret-service`, incluir o atributo `xdg:schema` = nome do esquema, senão o item gravado não é achado |
| Senha (Windows) | Gerenciador de Credenciais, tipo GENERIC, alvo `VerkomVPN:{nome}`, blob UTF-16LE, `CRED_PERSIST_LOCAL_MACHINE`. Reserva: `%APPDATA%\VerkomVPN\senhas.dat` (JSON `{nome: base64}` do DPAPI de usuário, entropia `VerkomVPN senha v1`) | Ler os dois; gravar e **ler de volta** para conferir (ver `windows/secrets.py`) |
| Iniciar com o sistema | Linux `~/.config/autostart/` (mesmo arquivo `.desktop`); Windows `HKCU\...\Run`, valor atual | Mesmo nome, com `--hidden` |
| Preferência do instalador | `HKLM\SOFTWARE\VerkomVPN\CheckUpdates` (DWORD) | Padrão de `check_updates` |
| Identidade | `APP_ID = br.verkom.VerkomVPN`, `REPO = verkombr/VerkomVPN` | — |

## 5. Regras de segurança (cada uma precisa de teste)

1. **Senha enviada uma única vez por tentativa.** Se o OpenConnect pedir senha de
   novo, encerrar com "senha recusada" (`PASSWORD_REJECTED`). Nunca reenviar em
   loop, porque a FortiGate bloqueia a conta.
2. **Failover sequencial:** testar um link por vez (só TCP/TLS, sem senha) e
   mandar a senha apenas ao primeiro que responder.
3. **Certificado fixado:** na primeira vez, registrar o SHA-256. Se mudar,
   perguntar antes de seguir, com o padrão "cancelar". O OpenConnect recebe
   sempre `--servercert pin-sha256:...`. Atenção ao bug antigo: a variável com o
   resultado da checagem (`new`/`ok`) **não** pode sobrescrever o pin.
4. **Token só quando pedido.** "Cancelar" no token encerra a conexão na hora, sem
   travar a interface.
5. **A interface nunca roda como root/administrador.** No Linux, a parte root é o
   helper via `pkexec`; no Windows, o serviço.
6. **O app confere que o pipe é do serviço:** o dono do pipe precisa ser SYSTEM
   (`S-1-5-18`) antes de mandar qualquer coisa. Senão, recusa com mensagem de
   segurança (há teste negativo no CI).
7. **Nada sensível no log nem no diagnóstico:** senha e token nunca. O
   diagnóstico troca IPs, servidores, usuários, nomes de conexão e hashes por
   marcadores (ver `test_diagnostics.py`).
8. **O status não mostra o IP** nem o endereço do servidor, só o nome da conexão
   e o número do link.
9. **Atualizações:** só aceitar arquivos de
   `https://github.com/verkombr/VerkomVPN/releases/download/`, conferir o
   SHA-256 contra o `SHA256SUMS` antes de executar ou instalar, e respeitar
   `check_updates` (privacidade, exigência da SignPath).
10. **Os pacotes nunca levam conexões, servidores, usuários ou senhas.** Os
    exemplos dos testes usam `exemplo.com` e `203.0.113.x`.
11. **Sem telemetria.**

## 6. Bibliotecas sugeridas (todas MIT/Apache)

`serde`/`serde_json` (configuração e pipe), `rustls` + `x509-parser` + `sha2` +
`base64` (certificado e pin), `ureq` com rustls (GitHub API), `regex`
(prompts), `nix` (pty no Linux), `windows` + `windows-service` (Windows),
`secret-service` (Linux), `ksni` / `tray-icon` (bandeja), `iced` (janela),
`directories` (pastas). Evite runtime assíncrono se threads e canais resolverem.

## 7. Ordem de trabalho

1. `core` + testes portados, rodando com `cargo test` no Linux.
2. App Linux usando o helper Python atual, com o `.deb` gerando
   `Architecture: amd64`. Testar contra o `fake_fortigate.py`.
3. Serviço do Windows + app Windows, com o `e2e_service.py` passando no CI
   (pipe, argumento malicioso recusado, porta recusada, senha byte a byte, dono
   do pipe).
4. Capturas da janela no CI, como hoje (`screenshots-*`), nos dois temas.
5. Só então trocar: o CI passa a publicar a versão Rust com a **mesma
   numeração** (ex.: 1.0.0), e o atualizador da versão Python instala por cima.

## 8. Critério de pronto

- `cargo test`, `cargo clippy -- -D warnings` e `cargo fmt --check` limpos.
- Todos os casos dos testes Python têm equivalente em Rust.
- O e2e do Windows e as capturas passam no CI.
- Atualizar da última versão Python preserva conexões, senhas, certificados e
  preferências (testar no Linux e no Windows).
- Nenhuma regra da seção 5 sem teste.
