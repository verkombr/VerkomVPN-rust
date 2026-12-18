; Instalador da VERSAO DE TESTE do VerkomVPN em Rust (Inno Setup 6).
;
; Convive com o VerkomVPN (Python) instalado: outro AppId, outra pasta,
; outro executavel (VerkomVPN-Rust.exe), outro servico (VerkomVPNRustTeste,
; pipe \\.\pipe\VerkomVPN-Rust-Teste) e outra pasta de configuracao
; (%APPDATA%\VerkomVPN-Rust-Teste, comeca com uma COPIA da config da Python).
; Nao se atualiza sozinho. Desinstalar remove o servico e os arquivos.
;
; Gerado pelo CI:
;   ISCC /DAppVersion=x.y.z /DStageDir=... /DOutputDir=... installer-teste.iss

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef StageDir
  #define StageDir "..\..\build\windows\stage-teste"
#endif
#ifndef OutputDir
  #define OutputDir "..\..\dist"
#endif

[Setup]
AppId={{730095B4-2157-4A8B-BD60-085448332FCB}
AppName=VerkomVPN Rust (teste)
AppVersion={#AppVersion}
AppVerName=VerkomVPN Rust (teste) {#AppVersion}
AppPublisher=Verkom
AppPublisherURL=https://github.com/verkombr/VerkomVPN-rust
DefaultDirName={autopf}\VerkomVPN Rust Teste
DefaultGroupName=VerkomVPN Rust (teste)
DisableProgramGroupPage=yes
DisableDirPage=auto
OutputDir={#OutputDir}
OutputBaseFilename=VerkomVPN-Rust-Teste-Setup-{#AppVersion}
SetupIconFile=verkomvpn.ico
UninstallDisplayIcon={app}\verkomvpn.ico
UninstallDisplayName=VerkomVPN Rust (teste)
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
CloseApplications=no

[Languages]
Name: "ptbr"; MessagesFile: "compiler:Languages\BrazilianPortuguese.isl"

[Tasks]
Name: "desktopicon"; Description: "Criar atalho na área de trabalho"

[Files]
Source: "{#StageDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\VerkomVPN Rust (teste)"; Filename: "{app}\VerkomVPN-Rust.exe"; IconFilename: "{app}\verkomvpn.ico"
Name: "{autodesktop}\VerkomVPN Rust (teste)"; Filename: "{app}\VerkomVPN-Rust.exe"; IconFilename: "{app}\verkomvpn.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\service\VerkomVPN-Rust-Service.exe"; Parameters: "--install"; \
    StatusMsg: "Registrando o serviço VerkomVPN Rust (teste)..."; Flags: runhidden waituntilterminated
Filename: "{app}\VerkomVPN-Rust.exe"; Description: "Abrir o VerkomVPN Rust (teste)"; \
    Flags: nowait postinstall runasoriginaluser skipifsilent

[UninstallRun]
; so' o executavel da versao de teste (o VerkomVPN.exe da Python fica aberto)
Filename: "{sys}\taskkill.exe"; Parameters: "/IM VerkomVPN-Rust.exe /F"; \
    Flags: runhidden waituntilterminated; RunOnceId: "FecharApp"
Filename: "{app}\service\VerkomVPN-Rust-Service.exe"; Parameters: "--uninstall"; \
    Flags: runhidden waituntilterminated; RunOnceId: "RemoverServico"

[UninstallDelete]
; log do servico de teste (a config do usuario fica, como no app normal)
Type: filesandordirs; Name: "{commonappdata}\VerkomVPN-Rust-Teste"

[Code]
// Reinstalar por cima: fecha o app de teste e para o servico de teste.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
  Svc: String;
begin
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM VerkomVPN-Rust.exe /F', '', SW_HIDE,
       ewWaitUntilTerminated, ResultCode);
  Svc := ExpandConstant('{app}\service\VerkomVPN-Rust-Service.exe');
  if FileExists(Svc) then
    Exec(Svc, '--stop', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := '';
end;
