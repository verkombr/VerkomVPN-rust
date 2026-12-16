//! Parse da linha de comando, fiel a `main()` de `windows/service.py`:
//! os flags sao conferidos por PRESENCA, nessa ordem (selftest tem
//! prioridade sobre install, install sobre stop, stop sobre uninstall) —
//! `if "--selftest" in argv: ...`.

/// O que o binario deve fazer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    /// Sem args: roda como servico (o SCM chama o executavel sem nada).
    RunService,
    /// Registra (inicio automatico, LocalSystem) e inicia.
    Install,
    /// Para o servico (usado antes de atualizar).
    Stop,
    /// Para e remove o registro.
    Uninstall,
    /// Autoteste (CI): pipe, dono SYSTEM e runner por pipes.
    Selftest,
}

pub fn parse(args: &[String]) -> Result<Command, String> {
    let has = |f: &str| args.iter().any(|a| a == f);
    if has("--selftest") {
        Ok(Command::Selftest)
    } else if has("--install") {
        Ok(Command::Install)
    } else if has("--stop") {
        Ok(Command::Stop)
    } else if has("--uninstall") {
        Ok(Command::Uninstall)
    } else if args.is_empty() {
        Ok(Command::RunService)
    } else {
        Err(format!("argumento desconhecido: {}", args.join(" ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(args: &[&str]) -> Vec<String> {
        args.iter().map(|a| a.to_string()).collect()
    }

    #[test]
    fn no_args_runs_the_service() {
        assert_eq!(parse(&s(&[])), Ok(Command::RunService));
    }

    #[test]
    fn each_flag_maps_to_its_command() {
        assert_eq!(parse(&s(&["--install"])), Ok(Command::Install));
        assert_eq!(parse(&s(&["--stop"])), Ok(Command::Stop));
        assert_eq!(parse(&s(&["--uninstall"])), Ok(Command::Uninstall));
        assert_eq!(parse(&s(&["--selftest"])), Ok(Command::Selftest));
    }

    #[test]
    fn selftest_wins_over_install_like_python() {
        // `if "--selftest" in argv` vem antes de `if "--install" in argv`
        assert_eq!(
            parse(&s(&["--install", "--selftest"])),
            Ok(Command::Selftest)
        );
        assert_eq!(
            parse(&s(&["--selftest", "--install"])),
            Ok(Command::Selftest)
        );
        assert_eq!(parse(&s(&["--stop", "--install"])), Ok(Command::Install));
    }

    #[test]
    fn flag_among_junk_still_wins() {
        // Python: `in argv` — a presenca basta, mesmo com extras
        assert_eq!(parse(&s(&["--stop", "--x"])), Ok(Command::Stop));
    }

    #[test]
    fn unknown_args_rejected() {
        assert!(parse(&s(&["--help"])).is_err());
        assert!(parse(&s(&["install"])).is_err()); // so' a forma com travessao
    }
}
