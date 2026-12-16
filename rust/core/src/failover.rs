//! Decisao de failover quando o processo da VPN termina sozinho.

/// O que fazer apos a saida do motor (equivalente a `decide_after_exit`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Tunel caiu: refazer o failover desde o link 1, apos `secs` segundos.
    Reconnect(u64),
    /// Link falhou antes de autenticar: tentar o proximo.
    NextLink,
    /// Nenhum link funcionou: tentar de novo apos `secs` segundos.
    Retry(u64),
    /// Encerrar.
    Stop(StopReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    Dropped,
    Auth,
    AfterOtp,
    Failed,
}

/// O que fazer quando o processo da VPN termina sozinho.
pub fn decide_after_exit(
    was_up: bool,
    persistent: bool,
    ever_connected: bool,
    auth_failed: bool,
    otp_prompted: bool,
    more_links: bool,
) -> Decision {
    use Decision::*;
    if was_up {
        return if persistent {
            Reconnect(super::RECONNECT_DELAY)
        } else {
            Stop(StopReason::Dropped)
        };
    }
    if auth_failed {
        return Stop(StopReason::Auth);
    }
    if otp_prompted {
        // o token ja foi pedido: trocar de link geraria outro token
        return Stop(StopReason::AfterOtp);
    }
    if more_links {
        return NextLink;
    }
    if persistent && ever_connected {
        return Retry(super::OFFLINE_RETRY);
    }
    Stop(StopReason::Failed)
}
