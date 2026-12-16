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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{OFFLINE_RETRY, RECONNECT_DELAY};

    fn d(
        was_up: bool,
        persistent: bool,
        ever: bool,
        auth: bool,
        otp: bool,
        more: bool,
    ) -> Decision {
        decide_after_exit(was_up, persistent, ever, auth, otp, more)
    }

    #[test]
    fn next_link_before_auth() {
        assert_eq!(
            d(false, false, false, false, false, true),
            Decision::NextLink
        );
    }

    #[test]
    fn never_skip_link_after_token() {
        assert_eq!(
            d(false, false, false, false, true, true),
            Decision::Stop(StopReason::AfterOtp)
        );
    }

    #[test]
    fn wrong_password_stops() {
        assert_eq!(
            d(false, false, false, true, false, true),
            Decision::Stop(StopReason::Auth)
        );
    }

    #[test]
    fn persistent_reconnect() {
        assert_eq!(
            d(true, true, false, false, false, false),
            Decision::Reconnect(RECONNECT_DELAY)
        );
        assert_eq!(
            d(true, false, false, false, false, false),
            Decision::Stop(StopReason::Dropped)
        );
    }

    #[test]
    fn persistent_retry_when_all_links_fail() {
        assert_eq!(
            d(false, true, true, false, false, false),
            Decision::Retry(OFFLINE_RETRY)
        );
        assert_eq!(
            d(false, true, false, false, false, false),
            Decision::Stop(StopReason::Failed)
        );
    }
}
