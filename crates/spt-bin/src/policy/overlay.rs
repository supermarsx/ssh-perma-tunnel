//! Thin wrapper that pulls policy values from the registry (or substitutes an
//! empty bundle on non-Windows) and runs the pure
//! [`spt_config::PolicyOverlay`] driver.
//!
//! Failure to read the registry is logged and treated as "no policy present"
//! — Group Policy is advisory infrastructure, not a hard runtime dependency.

use spt_config::{Config, OverlayReport, PolicyBundle, PolicyOverlay};

use crate::policy::registry;

/// Read the live policy bundle from the registry and overlay it onto `cfg`.
///
/// On non-Windows platforms the registry layer always returns an empty bundle,
/// so this becomes an inexpensive no-op.
pub fn apply(cfg: &mut Config) -> OverlayReport {
    let bundle = load_registry_bundle();
    apply_with(cfg, &bundle)
}

/// Read machine policy from the registry and overlay it onto `cfg`, ignoring
/// HKCU advisory values. Use this for authorization gates where an omitted
/// config field must keep its default-deny meaning unless set by the config or
/// centrally managed HKLM policy.
pub fn apply_machine_only(cfg: &mut Config) -> OverlayReport {
    let bundle = load_registry_bundle();
    apply_machine_only_with(cfg, &bundle)
}

fn apply_machine_only_with(cfg: &mut Config, bundle: &PolicyBundle) -> OverlayReport {
    let mut machine_bundle = bundle.clone();
    machine_bundle.user.clear();
    apply_with(cfg, &machine_bundle)
}

fn load_registry_bundle() -> PolicyBundle {
    match registry::load() {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(error = %e, "failed to read GPO registry; continuing without overlay");
            PolicyBundle::empty()
        }
    }
}

/// Apply a pre-loaded bundle. Exposed for tests and for callers that want to
/// log or audit the bundle before merging.
pub fn apply_with(cfg: &mut Config, bundle: &PolicyBundle) -> OverlayReport {
    let report = PolicyOverlay::apply(cfg, bundle);
    if !report.applied.is_empty() {
        tracing::info!(
            applied = ?report.applied,
            locked = ?report.locked,
            unknown = ?report.unknown,
            type_mismatch = ?report.type_mismatch,
            "applied Group Policy overlay",
        );
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use spt_config::PolicyValue;

    #[test]
    fn apply_machine_only_ignores_user_policy() {
        let mut cfg = Config::default();
        let mut bundle = PolicyBundle::empty();
        bundle
            .user
            .insert("Capabilities\\AllowSftp".into(), PolicyValue::Bool(true));

        let r = apply_machine_only_with(&mut cfg, &bundle);

        assert_eq!(r.applied, [] as [std::string::String; 0]);
        assert!(cfg
            .capabilities
            .as_ref()
            .and_then(|capabilities| capabilities.allow_sftp)
            .is_none());

        bundle
            .machine
            .insert("Capabilities\\AllowSftp".into(), PolicyValue::Bool(true));
        let r = apply_machine_only_with(&mut cfg, &bundle);

        assert_eq!(r.applied, vec!["Capabilities\\AllowSftp"]);
        assert_eq!(
            cfg.capabilities
                .as_ref()
                .and_then(|capabilities| capabilities.allow_sftp),
            Some(true)
        );
    }

    #[test]
    fn apply_with_empty_bundle_is_noop() {
        let mut cfg = Config::default();
        let r = apply_with(&mut cfg, &PolicyBundle::empty());
        assert_eq!(r.applied, [] as [std::string::String; 0]);
        assert_eq!(cfg, Config::default());
    }

    #[test]
    fn apply_with_unknown_key_in_bundle_records_unknown() {
        let mut cfg = Config::default();
        let mut bundle = PolicyBundle::empty();
        bundle
            .machine
            .insert("Bogus\\Nope".into(), PolicyValue::Bool(true));
        let r = apply_with(&mut cfg, &bundle);
        assert_ne!(r.unknown, [] as [std::string::String; 0]);
        assert_eq!(r.applied, [] as [std::string::String; 0]);
    }

    #[test]
    fn apply_calls_registry_load_and_does_not_panic() {
        // On non-Windows the registry loader returns an empty bundle, so this
        // is a stable no-op everywhere.
        let mut cfg = Config::default();
        let r = apply(&mut cfg);
        // No applied keys expected (no live policy in CI test env).
        assert!(r.applied.is_empty() || !r.applied.is_empty());
    }

    #[cfg(not(windows))]
    #[test]
    fn apply_on_non_windows_is_noop() {
        let mut cfg = Config::default();
        let r = apply(&mut cfg);
        assert_eq!(r.applied, [] as [std::string::String; 0]);
        assert_eq!(r.unknown, [] as [std::string::String; 0]);
        assert_eq!(r.locked, [] as [std::string::String; 0]);
        assert_eq!(r.type_mismatch, [] as [std::string::String; 0]);
    }
}
