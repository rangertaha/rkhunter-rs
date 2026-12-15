//! All checks, in report order.

pub mod accounts;
pub mod baseline;
pub mod hidden;
pub mod kernel;
pub mod rootkit;
pub mod ssh;
pub mod sudo;
pub mod system;

use crate::check::Check;

/// Every check, grouped by category in the order the report shows them.
pub fn all() -> Vec<Check> {
    let mut v = Vec::new();
    v.extend(baseline::checks());
    v.extend(hidden::checks());
    v.extend(rootkit::checks());
    v.extend(system::checks());
    v.extend(ssh::checks());
    v.extend(sudo::checks());
    v.extend(kernel::checks());
    v.extend(accounts::checks());
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn ids_are_unique_and_ordered() {
        let checks = all();
        let ids: BTreeSet<_> = checks.iter().map(|c| c.id).collect();
        assert_eq!(ids.len(), checks.len());
        for w in checks.windows(2) {
            assert!(
                w[0].category <= w[1].category,
                "{} before {}",
                w[0].id,
                w[1].id
            );
        }
        for c in &checks {
            assert!(
                c.id.chars()
                    .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
            );
            assert!(!c.description.is_empty() && !c.remediation.is_empty());
            assert!(!c.description.ends_with('.'));
            assert!(c.description.len() <= 76, "{} is too long", c.id);
        }
    }
}
