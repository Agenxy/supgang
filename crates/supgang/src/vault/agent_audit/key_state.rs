//! Which sealed policy of an agent key is in force, replayed from the audit.

use std::collections::BTreeMap;

use super::{Action, VaultError};

/// Purpose, key fingerprint and policy digest, as the audit records them.
pub(super) type KeyRef = (String, String, String);

/// How far one policy of one key has come.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vault) enum KeyState {
    /// A remote creation is reserved but not committed.
    CreationPending,
    /// The key signs under this policy.
    Active,
    /// A shorter member list is reserved but not committed.
    LimitPending,
    /// A shorter member list replaced this policy for good.
    Retired,
}

pub(super) enum KeyEvent {
    Reserved { key: KeyRef, remote: bool },
    Activated(KeyRef),
    LimitReserved(KeyRef),
    LimitActivated(KeyRef),
}

/// A key whose change is reserved but not activated.
pub(super) struct Unfinished<'a> {
    pub(super) purpose: &'a str,
    pub(super) fingerprint: &'a str,
    pub(super) activation: Action,
}

/// Every policy the audit knows, by key.
#[derive(Default)]
pub(super) struct KeyStates(BTreeMap<KeyRef, KeyState>);

impl KeyStates {
    pub(super) fn get(&self, key: &KeyRef) -> Option<KeyState> {
        self.0.get(key).copied()
    }

    /// The policies of the key that `key` names, by digest.
    pub(super) fn of_key(&self, key: &KeyRef) -> impl Iterator<Item = (&str, KeyState)> {
        self.0
            .iter()
            .filter(|(known, _)| same_key(known, key))
            .map(|(known, state)| (known.2.as_str(), *state))
    }

    /// Each key with a change that is reserved but not activated, and the
    /// longest record that may still finish it. One activation finishes a key,
    /// however many changes it has.
    pub(super) fn unfinished(&self) -> Vec<Unfinished<'_>> {
        let mut keys: Vec<Unfinished<'_>> = Vec::new();
        for ((purpose, fingerprint, _), state) in &self.0 {
            let activation = match state {
                KeyState::CreationPending => Action::CreateActivated,
                KeyState::LimitPending => Action::LimitActivated,
                KeyState::Active | KeyState::Retired => continue,
            };
            match keys.last_mut() {
                Some(last) if last.purpose == purpose && last.fingerprint == fingerprint => {
                    if matches!(activation, Action::CreateActivated) {
                        last.activation = activation;
                    }
                }
                _ => keys.push(Unfinished {
                    purpose,
                    fingerprint,
                    activation,
                }),
            }
        }
        keys
    }

    /// Applies one event, or refuses one that cannot follow what came before.
    /// Appending and replaying both use this, so neither accepts a record that
    /// the other would not.
    pub(super) fn apply(&mut self, event: KeyEvent) -> Result<(), VaultError> {
        match event {
            KeyEvent::Reserved { key, remote } => {
                // A limited key never gets another policy by creation.
                if self.get(&key).is_some() || self.has(&key, KeyState::Retired) {
                    return Err(VaultError::AgentAudit);
                }
                let state = if remote {
                    KeyState::CreationPending
                } else {
                    KeyState::Active
                };
                self.0.insert(key, state);
            }
            KeyEvent::Activated(key) => {
                if self.get(&key) != Some(KeyState::CreationPending) {
                    return Err(VaultError::AgentAudit);
                }
                self.0.insert(key, KeyState::Active);
            }
            KeyEvent::LimitReserved(key) => {
                if !self.has(&key, KeyState::Active)
                    || !matches!(self.get(&key), None | Some(KeyState::CreationPending))
                {
                    return Err(VaultError::AgentAudit);
                }
                self.0.insert(key, KeyState::LimitPending);
            }
            KeyEvent::LimitActivated(key) => {
                if self.get(&key) != Some(KeyState::LimitPending) {
                    return Err(VaultError::AgentAudit);
                }
                // Unfinished changes are forgotten, not retired: a later,
                // shorter list may be one of them.
                self.0.retain(|known, state| {
                    !same_key(known, &key) || matches!(state, KeyState::Active | KeyState::Retired)
                });
                for (known, state) in &mut self.0 {
                    if same_key(known, &key) {
                        *state = KeyState::Retired;
                    }
                }
                self.0.insert(key, KeyState::Active);
            }
        }
        Ok(())
    }

    fn has(&self, key: &KeyRef, wanted: KeyState) -> bool {
        self.of_key(key).any(|(_, state)| state == wanted)
    }
}

fn same_key(left: &KeyRef, right: &KeyRef) -> bool {
    left.0 == right.0 && left.1 == right.1
}
