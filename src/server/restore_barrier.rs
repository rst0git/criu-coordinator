// SPDX-License-Identifier: Apache-2.0
use std::{
    collections::BTreeSet,
    sync::{Condvar, Mutex},
    time::{Duration, Instant},
};

/// All callers for a restore attempt keep the same membership and outcome.
pub(super) struct RestoreBarrier {
    members: BTreeSet<String>,
    deadline: Instant,
    state: Mutex<State>,
    changed: Condvar,
}

#[derive(Default)]
struct State {
    arrived: BTreeSet<String>,
    outcome: Option<bool>,
}

impl RestoreBarrier {
    pub(super) fn new(members: BTreeSet<String>, timeout: Duration) -> Self {
        Self {
            members,
            deadline: Instant::now() + timeout,
            state: Mutex::new(State::default()),
            changed: Condvar::new(),
        }
    }

    pub(super) fn wait(&self, member: &str, members: &BTreeSet<String>) -> bool {
        let mut state = self.state.lock().unwrap();
        if !self.members.contains(member) || members != &self.members {
            if state.outcome.is_none() {
                state.outcome = Some(false);
                self.changed.notify_all();
            }
            return false;
        }
        state.arrived.insert(member.to_owned());
        while state.outcome.is_none() {
            let remaining = self.deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() || state.arrived == self.members {
                state.outcome = Some(!remaining.is_zero());
                self.changed.notify_all();
            } else {
                state = self.changed.wait_timeout(state, remaining).unwrap().0;
            }
        }
        state.outcome == Some(true)
    }

    pub(super) fn expired(&self, retention: Duration) -> bool {
        Instant::now().saturating_duration_since(self.deadline) > retention
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arrivals_are_distinct_and_the_outcome_is_replayable() {
        let members = BTreeSet::from(["a".into(), "b".into()]);
        let barrier = RestoreBarrier::new(members.clone(), Duration::from_secs(2));
        std::thread::scope(|s| {
            let first = s.spawn(|| barrier.wait("a", &members));
            let retry = s.spawn(|| barrier.wait("a", &members));
            assert!(barrier.wait("b", &members));
            assert!(first.join().unwrap() && retry.join().unwrap());
        });
        assert!(barrier.wait("a", &members));
    }

    #[test]
    fn missing_member_or_roster_mismatch_aborts() {
        let members = BTreeSet::from(["a".into(), "b".into()]);
        let barrier = RestoreBarrier::new(members.clone(), Duration::ZERO);
        assert!(!barrier.wait("a", &members));
        assert!(!barrier.wait("b", &members));
        let barrier = RestoreBarrier::new(members.clone(), Duration::from_secs(2));
        assert!(!barrier.wait("a", &BTreeSet::from(["a".into()])));
        assert!(!barrier.wait("b", &members));
    }
}
