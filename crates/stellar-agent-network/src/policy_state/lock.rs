//! Re-exports the window-state lock shared with policy pin operations.
//! [`stellar_agent_core::policy::state_lock`] defines its scope, shared and
//! exclusive guards, and immediate or retrying acquisition.

pub use stellar_agent_core::policy::state_lock::{StateLockError, WindowStoreLock};
