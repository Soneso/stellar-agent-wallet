//! Typed previews of contract calls (SEP-48), and the SEPs a contract claims (SEP-47).
//!
//! Both results are for display and must not gate signing. They come from the
//! contract's own code, found through one RPC endpoint, and are not compared with
//! what the contract does.

#![deny(unsafe_code)]
#![warn(missing_docs)]
#![deny(clippy::missing_errors_doc)]
#![deny(clippy::missing_panics_doc)]
#![deny(clippy::needless_pass_by_value)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::panic)]

pub mod decode;
pub mod discovery;
pub mod error;
pub mod render;
pub mod spec;

pub use decode::{DecodedInvocation, decode_invoke_host_function};
pub use discovery::discover_claimed_seps;
pub use error::Sep48Error;
pub use render::{TypedPreview, render_typed_args};
pub use spec::fetch_contract_spec;
