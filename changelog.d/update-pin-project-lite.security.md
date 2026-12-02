- `pin-project-lite` moves from 0.2.17 to 0.2.19 in the lock. Its maintainer
  yanked every release from 0.2.14 to 0.2.18, because the `pin_project!` macro
  accepted forms that break the drop guarantee of pinned values or bypass the
  macro's own checks. No wallet crate calls the macro. It reaches the wallet
  through `tokio`, `hyper`, `reqwest`, `rmcp`, and other asynchronous
  dependencies, and the workspace builds with 0.2.19.
