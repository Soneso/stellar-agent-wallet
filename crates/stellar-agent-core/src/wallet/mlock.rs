//! [`LockedSeed`]: one seed and its signing key in a page locked in RAM.

use zeroize::Zeroize;

use super::{config::MlockRequired, error::WalletLifecycleError};

// Locks cover whole pages and do not nest, so unlocking one seed would unlock
// any other seed on its page. An allocation of its own, aligned to 64 KiB,
// keeps each seed alone on pages of 4, 16, and 64 KiB.
const SEED_PAGE_ALIGN: usize = 65536;

use allocation::{HeapSeedPage, SeedPage};

// The page is built in place. Building it by value would put a 64 KiB aligned
// object on the stack, which can step past the probed guard page on Windows x64.
#[allow(
    unsafe_code,
    reason = "in-place allocation and ownership of the seed page"
)]
mod allocation {
    use std::alloc::{Layout, alloc_zeroed, dealloc, handle_alloc_error};
    use std::mem::MaybeUninit;
    use std::ops::{Deref, DerefMut};
    use std::ptr::NonNull;

    use zeroize::Zeroize;

    #[repr(C, align(65536))]
    pub(super) struct SeedPage {
        pub(super) seed: [u8; 32],
        pub(super) key: Option<ed25519_dalek::SigningKey>,
    }

    pub(super) struct HeapSeedPage(NonNull<SeedPage>);

    impl HeapSeedPage {
        pub(super) fn new() -> Self {
            let layout = Layout::new::<SeedPage>();
            // SAFETY: the layout has nonzero size and the required alignment.
            let raw = unsafe { alloc_zeroed(layout) }.cast::<SeedPage>();
            let Some(page) = NonNull::new(raw) else {
                handle_alloc_error(layout);
            };
            // SAFETY: this allocation has space for both fields. Write them
            // without referencing an uninitialized page or assuming that zero
            // bytes represent None. No SeedPage value is built on the stack.
            unsafe {
                std::ptr::addr_of_mut!((*raw).seed).write([0; 32]);
                std::ptr::addr_of_mut!((*raw).key).write(None);
            }
            Self(page)
        }
    }

    impl Deref for HeapSeedPage {
        type Target = SeedPage;

        fn deref(&self) -> &SeedPage {
            // SAFETY: the owner holds a live, initialized, aligned page. The
            // shared borrow cannot outlive this owner or mutate the page.
            unsafe { self.0.as_ref() }
        }
    }

    impl DerefMut for HeapSeedPage {
        fn deref_mut(&mut self) -> &mut SeedPage {
            // SAFETY: the owner is unique and the exclusive borrow prevents
            // any other access to its live, initialized, aligned page.
            unsafe { self.0.as_mut() }
        }
    }

    impl Drop for HeapSeedPage {
        fn drop(&mut self) {
            self.deref_mut().zeroize();
            // SAFETY: the uniquely owned page remains initialized after zeroizing.
            // Run field destructors before wiping and freeing its allocation.
            unsafe { std::ptr::drop_in_place(self.0.as_ptr()) };
            let layout = Layout::new::<SeedPage>();
            // SAFETY: the key has been dropped and the seed cleared. The
            // uniquely owned allocation remains live for layout.size() bytes.
            // MaybeUninit includes padding without reading uninitialized bytes.
            // No typed reference is used after wiping the complete allocation.
            unsafe {
                std::slice::from_raw_parts_mut(
                    self.0.as_ptr().cast::<MaybeUninit<u8>>(),
                    layout.size(),
                )
                .zeroize();
                dealloc(self.0.as_ptr().cast(), layout);
            }
        }
    }

    // SAFETY: ownership is unique; moving the owner transfers only its pointer.
    // SeedPage is Send, and allocation/deallocation are not thread-affine.
    unsafe impl Send for HeapSeedPage {}
    // SAFETY: shared access exposes only &SeedPage, which is Sync. Mutation
    // and destruction require exclusive ownership.
    unsafe impl Sync for HeapSeedPage {}

    const _: fn() = || {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<SeedPage>();
    };
}

// The lock covers the seed and the whole key slot with its padding, because the
// signing key is as secret as the seed. A shorter range could leave a part of the
// key on a page that can be swapped out.
const LOCKED_LEN: usize =
    std::mem::offset_of!(SeedPage, key) + std::mem::size_of::<Option<ed25519_dalek::SigningKey>>();

const _: () = assert!(std::mem::align_of::<SeedPage>() == SEED_PAGE_ALIGN);

// Setting the key slot to `None` clears the key only because the key type
// zeroizes on drop.
const _: fn() = || {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<ed25519_dalek::SigningKey>();
};

impl Zeroize for SeedPage {
    fn zeroize(&mut self) {
        self.key = None;
        self.seed.zeroize();
    }
}

fn seed_page_isolates(page_size: usize) -> bool {
    (LOCKED_LEN..=SEED_PAGE_ALIGN).contains(&page_size)
}

#[cfg(test)]
thread_local! {
    static SEEDS_COPIED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static KEYS_BUILT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static ZEROIZED_BEFORE_UNLOCK: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

#[cfg(any(test, feature = "test-helpers"))]
thread_local! {
    static LOCK_ATTEMPT: std::cell::Cell<Option<(usize, usize)>> = const { std::cell::Cell::new(None) };
    static FORCE_LOCK_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Make the next lock attempt on this thread fail like an OS refusal.
#[cfg(any(test, feature = "test-helpers"))]
pub fn force_lock_failure_for_test(on: bool) {
    FORCE_LOCK_FAILURE.set(on);
}

/// Pins the pages of the range at once, through `mlock(2)` or `VirtualLock`.
///
/// Nothing is deferred to the first access, so after a success the page is locked
/// before the seed is copied.
fn lock_region(addr: *const u8, len: usize) -> Result<region::LockGuard, region::Error> {
    #[cfg(any(test, feature = "test-helpers"))]
    LOCK_ATTEMPT.set(Some((addr as usize, len)));
    region::lock(addr, len)
}

fn copy_seed(slot: &mut [u8; 32], seed: &[u8; 32]) {
    #[cfg(test)]
    SEEDS_COPIED.set(SEEDS_COPIED.get() + 1);
    slot.copy_from_slice(seed);
}

fn build_key(seed: &[u8; 32]) -> ed25519_dalek::SigningKey {
    #[cfg(test)]
    KEYS_BUILT.set(KEYS_BUILT.get() + 1);
    ed25519_dalek::SigningKey::from_bytes(seed)
}

/// A seed and its signing key, alone in one page.
///
/// The page keeps its address when the value moves, so the lock keeps covering
/// it. Dropping the value clears the key and the seed, then unlocks the page,
/// then frees it, also during a panic unwind. Unlocking first would let the
/// seed reach swap.
///
/// The page is never locked when [`MlockRequired::False`] applied or
/// [`MlockRequired::Warn`] tolerated a failure.
pub struct LockedSeed {
    /// Clears itself once more and wipes the whole page before it is freed.
    home: HeapSeedPage,
    /// `None` when the page is not locked.
    guard: Option<region::LockGuard>,
    mlock_degradation: Option<MlockDegradation>,
    #[cfg(any(test, feature = "test-helpers"))]
    lock_target: Option<(usize, usize)>,
}

/// A lock failure that [`MlockRequired::Warn`] tolerated.
#[derive(Debug, Clone)]
pub struct MlockDegradation {
    /// The text of the lock failure.
    pub reason: String,
    /// The OS error number, or `None` when the failure carries none.
    pub errno: Option<i32>,
}

impl LockedSeed {
    /// Attempts the configured lock if enabled, then stores the seed and the
    /// signing key.
    ///
    /// The attempt comes first. After a successful lock, the page never holds a
    /// byte of the seed while it can be swapped out. After a refusal under
    /// [`MlockRequired::True`] there is nothing to clear. The caller clears
    /// `seed`.
    ///
    /// # Errors
    ///
    /// Returns [`WalletLifecycleError::MlockUnavailable`] under
    /// [`MlockRequired::True`] when the operating system refuses the lock or its
    /// pages are larger than [`SEED_PAGE_ALIGN`].
    pub(super) fn new(
        seed: &[u8; 32],
        required: MlockRequired,
        profile_name: &str,
    ) -> Result<Self, WalletLifecycleError> {
        Self::with_page_size(seed, required, profile_name, region::page::size())
    }

    /// [`LockedSeed::new`] with the page size as a parameter, for tests.
    fn with_page_size(
        seed: &[u8; 32],
        required: MlockRequired,
        profile_name: &str,
        page_size: usize,
    ) -> Result<Self, WalletLifecycleError> {
        let mut home = HeapSeedPage::new();
        let mut mlock_degradation = None;
        #[cfg(any(test, feature = "test-helpers"))]
        LOCK_ATTEMPT.set(None);
        let guard = match required {
            MlockRequired::False => None,
            MlockRequired::True | MlockRequired::Warn => {
                let addr = home.seed.as_ptr();
                #[cfg(any(test, feature = "test-helpers"))]
                let forced_failure = FORCE_LOCK_FAILURE.replace(false);
                #[cfg(not(any(test, feature = "test-helpers")))]
                let forced_failure = false;
                let result = if forced_failure {
                    Err(region::Error::SystemCall(std::io::Error::from(
                        std::io::ErrorKind::PermissionDenied,
                    )))
                } else if seed_page_isolates(page_size) {
                    lock_region(addr, LOCKED_LEN)
                } else {
                    Err(region::Error::InvalidParameter(
                        "page size exceeds seed alignment",
                    ))
                };
                match result {
                    Ok(guard) => Some(guard),
                    Err(err) => {
                        let reason = err.to_string();
                        let errno = extract_os_errno(&err);
                        if required == MlockRequired::True {
                            return Err(WalletLifecycleError::MlockUnavailable { reason, errno });
                        }
                        tracing::warn!(
                            profile = %profile_name,
                            reason = %reason,
                            errno = errno,
                            "wallet.mlock_failed: mlock unavailable; proceeding with unprotected memory (warn mode)."
                        );
                        mlock_degradation = Some(MlockDegradation {
                            reason,
                            errno: if errno == 0 { None } else { Some(errno) },
                        });
                        None
                    }
                }
            }
        };
        copy_seed(&mut home.seed, seed);
        home.key = Some(build_key(seed));
        Ok(Self {
            home,
            guard,
            mlock_degradation,
            #[cfg(any(test, feature = "test-helpers"))]
            lock_target: LOCK_ATTEMPT.get(),
        })
    }

    pub(super) fn mlock_degradation(&self) -> Option<&MlockDegradation> {
        self.mlock_degradation.as_ref()
    }

    /// Borrows the seed. No clock applies here; the owner decides how long.
    pub fn seed(&self) -> &[u8; 32] {
        &self.home.seed
    }

    /// Borrows the signing key. No clock applies here.
    ///
    /// # Panics
    ///
    /// Never in practice: construction fills the key slot.
    #[allow(
        clippy::expect_used,
        reason = "construction fills the key before publishing the home"
    )]
    pub fn signing_key(&self) -> &ed25519_dalek::SigningKey {
        self.home
            .key
            .as_ref()
            .expect("the live home holds its signing key")
    }

    /// Clears, unlocks, and frees the page now, as dropping the value does.
    pub fn dispose(self) {
        drop(self);
    }

    #[cfg(any(test, feature = "test-helpers"))]
    pub(super) fn lock_target(&self) -> Option<usize> {
        self.lock_target.map(|(start, _)| start)
    }

    #[cfg(any(test, feature = "test-helpers"))]
    pub(super) fn lock_len(&self) -> Option<usize> {
        self.lock_target.map(|(_, len)| len)
    }

    /// Unlocks the page. The caller clears it first.
    fn release_lock(&mut self) {
        #[cfg(test)]
        ZEROIZED_BEFORE_UNLOCK.set(Some(
            self.home.seed.iter().all(|byte| *byte == 0) && self.home.key.is_none(),
        ));
        drop(self.guard.take());
    }
}

impl Drop for LockedSeed {
    fn drop(&mut self) {
        self.home.zeroize();
        self.release_lock();
    }
}

/// The OS error number of `err`, or `0` when it carries none.
fn extract_os_errno(err: &region::Error) -> i32 {
    if let region::Error::SystemCall(io_err) = err {
        io_err.raw_os_error().unwrap_or(0)
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test-only")]
    #![allow(clippy::panic, reason = "test-only panic injection")]
    #![allow(clippy::print_stderr, reason = "test-only skip-notification")]
    use super::*;

    const TEST_SEED: [u8; 32] = [
        0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x11, 0x22,
    ];

    // 2 MiB thread stack gives headroom well above the largest 61_440-byte
    // alignment-sweep frame so only an unintended 64 KiB SeedPage stack
    // temporary can skip a Windows guard page.
    const STACK_SWEEP_THREAD_STACK_BYTES: usize = 2 * 1024 * 1024;

    /// Vary the live caller frame across a 64 KiB alignment period. Each
    /// thread starts with untouched stack below that frame, so Windows x64
    /// catches an over-aligned stack temporary that skips the guard page.
    #[test]
    fn fresh_threads_allocate_seed_pages_at_every_stack_offset() {
        #[inline(never)]
        fn at_offset<const BYTES: usize>() {
            let mut used_stack = [0_u8; BYTES];
            std::hint::black_box(&mut used_stack);
            let locked = LockedSeed::new(&TEST_SEED, MlockRequired::False, "fresh-stack").unwrap();
            assert_eq!(locked.seed(), &TEST_SEED);
            assert_eq!(locked.signing_key().to_bytes(), TEST_SEED);
            assert_eq!(locked.seed().as_ptr() as usize % SEED_PAGE_ALIGN, 0);
            drop(locked);
            std::hint::black_box(&mut used_stack);
        }

        let offsets: [fn(); 16] = [
            at_offset::<0>,
            at_offset::<4096>,
            at_offset::<8192>,
            at_offset::<12288>,
            at_offset::<16384>,
            at_offset::<20480>,
            at_offset::<24576>,
            at_offset::<28672>,
            at_offset::<32768>,
            at_offset::<36864>,
            at_offset::<40960>,
            at_offset::<45056>,
            at_offset::<49152>,
            at_offset::<53248>,
            at_offset::<57344>,
            at_offset::<61440>,
        ];
        for offset in offsets {
            std::thread::Builder::new()
                .stack_size(STACK_SWEEP_THREAD_STACK_BYTES)
                .spawn(offset)
                .unwrap()
                .join()
                .unwrap();
        }
    }

    #[test]
    fn the_signing_key_lives_in_the_locked_home() {
        use ed25519_dalek::Signer;
        let locked = LockedSeed::new(&TEST_SEED, MlockRequired::Warn, "test").unwrap();
        let key = locked.signing_key();
        let start = locked.lock_target().unwrap();
        let address = std::ptr::from_ref(key) as usize;
        assert!(address >= start && address + std::mem::size_of_val(key) <= start + LOCKED_LEN);
        assert_eq!(
            key.sign(b"payload"),
            ed25519_dalek::SigningKey::from_bytes(&TEST_SEED).sign(b"payload")
        );
    }

    #[test]
    fn the_lock_covers_the_key_slot() {
        let locked = LockedSeed::new(&TEST_SEED, MlockRequired::Warn, "test").unwrap();
        assert_eq!(locked.lock_len(), Some(LOCKED_LEN));
    }

    #[test]
    fn a_required_lock_failure_builds_no_key() {
        KEYS_BUILT.set(0);
        SEEDS_COPIED.set(0);
        force_lock_failure_for_test(true);
        assert!(matches!(
            LockedSeed::new(&TEST_SEED, MlockRequired::True, "test"),
            Err(WalletLifecycleError::MlockUnavailable { .. })
        ));
        assert_eq!(KEYS_BUILT.get(), 0);
        assert_eq!(SEEDS_COPIED.get(), 0);
        let locked = LockedSeed::new(&TEST_SEED, MlockRequired::Warn, "test").unwrap();
        assert_eq!(KEYS_BUILT.get(), 1);
        assert_eq!(SEEDS_COPIED.get(), 1);
        assert_eq!(locked.signing_key().to_bytes(), TEST_SEED);
    }

    // ── MlockRequired::False ─────────────────────────────────────────────────

    #[test]
    fn false_mode_succeeds_without_lock() {
        // MlockRequired::False must always succeed regardless of rlimit.
        let locked = LockedSeed::new(&TEST_SEED, MlockRequired::False, "test-profile").unwrap();
        assert_eq!(locked.seed(), &TEST_SEED);
        assert!(locked.guard.is_none(), "False mode must not hold a guard");
        locked.dispose();
    }

    // ── Panic-safety regression ──────────────────────────────────────────────

    #[test]
    fn drop_runs_on_panic_unwind() {
        ZEROIZED_BEFORE_UNLOCK.set(None);
        let result = std::panic::catch_unwind(|| {
            let _locked = LockedSeed::new(&TEST_SEED, MlockRequired::False, "test").unwrap();
            panic!("injected panic for drop-on-unwind test");
        });
        assert!(result.is_err());
        assert_eq!(ZEROIZED_BEFORE_UNLOCK.get(), Some(true));
    }

    // ── Error type correctness ───────────────────────────────────────────────

    #[test]
    fn mlock_unavailable_errno_extraction() {
        // Construct a region::Error::SystemCall wrapping an io::Error with a
        // known raw_os_error and verify extract_os_errno returns it.
        let io_err = std::io::Error::from_raw_os_error(12); // ENOMEM
        let region_err = region::Error::SystemCall(io_err);
        assert_eq!(extract_os_errno(&region_err), 12);
    }

    #[test]
    fn invalid_parameter_errno_is_zero() {
        // region::Error::InvalidParameter has no errno: should return 0.
        // The variant takes a &'static str parameter (per error.rs:19).
        let region_err: region::Error = region::Error::InvalidParameter("size");
        assert_eq!(extract_os_errno(&region_err), 0);
    }

    // ── extract_os_errno when raw_os_error is None ───────────────────────────

    #[test]
    fn syscall_error_without_raw_os_error_returns_zero() {
        // std::io::Error::new with a kind that has no OS error code produces
        // an io::Error whose raw_os_error() returns None.  extract_os_errno
        // must fall back to 0.
        let io_err = std::io::Error::other("no errno here");
        let region_err = region::Error::SystemCall(io_err);
        assert_eq!(
            extract_os_errno(&region_err),
            0,
            "io::Error without raw_os_error must produce errno 0"
        );
    }

    // ── seed content is preserved exactly ────────────────────────────────────

    #[test]
    fn seed_content_preserved_exactly_for_all_zero_seed() {
        let all_zeros = [0u8; 32];
        let locked = LockedSeed::new(&all_zeros, MlockRequired::False, "test").unwrap();
        assert_eq!(
            locked.seed(),
            &all_zeros,
            "all-zero seed must be preserved verbatim"
        );
        locked.dispose();
    }

    #[test]
    fn seed_content_preserved_exactly_for_all_ones_seed() {
        let all_ff = [0xFFu8; 32];
        let locked = LockedSeed::new(&all_ff, MlockRequired::False, "test").unwrap();
        assert_eq!(
            locked.seed(),
            &all_ff,
            "all-0xFF seed must be preserved verbatim"
        );
        locked.dispose();
    }

    #[test]
    fn seed_content_preserved_for_ascending_byte_pattern() {
        let seed: [u8; 32] = core::array::from_fn(|i| i as u8);
        let locked = LockedSeed::new(&seed, MlockRequired::False, "test").unwrap();
        assert_eq!(
            locked.seed(),
            &seed,
            "ascending byte pattern must be preserved verbatim"
        );
        locked.dispose();
    }

    // ── MlockRequired::Warn guard state ─────────────────────────────────────

    /// In Warn mode the guard is either Some (mlock succeeded) or None (mlock
    /// failed but we proceeded).  In both cases `seed()` must return the
    /// original bytes.
    #[test]
    fn warn_mode_seed_bytes_available_regardless_of_mlock_outcome() {
        let locked = LockedSeed::new(&TEST_SEED, MlockRequired::Warn, "test-profile").unwrap();
        // The seed must be readable regardless of whether mlock succeeded or not.
        assert_eq!(
            locked.seed(),
            &TEST_SEED,
            "seed must be readable in Warn mode regardless of mlock outcome"
        );
        locked.dispose();
    }

    // ── Multiple seeds sequentially do not interfere ─────────────────────────

    #[test]
    fn sequential_locked_seeds_do_not_share_state() {
        let seed_a: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(3));
        let seed_b: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(7));

        let la = LockedSeed::new(&seed_a, MlockRequired::False, "profile-a").unwrap();
        let lb = LockedSeed::new(&seed_b, MlockRequired::False, "profile-b").unwrap();

        assert_eq!(
            la.seed(),
            &seed_a,
            "seed A must not be contaminated by seed B"
        );
        assert_eq!(
            lb.seed(),
            &seed_b,
            "seed B must not be contaminated by seed A"
        );

        la.dispose();
        lb.dispose();
    }

    // ── MlockRequired::True: guard is Some when OS grants the lock ───────────

    /// When `MlockRequired::True` and the OS grants `mlock`, the guard must be
    /// `Some`.  On environments where mlock is unavailable (CI without
    /// RLIMIT_MEMLOCK), skip the guard assertion rather than fail the test.
    #[test]
    fn true_mode_guard_is_some_when_mlock_succeeds() {
        let result = LockedSeed::new(&TEST_SEED, MlockRequired::True, "test-profile");
        match result {
            Ok(locked) => {
                assert!(
                    locked.guard.is_some(),
                    "True mode must hold a LockGuard when mlock succeeds"
                );
                assert_eq!(
                    locked.seed(),
                    &TEST_SEED,
                    "seed must be readable when mlock succeeds"
                );
                locked.dispose();
            }
            Err(WalletLifecycleError::MlockUnavailable { errno, .. }) => {
                // mlock unavailable in this environment; guard assertion skipped.
                eprintln!("mlock unavailable (errno {errno}); skipping guard assertion");
            }
            Err(other) => panic!("unexpected error variant: {other:?}"),
        }
    }

    // ── WalletLifecycleError display ─────────────────────────────────────────

    #[test]
    fn mlock_unavailable_error_display_contains_reason_and_errno() {
        let err = WalletLifecycleError::MlockUnavailable {
            reason: "resource temporarily unavailable".to_owned(),
            errno: 11,
        };
        let display = format!("{err}");
        assert!(
            display.contains("resource temporarily unavailable"),
            "display must contain reason: {display}"
        );
        assert!(
            display.contains("11"),
            "display must contain errno: {display}"
        );
    }

    #[test]
    fn the_lock_target_is_the_address_seed_returns() {
        fn returned(seed: LockedSeed) -> LockedSeed {
            seed
        }
        let locked = LockedSeed::new(&TEST_SEED, MlockRequired::Warn, "test").unwrap();
        let address = locked.seed().as_ptr() as usize;
        let key_address = std::ptr::from_ref(locked.signing_key()) as usize;
        assert_eq!(locked.lock_target(), Some(address));
        let mut values = Vec::new();
        values.push(locked);
        assert_eq!(values[0].seed().as_ptr() as usize, address);
        assert_eq!(
            std::ptr::from_ref(values[0].signing_key()) as usize,
            key_address
        );
        assert_eq!(values[0].lock_target(), Some(address));
        let boxed = Box::new(values.pop().unwrap());
        assert_eq!(boxed.seed().as_ptr() as usize, address);
        assert_eq!(
            std::ptr::from_ref(boxed.signing_key()) as usize,
            key_address
        );
        assert_eq!(boxed.lock_target(), Some(address));
        let returned = returned(*boxed);
        assert_eq!(returned.seed().as_ptr() as usize, address);
        assert_eq!(
            std::ptr::from_ref(returned.signing_key()) as usize,
            key_address
        );
        assert_eq!(returned.lock_target(), Some(address));
    }

    #[test]
    fn drop_clears_the_key_and_the_seed_before_unlock() {
        ZEROIZED_BEFORE_UNLOCK.set(None);
        let locked = LockedSeed::new(&TEST_SEED, MlockRequired::Warn, "test").unwrap();
        assert!(locked.home.key.is_some());
        drop(locked);
        assert_eq!(ZEROIZED_BEFORE_UNLOCK.get(), Some(true));
    }

    #[test]
    fn dispose_zeroizes_before_it_unlocks() {
        ZEROIZED_BEFORE_UNLOCK.set(None);
        LockedSeed::new(&TEST_SEED, MlockRequired::False, "test")
            .unwrap()
            .dispose();
        assert_eq!(ZEROIZED_BEFORE_UNLOCK.get(), Some(true));
    }

    #[test]
    fn seed_pages_do_not_share_a_page() {
        let a = LockedSeed::new(&TEST_SEED, MlockRequired::False, "a").unwrap();
        let b = LockedSeed::new(&TEST_SEED, MlockRequired::False, "b").unwrap();
        let a = a.seed().as_ptr() as usize;
        let b = b.seed().as_ptr() as usize;
        assert_eq!(SEED_PAGE_ALIGN, 65536);
        assert_eq!(a % SEED_PAGE_ALIGN, 0);
        assert_eq!(b % SEED_PAGE_ALIGN, 0);
        assert!(a.abs_diff(b) >= SEED_PAGE_ALIGN);
    }

    #[test]
    fn seed_page_isolates_up_to_its_alignment() {
        for size in [4096, 16384, 65536] {
            assert!(seed_page_isolates(size));
        }
        assert!(!seed_page_isolates(131072));
        assert!(!seed_page_isolates(LOCKED_LEN - 1));
    }

    #[test]
    fn a_page_larger_than_the_home_refuses_or_degrades() {
        let oversized = SEED_PAGE_ALIGN * 2;
        match LockedSeed::with_page_size(&TEST_SEED, MlockRequired::True, "test", oversized) {
            Err(WalletLifecycleError::MlockUnavailable { reason, errno }) => {
                assert_eq!(
                    reason,
                    "Invalid parameter value: page size exceeds seed alignment"
                );
                assert_eq!(errno, 0);
            }
            Err(other) => panic!("unexpected error variant: {other:?}"),
            Ok(_) => panic!("True mode must refuse a page larger than the home"),
        }

        let warned =
            LockedSeed::with_page_size(&TEST_SEED, MlockRequired::Warn, "test", oversized).unwrap();
        let degradation = warned.mlock_degradation().unwrap();
        assert_eq!(
            degradation.reason,
            "Invalid parameter value: page size exceeds seed alignment"
        );
        assert_eq!(degradation.errno, None);
        assert!(warned.guard.is_none(), "an unisolated home stays unlocked");
        assert_eq!(warned.seed(), &TEST_SEED);
    }
}
