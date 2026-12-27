//! The memory interface the page calls (wasm32 only). The one place in this
//! crate that uses `unsafe`.
//!
//! The page asks for an input buffer (`bc_in`), writes the request's UTF-8
//! JSON there, calls `bc_call`, and reads the answer at `bc_out_ptr` for
//! `bc_out_len` bytes. Both buffers are wiped before they are reused, since
//! requests and answers can hold the exported key ring (the page calls
//! `bc_out_clear` once it has read an answer). Intermediate copies inside
//! `serde_json` are not wiped.
//! Randomness comes from one import, `env.bc_random`, which the page backs
//! with `crypto.getRandomValues`.
#![allow(unsafe_code)]

use std::cell::RefCell;

use zeroize::Zeroize as _;

#[link(wasm_import_module = "env")]
unsafe extern "C" {
    /// `crypto.getRandomValues` over `len` bytes at `ptr`; 0 on success.
    fn bc_random(ptr: *mut u8, len: usize) -> i32;
}

/// getrandom's custom backend (`--cfg getrandom_backend="custom"`, set by
/// build.sh): the page's CSPRNG. `crypto.getRandomValues` takes at most
/// 65,536 bytes at a time, so larger requests are filled in pieces.
///
/// # Safety
///
/// getrandom calls this with `dest` valid for `len` bytes.
#[unsafe(no_mangle)]
unsafe extern "Rust" fn __getrandom_v03_custom(
    dest: *mut u8,
    len: usize,
) -> Result<(), getrandom::Error> {
    let mut done = 0;
    while done < len {
        let n = (len - done).min(65_536);
        // SAFETY: `dest + done .. dest + done + n` is inside the caller's
        // `len` bytes, and the import writes exactly `n` bytes there.
        if unsafe { bc_random(dest.add(done), n) } != 0 {
            return Err(getrandom::Error::UNSUPPORTED);
        }
        done += n;
    }
    Ok(())
}

thread_local! {
    static IN: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static OUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Make room for a `len`-byte request and return where to write it.
#[unsafe(no_mangle)]
pub extern "C" fn bc_in(len: usize) -> *mut u8 {
    IN.with(|b| {
        let mut b = b.borrow_mut();
        b.zeroize();
        b.resize(len, 0);
        b.as_mut_ptr()
    })
}

/// Where the last answer starts.
#[unsafe(no_mangle)]
pub extern "C" fn bc_out_ptr() -> *const u8 {
    OUT.with(|b| b.borrow().as_ptr())
}

/// The last answer's length in bytes.
#[unsafe(no_mangle)]
pub extern "C" fn bc_out_len() -> usize {
    OUT.with(|b| b.borrow().len())
}

/// Run the request in the input buffer; the answer replaces the last one.
/// The request is wiped once read.
#[unsafe(no_mangle)]
pub extern "C" fn bc_call() {
    let answer = IN.with(|b| {
        let mut b = b.borrow_mut();
        let answer = crate::call(&b);
        b.zeroize();
        answer
    });
    OUT.with(|b| {
        let mut b = b.borrow_mut();
        b.zeroize();
        *b = answer;
    });
}

/// Wipe the last answer once the page has read it.
#[unsafe(no_mangle)]
pub extern "C" fn bc_out_clear() {
    OUT.with(|b| b.borrow_mut().zeroize());
}
