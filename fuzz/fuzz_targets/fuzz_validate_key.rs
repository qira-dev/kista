#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(key) = std::str::from_utf8(data) {
        let _ = kista_backend::validate_key(key);
    }
    let _ = kista_meta::validate_entry_name(data);
});
