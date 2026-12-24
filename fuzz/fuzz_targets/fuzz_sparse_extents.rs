#![no_main]

use kista_meta::{default_excludes, detect_sparse_extents, matches_exclude};
use libfuzzer_sys::fuzz_target;
use std::io::{Seek, SeekFrom, Write};

fuzz_target!(|data: &[u8]| {
    // Keep exclude matcher covered on arbitrary byte paths.
    let excludes = default_excludes();
    let _ = matches_exclude(data, &excludes);

    // Exercise SEEK_DATA/SEEK_HOLE sparse extent detection on a small temp file.
    if data.len() < 4 {
        return;
    }
    let hole_len = u64::from(data[0]) * 4096;
    let payload_len = usize::from(data[1]).min(data.len().saturating_sub(2));
    let tail_hole = u64::from(data[2]) * 4096;

    let path = std::env::temp_dir().join(format!("kista_fuzz_sparse_{}", std::process::id()));
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
    {
        if f.seek(SeekFrom::Start(hole_len)).is_ok() && f.write_all(&data[2..2 + payload_len]).is_ok()
        {
            let size = hole_len + payload_len as u64 + tail_hole;
            let _ = f.set_len(size);
            let extents = detect_sparse_extents(&f, size);
            for ext in extents {
                assert!(ext.offset <= size);
                assert!(ext.offset.saturating_add(ext.len) <= size);
            }
        }
    }
    let _ = std::fs::remove_file(&path);
});
