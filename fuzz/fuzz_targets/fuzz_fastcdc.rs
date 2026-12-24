#![no_main]

use kista_chunker::{chunk_bytes, decompress_exact, ChunkConfig};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let cfg = ChunkConfig::default();
    if let Ok(chunks) = chunk_bytes(data, cfg) {
        let total: usize = chunks.iter().map(|c| c.data.len()).sum();
        assert_eq!(total, data.len());
    }
    // Exercise bounded zstd bomb defense on arbitrary bytes (max 1 MiB claim).
    if data.len() >= 2 {
        let claim = usize::from(u16::from_le_bytes([data[0], data[1]])) * 16;
        let _ = decompress_exact(&data[2..], claim);
    }
});
