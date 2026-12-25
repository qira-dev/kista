#![forbid(unsafe_code)]
//! Pure CPU/stream FastCDC chunking, BLAKE3-256 hashing, and bounded Zstd compression.

use std::io::Read;
use thiserror::Error;

pub const DEFAULT_MIN_SIZE: u32 = 512 * 1024; // 512 KiB
pub const DEFAULT_AVG_SIZE: u32 = 2 * 1024 * 1024; // 2 MiB
pub const DEFAULT_MAX_SIZE: u32 = 8 * 1024 * 1024; // 8 MiB
pub const DEFAULT_ZSTD_LEVEL: i32 = 3;

#[derive(Debug, Error)]
pub enum ChunkerError {
    #[error("invalid FastCDC sizes: require 0 < min ({min}) < avg ({avg}) < max ({max})")]
    InvalidSizes { min: u32, avg: u32, max: u32 },
    #[error("reading the input failed: {0}")]
    ReadFailed(String),
    #[error("zstd compression failed: {0}")]
    CompressFailed(String),
    #[error("zstd decompression failed: {0}")]
    DecompressFailed(String),
    #[error("decompressed length mismatch: expected exact {expected} bytes, got {actual}")]
    LengthMismatch { expected: usize, actual: usize },
    #[error("decompression exceeded declared max plain_len of {max} bytes")]
    DecompressBomb { max: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkConfig {
    pub min_size: u32,
    pub avg_size: u32,
    pub max_size: u32,
}

impl Default for ChunkConfig {
    fn default() -> Self {
        Self {
            min_size: DEFAULT_MIN_SIZE,
            avg_size: DEFAULT_AVG_SIZE,
            max_size: DEFAULT_MAX_SIZE,
        }
    }
}

impl ChunkConfig {
    pub fn validate(&self) -> Result<(), ChunkerError> {
        if self.min_size == 0 || self.min_size >= self.avg_size || self.avg_size >= self.max_size {
            return Err(ChunkerError::InvalidSizes {
                min: self.min_size,
                avg: self.avg_size,
                max: self.max_size,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct Chunk {
    pub id: [u8; 32],
    pub offset: u64,
    pub data: Vec<u8>,
}

/// Compute `BLAKE3-256` digest of bytes.
pub fn blake3_hash(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// Split an in-memory slice into deterministic FastCDC chunks.
/// Zero-byte input returns an empty vec.
pub fn chunk_bytes(data: &[u8], cfg: ChunkConfig) -> Result<Vec<Chunk>, ChunkerError> {
    cfg.validate()?;
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let chunker = fastcdc::v2020::FastCDC::new(data, cfg.min_size, cfg.avg_size, cfg.max_size);
    let mut chunks = Vec::new();
    for c in chunker {
        let slice = &data[c.offset..c.offset + c.length];
        chunks.push(Chunk {
            id: blake3_hash(slice),
            offset: c.offset as u64,
            data: slice.to_vec(),
        });
    }
    Ok(chunks)
}

/// The same chunks as [`chunk_bytes`], read from a stream one at a time: at most about
/// `max_size` bytes are held, however long the input is.
pub fn chunk_reader<'a, R: Read + 'a>(
    reader: R,
    cfg: ChunkConfig,
) -> Result<impl Iterator<Item = Result<Chunk, ChunkerError>> + 'a, ChunkerError> {
    cfg.validate()?;
    let stream = fastcdc::v2020::StreamCDC::new(reader, cfg.min_size, cfg.avg_size, cfg.max_size);
    Ok(stream.map(|item| {
        item.map(|c| Chunk {
            id: blake3_hash(&c.data),
            offset: c.offset,
            data: c.data,
        })
        .map_err(|e| ChunkerError::ReadFailed(e.to_string()))
    }))
}

/// Compress with Zstd only if the result is strictly smaller than `input`.
/// Returns `(payload, is_compressed)`.
pub fn compress_if_smaller(input: &[u8], level: i32) -> Result<(Vec<u8>, bool), ChunkerError> {
    if input.is_empty() {
        return Ok((Vec::new(), false));
    }
    let compressed =
        zstd::encode_all(input, level).map_err(|e| ChunkerError::CompressFailed(e.to_string()))?;
    if compressed.len() < input.len() {
        Ok((compressed, true))
    } else {
        Ok((input.to_vec(), false))
    }
}

pub const HARD_MAX_DECOMPRESS_BYTES: usize = 64 * 1024 * 1024; // 64 MiB hard ceiling

/// Decompress a Zstd payload with a strict output cap matching `expected_plain_len`
/// (and bounded by `HARD_MAX_DECOMPRESS_BYTES`) to prevent zip/zstd decompression bombs.
pub fn decompress_exact(input: &[u8], expected_plain_len: usize) -> Result<Vec<u8>, ChunkerError> {
    if expected_plain_len > HARD_MAX_DECOMPRESS_BYTES {
        return Err(ChunkerError::DecompressBomb {
            max: HARD_MAX_DECOMPRESS_BYTES,
        });
    }
    let mut decoder =
        zstd::Decoder::new(input).map_err(|e| ChunkerError::DecompressFailed(e.to_string()))?;
    let _ = decoder.window_log_max(27);
    let mut limited = decoder.take((expected_plain_len as u64).saturating_add(1));
    let mut out = Vec::with_capacity(expected_plain_len.min(16 * 1024 * 1024));
    limited
        .read_to_end(&mut out)
        .map_err(|e| ChunkerError::DecompressFailed(e.to_string()))?;
    if out.len() > expected_plain_len {
        return Err(ChunkerError::DecompressBomb {
            max: expected_plain_len,
        });
    }
    if out.len() != expected_plain_len {
        return Err(ChunkerError::LengthMismatch {
            expected: expected_plain_len,
            actual: out.len(),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn streamed_chunks_match_in_memory_chunks() {
        // Existing repositories only keep deduplicating if both cut at the same places.
        let cfg = ChunkConfig {
            min_size: 4 * 1024,
            avg_size: 16 * 1024,
            max_size: 64 * 1024,
        };
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let data: Vec<u8> = (0..700 * 1024)
            .map(|i| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                if (i / 100_000) % 2 == 0 {
                    state as u8
                } else {
                    0
                }
            })
            .collect();
        for len in [0, 1, 4096, 65_536, 65_537, data.len()] {
            let whole = chunk_bytes(&data[..len], cfg).expect("slice");
            let streamed: Vec<Chunk> = chunk_reader(&data[..len], cfg)
                .expect("config")
                .collect::<Result<_, _>>()
                .expect("stream");
            let key = |c: &Chunk| (c.offset, c.data.len(), c.id);
            assert_eq!(
                whole.iter().map(key).collect::<Vec<_>>(),
                streamed.iter().map(key).collect::<Vec<_>>(),
                "length {len}"
            );
        }
    }

    use super::*;

    #[test]
    fn empty_and_single_byte_chunks() {
        let cfg = ChunkConfig::default();
        assert!(chunk_bytes(&[], cfg).expect("empty").is_empty());
        let one = chunk_bytes(&[42u8], cfg).expect("one");
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].data, vec![42u8]);
        assert_eq!(one[0].id, blake3_hash(&[42u8]));
    }

    #[test]
    fn compress_if_smaller_and_bomb_defense() {
        let zeros = vec![0u8; 64 * 1024];
        let (comp, is_comp) = compress_if_smaller(&zeros, DEFAULT_ZSTD_LEVEL).expect("compress");
        assert!(is_comp);
        assert!(comp.len() < zeros.len());

        let restored = decompress_exact(&comp, zeros.len()).expect("decompress");
        assert_eq!(restored, zeros);

        // Bomb/wrong expected length rejected
        assert!(decompress_exact(&comp, zeros.len() - 1).is_err());
        assert!(decompress_exact(&comp, zeros.len() + 1).is_err());
    }
}
