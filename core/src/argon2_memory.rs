use argon2::{Algorithm, Argon2, Block, Params, Version};
use rayon::ThreadPoolBuilder;
use zeroize::Zeroizing;

use crate::secret::wiping_the_stack;

/// A file may ask for more lanes than the phone has cores.
const MAX_THREADS: usize = 8;

pub(crate) enum Argon2Failure {
    OutOfMemory,
    InvalidParameters,
}

/// Runs Argon2 with working memory owned by the caller. The crate's own
/// `hash_password_into` allocates infallibly, aborting the process on
/// failure, and frees the memory unwiped although its last block holds the
/// derived key. Here the memory is reserved fallibly and zeroized on drop.
///
/// The lanes run in parallel on threads of their own. The last block of
/// every lane, which together make the derived key, passes through their
/// stacks, so those are wiped before the threads end.
pub(crate) fn hash_into(
    algorithm: Algorithm,
    version: Version,
    params: Params,
    password: &[u8],
    salt: &[u8],
    out: &mut [u8],
) -> Result<(), Argon2Failure> {
    let block_count = params.block_count();
    let mut blocks: Zeroizing<Vec<Block>> = Zeroizing::new(Vec::new());
    blocks
        .try_reserve_exact(block_count)
        .map_err(|_| Argon2Failure::OutOfMemory)?;
    blocks.resize(block_count, Block::default());
    let threads = ThreadPoolBuilder::new()
        .num_threads(MAX_THREADS.min(params.p_cost() as usize))
        .build()
        .map_err(|_| Argon2Failure::OutOfMemory)?;
    let result = threads.install(|| {
        Argon2::new(algorithm, version, params).hash_password_into_with_memory(
            password,
            salt,
            out,
            blocks.as_mut_slice(),
        )
    });
    threads.broadcast(|_| wiping_the_stack(|| ()));
    result.map_err(|_| Argon2Failure::InvalidParameters)
}
