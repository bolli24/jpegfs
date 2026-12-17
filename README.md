# jpegfs - a steganographic file system

Mount a file system from a folder of JPEGs:

```bash
cargo run -- mount <jpeg_directory> <mount_directory>
```

If the mount directory does not exist, jpegfs creates it and removes it again on shutdown. Pre-existing mount
directories are left in place.

## Other commands:

- `cargo run -- stat <jpeg_directory>`: print info about a file system (passphrase optional)
- `reencode <input_directory> <output_directory>`: re-encode JPEGs without embedding filesystem data
- `simulate <input_directory> <output_directory>`: embed random bytes of the correct length to simulate persistence
  output
- `block_stat <input_file>`: print embeddable coefficient statistics for one JPEG

### Simulate options

- `--seed <u64>`: deterministic random data (same seed + same files -> identical output)
- `--skip-existing`: skip files whose output already exists
- `--iterations <n>` (default `0`): repeatedly embed into the same file and write a snapshot after each iteration
- `--iteration-size <m>` (default `1`): number of embeds per iteration

With `--iterations 0`, each JPEG is embedded once and written under its original name. With `--iterations n`, each JPEG is embedded `n * m` times and a snapshot `<name>_iter<k>.<ext>` is written after every `m` embeds, where `k` is the total number of embeds so far:

```bash
# writes photo_iter10.jpg, photo_iter20.jpg, photo_iter30.jpg for each input photo.jpg
cargo run -- simulate <input_directory> <output_directory> --iterations 3 --iteration-size 10
```

In iteration mode, `--skip-existing` only skips a file once its last snapshot exists.

## Strategies

jpegfs stores the embedding strategy in each JPEG, so existing files are read with the strategy they were written with.
When mounting initializes new store or overwrites unreadable stores after confirmation, it prompts for the strategy.

Available strategies:

- `lsb`: uses every embeddable coefficient
- `lsb50`: uses every second embeddable coefficient
- `matrix2`-`matrix7`: matrix encoding with `k=2` through `k=7`, embeds `k` bits in `2^k -1` coefficients with maximum
  of one change per `2^k -1` bits

Set the strategy for simulation or capacity stats with `--strategy` (Defaults to `lsb`):

```bash
cargo run -- simulate <input_directory> <output_directory> --strategy matrix5
cargo run -- block_stat <input_file> --strategy lsb50
```

## Config

By default jpegfs uses all available hardware threads to decode and encode jpeg files in parallel. Use
`JPEGFS_THREADS` environment variable to override.

## Fuzzing

`cargo fuzz` needs a nightly rust toolchain. Fuzzing is pinned to `nightly-2026-12-17` by `fuzz/rust-toolchain.toml`,
which rustup only picks up when commands are run from inside `fuzz/`. Use `x86_64-unknown-linux-gnu` as the fuzz target.

Setup (one-time):

```bash
cd fuzz
rustup toolchain install
cargo install cargo-fuzz
```

Run (from `fuzz/`):

```bash
cargo fuzz run --target x86_64-unknown-linux-gnu filesystem_state_machine
```

Quick smoke run (60 seconds):

```bash
cargo fuzz run --target x86_64-unknown-linux-gnu filesystem_state_machine -- -max_total_time=60
```

`fuzz/fuzz-all.sh` and `fuzz/cmin-all.sh` change into `fuzz/` themselves and can be started from anywhere.

Available fuzz targets:

- `encrypted_read_no_panic`: writes arbitrary bytes into a JPEG's LSB payload and verifies that
  `read_encrypted_with_key` never panics
- `encrypted_store_roundtrip`: fuzzes encrypted write/read round-trips and asserts the recovered plaintext matches the
  original.
- `filesystem_state_machine`: fuzzes filesystem operations and checks the resulting state for consistency.
- `inode_raw_roundtrip`: decodes arbitrary raw inode bytes and checks that valid inodes re-encode and decode stably.
- `inode_structured_roundtrip`: fuzzes structured inode values and checks round-trips.
- `owned_jpeg_lsb_roundtrip`: fuzzes in-memory `OwnedJpeg` LSB embedding and extraction without running the JPEG codec.
- `matrix_roundtrip`: same as above with matrix embedding
- `owned_jpeg_read_write`: fuzzes end-to-end JPEG read/write round-trips
- `pager_state_machine`: fuzzes pager inode, directory, and byte-page operations against a model and persistence checks.
- `store_block_persistence`: fuzzes `StoreBlock<String, 512>` inserts and validates persisted slot metadata and
  round-trips.

Everything but the `owned_jpeg` and `encrypted` targets may be run without the address sanitizer for 3-5 times faster
iteration:

```bash
cargo fuzz run --target x86_64-unknown-linux-gnu filesystem_state_machine --sanitizer none
```

Minimize all corpora:

```bash
./fuzz/cmin-all.sh --target x86_64-unknown-linux-gnu
```
