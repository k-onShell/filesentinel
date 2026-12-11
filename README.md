# FileSentinel

A file integrity monitor written in Rust. It records a SHA-256 hash for every
file in a directory, then reports what was added, removed or modified.

## Features

- Optional HMAC-SHA256 signature, so editing the baseline does not hide changes
- Reports unreadable files instead of skipping them silently
- Handles file names with spaces, line breaks and control characters
- No `unsafe` code

## Usage

Requires Rust 1.74 or later.

```sh
cargo build --release
export FILESENTINEL_KEY='a long random value'
./target/release/filesentinel init  /etc /secure/etc.baseline
./target/release/filesentinel check /etc /secure/etc.baseline
```

Exit codes: `0` no changes, `1` changes found, `2` error.

## Threat model

An attacker who can modify the monitored files may also modify the baseline. A
signed baseline makes that detectable, provided the key is not stored on the
same machine. An attacker with full control can still replace the program
itself, so run checks from trusted media when you suspect a compromise.

## Limitations

- Compares content only, not permissions, owners or timestamps
- Runs on demand, so use cron or a systemd timer for regular checks
- Symbolic links are not followed or recorded

## Tests

```sh
cargo test
```

## License

MIT
