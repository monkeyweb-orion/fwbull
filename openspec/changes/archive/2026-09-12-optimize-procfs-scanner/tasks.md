## 1. Foundation & Identity Cache

- [x] 1.1 Ensure Unix syscall capabilities (`libc` dependency or native POSIX bindings) in `Cargo.toml` for direct `kill` syscalls
- [x] 1.2 Implement `UidResolver` in `src/audit/procwatch.rs` with initial `/etc/passwd` load into `HashMap<u32, String>` and lazy lookup fallback on cache miss

## 2. High-Performance /proc Scanner Pipeline

- [x] 2.1 Refactor `ProcScanner` to implement hierarchical short-circuiting: resolve `/proc/<pid>/exe` first, immediately skipping kernel threads and ignored processes
- [x] 2.2 Extract process owner UID directly from `/proc/<pid>` directory metadata (`st_uid`) and apply `ignore_users` filter before opening text files
- [x] 2.3 Implement lightweight RSS memory parsing via `/proc/<pid>/statm` using system `PAGE_SIZE` with stack buffer
- [x] 2.4 Optimize runtime calculation reading `/proc/<pid>/stat` with reverse search on `)` without vector allocations

## 3. Safe Termination & PID Recycling Protection

- [x] 3.1 Replace `Command::new("kill")` with direct `libc::kill` syscall for zero-fork process termination
- [x] 3.2 Implement pre-kill consistency verification checking `starttime` in `/proc/<pid>/stat` immediately before signal delivery to prevent PID recycling accidents

## 4. Async Worker Offloading

- [x] 4.1 Encapsulate the blocking `/proc` traversal in `tokio::task::spawn_blocking` inside `ProcessWatchdog::run`
- [x] 4.2 Thread `ProcessIgnoreFilter` into the inner scan loop so processes are discarded before allocating `ProcessInfo`

## 5. Testing & Verification

- [x] 5.1 Add unit tests for `UidResolver` caching and lazy reload
- [x] 5.2 Add unit tests for `statm` RSS calculation and fast-path short-circuiting
- [x] 5.3 Add unit tests for PID recycling abort logic on `starttime` mismatch
- [x] 5.4 Run `cargo test` to ensure all tests pass without regressions
