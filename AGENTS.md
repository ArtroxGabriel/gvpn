## Project Overview
- `gvpn` (crate `gabs_vpns`) is a Linux CLI wrapper around OpenVPN for managing multiple VPN profiles simultaneously.
- Replaces single-purpose shell scripts and manual `sudo openvpn` invocations with centralized profile config (`~/.config/gvpn/`), per-profile PID/log tracking (`/run/gvpn/`), graceful `SIGTERM` teardown, and colored terminal output.
- Stage: v0.1 / active personal tool.

## Tech Stack
- **Language & Toolchain:** Rust `1.100.1` (edition `2024`), pinned via `mise.toml`.
- **Dependencies:** `clap` (derive), `serde` + `toml`, `owo-colors`, `thiserror`; `tempfile` for tests.
- **Runtime Dependencies (Linux):** `openvpn`, `sudo`, and `ip` (`iproute2`) on `PATH`.

## File Structure
`src/`

- `src/runtime.rs` — all privileged OS interactions (`sudo openvpn`, `sudo kill`, `sudo install`, `ip`) live behind the `CommandRunner` trait so lifecycle logic stays unit-testable without root.

## Common Commands
- **Build (release):** `cargo build --release` (binary at `target/release/gvpn`)
- **Run full test suite:** `cargo test`
- **Run a single test:** `cargo test <test_name>` (e.g. `cargo test extracts_dco_device`)
- **Lint:** `cargo clippy --all-targets -- -D warnings`
- **Format check:** `cargo fmt --check` (apply with `cargo fmt`)
- **Run via mise if shims aren't active:** prefix commands with `mise x rust@1.100.1 --`

## Environment / Setup
- Config directory resolves from `$XDG_CONFIG_HOME/gvpn`, falling back to `$HOME/.config/gvpn`.
- Runtime files live in `/run/gvpn/<profile>.pid` and `/run/gvpn/<profile>.log` (created on `gvpn up` via `sudo`).
- Set `NO_COLOR=1` to disable ANSI color output.
- No external services or `sudo` are required to run `cargo test`.

## Code Quality
- Always keep `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` green.
- Commits follow Conventional Commits (`feat:`, `fix:`, `docs:`).
- Unit tests live alongside modules (`#[cfg(test)] mod tests`) and must test observable behavior without requiring root or a live VPN.

## Architecture Conventions
- **Stateless CLI:** No background supervisor daemon; OpenVPN runs with `--daemon --writepid --log` and state is derived from `/run/gvpn/<name>.{pid,log}` and `/proc/<pid>`.
- **Dependency injection for side effects:** Route all external command execution and sleeping through `CommandRunner` (`src/runtime.rs`) and CLI output through `Ui` + `&mut dyn Write` (`src/cli.rs`).
- **Path & name safety:** Always validate profile names with `validate_profile_name` (`[a-zA-Z0-9_-]{1,64}`) before constructing paths under `profiles/` or `/run/gvpn/`.

## Known Gotchas
- **OpenVPN 2.7 DCO logs:** With Linux kernel DCO enabled, OpenVPN logs `DCO device <dev> opened` / `ovpn-dco device [<dev>] opened` instead of `TUN/TAP device <dev> opened`—`src/openvpn.rs` must handle all three.
- **Root-owned external configs (`EACCES`):** Profiles pointing to `/etc/openvpn/client/...` may be unreadable by the unprivileged user. `check_file` distinguishes `PermissionDenied` from `Missing`; never fail `up` on `PermissionDenied`.
- **Log file race:** `/run/gvpn/<name>.log` is pre-created with `sudo install -m 644 /dev/null <log>` before launching OpenVPN so polling does not race against root-only `0600` log creation.
- **Stale/reused PIDs:** Always verify PIDs via `/proc/<pid>/{comm,cmdline}` (`process::is_openvpn_pid`) before reporting `RUNNING` or sending `SIGTERM`/`SIGKILL`.
- **ANSI padding:** Pad plain strings before applying `owo-colors` styling so TTY table columns stay aligned.

## Agent Do's and Don'ts
- **Do** run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` before finishing any code change.
- **Do** preserve graceful `SIGTERM` teardown before `SIGKILL` (`-f`) so OpenVPN `down` hooks (e.g. `update-systemd-resolved`) run cleanly.
- **Do** enforce `0700` on profile directories and `0600` on copied secret files (`auth_user_pass`, `key`, `tls_crypt`, `*.key`).
- **Don't** invoke `sudo` or touch real `/run/gvpn` or `~/.config/gvpn` paths inside tests—use `tempfile::TempDir` and a fake `CommandRunner`.
- **Don't** rewrite or modify the contents of user `.ovpn`/`.conf` files during `--copy` import.
