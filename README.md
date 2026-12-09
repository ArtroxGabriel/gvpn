# `gvpn`

A lean Linux CLI wrapper around OpenVPN for managing multiple VPN profiles—including running multiple tunnels simultaneously.

## Features

- **Concurrent tunnels:** Each profile has its own PID file, log file, and interface tracking (`TUN/TAP` and Linux kernel `DCO`), so multiple VPNs can run side by side without interfering with one another.
- **Centralized configuration:** Stores profile definitions in `~/.config/gvpn/config.toml` (or `$XDG_CONFIG_HOME/gvpn/config.toml`) and optional copied profile assets in `~/.config/gvpn/profiles/<name>/`.
- **Managed or external files:** Import files into `profiles/<name>/` with `--copy` (enforcing `0700` directory and `0600` key/credential permissions), or reference external configs directly (including root-owned configs under `/etc/openvpn/client/`).
- **Relative directives supported:** Automatically passes `--cd` set to the config file's parent directory so relative `ca`, `cert`, `key`, and `tls-crypt` paths inside `.ovpn`/`.conf` files resolve out of the box.
- **Graceful teardown:** Sends `SIGTERM` first and waits for OpenVPN to run its `down` hooks (such as `update-systemd-resolved`), falling back to `SIGKILL` only when `-f`/`--force` is explicitly passed.
- **Colored terminal output:** Respects TTY detection and the `NO_COLOR` environment variable.

## Requirements

- Linux with `openvpn`, `sudo`, and `ip` (`iproute2`) on `PATH`
- Rust toolchain (see `mise.toml`) to build from source

## Build & Install

```bash
cargo build --release
mkdir -p ~/.local/bin
cp target/release/gvpn ~/.local/bin/gvpn
```

Make sure `~/.local/bin` is on your `PATH`. If it isn't, add it to your shell config (e.g. `~/.bashrc` or `~/.zshrc`):

```bash
export PATH="$HOME/.local/bin:$PATH"
```

(For Fish: `fish_add_path ~/.local/bin`.)

## Configuration Layout

```text
~/.config/gvpn/
├── config.toml
└── profiles/                   # mode 0700
    ├── work/                   # mode 0700
    │   ├── work.ovpn
    │   ├── ca.crt
    │   └── pass.txt            # mode 0600
    └── corp/                   # mode 0700
        ├── corp.conf
        ├── corp.ca
        ├── corp.tls.key        # mode 0600
        ├── client.crt
        └── client.key          # mode 0600
```

Example `~/.config/gvpn/config.toml`:

```toml
[profiles.work]
config = "work.ovpn"
ca = "ca.crt"
auth_user_pass = "pass.txt"

[profiles.corp]
config = "/etc/openvpn/client/corp.conf"
```

- Relative paths resolve inside `~/.config/gvpn/profiles/<name>/`.
- Absolute paths and `~/` paths are used as-is.
- `working_dir` defaults to the parent directory of `config` (override with `--working-dir`).

## Usage

### Manage Profiles

```bash
# Import a profile with separate CA and credentials into ~/.config/gvpn/profiles/work/
gvpn config add work \
  --config ~/vpn/work.ovpn \
  --ca ~/vpn/ca.crt \
  --auth ~/vpn/pass.txt \
  --copy

# Reference an existing config in place (e.g., certificate + tls-crypt defined in the file)
gvpn config add corp --config /etc/openvpn/client/corp.conf

# Import a profile using a PKCS#12 (.pfx/.p12) bundle (OpenVPN prompts for the PIN on `gvpn up`)
gvpn config add corp --config ~/vpn/corp.conf --pfx ~/vpn/client.pfx --copy

# Overwrite an existing profile
gvpn config add work --config ~/vpn/work-new.ovpn --copy --force

# List configured profiles (and whether they are RUNNING or STOPPED)
gvpn config list

# Also list removed profile directories whose files were kept
gvpn config list -a

# Inspect resolved paths and permission checks
gvpn config show work

# Remove a profile from config.toml (keeps files in profiles/work/ by default)
gvpn config remove work

# Remove a profile and delete profiles/work/
gvpn config remove work --purge

# Print config root or a profile's directory (for quick navigation/editing)
cd "$(gvpn config path)"
cd "$(gvpn cfg path work)"
```

### Shortcuts & Aliases

- Top-level: `cfg` (`config`), `st` (`status`), `dn` (`down`), `comp` (`completions`)
- Under `config`: `a` (`add`), `ls` (`list`), `sh` (`show`), `rm` (`remove`), `dir` / `p` (`path`)

Example: `gvpn cfg ls -a`, `gvpn st`, `gvpn dn work`.

### Shell Completions

Generate native shell completions for `bash`, `zsh`, `fish`, `elvish`, or `powershell`:

```bash
# Bash (~/.bashrc)
eval "$(gvpn completions bash)"

# Zsh (~/.zshrc)
eval "$(gvpn completions zsh)"

# Fish (~/.config/fish/completions/gvpn.fish)
gvpn completions fish > ~/.config/fish/completions/gvpn.fish
```

### Connect, Inspect & Disconnect

```bash
# Start one or more VPNs concurrently
gvpn up work
gvpn up corp --timeout 30

# Summary table for all configured profiles
gvpn status

# Detailed status + recent log lines for one profile
gvpn status work
gvpn status work --lines 25

# Stop one VPN gracefully (SIGTERM)
gvpn down work

# Force kill if graceful shutdown times out (SIGKILL)
gvpn down work -f

# Stop all running VPNs
gvpn down --all
```

## Runtime Files & Environment

- Runtime files live under `/run/gvpn/<profile>.pid` and `/run/gvpn/<profile>.log`.
- Set `NO_COLOR=1` to disable ANSI colors.
- Profile names must be 1–64 characters matching `[a-zA-Z0-9_-]`.

## Development

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```
