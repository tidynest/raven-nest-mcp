# Installing and running

**In short:**
Raven Nest is one binary, `raven-server`, that speaks MCP over stdio. It
***opens no network port***. An MCP client starts it as a child process and
talks to it over stdin and stdout.

There are four ways to get it. The container is ***the only one that also
brings the scanners***.

| Method | Brings the scanners | Platform |
|--------|---------------------|----------|
| [Container image](#container-image) | yes, all 22 | x86_64 Linux image |
| [Prebuilt binary](#prebuilt-binary) | no | x86_64 Linux with glibc |
| [Build from source](#build-from-source) | no | Linux, Rust 1.93 or newer |
| [Arch Linux package](#arch-linux-package) | no, listed as optional dependencies | x86_64 Arch |

Nothing else is built or tested.

The code uses Unix file modes and ***will not compile for Windows*** as it
stands.

## Contents

- [Container image](#container-image)
  - [1. The config the container starts on](#1-the-config-the-container-starts-on)
  - [2. Pass your own config](#2-pass-your-own-config)
  - [3. Keep the output](#3-keep-the-output)
  - [4. nmap and masscan in the image](#4-nmap-and-masscan-in-the-image)
  - [Pin the version](#pin-the-version)
  - [Reading the docs offline](#reading-the-docs-offline)
- [Prebuilt binary](#prebuilt-binary)
- [Build from source](#build-from-source)
- [Arch Linux package](#arch-linux-package)
- [Where the config comes from](#where-the-config-comes-from)
- [Running tools that need root](#running-tools-that-need-root)
- [Metasploit](#metasploit)

## Container image

The image is `ghcr.io/tidynest/raven-nest-mcp`. It
- is built on Kali rolling,
- runs as a non-root user,
- contains `raven-server` plus the 22 wrapped tools. In 0.5.0 one of them,
  [`run_testssl`](tool-run_testssl.md), fails to start.

***Metasploit is not in the image***, because it roughly doubles the size.

**The shortest client entry:**

```json
{
  "mcpServers": {
    "raven-nest": {
      "command": "docker",
      "args": ["run", "--rm", "-i", "--init", "ghcr.io/tidynest/raven-nest-mcp:latest"]
    }
  }
}
```

That is enough to try it. `-i` keeps the input open, so the client can talk
to the server. `--init` makes the container stop when the client closes.

Before you use it on real work, ***read the next four points***.

### 1. The config the container starts on

**After version 0.4.2,** the image carries its own config at
`/etc/raven-nest/config.toml`, and the server logs `config loaded from
/etc/raven-nest/config.toml` at startup. In that file

- **the engagement scope** is ***off***,
- **the context budget** is off,
- **`sudo_tools`** is empty, because the image has no `sudo`,
- **`raw_socket_tools`** lists nmap and masscan, see point 4,
- **`output_dir`** is `/var/lib/raven-nest/data`, see point 3.

Its source is `config/container.toml` in this repository.

**In version 0.4.2 and earlier,** the image has no config in a place the
server looks, so it starts on the defaults compiled into the binary. They
match the list above, with three differences:
- there is no `raw_socket_tools` setting,
- `output_dir` is `/tmp/raven-nest`,
- `gitleaks` and `trufflehog` are missing from the allowlist, so both tools
  answer "tool not allowed" until you supply a config that lists them.

### 2. Pass your own config

**Step 1.** Copy the image's config out of it:

```bash
docker run --rm --entrypoint cat ghcr.io/tidynest/raven-nest-mcp:latest /etc/raven-nest/config.toml > raven.toml
```

On 0.4.2 and earlier that file does not exist. Copy
`/usr/share/doc/raven-nest-mcp/default.toml` instead, and set
`sudo_tools = []` in it, because ***the container has no `sudo`***.

**Step 2.** Edit `raven.toml`:
- turn on `[scope]`,
- on 0.4.2 and earlier, set `output_dir` as described below.

**Step 3.** Mount it over the image's config:

```json
{
  "mcpServers": {
    "raven-nest": {
      "command": "docker",
      "args": [
        "run", "--rm", "-i", "--init",
        "-v", "/absolute/path/to/raven.toml:/etc/raven-nest/config.toml:ro",
        "-e", "RAVEN_CONFIG=/etc/raven-nest/config.toml",
        "-v", "raven-nest-data:/var/lib/raven-nest",
        "ghcr.io/tidynest/raven-nest-mcp:latest"
      ]
    }
  }
}
```

The `RAVEN_CONFIG` line is only needed on 0.4.2 and earlier, which do not look
in `/etc/raven-nest/`. It does no harm on later versions.

### 3. Keep the output

With `--rm` and no volume, these ***disappear when the client closes the
server***:
- findings,
- reports,
- discovery data,
- the audit log.

To keep them, mount a volume on the container user's home. Add this before
the image name:

```
"-v", "raven-nest-data:/var/lib/raven-nest"
```

**After version 0.4.2** that is all. The image's config already writes to
`/var/lib/raven-nest/data`.

**On 0.4.2 and earlier** the default is `/tmp/raven-nest`, so also set this in
your own config:

```toml
[execution]
output_dir = "/var/lib/raven-nest/data"
```

`/var/lib/raven-nest` is the home directory of the container user, uid 10001.

- **A named volume** mounted there should take that ownership on first use.
- **A bind-mounted host directory** has to be writable for uid 10001.

**Wordlists follow the same rule.**
***The image ships no SecLists***, and the server only reads wordlists from
- `/usr/share/`,
- `/usr/lib/`,
- `output_dir`.

Mount your lists into one of those, for example
`-v /usr/share/seclists:/usr/share/seclists:ro`, or pass a `wordlist` path
that sits under `output_dir`.

The same applies to a repository you would like gitleaks or trufflehog to
scan. For a gitleaks history scan the repository must also belong to uid
10001, or git refuses it as another user's. Run `chown -R 10001:10001` on
it rather than marking every directory safe in git.

### 4. nmap and masscan in the image

**In short:**
- **After version 0.4.2**, `run_nmap` works as the default user with no extra
  flags, for every scan type, OS detection included.
- **`run_masscan`** is no longer refused. It finds ports on a target reached
  through a gateway. For a target on the container's own network, pass
  `interface` and the target's MAC as `router_mac`. See below.
- **In version 0.4.2 and earlier**, no nmap scan works as the default user.
  Add `"-u", "0"` before the image name to run the container as root.

**Why it needed fixing:**
Both tools open raw sockets. The image runs as uid 10001, and a non-root
process in a container holds no capabilities, so `--cap-add=NET_RAW` and
`--cap-add=NET_ADMIN` never reach it. Earlier versions of this page and the
Dockerfile said those flags were enough. They were not: nmap printed "Couldn't
open a raw socket" and quit, and the server still reported the call as a
success with no hosts.

**How it works now:**
- The nmap and masscan binaries in the image carry the `NET_RAW` file
  capability. Docker grants `NET_RAW` to containers by default, so they get
  their raw socket without any flag from you.
- The image's config lists both tools in `[safety] raw_socket_tools`. That
  tells the server they need neither root nor `sudo`, so it no longer refuses
  `run_masscan` or `scan_type: "os"`.

**masscan does not see targets on the container's own network:**
- **What happens**. In the image masscan starts and sends as the default
  user, with no permission error. Against another container on the same
  Docker network it reports no open ports, where nmap finds the port at
  once.
- **Why**. masscan builds its own frames and addresses every one of them to
  the gateway's hardware address, including those for a target that sits on
  its own network. A Docker bridge does not pass such a frame back to the
  target. Checked on 2026-12-04 with masscan 1.3.2: the same scan with
  `--router-mac` set to the target's hardware address found the port.
- **What to do**. Pass the target's hardware address as `router_mac`, and
  `interface` too when the network has no default route, as a Docker
  `--internal` network does. masscan otherwise stops with "could not
  determine default interface". Checked in a lab on 2026-12-10: with both
  set, `run_masscan` found the open port on another container. Every frame
  then goes to that one MAC, so scan one host per call; `run_nmap` covers a
  range on such a network.
- **A target reached through a gateway works**. Checked on 2026-12-04 with
  the 0.4.4 image started with `--network host`, as the default user:
  masscan found the open ports on `scanme.nmap.org`.
- **Not confirmed**. The same scan on Docker's default bridge, where the
  host forwards the container's packets. It should work by the same
  reasoning. The test machine blocks outbound traffic from containers, so
  it could not be run there.

**Two container options that break it:**
- **`--cap-drop=NET_RAW`**, or `--cap-drop=ALL`. nmap and masscan then
  ***do not start at all***.
- **`--security-opt no-new-privileges`**. They start and cannot open raw
  sockets.

Every other tool in the image works as the default user.

### Pin the version

`latest` moves with each release.

For an engagement, ***pin a tag*** such as
`ghcr.io/tidynest/raven-nest-mcp:0.5.1`, so the tools and the server do not
change under you.

The image is also listed on the
[MCP Registry](https://registry.modelcontextprotocol.io) as
`io.github.tidynest/raven-nest-mcp`.

### Reading the docs offline

The image carries the README under `/usr/share/doc/raven-nest-mcp/` and
every guide under `/usr/share/doc/raven-nest-mcp/docs/`:

```bash
docker run --rm --entrypoint cat ghcr.io/tidynest/raven-nest-mcp:latest /usr/share/doc/raven-nest-mcp/docs/USAGE.md
```

In version 0.4.2 and earlier the guides sit directly in
`/usr/share/doc/raven-nest-mcp/`, without the `docs/` folder, and
`SAFETY.md` and `INSTALL.md` are not among them.

## Prebuilt binary

Each [GitHub release](https://github.com/tidynest/raven-nest-mcp/releases)
has `raven-server-<tag>-x86_64-unknown-linux-gnu.tar.gz` and a `.sha256` file
next to it.

**The archive holds**
- the binary,
- the README,
- the changelog,
- the licence,
- `default.toml`,
- after version 0.4.2, the guides in a `docs/` folder.

**Check the download:**

```bash
sha256sum -c raven-server-v0.5.1-x86_64-unknown-linux-gnu.tar.gz.sha256
```

The server ***does not look for `default.toml` beside the binary***. Either
- point at it with `RAVEN_CONFIG`, or
- move it to `config/default.toml` next to the binary.

***You install the scanners yourself***. See
[Host tools](USAGE.md#host-tools) and [Wordlists](USAGE.md#wordlists).

## Build from source

```bash
git clone https://github.com/tidynest/raven-nest-mcp.git
cd raven-nest-mcp
cargo build --release
```

The binary is `target/release/raven-server`.

With cargo's default `target/` directory, the server finds the repository's
`config/default.toml` on its own. Version 0.4.2 and earlier did not.

It ***does not find it*** if your build output goes somewhere else, for
example through `CARGO_TARGET_DIR`. Naming the config in the client entry
works in every case:

```json
{
  "mcpServers": {
    "raven-nest": {
      "command": "/absolute/path/to/raven-nest-mcp/target/release/raven-server",
      "args": [],
      "env": { "RAVEN_CONFIG": "/absolute/path/to/raven-nest-mcp/config/default.toml" }
    }
  }
}
```

If the server finds no config at all, it starts on ***the built-in
defaults***.

**Local model?**
Name the server `raven` with no hyphen.
[LOCAL_AI_INTEGRATION.md](LOCAL_AI_INTEGRATION.md) explains why.

## Arch Linux package

The server is on the AUR as two packages. Pick one, they install the same
files and cannot be installed together.

| Package | What it does |
|---------|--------------|
| [`raven-nest-mcp-bin`](https://aur.archlinux.org/packages/raven-nest-mcp-bin) | unpacks the prebuilt binary from the GitHub release, done in seconds |
| [`raven-nest-mcp`](https://aur.archlinux.org/packages/raven-nest-mcp) | compiles the server on your machine, which takes several minutes and needs `cargo` |

With an AUR helper:

```bash
yay -S raven-nest-mcp-bin
```

Without one:

```bash
git clone https://aur.archlinux.org/raven-nest-mcp-bin.git
cd raven-nest-mcp-bin
makepkg -si
```

Both list every scanner as an optional dependency, so install the ones you
use yourself.

The package installs the reference config to
`/usr/share/raven-nest-mcp/default.toml`. Copy it somewhere you own and point
`RAVEN_CONFIG` at the copy.

The recipes live in `packaging/aur` and `packaging/aur-bin` in this
repository. The AUR packages follow each release by hand, so they can lag a
day or so behind a new tag.

## Where the config comes from

The server takes ***the first of these that loads***:

1. **The file named in the `RAVEN_CONFIG` environment variable**.
2. **`~/.config/raven-nest/config.toml`**, or the same path under
   `$XDG_CONFIG_HOME` if you have set it.
3. **`/etc/raven-nest/config.toml`**.
4. **`config/default.toml` in the directory of the binary**, or up to two
   directories above it.
   For a binary at `target/release/raven-server` that means
   `target/release/config/`, `target/config/` and the repository's own
   `config/`. Version 0.4.2 and earlier stopped one level short of the
   repository root.
5. **`config/default.toml` in the working directory**.
6. **The built-in defaults**.

Steps 2 and 3 are new after version 0.4.2. They are the simplest place to put
a config: copy the reference file there and the server finds it wherever the
binary lives.

**How to see which one it took:**
The server writes the choice to stderr at startup, for example
- `config loaded from RAVEN_CONFIG=/etc/raven-nest/config.toml`, or
- `no config found, using built-in defaults`.

**Watch out:**
- **After version 0.4.2**, a config file that exists but does not load
  ***stops the server***, and the error names the file.
- **In version 0.4.2 and earlier**, a file in `RAVEN_CONFIG` that is missing
  or does not parse is skipped with a warning, and the server moves on to the
  next step. Check that first log line whenever your config carries a scope.

The full reference for every section is in
[USAGE.md](USAGE.md#configuration).

## Running tools that need root

Outside the container, `masscan` and nmap OS detection need root.

You can grant that per tool ***without running the whole server as root***:

1. **Install `config/sudoers-raven-nest`** to `/etc/sudoers.d/raven-nest`
   after replacing `CHANGE_ME` with your user name.
2. **List the tools** in `[safety] sudo_tools`.

Details are in [USAGE.md](USAGE.md#sudo_tools---privilege-escalation).

The same section describes ***a narrower route with no sudo rule***: a
`NET_RAW` file capability on the two binaries, limited to one group, and
`[safety] raw_socket_tools`.

## Metasploit

The `msf_*` tools need an `msfrpcd` that you run yourself, on the host or in
another container. See [METASPLOIT.md](METASPLOIT.md).
