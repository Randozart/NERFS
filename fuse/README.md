# NERFS — Non-Euclidean Reactive File System

The Linux prototype mounts a **read-only synthetic mirror**. The build runs the
compiled Briev trace through an early passage into the mirror. It checks the
room identifiers and embeds the resulting ledger and recipe in a libfuse3
executable. The mount never executes a shell or reads files from a backing tree.

The image is static. A trace lease governs simulated access inside
`nerfs-trace` only. It cannot revoke a mounted file or control the lifetime
of a kernel cache. Use this prototype only for the public fixtures. It has no
identity broker, live ritual, encrypted storage or write support.

## Build and stage

Build on Linux with Make, a C compiler, pkg-config, libfuse3 development
headers, Python 3.10+ and a matching Briev compiler and standard library.
The build defaults to a sibling briev-lang checkout. Set BRIEV_ROOT and
BRIEVC for other locations. BUILD_DIR must be writable and executable.

From the NERFS checkout, stage an install without changing the host system.

```sh
stage=$(mktemp -d)
make check-mirror install PREFIX=/usr DESTDIR="$stage"
python3 -B fuse/smoke.py "$stage/usr/bin/nerfs-mirror"
```

The optional smoke test needs a working /dev/fuse and fusermount3.
It uses a temporary mountpoint and detaches the test mount. The callback
tests in `make check-mirror` require no mount privileges.

## Install for one user

```sh
make install PREFIX="$HOME/.local"
mkdir -p "$HOME/nerfs-demo"
"$HOME/.local/bin/nerfs-mirror" "$HOME/nerfs-demo"
```

Use a new empty directory owned by your account. The process stays in the
foreground. From another terminal try the following.

```sh
cat "$HOME/nerfs-demo/ledger"
cat "$HOME/nerfs-demo/still/recipe"
cat "$HOME/nerfs-demo/still/still/ledger"
fusermount3 -u "$HOME/nerfs-demo"
```

The second still is a relative symlink to its parent. Following it returns
to the mount root. Normal Linux symlink traversal limits apply. The mount
uses ro, nodev, nosuid, noexec and default_permissions with no allow_other.
Runtime requires Linux FUSE, libfuse3 and fusermount3. Neither Python nor
the Briev checkout is required to run the installed programs.

Under PREFIX, install places the mirror and diagnostic trace in bin as
nerfs-mirror and nerfs-trace, this guide in share/doc/nerfs/README.md,
the trace guide in share/doc/nerfs/trace.md and the GPLv2 license in
share/licenses/nerfs/LICENSE. The trace guide uses build-tree paths.
Substitute the installed nerfs-trace executable for the session binary.
No service, fstab entry, setuid program or startup mount is installed.
