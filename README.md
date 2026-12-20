# NERFS — Non-Euclidean Reactive File System

> Indulge the Absinthe.

NERFS mounts configurable graph views with synthetic files, portals, and
rules that emit filesystem events. Native files and directory trees can be
edited through a graph, forked into copy-on-write branches, and retained as
snapshots. [Install and mount NERFS](fuse/README.md)

Read the [architecture overview](docs/architecture/README.md), [threat model](docs/architecture/security.md) and [evaluation plan](docs/architecture/evaluation.md).

The standalone filesystem runs independently of Absinthe. Absinthe can
select and mount either of the two leased lab graphs after an interactive
journey. The filesystem specification tracks the implemented contracts
and remaining acceptance work. [Filesystem specification](docs/architecture/filesystem.md)

Design proposals include [rituals and the Totem](docs/architecture/rituals.md) and [the Bridge of Death](docs/architecture/bridge.md). These commands are outside the current walkthrough.

The [incident-access proposal](docs/architecture/incident-access.md) covers on-call access without external USB, scoped maintenance and independent recovery.

The [Briev session trace](briev/README.md) runs all four chess journeys and supports [read-only fixture commands](briev/README.md#read-only-fixtures). The workspace broker, launcher scope, multi-node policy, audit vocabulary, signed-origin fields and protected-read decision compile from Briev. `nerfs-nodes` is the standalone node console; the broker also serves `nerfs-nodes-mount` and `nerfs-workspace-mount`, while `nerfs-session` launches a challenge-bound, read-revalidated, seccomp-hardened lab session. The interactive demo still uses Python.

## Take a walk

Run `make demo` with Python 3.10+ and Make. No packages or privileges needed.
At the lab prompt, type these lines. **Never enter a password.** Input is visible.

```text
wsl
cd glade
absh
ls -a
cat .fairy
greet fairy
take key
mash fj;kdlsa
```

If you see **Free probe**, enter `ok` to simulate a successful identity check,
or `fail` to return to the Mirage. Once the key is warm, follow the default horse-faced insult.

```text
go north
go north
go east
open door with key
pass door
cat ledger
cd still
cat recipe
cd still
pwd
```

You should be back in `/cellar`. Wait out the minute and try `cat ledger`
again. The ledger disappears. Use `leave` to return early or `exit` to quit.

## The paper compass

The fairy gives you the piece. Your paper rule supplies forward and which
way to turn. The default is north and right, making the side step east.
For another setup run `python3 -m absinthe --piece knight --forward west --turn left`.
That knight walks west, west, south.

| Insult | Footsteps |
| --- | --- |
| Horse-faced (knight) | Forward, forward, side |
| Tower (rook) | Forward three times |
| Crooked bishop | Forward, side, forward, side |
| Pawn | Forward once |

## Rules of the experiment

- Only `wsl` leaves the Mirage. From WSL, `cd /mnt/c` returns there.
  Only `absh` in the glade reveals the fairy. Leaving the glade clears the ritual.
- Greet once. Taking the key asks for a mash and sometimes a simulated
  identity result. Any nonblank mash counts. Extra probes are free.
  At that prompt `cancel` clears the ritual and an unexpected answer resets to L0.
- [The parser](fairy.py) counts ritual actions in order. Looking around is free.
  A wrong move sticks. Skipping the key, repeating the greeting or passing
  before opening the door sends you to the reflection.
- All eight knight paths show the same cellar. Seven share one mirror graph with its own
  fixtures. Both sides expire 60 seconds after passage, even in the still.
  The next command then runs in L0. There is no in-shell victory indicator.

The compass is a demo setting visible to the launching process. There is no
USB device or independent confirmation channel. The tests inspect internal
room identity to distinguish the two outcomes.

[Absinthe](absinthe.py) owns the session clock and transitions.
[NERFS](nerfs.py) maps literal names to synthetic files and doors.
Run `python3 -B -m unittest test_absinthe` for the [contract examples](test_absinthe.py).

## Multi-node workspace and signed sessions

The writable workspace has two installed FUSE surfaces. `nerfs-workspace-mount`
keeps the original single `/record` file. `nerfs-nodes-mount` exposes a flat
directory of named synthetic nodes through the same broker approval state
machine:

```sh
nerfs-broker STATE --client-uid 100001
nerfs-nodes-mount STATE/client.sock /path/to/mount
```

A workspace-UID process can list and read nodes. Creating, writing with
`fsync`, renaming and unlinking each wait for an exact operator approval; a
dirty close discards staged bytes, a stale generation returns `ESTALE`, and
the operator can resolve durable receipts with `node_receipt`. See
[the write contract](docs/architecture/writes.md#mounted-node-namespace).

For a signed launcher session, create and enroll the launcher key, then
initialize the signed audit checkpoint if audit logging is enabled:

```sh
nerfs-trust keygen launcher.pem launcher.pub
nerfs-trust enroll trust.json launcher.pub
nerfs-audit init audit.jsonl \
  --log-id ws-demo --checkpoint audit-head.json \
  --signing-key launcher.pem --public-key launcher.pub
```

`nerfs-session` then creates an operator-owned state tree, starts the broker
before binding any socket, receipts a fresh challenge nonce, signs that
challenge with the enrolled Ed25519 key and launches the requested command as
a distinct UID. The child receives a random 32-byte session token through a
sealed memfd and file descriptor, never as an environment value. Broker and
FUSE reads are rechecked against the live Briev scope; held handles fail with
`EACCES` after expiry/revocation and renamed or unlinked nodes return
`ENOENT`. Seccomp is enabled by default, with Landlock and bubblewrap
composable around it:

```sh
nerfs-session --client-uid 100001 \
  --workspace ws-demo --allow-operation node: --scope-prefix \
  --scope-uses 4 --scope-ttl 60 \
  --state /path/to/operator-state --workspace-dir /path/to/client-work \
  --signing-key /path/to/launcher.pem --public-key /path/to/launcher.pub \
  --trust-store /path/to/trust.json \
  --audit-log /path/to/audit.jsonl --audit-checkpoint /path/to/audit-head.json \
  --sandbox setpriv -- /bin/sh
```

The broker-issued challenge binds the session ID, nonce, client UID and
boot-clock window; the signed grant adds workspace, operation, prefix, uses
and deadline. Challenge files are consumed once, the pinned audit checkpoint
must be a signed prefix of the existing log, and no broker socket is bound
before both checks pass. After a clean shutdown the launcher signs the new
audit head into the checkpoint. `nerfs-audit verify` checks the signature and
log prefix later, and `nerfs-audit checkpoint` updates the pin for a manual
broker run. `--no-seccomp` exists for lab diagnosis. Omitting `--trust-store`
keeps the explicit ephemeral-key/direct lab fallback. A software key, optional
namespaces and a local checkpoint file are not hardware identity or
independent recovery; externally retaining the signed checkpoint is still the
operator's responsibility. See
[signed origin and isolation](docs/architecture/security.md) and
[incident access](docs/architecture/incident-access.md) for the remaining
production limits.

## Before anything gets real

The Python simulation runs in one process. Anyone can read the fixtures or script the
whole ritual. A mash proves neither identity nor human presence. The dotfile
is a cue anyone can copy. The Python demo has no Bash execution, mount, Wine, WSL,
password verifier or host access control here.

The first usability experiment is to compare uninterrupted admin tasks with
and without the lease. Count lost work and extra prompts, including for
people using paste or assistive input. Never silently redirect real writes
when a lease expires.

For a systems prototype, start in a disposable VM with synthetic data.
Keep real authentication on a separate trusted surface before either gate.
Test that only the WSL namespace can reach the broker, then check open
handles across expiry before introducing writes. The Linux adapter
serves embedded lab fixtures.

## License

Copyright © 2026 Randy Smits-Schreuder Goedheijt.

NERFS and Absinthe are distributed under the [GNU General Public License, version 2 only](LICENSE) (`GPL-2.0-only`). See the license for redistribution terms and the warranty disclaimer.
