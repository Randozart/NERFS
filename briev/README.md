# Briev session trace

[session.bv](session.bv) is an executable model of four configurable chess walks with either simulated gate. Each event argument produces one line. Reads print text and other events print internal position numbers for testing. Keep this output away from the simulated shell, where both destinations look alike.

## Workspace policy library

[workspace.bv](workspace.bv) is the compiled policy core for the synthetic
workspace broker and record store. `make workspace-lib` builds
`workspace.so` and `libworkspace.a` with `--verify-bodies`. The installed
package places the shared library beside the Python adapters as
`libnerfs-workspace.so`.

All broker-state exports (`nerfs_ws_*` except `nerfs_ws_lease_after` and
`nerfs_ws_live`) take the state pointer returned by `__briev_init_state`
as their first C argument. The two timer helpers and the `nerfs_record_*`
exports are pure and take no state pointer. This keeps SQLite, clocks,
socket identity and byte encoding in the host adapter while Briev owns the
authorization phases, deadlines, connection binding, one-shot commit
consumption and record replay/conflict rules.

The build proves five local numeric contracts: the live boundary, the
deterministic next generation, lease arithmetic and both hexadecimal
character classifiers. String validation, stateful phase transitions and
CStr marshalling lie outside the verifier's word model; they are exercised
through the compiled C ABI by [test_workspace_policy.py](../test_workspace_policy.py),
the separate-UID broker smoke and the isolated VM mount test. A bounded
recursive scan is used instead of a `txn` loop over a `String` parameter;
the latter reproduced allocator corruption and is tracked in
[Briev #324](https://github.com/Randozart/briev-lang/issues/324). Keep this
source hand-formatted with its SPDX header and intent comments;
[Briev #325](https://github.com/Randozart/briev-lang/issues/325) tracks
`brievc fmt` removing comments.

## Additional policy libraries

`make test` builds and verifies five companion policy libraries:

- [scope.bv](scope.bv) → `scope.so`: launcher-assigned workspace/operation
  scope, exact-or-prefix matching, use budget, strict deadline and revocation.
  All exports take the `__briev_init_state()` pointer; five local numeric
  contracts are proven.
- [nodes.bv](nodes.bv) → `nodes.so`: multi-node name and payload validation,
  canonical request keys, replay decisions and generation transitions. All
  exports are pure; four local numeric contracts are proven.
- [audit.bv](audit.bv) → `audit.so`: fixed event/decision/reason
  vocabularies, strict bounded UTF-8-hex field validation and the fixed-width
  audit chain hash predicate. All exports are pure; three local numeric
  contracts are proven.
- [origin.bv](origin.bv) → `origin.so`: signed-origin grant version/use/UID
  and clock bounds, exact issued-to-deadline arithmetic, strict UTF-8-hex
  text validation and fixed-width lowercase hex validation. Exports are pure;
  five local numeric contracts are proven.
- [access.bv](access.bv) → `access.so`: live protected-read decisions for
  record snapshots and node list/read, including strict scope flags, clock
  ordering and resource/operation pairs. Exports are pure; three local
  numeric contracts are proven.

Their Python adapters are `workspace_scope.py`, `workspace_nodes.py`,
`workspace_audit.py`, `workspace_origin.py` and `workspace_access.py`; the
installed copies sit beside the corresponding `libnerfs-*.so` files. Ed25519
signature operations, enrolled trust stores and canonical JSON publication
stay in the Python/OpenSSL host adapter and are covered by the
real-OpenSSL tests. String validation, CStr/hex boundary conversion and
stateful scope transitions remain outside the verifier's word model and are
covered by their compiled C-ABI tests and the broker/VM smokes.

## Build and run

For `make test`, also install pkg-config, a C compiler, llvm-extract, Clang and libfuse3 development headers. Use the Briev source checkout with its matching release compiler and standard library. The Makefile defaults to a sibling `../briev-lang` and the writable build directory `/scratch/briev-builds/nerfs`. Override `BRIEV_ROOT`, `BRIEVC` or `BUILD_DIR` as needed. Run from the NERFS root. If the release compiler reports stale sources, rebuild it or select a current debug build with `export BRIEVC=../briev-lang/target/debug/brievc` before running both Make targets. Check the compiler freshness message before relying on its proof report.

```sh
make briev
/scratch/briev-builds/nerfs/session wsl glade absh greet take mash north north east open pass
make test
```

The example prints 1 through 11 on separate lines. Change east to west and the last three numbers become 12, 12, 13. Each invocation starts fresh. The tests rebuild the executable, so the build directory must be writable.

## Compass profiles

Optionally supply `--profile PIECE FORWARD TURN` once before the events.
The default is `knight north right`. The forward bearing is north, east,
south or west. The side bearing is a quarter turn left or right from that
fixed bearing. A malformed leading profile prints `Invalid profile.` and
stops processing. The profile persists across resets within one invocation.

| Piece | Movement after taking the key |
| --- | --- |
| Knight | Forward, forward, side |
| Rook | Forward three times |
| Bishop | Forward, side, forward, side |
| Pawn | Forward once |

For a west-facing bishop, left means south. This trace reaches position 11.

```sh
nerfs-trace --profile bishop west left wsl glade absh greet take mash west south west south open pass
```

These settings select a simulation. They never authorize a filesystem mount.

## Event contract

Each token denotes one normalized action. For example, `glade` represents `cd glade` and `mash` represents an already classified nonempty probe. Never supply credentials or raw input.

| Stages | Meaning |
| --- | --- |
| 0, 1, 2 | Mirage, WSL home, glade |
| 3, 4, 5 | Fairy revealed, greeted, key challenge pending |
| 6, 7, 8, 9 | Key held, intermediate moves, final move complete |
| 10, 11 | Door open, cellar |
| 12, 13 | Diverted, mirror |
| 14, 15 | Identity gate awaiting first mash, awaiting simulated verdict |
| 18 | Bishop after its first forward step, before the first side step |

Use `take` after greeting for the nonsense gate. Use `take-id` to select the identity gate deterministically. Try this second trace.

```sh
/scratch/briev-builds/nerfs/session wsl glade absh greet take-id mash mash ok north north east open pass
```

The middle stages are 14, 15, 15, 6. The first mash unlocks the simulated verdict. Extra mashes cost nothing. Only `ok` after a mash gives the key. An early verdict, `fail` or unexpected answer resets to 0. Cancellation during either prompt returns to 2 and clears prior progress. These tokens exercise a model, never a real identity check.

The default knight follows stages 6, 7, 8, 9. The rook uses the same stages. The bishop takes 6, 18, 7, 8, 9 and the pawn takes 6, 9. `leave` resets any stage. At stage 5, `cancel` returns to the glade and any other non-mash answer resets. Elsewhere in the active ritual a wrong move diverts, and early passage selects the mirror. Both destinations hold until expiry, leave or revocation.

The trace accepts normalized events and the read commands below. Unknown tokens count as wrong actions during the ritual. Do not pipe shell commands into it. Interactive input and real elapsed time remain in the [Python simulator](../absinthe.py). No host access is granted.

## Read-only fixtures

Pass each inspection command as **one argument**. From the project root after building, try the following.

```sh
/scratch/briev-builds/nerfs/session wsl glade absh 'ls -a' 'cat .fairy' greet take mash north north east open pass 'cat ledger' still 'cat recipe' revoke 'cat recipe'
```

The last read prints `No such file.`. Replacing east with west selects the mirror, which shows the same text. Trace positions still reveal the internal route for testing.

| View | Readable names | Lease requirement |
| --- | --- | --- |
| Mirage, WSL home | `welcome.txt` in the Mirage, `notes` in WSL | None |
| Glade | `.fairy` after `absh` | None |
| Cellar or mirror root | `ledger` | 1–60 seconds remaining |
| Either still | `recipe` | 1–60 seconds remaining |

`ls` lists files and doors. `ls -a` includes the revealed fairy. `cat NAME` matches only an exact fixture name in the current room. Missing names, alternate spellings and paths produce the same miss. Reads never advance a journey or extend a lease. A pending challenge consumes any read command as an invalid answer, so that argument prints reset position 0.

The numeric selector assigns 1111 and 1116 to the cellar root and still, and 1313 and 1317 to their mirror counterparts. Its contract returns zero on every other combination of graph, location, lifetime and request. The renderer uses shared literal text for corresponding fixtures. No host paths are opened and no file handles are created.

## Room navigation

The session stage selects the graph. The trace prints a separate position, which equals the stage except inside a still. These numbers are diagnostic and never grant access.

| Lease | Root | Still | Walk with `still still still ..` from root |
| --- | --- | --- | --- |
| Cellar | 11 | 16 | 16 → 11 → 16 → 11 |
| Mirror | 13 | 17 | 17 → 13 → 17 → 13 |

Use `still` for `cd still` and `..` for `cd ..`. At either leased root, `..` leaves the position unchanged. From the glade it returns to WSL and abandons the journey. From WSL, `/mnt/c` returns to the Mirage. Pending prompts consume directory commands as invalid answers.

Walking never restarts the countdown. Expiry, revocation and departure clear the position, so a later passage starts at its own root. The [Python graph](../nerfs.py) supplies the independent reference for the room tests.

## Time and revocation

A passage into stage 11 or 13 starts a 60-second lease. Each `tick` advances the simulated clock one second. A tick outside those rooms preserves the current stage, including a pending challenge. Waiting at the terminal has no effect. Activity and repeated passage never renew an existing lease.

Try this in Bash after building. The last three stages should be 11, 0 and 1.

```bash
/scratch/briev-builds/nerfs/session wsl glade absh greet take mash north north east open pass     $(printf 'tick %.0s' {1..59}) pass tick wsl
```

At tick 60 the trace reports the Mirage immediately. Python checks the deadline on its next command, so the differential test samples it with `pwd` at each corresponding second. The next `wsl` starts a fresh visit.

`revoke` models a withdrawal at any stage. It clears the current lease and pending progress, even if repeated. It has the same reset outcome as voluntary `leave`. The trace accepts both as synthetic events. There is no trusted clock, real revocation channel, or enforcement on OS handles.

## Verification boundary

With brievc 1.0.0, `--verify-bodies` proves the numeric postconditions of `step`, `navigate`, `tick_stage` and `remaining` under their declared input bounds. A fifth numeric contract, `fixture`, checks the leased selection described above. The navigation contract restricts each leased stage to its own root and still. `tick_stage` and `remaining` specify expiry at equality and the countdown update. This covers stage bounds, constrained forward movement, reset, the required probe before an identity verdict and the required predecessor for cellar entry. It does not establish full equivalence with the simulator. Two more numeric contracts cover cardinal rotation and the expected move at each walking stage. The verifier skips string decoding, piece and bearing parsing and the stateful trace node. Text rendering is tested at runtime and has no formal proof. [Runtime tests](../test_briev.py) cover complete traces, early passage, cancellation, sticky diversion and all eight destination comparisons against Python for each gate.

## Branches

Use `match` for literal tokens and `when { ... }` for first-match predicates.
The seven verified numeric definitions retain individual returning guards
until [Briev #320](https://github.com/Randozart/briev-lang/issues/320) is resolved.
Profile parsing and event processing are independent because a single
iteration can do both.
