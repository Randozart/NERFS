# Briev session trace

[session.bv](session.bv) is an executable model of the default north/right knight walk with either simulated gate. It emits internal position numbers for testing. Keep this output away from the simulated shell, where both destinations look alike.

## Build and run

Use the Briev source checkout with its matching release compiler and standard library. The Makefile defaults to a sibling `../briev-lang` and the writable build directory `/scratch/briev-builds/nerfs`. Override `BRIEV_ROOT`, `BRIEVC` or `BUILD_DIR` as needed. Run from the NERFS root.

```sh
make briev
/scratch/briev-builds/nerfs/session wsl glade absh greet take mash north north east open pass
make test
```

The example prints 1 through 11 on separate lines. Change east to west and the last three numbers become 12, 12, 13. Each invocation starts fresh. The tests rebuild the executable, so the build directory must be writable.

## Event contract

Each token denotes one normalized action. For example, `glade` represents `cd glade` and `mash` represents an already classified nonempty probe. Never supply credentials or raw input.

| Stages | Meaning |
| --- | --- |
| 0, 1, 2 | Mirage, WSL home, glade |
| 3, 4, 5 | Fairy revealed, greeted, key challenge pending |
| 6, 7, 8, 9 | Key held, first north, second north, east |
| 10, 11 | Door open, cellar |
| 12, 13 | Diverted, mirror |
| 14, 15 | Identity gate awaiting first mash, awaiting simulated verdict |

Use `take` after greeting for the nonsense gate. Use `take-id` to select the identity gate deterministically. Try this second trace.

```sh
/scratch/briev-builds/nerfs/session wsl glade absh greet take-id mash mash ok north north east open pass
```

The middle stages are 14, 15, 15, 6. The first mash unlocks the simulated verdict. Extra mashes cost nothing. Only `ok` after a mash gives the key. An early verdict, `fail` or unexpected answer resets to 0. Cancellation during either prompt returns to 2 and clears prior progress. These tokens exercise a model, never a real identity check.

The numeric event IDs in `decode` follow the valid route, with the same ID for both north steps. `leave` resets any stage. At stage 5, `cancel` returns to the glade and any other non-mash answer resets. Elsewhere in the active ritual a wrong move diverts, and early passage selects the mirror. Both destinations hold until expiry, leave or revocation.

This subset consumes ritual events only. Unknown tokens count as wrong actions during the ritual. Do not pipe shell commands into it. Inspection commands, other pieces and compass settings, real elapsed time and file contents remain in the [Python simulator](../absinthe.py). No host access is granted.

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

With brievc 1.0.0, `--verify-bodies` proves the numeric postconditions of `step`, `navigate`, `tick_stage` and `remaining` under their declared input bounds. The navigation contract restricts each leased stage to its own root and still. The last two specify expiry at equality and the countdown update. This covers stage bounds, constrained forward movement, reset, the required probe before an identity verdict and the required predecessor for cellar entry. It does not establish full equivalence with the simulator. The verifier skips string decoding and the stateful trace node. [Runtime tests](../test_briev.py) cover complete traces, early passage, cancellation, sticky diversion and all eight destination comparisons against Python for each gate.
