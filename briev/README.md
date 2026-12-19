# Briev session trace

[session.bv](session.bv) is an executable model of the default north/right knight walk with the nonsense gate. It emits internal stage numbers for testing. Keep this output away from the simulated shell, where both destinations look alike.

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

The numeric event IDs in `decode` follow the valid route, with the same ID for both north steps. `leave` resets any stage. At stage 5, `cancel` returns to the glade and any other non-mash answer resets. Elsewhere in the active ritual a wrong move diverts, and early passage selects the mirror. Both destinations hold until reset.

This subset consumes ritual events only. Unknown tokens count as wrong actions during the ritual. Do not pipe shell commands into it. Inspection commands, the identity gate, other pieces and compass settings, expiry and filesystem navigation remain in the [Python simulator](../absinthe.py). No host access is granted.

## Verification boundary

With brievc 1.0.0, `--verify-bodies` proves the declared numeric `step` postcondition under its input bounds. This covers stage bounds, constrained forward movement, reset and the required predecessor for cellar entry. It does not establish full equivalence with the simulator. The verifier skips string decoding and the stateful trace node. [Runtime tests](../test_briev.py) cover complete traces, early passage, cancellation, sticky diversion and the eight destination comparisons against Python.
