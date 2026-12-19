# Evaluation plan

[Architecture](README.md) · [Threat model](security.md)

## Reproduce the lab evidence

Run `make test` from the repository root with the [Briev build prerequisites](../../briev/README.md). The [ten Python simulator tests](../../test_absinthe.py) exercise the line dispatcher with a controlled clock. They select gates deterministically and inspect internal room identities directly.

| Claim under test | Evidence | What remains unknown |
| --- | --- | --- |
| The facade cannot enter the puzzle directly and the glade controls visibility | `test_only_wsl`, `test_clearing`, `test_literal_names` | Host process and mount isolation |
| Repeated mash attempts are free and simulated identity requires a prior probe | `test_free_retries`, `test_early_answer`, `test_failure_and_cancel` | Authentication, accessibility and operator effort |
| Ordered movement matters across four pieces | `test_bad_order`, `test_other_pieces` | All possible input sequences |
| Exactly one knight route reaches the cellar for each tested compass | `test_eight_doors` compares eight routes under north/right and west/left | Other compass settings, timing and observations outside the sampled commands |
| A read at the deadline loses access even inside the still | `test_geometry_and_expiry` | OS handles, real clocks and concurrent work |

The test harness sees which room was selected. A user reading the printed replies does not get that field. Keep those observations separate when reporting results.

## Proposed experiments in dependency order

### 1. Check the transition model

The [first compiled slice](../../briev/session.bv) covers all four pieces and both synthetic gates. Twenty-two integration tests cover all eight knight destinations under each gate, simulated lease expiry, explicit revocation, separate room walks, and read-only fixture lookup and listing. The [trace guide](../../briev/README.md) explains clock sampling and the proof boundary. The profile matrix compares four walks for each combination of four pieces, four bearings, two turns and two gates. The [Linux mirror](../../fuse/README.md) has separate callback and temporary mount tests. The optional live mode denied reads on held and duplicated descriptors after signal withdrawal and real expiry in the synthetic Linux test. The [namespace probes](../../fuse/namespace.py) exercise ordinary opens separately from enumeration. Repeat listings on held root and inner directories, read the link through its own descriptor and by name, and follow it to the ledger. Require EACCES after either cutoff and preserve root stat for cleanup. Names already buffered in a client are outside this check.

The metadata checks repeat twelve requests after each cutoff. They cover
file and duplicate descriptors, a directory and an O_PATH symlink,
descriptor-relative lookups with and without following links, and fresh
paths. Compare direct root stat and fstat identities before and after each
cutoff. Callback tests inject withdrawal and expiry during owner lookup
for each of the four non-root objects. Require EACCES and a cleared result.
Previously collected attributes remain available to clients.

The mapping probe distinguishes an existing reader with a resident ledger page from new readers faulting held or newly created mappings. Resident access persisted in some runs and faulted in a later expiry run. New readers obtained no bytes. The recipe mapping was untouched before cutoff, though the recipe had been read through a descriptor. Callback tests inject expiry and withdrawal between copying and the final check. Protected storage and the interval between that check and kernel delivery remain unverified. Feed the model and Python dispatcher the same traces, including interruption, repeated commands and exact deadline equality. Compare the internal destination, lease and public reply independently. Any mismatch needs a documented decision about which contract to change before using the model as a reference.

The [compiled workspace policy tests](../../test_workspace_policy.py) exercise the
broker lifecycle and record decisions directly through the C ABI: exact
request, owner and approver binding, pending and approval deadlines,
connection withdrawal, one-shot commit arming and rechecking, replacement of
an expired proposal, Unicode operation fidelity, payload limits and the
apply/replay/conflict/reused-ID matrix. The CStr, string-scan and stateful
export paths are runtime-tested because they remain outside the verifier's
word model; the five numeric helper contracts are machine-proven.

### 2. Establish confinement before adding a filesystem

In a disposable VM, use distinct synthetic markers for protected and mirror data. Keep the public demo fixtures identical in the separate transcript test. Start one facade and two WSL sessions. Approve a read for one workspace through a test control surface.

| Scenario | Required observation |
| --- | --- |
| Correct compass and perfect ritual with no trusted approval | No grant or protected marker |
| Direct facade request or a request bearing another session's displayed name | Broker denies access |
| Approved workspace reads its scoped fixture | Intended marker appears only in that workspace |
| Second session requests the same path or reuses the first approval | No protected marker or new grant |
| Operator denies, disconnects or revokes | Trusted status closes and subsequent reads fail |
| Broker restarts or the VM resumes past the deadline | Old grants remain unusable |

Keep the successful read as a positive control. A system that denies everything cannot pass this experiment. Stop on any cross-session disclosure or unauthorized grant.

### 3. Test read-only adapter semantics

Repeat the confinement matrix with a candidate adapter. Hold a file open across expiry, copy the handle to a child, exercise cached and mapped reads and race a read against revocation. Include a distinct unread marker in the fixture. Record which bytes were released before and after the broker's cutoff. Reject the adapter if it releases a new protected marker after cutoff or if the result cannot be established. Leave writes disabled.

### 4. Measure operator certainty separately from deception

Use synthetic tasks such as locating a service record and identifying the machine that would receive a repair. Compare the same trusted workspace with and without the fairy ritual. Alternate task order. Include a deliberate wrong turn, expiry during a task, a missing confirmation display and an operator who relies on paste or assistive input.

Record task completion, elapsed time, extra prompts, abandoned work, mistaken target reports and attempts to proceed without confirmation. Agree on an acceptable time and interruption budget before the trial. A mistaken target accepted as genuine blocks any trial with writes.

Separately, give observers a balanced, shuffled set of cellar and reflection transcripts with input and timing visibility specified in advance. Compare their classifications with chance and report sample size and uncertainty. A reproducible distinguishing observation narrows the deception claim. Chance-level results on a small sample cannot establish universal indistinguishability.

Compare the [Bridge of Death](bridge.md) and [fairy ritual](rituals.md) against direct confirmation. Keep the requested scope identical across conditions and record whether a changing third question catches a mistaken target before approval.

## Evidence to retain

For each run record the source revision or content hash, VM and kernel versions where relevant, fixture identifiers, exact test conditions, expected result, observed result and unresolved cases. Keep raw evidence outside the repository. Label unavailable tests explicitly. The current lab has no VM, device or operator-study results.

## Incident exercises

These are proposed acceptance targets for the [incident-access design](incident-access.md). No performance measurements or recovery drills have been completed. Use synthetic data, an ordinary enrolled laptop without an external USB device and a separate recovery endpoint. Start from a locked device for entry tests. Include authentication, navigation and retries in the time.

| Exercise | Start and observable finish | Initial target |
| --- | --- | --- |
| Inspection | Start login to first verified read on the intended target | ≤ 10 seconds |
| Routine maintenance | Request from an active inspection session to confirmed scoped authority | ≤ 15 seconds |
| Renewal | Request renewal to verified new deadline | ≤ 5 seconds |
| Withdrawal | Select revoke on the trusted surface and test the next operation | One action, next operation denied |
| Identity provider unavailable | Start emergency activation to first verified authorized read | ≤ 2 minutes |
| Primary device unavailable | Begin recovery with prepared infrastructure to verified access on a replacement endpoint | ≤ 5 minutes |

Time to access excludes time to repair the underlying service. Report time to obtain replacement hardware separately. Repeat with slow links, unfamiliar keyboards, assistive input and interrupted sessions. Report the median, slowest time, failure count and reason for every missed target. Never improve timings by skipping identity or target confirmation.

Disable DNS, the identity provider, WSL, the NERFS mount, the broker and the audit collector in separate drills. Then combine loss of the primary device with an identity outage. Check which path remains reachable and how activation, closure and post-incident review are evidenced. Test stale offline policy and a lost connection during a simulated restart. Verify that an unknown result cannot become a simulated success or trigger a duplicate action.

Any unauthorized grant, real operation silently redirected to a mirror, or successful protected action after revocation fails the exercise. Require zero unsolicited ritual challenges during approved work. Report expiry denials separately. Missing an availability target is a reason to revisit the design, never to fail open.
