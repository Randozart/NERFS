# Absinthe rituals and the Totem

**Design direction · 19 December 2026**  
Absinthe lets an operator ask for a capability in a memorable way. The entire vocabulary, compass and source code can be public. The [authorization contracts](security.md) must still hold when an observer supplies every answer correctly.

The vocabulary and Bridge of Death below are proposals. The [running lab](../../README.md) implements the glade, the fairy, the simulated key challenge and the mirror rooms. Its literal `ok` event has no authority outside that simulation.

## Who decides what

| Component | Responsibility | What the operator can infer |
| --- | --- | --- |
| Absinthe | Turn a ritual into a request for a target, task and duration | A request was expressed. The shell can lie about its outcome. |
| NERFS | Present a graph of rooms and files | A visible path identifies a place within a view. Several views can display the same path. |
| Totem | Authenticate the operator and independently display the broker's proposed and active grants | Which principal, session, target, operations and deadline the broker actually recognizes |
| Broker and protected adapter | Check policy, bind one approval to one workspace and enforce the grant on use | Only the trusted workspace can perform or confirm protected work. |

The [default proposal](incident-access.md) uses an enrolled laptop with a platform authenticator and a trusted confirmation surface isolated from the shell. An optional Totem is a USB device with hardware-backed identity, a trusted display and confirm and cancel buttons. A physical touch alone indicates presence. The operator also needs identity verification and a trustworthy view of what they are approving. A paper compass can guide a walk but cannot display live broker state.

## A public vocabulary

These are suggested defaults. Personal symbols are memory aids. Always show plain language alongside them so an unfamiliar symbol, a missing glyph or a changed mapping cannot silently widen a request.

| Ritual | Totem mnemonic | Proposed meaning |
| --- | --- | --- |
| `drink absinthe` | Glass | Begin the interaction in the WSL glade, equivalent to entering `absh` |
| `greet fairy` | Fairy | Ask for the current clue |
| `borrow lantern` | Rabbit | Request read-only inspection |
| `take key` | Horse | Request a specific maintenance operation |
| `open workshop` | Workshop | Request approved deployment actions on one target |
| `wear crown` | Crown | Request an explicitly listed elevated operation |
| `pick mushroom` | Mushroom | Enter a disposable experiment with synthetic data |
| `return key` | Goose | Relinquish this session's active grant |
| `wake up` | Goose | End the protected workspace and discard pending requests |

The fairy's horse-faced insult gives a movement clue. The Totem's horse labels maintenance. Neither determines the other. The broker derives permissions from policy and the approved operation list. A crown never implies unrestricted root access.

A mash can signal readiness to submit a pending request. Provide an equivalent single accessible action. Typing speed, spelling, paste behavior and apparent randomness carry no identity weight. Never ask for a password, PIN, recovery code or device secret in the role-play.

## One maintenance visit

An operator wants to inspect the status of the mill on `atlas` and restart it once if needed. They enter through WSL, ask for the key and select that task. The fairy walk and the [Bridge of Death](bridge.md) are alternative ways to express intent. Use one per visit. Ordinary development needs neither.

The broker checks that this session may request the operation. The Totem displays a pending request independently of the shell.

```text
HORSE   Maintenance           PENDING
Operator   Ada              Session 7
Target     atlas / mill
Allowed    Read status · Restart once
Duration   15 minutes from approval

        [Decline]    [Approve]
```

This example illustrates a future write-capable system. The first adapter trial permits only synthetic reads. Fifteen minutes is an example duration, independent of the lab's 60-second lease.

After approval, wait for the Totem to show **Active**, the matching workspace and the actual expiry. A pending request, button press or open door cannot establish that the grant took effect. Use the trusted workspace for the repair and its result. The original shell can continue showing a convincing cellar without receiving protected output.

The adapter checks every use. Repeated status reads within scope need no further ritual. The restart consumes its allowance once. A different service, a second restart or an extension requires a fresh decision. A denied expansion leaves the prior scope unchanged unless separately revoked.

## Orientation and withdrawal

| Situation | Shell may show | Trusted surface must show |
| --- | --- | --- |
| Wrong walk, perfect imitation without approval or a mirror | An open door | No active grant for this request |
| Request awaiting confirmation | The same door | Pending with exact proposed scope |
| Approved and bound to a workspace | The same door | Active with target, scope, session and expiry |
| Revoked or expired | A plausible facade | Closed with the reason, when known |
| Contact with the broker lost | Any output | Unknown or disconnected. Stop protected work. |

Revocation must be available directly on the trusted surface without a puzzle or further approval. Shell commands can request withdrawal of their own session. Because an untrusted shell can swallow them, verify closure independently. A missing display or lost connection closes protected access under the [failure rules](security.md). A simulated success can never stand in for the outcome of an interrupted real operation.

## Usability targets

Aim for one short ritual and one confirmation for routine maintenance, no unsolicited puzzles during work, and immediate withdrawal. Compare against direct trusted approval in the [operator trial](evaluation.md). Measure errors as well as time. If the ritual adds friction without improving target recognition or supporting the deception experiment, keep it optional. The [incident paths](incident-access.md) allow direct task selection and keep recovery free of rituals.
