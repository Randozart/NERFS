# The Bridge of Death

**Proposal · 19 December 2026**  
Use the three questions from the Bridge of Death as an alternative to the chess walk. The first two let the operator name an intent. The third asks them to notice one consequential detail that changes with the request. This is a proposed interpretation of the scene, with no implementation yet.

For production trials, reserve the interview for consequential choices. A restore might ask which backup timestamp precedes corruption, a rollout might ask which release will become active, and a cluster restart might ask how many healthy replicas remain. Show verified operational details only on the trusted surface. The mill below is a fictional teaching example. Routine inspection and [emergency recovery](incident-access.md) require no interview.

## A crossing

```text
$ approach bridge

Keeper: What is your name?
> Ada, keeper of the night shift.

Keeper: What is your quest?
> To wake the mill on atlas, once.

Keeper: And when the mill falls asleep a second time?
> I must ask for another key.

Keeper: Very well. Mind the plank.
/cellar
```

The operator still checks the Totem. The intended request is one restart of the mill on atlas. A correct answer to all three questions in a copied terminal produces no protected access on its own.

| Question | Operator decision | Enforcement |
| --- | --- | --- |
| Name | Which persona or role am I acting as? | Treat the alias as public. The broker verifies the actual principal and allowed role independently. |
| Quest | Which resource should change, and how? | Resolve a supported task to a specific target and bounded operation list. Ambiguity leaves the request pending clarification. |
| Changing third question | Which consequence or limit matters here? | Compare the response to a predefined choice for that task. A mismatch cannot authorize a broader operation. |

The dialogue illustrates the voice. A first prototype should offer short aliases and selectable answers backed by a finite task catalogue. Avoid relying on free-form language interpretation for permissions. Generate shell dialogue from public scenario details. Never reveal private inventory, policy decisions or device challenges through the keeper.

## Choosing the third question

Select one consequence that helps distinguish this quest from a plausible mistake. Prefer a question about the current request over arbitrary trivia. The following answers illustrate the policy of a fictional lab.

| Quest | Keeper's third question | Intended answer |
| --- | --- | --- |
| Inspect a ledger | “And with what ink will you correct it?” | “None. I may only read.” |
| Restart the mill once | “And if it stops again?” | “I must ask again.” |
| Visit a disposable copy | “Which kingdom keeps your changes?” | “Neither. The copy is discarded.” |
| Inspect one of two mills | “Which mill, the one on atlas or the one on luna?” | The operator selects one target before approval. |

The keeper can also be challenged. If the question is underspecified, let the operator ask **“Which mill?”** without consuming an attempt. A sound clarification is a successful interaction. Never guess a default production target.

## What happens at the far bank

- A complete, consistent exchange can submit a request to the [same broker as the fairy walk](rituals.md). The Totem independently presents the actual target and scope for one explicit confirmation.
- An inconsistent answer can lead to the same apparent crossing into the mirror. No protected grant follows from that exchange. The trusted surface must make the absence of a matching grant clear to the operator.
- Cancellation discards the pending request. Replaying a transcript cannot replay approval. The keeper never asks a fourth question during an active lease.
- The broker must remain safe even if a modified client skips the whole interview. The interview is an aid to deliberate intent and a deception experiment. It cannot prove identity or humanity.

## Test the idea

Compare direct Totem confirmation, the fairy walk and the bridge on the same synthetic tasks. Include a swapped target, a read-versus-write mismatch, a repeated one-shot request and a deliberately ambiguous quest. Record incorrect approvals, unnecessary retries, clarification requests and time to a correctly verified workspace. Count clarification separately from failure.

If the bridge slows people down without reducing mistaken approvals, reserve it for play or training. Any grant issued on dialogue alone fails the [security contract](security.md), regardless of the usability result.
