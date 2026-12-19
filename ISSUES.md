# Issues

## 2026-12-19 12:23 CET

Praetor reported cognitive complexity 25 in Session.step. Separating literal
navigation and using early returns brought validation back to green.

The evidence runner resolves HEAD even in all-source mode. This new repository
has no commits. Use an external verification copy with an empty baseline and
compare all working files before and after the checks.

## 2026-12-19 12:39 CET

Praetor flagged nested loops in the compass checks and complexity in navigation.
Separated transcript sampling from route comparison and used early returns.
