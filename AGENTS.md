# Agent notes

## Rules and their enforcers

Each rule has one enforcer. Change the enforcer, not the rule's wording.

| Rule | Enforcer | Rung |
|---|---|---|
| No request field adds a dialog line | `dialogtext.Text` (only `dialogtext.New` builds one; `Describe` takes only a `Dialog` made by `NewDialog`) and `TestNoRequestFieldForgesADialogLine`, `TestDescribeNoPromptFieldAddsALine` | 1 |
| A grant is checked and spent in one locked step | `TestGrantLimitHoldsUnderConcurrentUse`, `TestGrantRevokedDuringSecretReadIsNotUsed` | 3 |
| Short secrets never run | `mask.Maskable`, `TestShortSecret*` | 3 |

Rung 1 makes the wrong code impossible to write; rung 3 is a test that fails when it is written.

A class of defect that recurs despite its enforcer means the enforcer is wrong. Fix the enforcer rather than add a second rule.
