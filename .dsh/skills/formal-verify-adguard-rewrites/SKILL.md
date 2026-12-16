---
name: formal-verify-adguard-rewrites
description: Model-check (TLA+/TLC) the AdGuard Home rewrite sync in dns/adguard.go against the shared rewrite table. Use when a change touches ReplaceRewrites, its delete/add loops, or the `want` map fed to it, or before shipping an AdGuard-sync change; also when a report says rewrite records vanished or stayed stale.
whenToUse: A change touches dns/adguard.go (ReplaceRewrites, list, addRewrite, removeRewrite) or the code that builds `want` for it (web/server.go rewritePlan/rewriteAnswers, web/hosts.go mergeHostsWant). Also when investigating rewritten DNS records that were deleted or left stale.
---

# Formal verification: AdGuard rewrite sync

AdGuard Home has one rewrite table shared by the user and this app. A sync is given `want`:
every domain in `DOMAIN want` is claimed by the app, and `want[d]` is the set of answers that must
be *enabled* for `d` (an empty set means "no records for `d`").
`(*adguardClient).ReplaceRewrites` must never touch an entry whose domain is not claimed, must not
drop an answer that was already enabled and is wanted, and must leave exactly the wanted answers
enabled when it finishes. A break silently deletes the user's own DNS rules or leaves stale
redirects pointing at old IPs — the kind of bug unit tests reach only for the cases someone
thought to write.

Tool: **TLA+ / TLC** (tla2tools v1.7.4, TLC 2.19). Reason: the risk is in the *sequence* of
`list` / `delete` / `add` calls against shared state (the code lists once, then runs a delete batch
and an add batch; since upstream commit `7c0cd84` each batch dispatches its HTTP calls through
`runRewriteTasks` with up to 8 concurrent workers), which a state-space explorer covers for every
initial table, every claimed set and every completion order. The model is a line-by-line model of
`ReplaceRewrites`, not a design sketch: names and branches come from `dns/adguard.go`.

Files (all under this skill's directory):
- `model/AdGuardRewriteSync.tla` — the model; `model/AdGuardRewriteSync.cfg` checks the three
  promises; `model/NoEmptyWindow.cfg` re-checks the known finding F1.
- `model/view.mjs` — plain-English labels for the `statechart` skill (Step / Enabled regions).
- `scripts/check.py` — runs TLC, finds/downloads the pinned jar, prints a PASS / VIOLATION summary.

## Run it (one command)

From the repo root `D:\AI\CloudflareDDNS\cf-ddns-sidecar`:

```
python .dsh/skills/formal-verify-adguard-rewrites/scripts/check.py
python .dsh/skills/formal-verify-adguard-rewrites/scripts/check.py --finding
```

- First command (promises; expected): `RESULT: PASS (AdGuardRewriteSync.cfg)` — exit 0,
  "Model checking completed. No error has been found.", 208 distinct states, 266 generated.
- Second command (finding F1; expected on the current code):
  `RESULT: VIOLATION (NoEmptyWindow.cfg)` — exit 1, `Invariant NoEmptyWindow is violated`,
  counterexample: initial `want = d1 :> {a1}`, `table(d1,a1)=absent`, `table(d1,a2)=enabled`;
  after one `DeleteStep`, `table(d1,a2)=absent` — the claimed domain has no enabled answer.
- Requirements: Python 3.12 (`python` on PATH); Java 11+ (`$JAVA`, else PATH, else
  `D:\tools\jdk-21\bin\java.exe` / `D:\tools\jdk-25\bin\java.exe`); `tla2tools.jar` pin v1.7.4
  at `$TLA2TOOLS` or `D:\tools\caches\tla2tools\tla2tools.jar`, downloaded there on first use
  and checked against sha256 `936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`.
  TLC runs in a temp dir with `-workers 1 -cleanup`; it writes nothing into the repo.
- Exit codes: 0 = every rule in the chosen config holds; 1 = a rule broke (see the printed
  counterexample); 2 = tool/spec error (read the printed TLC message).

## Read the result with the `statechart` skill

Read every TLC run with the **`statechart` skill** (load it with the `skill` tool). It renders the
state graph / shortest bug paths in plain words and a Mermaid chart. It owns its current command,
options and output paths — do not copy them into this skill or any script here; invoke it for:
`model/AdGuardRewriteSync.tla` with `model/AdGuardRewriteSync.cfg` (or `NoEmptyWindow.cfg`) and
`model/view.mjs`. The view's `Step` region is `delete loop` / `add loop` / `done`; its `Enabled`
region is the set of enabled answers of the claimed domain (`no answer` is the window in F1).
Environment note: if Node refuses to strip TypeScript types for files under `node_modules`
(Node 26: `ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING`), run the statechart skill's scripts from
a copy placed outside `node_modules`; that is an environment limitation, not a model problem.

What the current code gives (checked 2026-12-16 against commit `7c0cd84`):
- Promises hold: `OutsidersUntouched`, `WantedStayEnabled`, `SyncComplete` (+ `NoDeadlock`).
- Finding F1: `NoEmptyWindow` breaks. In the operator's words: when a claimed domain's answer
  changes, the sync deletes the old answer first and only then adds the new one, so for a moment
  the domain has no rewrite at all. In code: the delete batch (tasks built at
  `dns/adguard.go:322-333`, awaited at `334-338`) always finishes before the add batch
  (`340-363`) is dispatched; concurrency inside a batch does not change that order. Day-to-day
  effect: a short window during an IP change where that one domain resolves normally instead of
  to the chosen IP (the whole table is no longer cleared, so other domains are unaffected). This
  is a finding to report, not something to hide by weakening the rule.

## What is verified, and what is not

Bounds (package constants in `model/AdGuardRewriteSync.cfg`):
- `Domains = {d1}` (one domain) and `Answers = {a1, a2}` (two answers).
  Covered: every initial table state for each (domain, answer) pair — `absent`, `enabled`,
  `disabled` — times every claimed set (`d1` unclaimed, `want[d1]` = ∅, `{a1}`, `{a2}`,
  `{a1,a2}`). That is 45 initial states; 208 reachable states.
  Domains are independent in the algorithm (each delete/add step and each guard looks only at
  that entry's own domain), so one domain stands in for any number of domains; answer lists are
  walked the same way, but the model explores only up to two answers — not arbitrary length.
- `table0` is the single `list()` call at `dns/adguard.go:296`; one sync starts from an arbitrary
  table and ends in `done` (self-loop), so consecutive syncs compose: each sync's guarantee is
  quantified over all starting tables. Deleting and adding are each one batch; the batch's HTTP
  calls run concurrently (`runRewriteTasks`, `dns/adguard.go:230-287`), and the model's
  nondeterministic order of single-entry steps covers every completion order of a batch. The
  batch boundary is preserved (all deletions finish before any addition is dispatched).

Coverage record (model element → code):

| Model | Code it describes |
| --- | --- |
| `table` (per (domain, answer): absent / enabled / disabled) | rewrite entries returned by `list()` (`dns/adguard.go:159-169`), entry fields `Domain`, `Answer`, `Enabled` (`agRewrite`, around 147-152) |
| `table0`, `WasEnabled(d,a)` | the one snapshot taken at `ReplaceRewrites` 296, and `have` built from it (only `ent.Enabled` entries are put in `have`, 306-318) |
| `Deletable(d,a)` / `DeleteStep` | delete batch: task built at 322-333 (skip if the domain is not in `want`: first loop 308-311; keep if `ent.Enabled && allowed[ent.Answer]`: 328-330), executed by `runRewriteTasks(removals)` at 334-338; phase changes to `add` when no listed entry qualifies |
| `Addable(d,a)` / `AddStep` | add batch: `additions` built at 340-360 (skip when `have[d][a]`), executed by `runRewriteTasks(additions)` at 361-363; phase `done` when nothing is left |
| `want` | the caller's `map[string]map[string]bool` (built by `rewritePlan` + `mergeHostsWant`; not modelled here) |
| `OutsidersUntouched` | the `stats.Kept++ / continue` branch for `!managed` at 308-311 |
| `WantedStayEnabled`, `SyncComplete` | the diff-convergence contract described at 197-218 ("只动 want 里点名的域名") and realised by 306-363 |

Not covered (state each time you report a pass):
- API errors, `doWithRetry`, and the partial-failure behaviour of `runRewriteTasks`
  (`dns/adguard.go:230-287`: the first error stops new tasks, in-flight tasks still complete, and
  `ReplaceRewrites` returns the error) — the model has no failing action. A failed sync leaves
  the next sync to recompute from a fresh `list()` — that re-entry is outside the model.
- Everything outside `ReplaceRewrites`: computing `want` (`rewritePlan`, `rewriteAnswers`,
  `mergeHostsWant`, hosts ledger), SyncStats counts, the record domain `*.` wildcard derivation,
  concurrent syncs / `running` guard, scheduler, config persistence.
- AdGuard's own constraint that `(domain, answer)` is unique / any duplicate handling beyond the
  one-entry-per-pair model.
- More than two answers per domain.

## When the code or the model changes

Sync commit: **`7c0cd84`** (2026-12-16, "fix(web): 后台可访问性批量修复（焦点/命名/对比度/地标） (#20)") —
the commit at which the model was last confirmed to describe `dns/adguard.go` and the run above
was made. History: first confirmed at `8962b73`; after upstream 1.8.x the `ReplaceRewrites` body
changed (line numbers, and both loops now dispatch through `runRewriteTasks` with 8 workers) —
re-read on 2026-12-16, the three guards/conditions and the delete-before-add batch order are
unchanged, so the model semantics stayed the same; text references and this commit were updated.

Before trusting a pass after any code change:
1. `git diff 7c0cd84..HEAD -- dns/adguard.go` (or compare against the sync commit in this file).
   Empty → the modelled code is unchanged. Non-empty → re-read the changed lines; if the change
   touched the delete condition, the keep/skip guards, the add loop, the order of the two loops,
   or the `have` snapshot, update `Deletable` / `Addable` / `DeleteStep` / `AddStep` to mirror
   the new code **before** running, keep the invariant names and meanings, then run both configs.
2. If the new code violates a promise, that is a finding: report the TLC counterexample (state
   by state) in code terms. Do not relax the invariant to make it pass.
3. Only after the model matches the code and the run is understood, change the sync commit here
   (currently `7c0cd84`) to the new commit and add one line saying what was re-confirmed.
4. If you only want to know whether the last commit touched the modelled code:
   `git log -1 --format=%h -- dns/adguard.go`.

Proof the check can fail (done at creation, then reverted): removing the "managed" guard from
`Deletable` (mirroring deletion of the `if !managed { ... continue }` guard at 207-210) made TLC
report `Invariant OutsidersUntouched is violated` in two steps: `want` empty (no claimed domain),
`table(d1,a2)=enabled`; one `DeleteStep` turned it `absent`. The file was restored and the check
went back to PASS. Repeat that experiment on a scratch copy before moving the sync commit when
you want to be sure the model still bites.

Change type → action:
- Only comments/typos in `dns/adguard.go` → run, compare, move the sync commit if the logic is
  untouched.
- Changed a guard or loop in `ReplaceRewrites` → update model first, then check; expect F1 to
  appear or disappear depending on loop order; update the finding paragraph above if the
  reproduce line changes.
- Changed how `want` is built → this model passed or failed regardless; that is the second target
  below, not something this check proves.

Maintenance cadence: after changes that skip the check, run `/maintain-formal-verification-skill`
to bring the model and its sync commit back in line.

## A second target (close, not verified here)

`rewritePlan` (`web/server.go:1731-1749`), `rewritePlanClearing` (`web/server.go:1751-1770`) and
`mergeHostsWant` (`web/hosts.go:222-258`) decide what `want` contains: which domains are claimed, which answers
survive turning a family off, how hosts entries yield to accelerated domains and how stale ledger
entries become "clear" sets. They are pure functions of `config.Config` over small sets; an
exhaustive Go test over small domain/hosts/ledger combinations would fit them better than TLA+.
Not covered by this skill.
