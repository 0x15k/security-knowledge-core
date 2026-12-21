# Repository guidance for coding agents

Read `HANDOFF.md`, `ARCHITECTURE.md`, `SOURCE_POLICY.md` and `docs/knowledge-sync.md` before changing ingestion or snapshots. Code, comments, documentation and commit messages are in English.
MASVS-Tool (`0x15k/masvs-tool`) consumes this package; keep its public
contracts compatible with that consumer.

## Branch and session rules (every coding agent)

These rules apply to every agent that touches this repository: Claude Code,
Codex, Cursor, Antigravity, Gemini CLI and any other. They take precedence
over any tool default that creates branches or worktrees. Several agents
continue the same work one after another (for example when one runs out of
tokens), so the repository and one shared log are the only session they share.

1. **One branch.** The integration branch here is `dev`.
   Work directly on it. Use a separate branch only when a change cannot land
   in one sitting, and then exactly one, named `wip/<task>` (lowercase,
   hyphenated), cut from the latest `dev`. Before creating it, check
   `git branch -r` and the shared log: if a `wip/` branch for the same task
   exists, continue on it.
2. **No worktrees, no extra branches.** Never run `git worktree add` and never
   create any other branch (`claude/*`, `codex/*`, `cursor/*`, `feat/*`,
   `fix/*`, `chore/*` or a tool-generated name). Do not use a tool's worktree,
   parallel-agent or cloud-branch mode for this repository; run in the
   existing checkout. If your tool already put you on a generated branch or
   worktree, move your commits onto `dev` or the task's `wip/` branch and
   push them there instead.
3. **Start.** `git fetch origin && git switch dev && git pull --ff-only`
   (or the task's `wip/` branch). Then read the newest entries of the shared
   log, `docs/AGENT_SYNC.md` in `0x15k/masvs-tool` on `dev`, and pick
   up what the previous agent left open instead of starting over.
4. **While working.** Commit and push after each finished step, with small,
   focused commits and English messages. Never leave work only in the working
   tree or a stash: the next agent cannot see it. Do not force-push or rebase
   commits that are already pushed to `dev` or a shared `wip/` branch.
5. **Before you stop** (done, out of tokens or quota, or handing over): push,
   then append a dated entry to the shared log with: agent and tool, repository,
   branch, last pushed SHA, what was done, what is next, and open questions. If
   you are close to your limit, write the entry first.
6. **Merge.** Merge a `wip/` branch into `dev` as soon as the gate below
   is green (with the owner's go-ahead where your tool asks for one), then
   delete the `wip/` branch. Do not push to any other long-lived branch (`main` is updated from `dev` only after the owner accepts it).
7. **Hosted CI is CircleCI only.** Do not add GitHub Actions workflows.
8. **Never push** secrets, tokens, screenshots, reports, APKs or other device
   or engagement evidence.

## Gate before every push

Run from the repository root with the project virtual environment:

```bash
python -m unittest discover -s tests -q
```

For a release candidate, also run the installed-wheel acceptance in `HANDOFF.md` (Reproduce). Fix failures within the scope of your task; do not skip, disable or
weaken a test to get green.
