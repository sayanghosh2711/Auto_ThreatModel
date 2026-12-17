# Contributing

Quick reference for how we write and merge code on this project. If
you're newer to Python/git, this is meant to be followed literally —
ask in the team channel if anything here doesn't make sense.

## Coding conventions

- **PEP 8** — standard Python style. VS Code + Pylance will flag most
  violations automatically once your interpreter is set to `.venv`.
- **Type hints on all public functions.** Every function signature in
  the stub files already has them (e.g. `def score_model(model:
  SystemModel) -> list[RuleResult]`) — keep that up as you fill in the
  logic, and add hints to any new helper functions you introduce.
- **Docstrings on every function** in the stub files — most already
  have a one-line description. Keep it, expand it if the behavior
  isn't obvious from the name alone.
- Prefer small, focused functions over one large function per stage —
  makes it much easier for teammates (and you, later) to test pieces
  independently.

## Commit messages

Keep them short and in this format:

```
person<N>: <what changed, present tense>
```

Examples:
```
person2: implement encrypted-flow rule and PII severity bump
person4: add Code2DFD adapter for as-built model extraction
```

## Branching

- One short-lived branch per day's work:
  `person<N>/short-description` (e.g. `person3/stride-gpt-comparison`).
- Merge into `main` as soon as the work is done and tests pass —
  don't let a branch live more than a day or two. Long-lived branches
  drift from everyone else's assumptions and produce painful merges.

## Pull request checklist

Before opening a PR, confirm:

- [ ] `pytest` passes locally
- [ ] CI (`pytest` via GitHub Actions) is green on the PR
- [ ] `schemas/system_model.py` is unchanged, **or** if it did change:
      the schema-change process was followed (proposed in the team
      channel, acked, and `data/sample_system_model.json` +
      `tests/test_schema.py` were updated in the same commit)
- [ ] No secrets (API keys, tokens) anywhere in the diff — check
      `.env` isn't accidentally staged (`git status` should never show
      it; `.gitignore` already excludes it, but double-check)
- [ ] `python pipeline.py` still runs, and stops at the same point or
      further than before your change — never *earlier*

## Schema changes specifically

`schemas/system_model.py` is the one file everyone depends on. If you
need to change it:

1. Post the proposed change in the team channel first.
2. Get at least a quick thumbs-up from someone else.
3. In the **same commit**, update: the schema itself,
   `data/sample_system_model.json` (so it still validates), and
   `tests/test_schema.py` if the change affects what's being asserted.

## Secrets

Real values (Checkmarx API key, AI provider key) are shared once
through the team's password manager — never committed, never pasted
in Slack/Teams/chat. `.env.example` documents variable *names* only,
with no real values. If the team's Checkmarx key isn't provisioned
yet, it's fine to use a personal key locally in your own `.env` in the
meantime — just don't commit it.
