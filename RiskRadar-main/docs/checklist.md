# 10-Day Checklist

Mirrors the schedule in the project brief. Tick items off as a group at
each checkpoint — checkpoints are live pipeline runs on a shared
screen, not status meetings.

## Day 1
- [ ] Schema workshop (half day) — walk through `schemas/system_model.py`
      together, make sure everyone agrees on field meanings before
      writing code against it
- [ ] Decide the schema tie-breaker (who breaks a tie if two people
      disagree on a schema change with no time to debate) — write the
      name into `README.md`, replacing the `[TBD]` placeholder
- [ ] Confirm the repo exists on GitHub (create it if not — see
      Person 5's onboarding doc) and everyone has cloned it
- [ ] Everyone completes their own environment setup (their
      `docs/onboarding-person<N>.md`) and confirms `pytest` passes and
      `python pipeline.py` runs

## Days 2–3
- [ ] Each person builds against their stub, testing directly against
      `data/sample_system_model.json` (not by waiting for
      `pipeline.py` to reach their stage)
- [ ] Run `python pipeline.py` daily — track which stage it stops at;
      note in the team channel if that stop point moves *backward*
      (something broke) rather than forward

## Day 4 — Checkpoint
- [ ] Live pipeline run against the shared fixture, on a shared screen
- [ ] Write down anything broken as a task with a named owner, on the
      spot — don't just discuss it

## Days 5–6
- [ ] Continue building stage logic
- [ ] Start wiring up the Streamlit UI tabs (one per person, per the
      table in `README.md`)

## Day 7 — Checkpoint
- [ ] First real diagram + real repo run through the full pipeline
      (not just the shared fixture)

## Day 8
- [ ] Fix whatever broke at the Day 7 checkpoint

## Day 9 — Checkpoint
- [ ] Full dry run on the demo repo, everyone in the room
- [ ] Confirm graceful degradation actually works — deliberately check
      what happens if a stage isn't finished (should show placeholder
      data, never crash the whole run)

## Day 10
- [ ] Polish
- [ ] Prepare the demo script
- [ ] Buffer time for anything still rough
