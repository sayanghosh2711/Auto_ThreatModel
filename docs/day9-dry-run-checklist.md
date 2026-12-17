# Day 9 dry-run checklist

Two parts: an automated smoke test that proves the stages fit together,
and a manual UI walkthrough for the things a script can't check (does the
handoff between tabs actually work, does anything crash on screen).

Do the automated part first — if it fails, the UI walkthrough will fail
too, and the script tells you *where* far faster than clicking will.

---

## Part 1 — Automated (30 seconds)

```powershell
git checkout main
git pull origin main
pytest
python scripts\smoke_test.py
```

Expected: `pytest` all green, and the smoke test ending with **"Every
required stage passed."**

One WARN is expected and fine:

```
[warn] 5. Guided Checkmarx scan - N PLACEHOLDER finding(s) - no live scan ran
```

That means the `cx` CLI isn't configured on this machine, so Person 4's
fallback kicked in. It's the graceful-degradation path working as
designed. If you want a live scan in the demo, that has to be set up and
tested separately — **don't discover on demo day that it was placeholder
data all along.**

Any `[FAIL]` line names the stage and the exception. Fix those first.

---

## Part 2 — Manual UI walkthrough

```powershell
streamlit run app.py
```

Go in this order — it's the same order the demo will follow, and each tab
feeds the next.

### Upload tab
- [ ] Three sub-tabs appear: `.drawio file`, `Mermaid`, `Diagram image`
- [ ] Paste a Mermaid diagram (there's one in `data/sample_diagram.mmd`) → click Extract
- [ ] Extracted nodes and flows appear, with a confidence review section
- [ ] Edit a node name in the table, click **Confirm and send to Architecture**
- [ ] Success message names the node/flow counts

### Architecture tab
- [ ] Picks up what you just confirmed (not the fixture — check the title matches)
- [ ] Rule results list shows both passes and failures
- [ ] Failures mention specific flows (e.g. `f2`, `f3`), not vague text
- [ ] Accept the proposed upgrade
- [ ] Save → message says saved to the **shared store** (not "saved locally instead")

> If it says "saved locally instead", `save_version()` raised. Check the
> terminal for the real error — Person 2's `_save()` catches everything,
> so a genuine bug looks identical to "not implemented".

### Threats tab
- [ ] Threat list appears (should be 3+)
- [ ] More than one STRIDE category present
- [ ] Severity metrics show non-zero numbers
- [ ] STRIDE filter narrows the table

### Code findings tab
- [ ] Renders without crashing
- [ ] Findings link back to threat ids
- [ ] If Checkmarx isn't configured, it clearly says placeholder — not silently blank

### Overview tab
- [ ] All six status rows show ✅ except any tab you skipped
- [ ] Metrics match what the other tabs showed
- [ ] Stored baseline shows title, node/flow counts, correct version number
- [ ] Save again from Architecture → version increments here

---

## Part 3 — Deliberately break things

The demo will not go perfectly. Find out today how it fails.

- [ ] **Open Code findings first**, before visiting Overview, in a fresh
      session. Person 4's tab reads `st.session_state["baseline"]`, which
      Overview writes — so it should fall back to the fixture, not crash.
- [ ] **Upload a malformed file** (rename a .txt to .drawio). Should show
      an error message, not a stack trace.
- [ ] **Type a nonsense project id** on Overview. Should say "no saved
      version", not raise.
- [ ] **Refresh mid-flow.** Streamlit clears session state — know what
      the demo looks like if someone reloads by accident.

---

## Known issues to raise in the room today

1. **`run_assessment()` saves a baseline unconditionally.** If the
   Checkmarx scan degrades to placeholders, the pipeline still writes a
   new approved baseline as if the run succeeded. Either gate the save on
   a clean run, or accept it deliberately for the POC — but decide today.
2. **Severity casing is inconsistent.** Person 3 uses `Critical`/`High`;
   Person 2's `RuleResult` uses lowercase. Anything that groups across
   both needs to normalise. Not urgent, but will bite someone.
3. **Schema tie-breaker is still `[TBD]`** in the README.
4. **Person 2's schema proposal** (`docs/schema-extension-proposal.md`)
   is still formally undecided. Their own recommendation is to ship
   without it — someone just needs to say so out loud.

---

## Decide before tomorrow

- Which project id the demo uses (suggest a clean one, not `demo`, which
  has test data in it)
- Which sample diagram
- Who drives the screen
- What the fallback is if Checkmarx auth fails live
