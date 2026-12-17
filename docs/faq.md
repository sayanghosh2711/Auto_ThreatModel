# Troubleshooting FAQ

Common issues during setup and day-to-day work. All commands assume
Windows/PowerShell, since that's what the whole team is using.

## Virtual environment won't activate

**Symptom:** running `.venv\Scripts\Activate.ps1` gives an error like
*"cannot be loaded because running scripts is disabled on this
system"*.

**Fix:** PowerShell blocks script execution by default. Allow it for
just this session:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.venv\Scripts\Activate.ps1
```

You'll know it worked when your prompt starts with `(.venv)`. This
only needs to be set once per PowerShell session — if you open a new
terminal window, you may need to run it again.

## VS Code isn't using the right Python interpreter

**Symptom:** VS Code shows import errors for `pydantic` even though
`pip install` succeeded, or Pylance underlines everything red.

**Fix:** VS Code is probably pointed at a different (system) Python
install rather than your `.venv`. Open the command palette
(Ctrl+Shift+P), type "Python: Select Interpreter", and choose the one
whose path includes `.venv`. If it's not listed, make sure you've
opened the *folder* (`td-tm-platform`) in VS Code, not just a loose
file — File → Open Folder.

## Wrong Python version installed / `python` not found

**Symptom:** `python --version` shows something below 3.11, or
PowerShell says it can't find `python` at all, or it opens the
Microsoft Store.

**Fix:** Reinstall from https://www.python.org/downloads/, and during
setup **check the box "Add python.exe to PATH"** — this is the
single most common thing people miss. After reinstalling, close and
reopen PowerShell before checking again. If `python` still doesn't
resolve, try `py --version` instead — the `py` launcher is sometimes
registered even when `python` isn't.

## Checkmarx authentication errors

**Symptom:** `run_checkmarx_scan` (or the `cx` CLI directly) fails
with an auth/401 error.

**Fix:**
1. Confirm `CHECKMARX_API_KEY` and `CHECKMARX_TENANT` are actually set
   in your `.env` (not just `.env.example`) — `.env` is never
   committed, so a fresh clone won't have it until you copy and fill
   it in yourself.
2. If the team's shared Checkmarx key hasn't been provisioned yet,
   use your personal Checkmarx key locally in the meantime (Person 4's
   onboarding doc covers this) — just don't commit it.
3. Double-check there's no trailing whitespace or quote characters
   accidentally pasted into the `.env` values.

## Git merge conflicts — basic walkthrough

**Symptom:** `git pull` or `git merge` reports a conflict.

**Fix:**
1. Run `git status` to see which files are conflicted.
2. Open each conflicted file — Git marks the conflicting sections like
   this:
   ```
   <<<<<<< HEAD
   your version of the code
   =======
   the other version of the code
   >>>>>>> branch-name
   ```
3. Edit the file by hand to keep the version you want (or a
   combination), then delete the `<<<<<<<`, `=======`, and `>>>>>>>`
   marker lines entirely.
4. Save the file, then:
   ```powershell
   git add <the-file>
   git commit
   ```
   This completes the merge with a default merge commit message (or
   write your own).
5. If you're touching `schemas/system_model.py` and hit a conflict
   there specifically, stop and check with the team before resolving
   it alone — that file's changes need the ack process in
   `CONTRIBUTING.md` regardless of how the conflict gets resolved.

If a merge conflict looks scarier than the above, it's usually faster
to ask in the team channel or grab someone via Live Share than to dig
in alone — merge conflicts are a normal, everyday part of this, not a
sign something's gone wrong.
