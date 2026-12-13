@AGENTS.md

# Claude only

- Model per role: Opus for build; Sonnet for research and routine; Haiku for
  lookup. Fable only when the owner approves that agent.
- Budget: `python3 -I ~/.claude/usage-check.py` before starting any agent.
- Memory (`~/.claude/projects/.../memory/`) holds pointers and private
  machine notes only; project state lives in `docs/`.
