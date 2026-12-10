# dnsscale-webhook

## Search before asking (Eric, 2026-12-10)

Before any question to Eric, search for the answer. The search rules and the keyword router live in `e-hollebone/working-with-claude`.

1. If `e-hollebone/working-with-claude` is not attached to this session, attach it first (`add_repo`, owner `e-hollebone`, repo `working-with-claude`, access `read`). This comes before any other step.
2. Read `search.md` at the root of `e-hollebone/working-with-claude` in full, then `index.md` at the same root.
3. Search each repository and source that `search.md` names for the question's keywords.
4. Ask Eric only what remains unanswered, and name what you searched.
5. If `search.md` does not load, the first job is to attach `e-hollebone/working-with-claude` and load `search.md`.

The session hook that enforces this comes from `.claude/settings.json` in `e-hollebone/working-with-claude`.
