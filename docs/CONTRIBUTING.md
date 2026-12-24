# Contributing to Guard

Guard is a Quadton product. Contributions follow the conventions below so the platform stays reliable and maintainable.

## Prerequisites

Rust (pinned by `rust-toolchain.toml`), Node.js 20+, PostgreSQL 14+ and Redis for end-to-end work. `cargo check --workspace` and engine tests do not need a database.

## Workflow

1. Create a topic branch from `main`.
2. Keep changes focused. One logical change per pull request.
3. Make sure the checks below pass.
4. Open a pull request describing the problem, the approach and how it was verified.

## Checks

```bash
cargo check --workspace --all-targets
cargo test -p guard-engine
cargo test --workspace
cd apps/web && npx tsc --noEmit && npm run build
```

If you have PostgreSQL available, also run the API and bot against it and exercise the affected endpoints/commands. Do not describe behavior as verified unless you ran it.

## Code conventions

### Rust
- `cargo fmt` before committing (rustfmt is in the toolchain file). Keep `cargo clippy --workspace --all-targets` clean of new warnings.
- Detection logic belongs in `guard-engine` as pure functions with unit tests (positive and false-positive cases).
- Persistence belongs in `guard-db` (`Store` methods) using bound parameters only.
- User-facing bot output is ephemeral where appropriate, truncates user-controlled text, and disables mentions with `allowed_mentions`.
- Never log secrets. Never make outbound requests to URLs found in message content.
- Errors: return `Result<_, String>`/typed errors; do not `unwrap()` on runtime input in request handlers.

### TypeScript / React
- Strict TypeScript, no `any` unless justified.
- Reuse the primitives in `src/components/ui.tsx` and `src/components/dashboard/ui.tsx`; do not add a second button/card/modal.
- Every visible control must call a real endpoint or perform a real local action. No placeholder buttons or fabricated data.
- IDs are strings in API types (`string`), not `number`.
- Keep pages accessible: labelled controls, keyboard focus, semantic headings.

### Documentation
- Update the relevant file in `docs/` and the website `commands.ts`/Changelog page when behavior changes.
- No fabricated statistics, customers, testimonials or certifications anywhere in the product or docs.

## Adding things

| Change | Files to touch |
| --- | --- |
| New policy field | `guard-core::policy` struct + default, `apps/web/src/components/dashboard/policy-forms.tsx`, engine module, docs |
| New detection | `guard-engine` module + tests, `guard-bot/events.rs` wiring, optionally automation trigger |
| New slash command | `guard-bot/commands.rs` (`build_commands` + handler), `apps/web/src/lib/commands.ts`, `docs/commands.md` |
| New API endpoint | `guard-api/src/routes/mod.rs` + module, `apps/web/src/lib/types.ts`, docs/api.md |
| New automation action | `guard-engine::automation::WorkflowAction`, `guard-bot/actions.rs::execute_workflow_action`, builder `ActionEditor` |

## Security reports

Do not open public issues for vulnerabilities. Report them privately to Quadton.
