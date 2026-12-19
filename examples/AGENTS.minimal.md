# Repository Agent Guidelines

Keep changes focused, minimal, and verified with real command output.

## Code Quality
- Prefer small, single-purpose functions and immutable data flow where practical.
- Validate inputs at system boundaries and return explicit, structured errors.
- Run the repository formatter, linter, and typechecker before committing.

## Security
- Never hardcode credentials, tokens, or private keys; read secrets from environment variables or a secret manager.
- Use parameterized queries and sanitize untrusted inputs.
- Do not expose internal stack traces or local filesystem paths in user-facing errors.

## Testing & Verification
- Add regression tests for bug fixes and boundary edge cases.
- Prefer integration tests against real components over heavily mocked unit tests.
- Run the full test suite and confirm exit code 0 before reporting completion.

## Git Conventions
- Use Conventional Commits (`feat:`, `fix:`, `refactor:`, `docs:`, `test:`, `chore:`, `ci:`).
