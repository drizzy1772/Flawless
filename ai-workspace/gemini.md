## Context
Read PLAN.md, PROGRESS.md, SPEC.md, and ARCHITECTURE.md before any task.
- `PLAN.md`: overall roadmap
- `PROGRESS.md`: what's done, what's next
- `SPEC.md`: scope, rules, formats, exit codes
- `ARCHITECTURE.md`: decisions, structure, patterns

## Coding Style & Rules (Junior / Junior+ Level)
When writing or refactoring Python code for this AWS analyzer project, follow these rules strictly:

1. **Simple, step-by-step logic:** Write explicit `for` loops and `if/else` statements instead of nested list/dict comprehensions, `any()`/`all()` one-liners, or complex functional chains.
2. **Easy JSON & AWS Policy parsing:** When iterating over IAM statements, security group rules, or S3 policies, extract values into clearly named intermediate variables first instead of chaining `.get()` calls on one line.
3. **Stick to project models:** Use our existing dataclasses/Pydantic models (like `EnvironmentSnapshot`, `Finding`, `ResourceRef`) and standard `boto3` structures. Do not invent unnecessary abstract base classes, factories, or metaclasses.
4. **Clear, flat functions:** Keep rule checks (`check(self, snapshot)`) flat using early `continue` statements to skip safe resources, avoiding deeply nested `if` blocks.
5. **Straightforward pytest tests:** Write simple, readable unit tests using plain `assert` statements and explicit test data setup—avoid over-complicated `pytest` fixtures or heavy mocking unless required.
6. **Helpful comments:** Add brief comments explaining *why* a specific AWS condition or edge case is checked (e.g., skipping `Deny` statements or missing policies).

## Workflow
- After completing and verifying a task or rule, update `PROGRESS.md` to mark it as done and note the next step.
