# VulnClaw-exploration-20260607

This repo is a learning experiment by Steven Li based on [Unclecheng-li/VulnClaw](https://github.com/Unclecheng-li/VulnClaw).

It is not affiliated with the original project. It records one day's experiment with the codebase.

## What's different from upstream

- Added `format_constraints_summary()` in `vulnclaw/agent/constraint_policy.py`. It converts a `TaskConstraints` object into a one-line string with allowed/blocked actions, ports, hosts, paths, and strict mode flag.
- Modified `handle_tool_calls` and `handle_tool_calls_with_results` in `vulnclaw/agent/tool_call_manager.py` to append this constraint reminder after tool execution results. The reminder only appears when `session_state.task_constraints` is non-empty.
- Added a new test file `tests/test_constraint_reminder.py` with 4 async tests covering both functions with and without constraints.
- Changed 2 files, added 1 file. Roughly +150 lines, -0 lines deleted.

## Status

This repo is not maintained. Issues filed here will not be addressed. If you want the maintained version of the project, use [the upstream repo](https://github.com/Unclecheng-li/VulnClaw).

If something here is useful, port it upstream yourself or open an issue on the upstream repo with a link to this work.

The original project workflow files are stored in `UPSTREAM_WORKFLOWS_DISABLED/` for reference. They are not active in this snapshot.

## License

The original LICENSE file is preserved verbatim in this repository.

## Upstream attribution

Original project: Unclecheng-li/VulnClaw
Upstream commit at fork time: 1d31b99fa8cdcc6a63163f99ad213741212618aa
