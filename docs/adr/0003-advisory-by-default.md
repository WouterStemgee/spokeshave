# 0003. Advisory by default, one continuation per change

- **Status**: Accepted
- **Date**: 2026-12-11

## Context

Spokeshave's main job is to make an agent notice the quality problems its own change introduced,
before it reports the task as done. There are three ways a hook can deliver that:

1. **Nudge**: tell the agent, on every prompt, to run the check before it reports done. This relies
   on the agent's compliance.
2. **Continue**: at the end of the agent's turn, run the check and, when there are new findings,
   hand them to the agent and let it continue working once.
3. **Block**: refuse to end the turn (or refuse a commit) until the findings are gone.

Blocking turns quality into a gate that agents learn to game (splitting functions arbitrarily,
suppressing rules, weakening tests) and that frustrates users with false positives. Pure nudging
is cheap but unreliable.

## Decision

We will ship three hook modes, selected by the `agent.mode` setting:

- `continue-once` (default): the Stop hook runs the change check; if there are findings the agent
  has not seen for this exact change, it returns them so the agent continues with the findings in
  hand. It continues at most once per user prompt (a flag in the session state, reset when the user
  sends the next prompt), never twice for the same change fingerprint, and never when the runtime
  reports that a stop hook is already active. The agent decides what to fix and must say why it
  leaves anything.
- `notify`: the Stop hook shows a one-line summary to the user and queues the full report for the
  agent's next prompt. The turn ends normally.
- `off`: no Stop hook; only the nudge and the on-demand tools.

The UserPromptSubmit nudge is on by default and configurable per nudge. No mode ever blocks a git
commit or push. A strict, gate-like `enforce` behaviour is available only in the CI command
(`spokeshave check --fail-on`), where a human owns the decision.

## Consequences

- Agents get findings at the moment they can still act on them, without an infinite loop.
- Users stay in control: nothing is refused, and the agent's reasoning about skipped findings is
  visible in the transcript.
- We must compute a stable change fingerprint and keep per-session state (SPEC §12).

## Alternatives considered

- **Nudge only** (the approach of several commercial plugins): simplest, but depends entirely on
  the agent remembering to call a tool.
- **Always block until clean**: encourages metric gaming and makes false positives very expensive.
