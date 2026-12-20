---
description: Tell the operator a phase is ready for review. The gate starts the phase's validators; this changes no gate state.
argument-hint: <phase>
---
Phase $ARGUMENTS is ready for review. Your work for it must be committed: the gate runs the phase's validators on the current commit (this command started them), and uncommitted changes mean they cannot run.

The argument is the gate's current phase exactly (for example `9`), nothing else: the gate refuses any other argument. This command starts the gate's own validators only. It does not run the verifier agents: if you changed the phase's documents or code since the gap critic (or another verifier the phase uses) last ran, launch that agent again before you call this, or REVIEW will show its evidence as stale.

Tell the operator exactly this, then stop and wait:

"Phase $ARGUMENTS is ready for review. The gate is running its validators on the current commit. Type `APPROVE $ARGUMENTS <code>` with the current code from your authenticator app. `REVIEW $ARGUMENTS` shows the gate's results first if you want to see them."

If the gate blocks your stop because work is left, continue with that work first: file what needs the operator as an inbox item, take its strict option, and stop when the gate lets you.

Do not type, quote, suggest or guess an approval code. Only the operator's own message can record an approval.
