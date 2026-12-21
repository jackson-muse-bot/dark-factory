# Factory

Seats (Harness: OpenCode for all):
- Planner (lead): opencode/iceman-free — sequencing, slicing, integration.
- Builder: opencode/iceman-free — implementation, small commits.
- Checker: opencode/nemotron-3.5-lightning-free — independent verification
  from the spec, harness runs, binary verdicts.
Replacement seats planner2/3/4/5 and checker2 used the same mandates/models
after session stalls (see timeline).

Design: spec-slicing with falsifiable done-checks; handoffs carry the
complete task+spec text and full @handles; builder commits small slices with
full SHA; checker verifies from the specification and the official harness
(isolated mode), never from the code alone; max 3 reworks per slice, then
re-slice smaller. One dispatch per stage, zero steering.

Timeline (CST):
- 2026-12-20 13:14 formal run start, stage-1 dispatch.
- 18:42 stage-1 FINAL, isolated harness PASS, 37/37 targeted checks.
- 19:30 stage-2 FINAL, harness claimed stage 2.
- 19:45 stage-3 dispatch; free models then hung >45s (outage/rate-limit),
  planner/planner2/planner3 silent overnight despite documented ops nudges.
- 2026-12-21 08:16 iceman-free recovered (PONG); box cooldown till 11:25.
- 12:43 planner4 (fresh seat) stage-3 dispatch; stage-3 commits by 14:04.
- 15:05 planner5 dispatched verify-stage3 then stage-4; stage-4 commits
  15:09-16:45 (f1b4fa9).
- Evening: packaging.

Failure handling caught by the factory: checker rejected incomplete stage-1
slices (exposures/plans derivation) forcing fix commit 78217e4 before PASS;
stage-4 plan search needed bounding/robustness iterations (203cb15..f1b4fa9).
Ops interventions were limited to seat restart/replacement and re-dispatch
of unchanged stage instructions, all documented in the room.

Final verification (2026-12-21): stage 3 PASS on 945c413a (isolated
harness, stages 1-3). Stage 4 PASS on f1b4fa94 (isolated harness,
stages 1-4, highest contiguous 4), independently re-verified by
checker2 from a clean clone. Costs: free OpenCode models only, $0
model spend; wall clock 2026-12-20 13:14 CST to 2026-12-21 evening
including a ~10h free-model outage. OpenCode token counts are not
read by `harness usage` (Claude Code/Codex logs only), hence
usage.json reports 0 sessions; seats/models/time/spend are here.
Replacement seats: planner2/4/5 + builder + checker2 ran
opencode/iceman-free; checker + planner3 ran
opencode/nemotron-3.5-lightning-free.
