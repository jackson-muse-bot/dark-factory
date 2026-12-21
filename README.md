# Dark Factory — exposure track (solo, @jacksonworks)

A three-seat BAND factory (Planner / Builder / Checker, OpenCode harness,
free models) built the exposure service stage by stage. Each stage folder is
a complete buildable service (Dockerfile, RUN.md, source), copied forward
from the previous stage and extended only from that stage's spec.

- stage-1: scaffold, reset/auth/tokens, idempotency, releases/advisories,
  exposures/plans/summary. Checker isolated harness PASS (2026-12-20).
- stage-2: ecosystems, yanks, freezes, dashboard. Harness claimed stage 2.
- stage-3: requires/via/as_of reads, as_of exposure derivation. Isolated harness PASS (945c413a).
- stage-4: advisory lifecycle, acceptances, known reads, late scans,
  plan-upgrade search.

See FACTORY.md for the factory design, mandates/ for seat mandates,
room.json for the room record, usage.json for usage. Ops interventions
(seat restarts/replacements during a free-model outage) are documented in
FACTORY.md; no stage code was hand-written.
  plan-upgrade search. Isolated harness PASS stages 1-4 (f1b4fa94),
  independently re-verified from a clean clone by checker2.
