# Run

Build and start the service (listens on `$PORT`, default 8080):

```sh
docker build -t exposure-stage4 .
docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage4
```

The service stores state in `/data/state.db` (SQLite). Mount a volume at `/data` to keep state across container restarts/kills.

The operations dashboard is served by the service at `GET /dashboard` (no token required to load the page).

Stage 4 notes: supports advisory amendments/withdrawals, exploited `since`, late scans (within 14 days of highest accepted day), `known` reads with `as_of`, acceptances, and import of stage-3 exports (and stage-1/2). After a stage-1/2/3 import, scans/known before the imported highest recorded day are rejected as specified.
