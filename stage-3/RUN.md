# Run

Build and start the service (listens on `$PORT`, default 8080):

```sh
docker build -t exposure-stage3 .
docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage3
```

The service stores state in `/data/state.db` (SQLite). Mount a volume at `/data` to keep state across container restarts/kills.

The operations dashboard is served by the service at `GET /dashboard` (no token required to load the page).

Stage 3 notes: releases may include `requires`; exposures include `via`; `/exposures`, `/summary`, and `/deployments/{id}` accept `as_of` (0..highest accepted day, and not before an imported stage-2 export's recorded highest day). `POST /_test/import` accepts stage-2 export documents (releases require nothing).
