# Run

Build and start the service (listens on `$PORT`, default 8080):

```sh
docker build -t exposure-stage2 .
docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage2
```

The service stores state in `/data/state.db` (SQLite). Mount a volume at `/data` to keep state across container restarts/kills.

The operations dashboard is served by the service at `GET /dashboard` (no token required to load the page).
