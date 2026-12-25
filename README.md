# GymLog AI — gym-track-space

Full-stack workout tracker: static single-page front-end + zero-dependency Node server
(accounts with scrypt-hashed passwords, bearer sessions, per-user JSON log storage).

## Run locally
    npm install   # no dependencies; kept for convention
    npm start     # serves on PORT (default 3000); data in ./data

## Deploy on Render
Web service, Node runtime — see render.yaml:
- build: `npm install` (no-op, zero dependencies)
- start: `npm start` (binds 0.0.0.0:$PORT, $PORT injected by Render)
- health check: GET /api/health → 200 {ok:true}
Note: the log store (./data) is ephemeral on Render's free plan; Export JSON in the
app for backups, or attach a persistent disk / move storage to a database for durability.
