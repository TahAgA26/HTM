# HTM server API fix

Replace only `server/src/server.js` with the file in this archive. Keep the existing
`auth.js`, `storage.js`, `config.js`, and `websocket.js` beside it; this server file
uses their current exported functions.

Required environment variable:
- `HTM_TOKEN_SECRET`: random private value of at least 32 characters. Never put it in
  the Android app or share it publicly.

Endpoints:
- `POST /api/auth/register` with JSON `{"username":"taha_user","password":"at-least-10-chars"}`
- `POST /api/auth/login` with JSON `{"username":"taha_user","password":"at-least-10-chars"}`
- `GET /api/users` with `Authorization: Bearer <token>`
- `GET /health`

After registering, call login to obtain a token.

Scope limitation: the current `websocket.js` still rejects delivery when the recipient
is offline. This archive does not implement server-side offline message storage or
change the Android client's message queue.

The server file is syntax-checked, but it has not been deployed or integration-tested
against the live hosting environment.
