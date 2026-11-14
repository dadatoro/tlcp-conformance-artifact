# GoTLCP keylog patch (client-side secret export, category B)

`gotlcp-v1.5.0-keylog.patch` is a unified diff (`diff -ruN tlcp.orig tlcp`) against upstream
GoTLCP **v1.5.0** (`gitee.com/Trisia/gotlcp`, module hash in `docker/tlcp-lab/versions.lock`).
It replaces the full vendored source tree used during development; applying it to pristine
v1.5.0 `tlcp/` reproduces that tree byte-for-byte (checked while preparing this artifact).

    cd <gotlcp-v1.5.0>/tlcp && patch -p1 < gotlcp-v1.5.0-keylog.patch

What it changes (4 files: `common.go`, `handshake_client.go`, `handshake_server.go`, `key_schedule.go`):
adds an optional API field `Config.KeyLogWriter io.Writer`. When set, after a successful handshake
and before the master secret is zeroed, one NSS key-log line `CLIENT_RANDOM <client_random> <master_secret>`
is written. It does not read `SSLKEYLOGFILE`; nothing is exported unless the caller sets the field.

Purpose: the inspector's own client exports its own secrets (same nature as `SSLKEYLOGFILE`) so that
`tools/msverify/` can check the target's Finished messages. Server-side use is lab-only (self-built targets).
The same patch is copied byte-identically to `docker/tlcp-lab/vendor/` (pinned by sha256 in
`targets/gotlcp/Dockerfile`). Some comments inside the patch are in Chinese, following upstream style.

License: GoTLCP is Mulan PSL v2. The patch is a modification of that code; keep upstream copyright
and license notices when redistributing patched sources.
