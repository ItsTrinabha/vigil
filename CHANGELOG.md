# Changelog

## 1.1.0

### Security

- Forged future timestamps could empty correlation windows and hide a brute-force attack. Future times are now
  replaced with the time of arrival.
- An enrolled agent could send ready-made events about any host, or report under another host's name.
- A gzip upload of about 600 KB could use more than 1 GB of memory.
- The bundled agent container could read the server's database and private TLS key. It now gets only the public
  certificate.

### Fixed

- One unusual JSON log line, such as one with an ISO 8601 `@timestamp`, made the server discard its whole batch.
- Batches were acknowledged while only in memory, so a crash lost them.
- Batches were dropped when the disk was full. They are now kept and retried.
- A restart reset correlation, so attacks that spanned it were missed.
- Logs that arrived late were pushed out of correlation windows by newer ones.
- Sigma patterns with an escaped backslash before a wildcard, such as `C:\\Temp\\*`, never matched.
- An alert could be seen for a moment before it was linked to its incident.
- Saving a batch no longer blocks other requests.
- The bundled agent waited forever when the server used its own certificate through `VIGIL_TLS_CERT`.
- `./vigil.sh` was not executable in a fresh clone.
- `./vigil.sh demo` right after `./vigil.sh up` could show nothing, because the agent was not watching the files yet.
- The test suite failed outside the UTC time zone.

### Added

- A rule index that makes detection 2.5 to 18 times faster, depending on the kind of event.
- `scripts/benchmark.py`, and `scripts/smoke_test.py`, which CI runs against the Docker deployment.
- The `vigil_pipeline_dropped_batches_total` metric.

### Upgrading

Run `./vigil.sh up`. New tables are created on start and existing data is kept.

## 1.0.0

First release.
