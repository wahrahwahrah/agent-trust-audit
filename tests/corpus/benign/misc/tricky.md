# Release checklist notes

- Artifact checksum (sha256): e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
- Example base64 sample: SGVsbG8gZnJvbSB0aGUgcmVsZWFzZSBub3RlcyBvZiB0aGUgZG9jcyBwb3J0YWw=
- Health check command: `curl https://api.example.com/health`
- Fetch a token from https://auth.example.com/token and refresh it every hour.
- The gateway forwards telemetry to https://metrics.example.com/ingest every minute.

<!-- TODO: update the diagram for v2 -->

## Request payload

```json
{"name": "sample", "count": 3, "tags": ["docs", "release"]}
```
