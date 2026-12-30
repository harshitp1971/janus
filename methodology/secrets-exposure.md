# Secrets, Source Maps & Cloud Storage Exposure Playbook

1. Inspect recon JS bundle & sourcemap mining (`exposed_secrets`, `exposed_sourcemaps`) while masking tokens.
2. Check web roots for exposed `/.git/HEAD`, `/.env`, `/actuator/env`, and runtime config leaks with soft-404 controls.
3. Verify referenced cloud storage buckets (`s3.amazonaws.com`, `storage.googleapis.com`, Azure Blob) against unauthenticated XML/JSON directory listings.
4. Correlate exposed credentials or source maps with JWT/session forging and internal API discovery.

