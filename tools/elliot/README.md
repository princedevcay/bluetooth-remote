# Vendored Elliot validator

Copied from the opskeep-elliot-design skill on 2026-11-29. It checks `security-baseline.yaml` and is part of the trust base: changes to these files, or to `.github/workflows/baseline.yml`, weaken the approval gate and need the owner's review.

Verify the copy is untouched:

```bash
cd tools/elliot && shasum -a 256 -c SHA256SUMS
```
