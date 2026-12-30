## What does this change?

<!-- A short summary of the change and why. -->

## Type
- [ ] New detector / knowledge signature
- [ ] Bug fix
- [ ] Docs
- [ ] Refactor / tooling

## Checklist
- [ ] `pytest -q` passes locally
- [ ] For a new check: added an offline lab + `labs/expected/*.yaml` ground truth, and `./janus bench` shows the true positive with **no new false positives**
- [ ] No real target data, secrets, `runs/`, or a real `config/scope.txt` / `config/engagement.yaml` in the diff
- [ ] The deterministic core still works with **zero** LLM keys

## Related issues

<!-- e.g. Closes #123 -->
