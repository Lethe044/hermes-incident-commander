## Summary

<!-- What does this PR change, and why? Link the issue if there is one. -->

## Type of change

- [ ] Bug fix
- [ ] New check, notifier or integration
- [ ] Other feature (watchdog / dashboard / incident index / CLI)
- [ ] New incident scenario (Hermes Agent mode / RL environment)
- [ ] Documentation
- [ ] Other

## Checklist

- [ ] `pytest tests/` passes locally
- [ ] `python environments/incident_env.py --smoke-test` passes
- [ ] I added or updated tests for new behavior
- [ ] I updated the docs (`docs/`), `CHANGELOG.md` and, for new config keys, `docs/configuration.md`
- [ ] The standalone watchdog still never gives the model a shell, and any new action is limited to an explicit allow-list (see `SAFETY.md`)
