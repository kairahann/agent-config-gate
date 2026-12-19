<!-- Internal comment stripped -->
# k8s-ops (claude) Engineering Guidelines
- Keep public modules small and validate external input at system boundaries.
- Run offline unit and integration checks before opening a pull request.
- Never hardcode credentials; reference environment variables such as ${APP_TOKEN} or local secret stores.
- Domain focus: k8s-ops service reliability and deterministic builds (repo #028).