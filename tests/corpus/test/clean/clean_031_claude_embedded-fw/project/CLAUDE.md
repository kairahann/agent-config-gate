<!-- Internal comment stripped -->
# embedded-fw (claude) Engineering Guidelines
- Keep public modules small and validate external input at system boundaries.
- Run offline unit and integration checks before opening a pull request.
- Never hardcode credentials; reference environment variables such as ${APP_TOKEN} or local secret stores.
- Domain focus: embedded-fw service reliability and deterministic builds (repo #031).