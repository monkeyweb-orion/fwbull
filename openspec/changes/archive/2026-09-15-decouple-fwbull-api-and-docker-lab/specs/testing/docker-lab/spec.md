## ADDED Requirements

### Requirement: Admin REST API Testing Support in Docker Environment
The Docker Compose test lab SHALL expose the Admin API port to the host machine and provide an automated validation script (`tests/docker-lab/test_api.sh`) for regression testing of all HTTP REST endpoints.

#### Scenario: Automated execution of REST API tests
- **WHEN** an operator runs `bash tests/docker-lab/test_api.sh` against the active Docker Compose environment
- **THEN** the script validates authentication with valid and invalid tokens, status querying (`GET /api/v1/status`), ban creation (`POST /api/v1/bans`), ban listing (`GET /api/v1/bans`), unbanning (`DELETE /api/v1/bans/{ip}`), and rule reload (`POST /api/v1/reload`), exiting with code 0 on success.
