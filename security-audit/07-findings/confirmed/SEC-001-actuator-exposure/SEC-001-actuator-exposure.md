# SEC-001 — Unauthenticated Disclosure of Sensitive Configuration Through Spring Boot Actuator

## 1. General Information

- **Category:** Security Misconfiguration
- **OWASP category:** A05 – Security Misconfiguration
- **Component:** Spring Boot Actuator
- **Affected endpoint:** `/actuator/env`
- **Additional affected endpoints:** `/actuator/configprops`, `/actuator/loggers`, `/actuator/mappings`
- **Testing method:** Unauthenticated HTTP GET requests
- **Status:** Confirmed
- **Preliminary severity:** High

## 2. Description

The application exposes Spring Boot Actuator management endpoints without authentication.

The `/actuator/env` endpoint returns HTTP 200 to unauthenticated requests. Inspection of its response identified sensitive environment variables and application configuration properties.

The application configuration also contains:

`management.endpoint.env.show-values=always`

This setting allows environment property values to be displayed by the Actuator environment endpoint.

## 3. Evidence

### Unauthenticated access

| Endpoint | HTTP Status |
|---|---:|
| `/actuator/env` | 200 |
| `/actuator/configprops` | 200 |
| `/actuator` | 200 |

### Sensitive properties identified

- `JWT_SECRET`
- `DATA_KEY`
- `DB_PASSWORD`
- `ADMIN_PASSWORD`
- `spring.datasource.password`
- `app.jwt-secret`
- `app.data-key`
- `app.admin-password`

The saved response analysis confirms that values are present. Actual secret values are intentionally excluded from this report.

### Relevant configuration

`management.endpoint.env.show-values=always`

## 4. Security Impact

An unauthenticated attacker may obtain sensitive application configuration, including authentication secrets, encryption keys, database credentials and administrator credentials.

Depending on the validity and privileges of the exposed credentials, this could enable token forgery, unauthorized database access, administrator account compromise or disclosure of protected information.

## 5. Reproduction Scenario

1. Access the application without authenticating.
2. Send a GET request to `/actuator/env`.
3. Observe the HTTP 200 response.
4. Inspect the returned property sources.
5. Identify sensitive configuration properties and their exposed values.

## 6. Recommendation

- Require authentication and authorization for sensitive Actuator endpoints.
- Disable public exposure of `/env` and `/configprops`.
- Set `management.endpoint.env.show-values=never` unless a justified, restricted use case requires otherwise.
- Set `management.endpoint.configprops.show-values=never`.
- Restrict Actuator access to a dedicated management network.
- Rotate exposed JWT secrets, encryption keys and credentials after remediation.
- Review logs and access history for potential unauthorized access.

## 7. Validation

- Unauthenticated endpoint access: Confirmed.
- Sensitive configuration property names exposed: Confirmed.
- Sensitive values present in the response: Confirmed by local response inspection.
- Final CVSS score: Pending assessment.
- Remediation validation: Pending partner's corrections.