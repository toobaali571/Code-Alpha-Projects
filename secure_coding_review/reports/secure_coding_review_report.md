# Secure Coding Review Report

## 1. Executive summary
A manual secure-code review was performed on the included Python/Flask user-lookup sample application. Four findings were identified: two High and two Medium. The main risks are a hardcoded application secret and unsafe SQL query construction. A remediated example is included in `samples/secure_app.py`.

## 2. Audit scope and methodology
- **Language:** Python
- **Framework:** Flask
- **Application audited:** simple user-lookup web application
- **Review methods:** manual source inspection and static analysis using Bandit
- **Scope:** secret management, SQL query construction, input validation, and debug configuration
- **Limitations:** this is a source-level training review, not a penetration test or full application security assessment. Bandit results depend on the uploaded file and installed rules.

## 3. Findings

### SCR-001 — Hardcoded application secret
- **Severity:** High
- **Location:** `samples/vulnerable_app.py`, line 8
- **Evidence:** a fixed value is assigned to `app.secret_key` in source code.
- **Risk:** if source code is exposed, a known secret may enable session forgery or tampering, depending on application configuration.
- **Recommendation:** retrieve the secret from an environment variable or a dedicated secrets manager; rotate any secret that has been committed or exposed.
- **Remediation:** see `samples/secure_app.py`, where `APP_SECRET_KEY` is read from the environment and startup fails if it is absent.

### SCR-002 — SQL injection
- **Severity:** High
- **Location:** `samples/vulnerable_app.py`, line 18
- **Evidence:** the username value is concatenated directly into an SQL query string.
- **Risk:** specially crafted input may change the query's meaning and expose or alter database data.
- **Recommendation:** use parameterized SQL queries; do not build SQL statements by concatenating untrusted input.
- **Remediation:** the secure sample uses `cursor.execute("... WHERE username = ?", (username,))`.

### SCR-003 — Debug mode enabled
- **Severity:** Medium
- **Location:** `samples/vulnerable_app.py`, line 29
- **Evidence:** the Flask development server is started with `debug=True`.
- **Risk:** detailed errors can disclose internal application information. The interactive debugger must not be exposed to untrusted users.
- **Recommendation:** disable debug mode in production and deploy with a production WSGI server.
- **Remediation:** the secure sample uses `debug=False`.

### SCR-004 — Missing input validation
- **Severity:** Medium
- **Location:** `samples/vulnerable_app.py`, line 15
- **Evidence:** a username is accepted without a format or length check.
- **Risk:** unexpected input can cause errors and increase exposure in downstream processing; combined with unsafe SQL construction, it increases injection risk.
- **Recommendation:** validate type, length, and allowed characters using an allowlist before database access.
- **Remediation:** the secure sample applies a regular expression allowing 1–32 letters, digits, underscores, dots, and hyphens.

## 4. Severity summary

| Severity | Count |
|---|---:|
| High | 2 |
| Medium | 2 |
| Low | 0 |
| **Total** | **4** |

Severity ratings are qualitative training classifications. A real assessment should consider exploitability, exposure, privileges, and business impact.

## 5. Secure coding recommendations
1. Never commit passwords, API keys, or signing secrets to source control.
2. Use parameterized queries for all database operations.
3. Validate and constrain user input using allowlists and length limits.
4. Disable debug mode and verbose error output in production.
5. Apply least privilege to application and database accounts.
6. Keep dependencies patched and scan them regularly.
7. Add security-focused unit tests and review changes before release.

## 6. Remediation priority
1. Replace SQL string concatenation with parameterized queries.
2. Remove and rotate the hardcoded secret; load a new secret from a secure configuration source.
3. Disable debug mode for production deployments.
4. Add input validation and tests for invalid usernames.

## 7. Conclusion
The sample application contains security weaknesses that can be addressed with standard secure coding practices. The provided secure sample demonstrates the principal remediations. Static analysis with Bandit is available in the dashboard, but automated results must be interpreted and supplemented with manual review.
