# Security Log Analyzer

A production-oriented security log ingestion and detection service built with **Java 21**, **Spring Boot**, **PostgreSQL**, and **Redis Streams**. It normalizes Linux SSH (`auth.log`) and Windows Security XML event logs into a unified schema, evaluates sliding time-window detection rules mapped to MITRE ATT&CK, and persists explainable alerts with full evidence timelines.

---

## Key Features

* **Idempotent Ingestion:** Computes SHA-256 fingerprints on uploaded payloads and uses PostgreSQL row-level locking (`ON CONFLICT DO NOTHING`) so duplicate uploads return the existing import without duplicating events or alerts.
* **Multi-Source Normalization:** Parses Linux `sshd` authentication logs (with configurable year/time zone and IPv4/IPv6 normalization) and Windows Security XML (`Event IDs 4624, 4625, 4720`) with strict XXE/DTD protection.
* **Explainable Detection Engine:** Evaluates sliding time-window rules and links every alert to the exact normalized evidence events that triggered it.
* **Dual Execution Modes (Sync & Async):** Runs synchronously out of the box, or switches to an asynchronous **Redis Streams** worker pipeline with lease-based PostgreSQL dispatching (`FOR UPDATE SKIP LOCKED`) and idle message reclamation for crash recovery.
* **Analyst Triage UI & REST API:** Provides both a JSON REST API and server-rendered **Thymeleaf** views with automatic XSS escaping, severity/rule filtering, MITRE ATT&CK links, and auto-refreshing status pages for pending imports.

---

## Tech Stack

| Layer | Technology |
|---|---|
| **Language & Runtime** | Java 21 |
| **Framework** | Spring Boot (Web, Validation, Spring Data JDBC, Thymeleaf, Actuator) |
| **Database & Migrations** | PostgreSQL 17, Flyway (`V1` core schema, `V2` dispatch lease index) |
| **Async Messaging** | Redis 7.4 (Redis Streams, Consumer Groups, AOF persistence) |
| **Containerization** | Docker, Docker Compose (base + Redis overlay) |
| **Testing** | JUnit 5, MockMvc, Testcontainers (PostgreSQL) |

---

## Architecture Overview

PostgreSQL acts as the **single source of truth** for all imports, normalized events, and alerts:

1. **Upload & Deduplication:** `POST /api/imports` hashes the raw payload (`SHA-256`) and inserts a `PENDING` row into `imports` if the fingerprint is new.
2. **Synchronous Mode (`app.import-mode=sync`, default):** The request thread parses the file, persists normalized `security_events`, runs `DetectionEngine`, saves `alerts` and `alert_events`, and returns `201 Created` (`200 OK` on replay).
3. **Asynchronous Mode (`app.import-mode=redis`):** The API immediately returns `202 Accepted` with a `Location` header.
    * A scheduled dispatcher claims due `PENDING` rows using `FOR UPDATE SKIP LOCKED` with a 60-second `dispatch_after` lease and publishes `importId` to the `log-imports` Redis Stream.
    * A consumer group worker (`analyzers`) reads messages, invokes `ImportProcessor`, and acknowledges/deletes messages once the import leaves `PENDING`.
    * If Redis is unavailable or a worker crashes mid-flight, expired leases are re-dispatched from PostgreSQL and idle pending messages are reclaimed automatically.

---

## Detection Rules

| Rule | MITRE ATT&CK | Severity | Trigger Condition |
|---|---|---|---|
| `PASSWORD_GUESSING` | `T1110.001` | `MEDIUM` | 5 credential failures for the same `(host, source_ip, account, service)` within 5 minutes |
| `PASSWORD_SPRAYING` | `T1110.003` | `MEDIUM` | 5 distinct accounts failing from the same `(host, source_ip, service)` within 10 minutes |
| `SUCCESS_AFTER_FAILURES` | `T1078` | `HIGH` | A credential-based login success following 5+ failures for the same `(host, source_ip, account, service)` within 10 minutes |

---

## Quick Start

### Prerequisites
* Docker & Docker Compose
* Java 21 (only required to run Maven tests locally)

#### Application properties
```
spring.application.name=Security_Log_Analyzer
spring.servlet.multipart.max-file-size=1MB
spring.servlet.multipart.max-request-size=2MB
app.import-mode=sync
management.health.redis.enabled=false
```

### Option 1: Synchronous Mode (App + PostgreSQL)

```bash
docker compose up --build -d
```

### Option 2: Asynchronous Mode (App + PostgreSQL + Redis Streams)

```bash
docker compose -f compose.yaml -f compose.redis.yaml up --build -d
```

Once running, open **`http://localhost:8080`** in your browser to upload logs and inspect alerts, or check health at `http://localhost:8080/actuator/health`.

---

## REST API Overview

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/imports` | Upload a log file (`file`, `sourceFormat`, optional `year` & `zone`) |
| `GET` | `/api/imports/{id}` | Get import status and accepted/ignored/malformed counts |
| `GET` | `/api/imports/{id}/events` | List normalized events for an import (ordered by timestamp) |
| `GET` | `/api/alerts` | List alerts (supports `severity`, `rule`, `from`, `to`, `limit`, `offset`) |
| `GET` | `/api/alerts/{id}` | Get alert metadata along with its ordered evidence timeline |

### Example Upload (`curl`)

```bash
curl -i \
  -F "file=@fixtures/linux-all-rules.log" \
  -F "sourceFormat=LINUX_AUTH" \
  -F "year=2026" \
  -F "zone=UTC" \
  http://localhost:8080/api/imports
```

---

## Simulated Incident Write-Up

Using the included `fixtures/linux-all-rules.log` fixture:

* **Observed Activity:** Between `2026-01-15T12:00:00Z` and `12:04:00Z`, source IP `192.0.2.10` generated 5 failed SSH password attempts against account `demo` on host `web-01`, followed by a successful password authentication at `12:06:00Z`. Separately, `198.51.100.25` failed SSH logins across 5 distinct accounts (`alice`, `bob`, `charlie`, `dave`, `eve`) between `12:10:00Z` and `12:14:00Z`.
* **Alerts Triggered:**
    1. `PASSWORD_GUESSING` (`MEDIUM`, `T1110.001`) — 5 evidence events for `demo` from `192.0.2.10`.
    2. `SUCCESS_AFTER_FAILURES` (`HIGH`, `T1078`) — 6 evidence events (the 5 prior failures + the `12:06:00Z` login).
    3. `PASSWORD_SPRAYING` (`MEDIUM`, `T1110.003`) — 5 evidence events across distinct accounts from `198.51.100.25`.
* **Recommended Analyst Triage:** Prioritize the `HIGH` severity `SUCCESS_AFTER_FAILURES` alert—verify the `12:06:00Z` session with the `demo` account owner, inspect post-login command history on `web-01`, rotate credentials if unauthorized, and block `198.51.100.25` if the spray source is external.

---

## Running Tests

Integration tests spin up a disposable PostgreSQL container via **Testcontainers** (ensure Docker is running):

```bash
# macOS / Linux
./mvnw test

# Windows (PowerShell)
.\mvnw.cmd test
```

The test suite verifies parser accuracy, sliding-window detection rules, idempotent upload replay, Windows XML DTD/XXE rejection, and Thymeleaf XSS escaping.
