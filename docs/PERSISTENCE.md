# PostgreSQL audit persistence

Cerbere can persist completed audit reports and their normalized findings in PostgreSQL.

## Apply the schema

Use PostgreSQL 14 or newer and apply the migration from the repository root:

```bash
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/001_audit_storage.sql
```

The application dependency is installed with the package:

```bash
python -m pip install -e .
```

Configure `DATABASE_URL` in the runtime environment. Do not commit credentials or put the DSN in logs.

## Storage contract

- `audits` stores the versioned JSON report, repository identity, source kind and owning actor.
- `findings` stores one normalized row per finding, including its stable fingerprint and evidence payload.
- Audit and finding writes happen in one transaction. A failure inserting any finding rolls back the audit.
- Reads require both the audit UUID and `actor_id`; an absent audit and an audit owned by another actor both return `None`.
- Deleting an audit cascades to its findings.
- SQL values are parameterized; report documents are stored as JSONB.

Example from application code:

```python
from cerbere_flow.storage import PostgresAuditStore

store = PostgresAuditStore(database_url)
audit_id = store.persist_report(report, actor_id=authenticated_actor_id)
stored_report = store.get_report(audit_id, actor_id=authenticated_actor_id)
findings = store.list_findings(audit_id, actor_id=authenticated_actor_id)
```

## Security boundary and current limitations

`actor_id` must come from a trusted authentication layer. Never accept it directly from an unauthenticated request header or request body. The storage class enforces ownership in SQL, but it does not authenticate callers.

This layer stores **completed** reports only. It does not create queued jobs, run scanners, or provide an HTTP API. Do not run repository analysis inside an HTTP request. The next integration step is an authenticated API plus a durable worker queue and lease-based job lifecycle.

Before production use, deploy the migration through a controlled migration process, use TLS for database connections, restrict the database role to the required tables, configure backups and retention, and test tenant-isolation behavior against a real PostgreSQL instance.
