# Writing Custom Backends (Cloudflare, GCP, Postgres, etc.)

`emaillme-harness` ships with two built-in backends:
- **`emaillme_harness.backends.aws`** (primary production backend: S3, DynamoDB, KMS, Step Functions, EventBridge Scheduler)
- **`emaillme_harness.backends.local`** (zero-dependency in-memory backend with real AES-256-GCM encryption for local dev and tests)

Because all core primitives (`SealedWorkspace`, `SessionLog`, `ApprovalManager`, `ScheduleManager`, `AgentLoop`) depend only on structural `typing.Protocol` interfaces in [`protocols.py`](../src/emaillme_harness/protocols.py), you can target any other cloud or database without modifying core harness code.

---

## The 4 Protocols

| Protocol | Required Methods | Used By |
| --- | --- | --- |
| `BlobStore` | `get_bytes`, `put_bytes`, `delete`, `list_prefix` | `SealedWorkspace` |
| `StateStore` | `get_item`, `put_item`, `update_fields`, `delete_item`, `query_pk` | `SessionLog`, `ApprovalManager`, `ScheduleManager`, `SealedWorkspace` (optional manifest) |
| `EnvelopeCrypto` | `seal_json`, `open_json`, `is_sealed`, `seal_bytes`, `open_bytes` | `SealedWorkspace`, `SessionLog`, `ApprovalManager`, `ScheduleManager` |
| `ApprovalGate` *(optional)* | `start_pause`, `complete_pause` | `ApprovalManager`, `AgentLoop` |
| `WakeupScheduler` *(optional)* | `create_schedule`, `delete_schedule` | `ScheduleManager` |

---

## Architecture Mapping Examples

| Harness Protocol | AWS (Built-in) | Cloudflare | GCP | Self-Hosted |
| --- | --- | --- | --- | --- |
| `BlobStore` | Amazon S3 | Cloudflare R2 | Cloud Storage (GCS) | MinIO / local disk |
| `StateStore` | DynamoDB (single-table) | D1 or Durable Objects SQLite | Firestore | PostgreSQL (`pk`, `sk`, `data jsonb`) |
| `EnvelopeCrypto` | AWS KMS + AES-256-GCM | Envelope key in Secrets Store / KMS | Cloud KMS + AES-256-GCM | HashiCorp Vault Transit |
| `ApprovalGate` | Step Functions (`waitForTaskToken`) | Cloudflare Workflows (`step.waitForEvent`) | Cloud Workflows | Temporal / DB-polled webhook |
| `WakeupScheduler` | EventBridge Scheduler | Durable Object Alarms / Cron | Cloud Tasks / Cloud Scheduler | pg_cron / Celery Beat |

---

## Example: Postgres `StateStore` Skeleton

```python
import json
from typing import Any


class PostgresStateStore:
    """Minimal StateStore backed by a single table:
    CREATE TABLE harness_state (
        pk TEXT NOT NULL,
        sk TEXT NOT NULL,
        item JSONB NOT NULL,
        PRIMARY KEY (pk, sk)
    );
    """

    def __init__(self, conn: Any) -> None:
        self._conn = conn

    def get_item(self, pk: str, sk: str) -> dict[str, Any] | None:
        with self._conn.cursor() as cur:
            cur.execute("SELECT item FROM harness_state WHERE pk = %s AND sk = %s", (pk, sk))
            row = cur.fetchone()
            return dict(row[0]) if row else None

    def put_item(self, item: dict[str, Any], *, if_not_exists: bool = False) -> bool:
        sql = (
            "INSERT INTO harness_state (pk, sk, item) VALUES (%s, %s, %s::jsonb) "
            + ("ON CONFLICT (pk, sk) DO NOTHING" if if_not_exists else "ON CONFLICT (pk, sk) DO UPDATE SET item = EXCLUDED.item")
        )
        with self._conn.cursor() as cur:
            cur.execute(sql, (item["pk"], item["sk"], json.dumps(item)))
            return cur.rowcount > 0

    def update_fields(self, pk: str, sk: str, fields: dict[str, Any]) -> None:
        with self._conn.cursor() as cur:
            cur.execute(
                "UPDATE harness_state SET item = item || %s::jsonb WHERE pk = %s AND sk = %s",
                (json.dumps(fields), pk, sk),
            )

    def delete_item(self, pk: str, sk: str) -> None:
        with self._conn.cursor() as cur:
            cur.execute("DELETE FROM harness_state WHERE pk = %s AND sk = %s", (pk, sk))

    def query_pk(self, pk: str, *, sk_prefix: str = "", ascending: bool = True) -> list[dict[str, Any]]:
        order = "ASC" if ascending else "DESC"
        with self._conn.cursor() as cur:
            if sk_prefix:
                cur.execute(
                    f"SELECT item FROM harness_state WHERE pk = %s AND sk LIKE %s ORDER BY sk {order}",
                    (pk, f"{sk_prefix}%"),
                )
            else:
                cur.execute(
                    f"SELECT item FROM harness_state WHERE pk = %s ORDER BY sk {order}",
                    (pk,),
                )
            return [dict(row[0]) for row in cur.fetchall()]
```

Any class implementing these methods automatically satisfies `isinstance(store, StateStore)` and works with `SessionLog`, `ApprovalManager`, `ScheduleManager`, and `AgentLoop`.
