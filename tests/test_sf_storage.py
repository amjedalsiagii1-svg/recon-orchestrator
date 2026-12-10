"""Tests for SF's local SQLite session store."""
import pytest

from sf_desktop.storage import SFStore, StoreError


def test_create_list_and_close_session(tmp_path):
    store = SFStore(tmp_path / "sf.sqlite3")
    created = store.create_session("تجربة محلية")
    listed = store.list_sessions()
    assert listed[0]["id"] == created["id"]
    assert listed[0]["status"] == "open"
    assert store.close_session(created["id"])
    assert store.list_sessions()[0]["status"] == "closed"


def test_evidence_is_structured_and_bounded(tmp_path):
    store = SFStore(tmp_path / "sf.sqlite3")
    session = store.create_session("جلسة أدلة")
    evidence_id = store.add_evidence(
        session["id"],
        source="local-review",
        category="configuration",
        title="إعداد تجريبي",
        detail="معلومة محلية لا تتطلب اتصالاً.",
        confidence=0.8,
        payload={"key": "value"},
    )
    evidence = store.list_evidence(session["id"])
    assert evidence[0]["id"] == evidence_id
    assert evidence[0]["payload"] == {"key": "value"}
    with pytest.raises(ValueError):
        store.add_evidence(
            session["id"], source="x", category="x", title="x",
            detail="x", confidence=1.5,
        )


def test_reject_invalid_names_and_unknown_session(tmp_path):
    store = SFStore(tmp_path / "sf.sqlite3")
    with pytest.raises(ValueError):
        store.create_session("   ")
    with pytest.raises(StoreError):
        store.add_evidence(
            "nonexistent", source="x", category="x", title="x",
            detail="x", confidence=0.5,
        )


def test_reject_payload_over_limit(tmp_path):
    store = SFStore(tmp_path / "sf.sqlite3")
    session = store.create_session("حجم")
    with pytest.raises(ValueError):
        store.add_evidence(
            session["id"], source="x", category="x", title="x",
            detail="x", confidence=0.5, payload={"large": "z" * 70000},
        )

def test_inventory_import_is_scoped_deduplicated_and_queryable(tmp_path):
    import hashlib

    store = SFStore(tmp_path / "sf.sqlite3")
    session = store.create_session("جلسة أصول")
    assets = [{
        "ip": "192.168.8.10", "hostname": "device.local",
        "mac": "aa:bb:cc:dd:ee:ff", "vendor": "Example", "state": "up",
    }]
    services = [{
        "ip": "192.168.8.10", "protocol": "tcp", "port": 22,
        "state": "open", "name": "ssh", "product": "OpenSSH",
        "version": "9.2", "extra_info": None,
    }]
    digest = hashlib.sha256(b"source").hexdigest()
    result = store.import_inventory(
        session["id"], source_name="sample.xml", sha256=digest,
        assets=assets, services=services, skipped_host_count=1,
        authorization_confirmed=True,
    )
    assert result["duplicate"] is False
    assert len(store.list_assets(session["id"])) == 1
    assert len(store.list_services(session["id"])) == 1
    assert store.list_services(session["id"])[0]["port"] == 22

    duplicate = store.import_inventory(
        session["id"], source_name="renamed.xml", sha256=digest,
        assets=assets, services=services, authorization_confirmed=True,
    )
    assert duplicate["duplicate"] is True
    assert len(store.list_assets(session["id"])) == 1
    assert len(store.list_imports(session["id"])) == 1


def test_inventory_rejects_closed_session_and_invalid_data(tmp_path):
    import hashlib
    import pytest

    store = SFStore(tmp_path / "sf.sqlite3")
    session = store.create_session("مغلقة")
    store.close_session(session["id"])
    digest = hashlib.sha256(b"x").hexdigest()
    with pytest.raises(StoreError, match="مغلقة"):
        store.import_inventory(
            session["id"], source_name="x.xml", sha256=digest,
            assets=[{"ip": "192.168.8.10"}], services=[],
            authorization_confirmed=True,
        )



def test_inventory_import_requires_explicit_authorization_confirmation(tmp_path):
    import hashlib
    import pytest

    store = SFStore(tmp_path / "sf.sqlite3")
    session = store.create_session("تأكيد مطلوب")
    with pytest.raises(ValueError, match="تأكيد صريح"):
        store.import_inventory(
            session["id"],
            source_name="source.xml",
            sha256=hashlib.sha256(b"source").hexdigest(),
            assets=[{"ip": "192.168.8.10"}],
            services=[],
        )



def test_local_readonly_snapshot_does_not_require_network_authorization(tmp_path):
    import hashlib

    store = SFStore(tmp_path / "sf.sqlite3")
    session = store.create_session("تحليل محلي")
    result = store.import_inventory(
        session["id"],
        source_name="قراءة محلية لجهاز Kali",
        source_type="local-readonly",
        sha256=hashlib.sha256(b"local-snapshot").hexdigest(),
        assets=[{
            "ip": "192.168.8.20",
            "hostname": "kali",
            "mac": "aa:bb:cc:dd:ee:20",
            "state": "up",
        }],
        services=[{
            "ip": "192.168.8.20",
            "protocol": "tcp",
            "port": 631,
            "state": "listening",
            "name": "مستمع TCP محلي",
            "extra_info": "127.0.0.1",
        }],
        authorization_confirmed=False,
    )
    assert result["source_type"] == "local-readonly"
    assert result["authorization_confirmed"] is False
    assert store.list_assets(session["id"])[0]["source_type"] == "local-readonly"
    assert store.list_services(session["id"])[0]["state"] == "listening"
    assert store.list_imports(session["id"])[0]["source_type"] == "local-readonly"


def test_existing_database_source_constraint_is_migrated_safely(tmp_path):
    import sqlite3
    import hashlib

    path = tmp_path / "legacy-sf.sqlite3"
    connection = sqlite3.connect(path)
    connection.executescript(
        """
        CREATE TABLE sessions (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('open', 'closed')),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE imports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            source_name TEXT NOT NULL,
            source_type TEXT NOT NULL DEFAULT 'file'
                CHECK(source_type IN ('file', 'local-readonly')),
            sha256 TEXT NOT NULL,
            imported_at TEXT NOT NULL,
            asset_count INTEGER NOT NULL,
            service_count INTEGER NOT NULL,
            skipped_host_count INTEGER NOT NULL,
            authorization_confirmed INTEGER NOT NULL DEFAULT 0
                CHECK(authorization_confirmed IN (0, 1)),
            authorization_recorded_at TEXT,
            UNIQUE(session_id, sha256),
            FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE
        );
        INSERT INTO sessions VALUES (
            'legacy-session', 'جلسة قديمة', 'open', '2026-01-01', '2026-01-01'
        );
        INSERT INTO imports(
            session_id, source_name, source_type, sha256, imported_at,
            asset_count, service_count, skipped_host_count,
            authorization_confirmed, authorization_recorded_at
        ) VALUES (
            'legacy-session', 'قديم.xml', 'file',
            'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
            '2026-01-01', 0, 0, 0, 1, '2026-01-01'
        );
        """
    )
    connection.close()

    store = SFStore(path)
    old_records = store.list_imports("legacy-session")
    assert len(old_records) == 1
    assert old_records[0]["source_type"] == "file"

    migrated_sql = sqlite3.connect(path).execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='imports'"
    ).fetchone()[0]
    assert "neighbor-readonly" in migrated_sql

    result = store.import_inventory(
        "legacy-session",
        source_name="جدول الجوار",
        source_type="neighbor-readonly",
        sha256=hashlib.sha256(b"neighbor-after-migration").hexdigest(),
        assets=[{"ip": "192.168.8.1", "state": "up"}],
        services=[],
        authorization_confirmed=True,
    )
    assert result["source_type"] == "neighbor-readonly"
    assert len(store.list_imports("legacy-session")) == 2


def test_neighbor_inventory_requires_explicit_authorization_and_stores_provenance(tmp_path):
    import hashlib

    store = SFStore(tmp_path / "sf.sqlite3")
    session = store.create_session("اكتشاف سلبي")
    digest = hashlib.sha256(b"neighbor-cache").hexdigest()

    with pytest.raises(ValueError, match="تأكيد صريح"):
        store.import_inventory(
            session["id"],
            source_name="ذاكرة الجوار المحلية",
            source_type="neighbor-readonly",
            sha256=digest,
            assets=[{"ip": "192.168.8.1", "state": "up"}],
            services=[],
            authorization_confirmed=False,
        )

    result = store.import_inventory(
        session["id"],
        source_name="ذاكرة الجوار المحلية",
        source_type="neighbor-readonly",
        sha256=digest,
        assets=[{"ip": "192.168.8.1", "state": "up"}],
        services=[],
        authorization_confirmed=True,
    )
    assert result["authorization_confirmed"] is True
    asset = store.list_assets(session["id"])[0]
    assert asset["source_type"] == "neighbor-readonly"
    record = store.list_imports(session["id"])[0]
    assert record["authorization_confirmed"] == 1
    assert record["authorization_recorded_at"]


def test_local_snapshot_rejects_network_authorization_flag(tmp_path):
    import hashlib
    import pytest

    store = SFStore(tmp_path / "sf.sqlite3")
    session = store.create_session("مصدر محلي")
    with pytest.raises(ValueError, match="لا يستخدم تأكيد تفويض شبكة"):
        store.import_inventory(
            session["id"],
            source_name="قراءة محلية",
            source_type="local-readonly",
            sha256=hashlib.sha256(b"local").hexdigest(),
            assets=[{"ip": "127.0.0.1"}],
            services=[],
            authorization_confirmed=True,
        )



def test_inventory_stores_and_reads_cpe_evidence(tmp_path):
    import hashlib

    store = SFStore(tmp_path / "sf.sqlite3")
    session = store.create_session("خدمة مع CPE")
    store.import_inventory(
        session["id"],
        source_name="Nmap",
        source_type="authorized-scan",
        sha256=hashlib.sha256(b"cpe-import").hexdigest(),
        authorization_confirmed=True,
        assets=[{"ip": "192.168.8.10", "state": "up"}],
        services=[{
            "ip": "192.168.8.10",
            "protocol": "tcp",
            "port": 80,
            "state": "open",
            "name": "http",
            "product": "Apache httpd",
            "version": "2.4.49",
            "cpes": [
                "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
                "cpe:/a:apache:http_server:2.4.49",
            ],
        }],
    )
    service = store.list_services(session["id"])[0]
    assert service["cpes"] == [
        "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
        "cpe:/a:apache:http_server:2.4.49",
    ]
    assert service["cpe_last_seen"]


def test_old_services_table_migrates_cpe_columns(tmp_path):
    import sqlite3

    path = tmp_path / "old.sqlite3"
    store = SFStore(path)
    connection = sqlite3.connect(path)
    connection.execute("ALTER TABLE services DROP COLUMN cpe_last_seen")
    connection.execute("ALTER TABLE services DROP COLUMN cpes_json")
    connection.commit()
    connection.close()

    SFStore(path)
    connection = sqlite3.connect(path)
    columns = {row[1] for row in connection.execute("PRAGMA table_info(services)")}
    connection.close()
    assert {"cpes_json", "cpe_last_seen"} <= columns


def test_advisory_cache_round_trip_keeps_source_timestamp_and_hash(tmp_path):
    store = SFStore(tmp_path / "sf.sqlite3")
    stored = store.set_advisory_cache(
        "nvd-cpe:cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
        source="NVD CVE API 2.0 exact CPE lookup",
        fetched_at="2026-12-10T02:00:00+00:00",
        payload={"candidate_count": 1, "results": [{"cve_id": "CVE-2021-41773"}]},
    )
    loaded = store.get_advisory_cache(stored["cache_key"])
    assert loaded is not None
    assert loaded["source"] == "NVD CVE API 2.0 exact CPE lookup"
    assert loaded["fetched_at"] == "2026-12-10T02:00:00+00:00"
    assert loaded["sha256"] == stored["sha256"]
    assert loaded["payload"]["results"][0]["cve_id"] == "CVE-2021-41773"


def test_advisory_cache_rejects_unbounded_or_non_json_payload(tmp_path):
    store = SFStore(tmp_path / "sf.sqlite3")
    with pytest.raises(ValueError, match="غير قابلة للتخزين"):
        store.set_advisory_cache(
            "invalid-json",
            source="test",
            fetched_at="2026-12-10T02:00:00+00:00",
            payload=object(),
        )
    with pytest.raises(ValueError, match="8 MB"):
        store.set_advisory_cache(
            "too-large",
            source="test",
            fetched_at="2026-12-10T02:00:00+00:00",
            payload={"large": "x" * (8 * 1024 * 1024)},
        )
