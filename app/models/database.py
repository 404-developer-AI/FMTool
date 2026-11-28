"""SQLite database schema and operations for FMTool."""

import glob as globmod
import json
import logging
import os
import sqlite3
from datetime import datetime, timezone

logger = logging.getLogger(__name__)


def get_db(db_path):
    """Get a database connection with Row factory."""
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db(db_path):
    """Create all tables if they don't exist."""
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    conn = get_db(db_path)
    cur = conn.cursor()

    cur.executescript("""
        CREATE TABLE IF NOT EXISTS imports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT NOT NULL,
            file_hash TEXT NOT NULL,
            pfsense_version TEXT,
            hostname TEXT,
            domain TEXT,
            imported_at TEXT NOT NULL,
            item_count INTEGER DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS interfaces (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            import_id INTEGER NOT NULL REFERENCES imports(id),
            if_name TEXT NOT NULL,
            device TEXT,
            descr TEXT,
            enable INTEGER DEFAULT 0,
            ipaddr TEXT,
            subnet TEXT,
            ipaddrv6 TEXT,
            subnetv6 TEXT,
            gateway TEXT,
            gatewayv6 TEXT,
            spoofmac TEXT,
            blockpriv INTEGER DEFAULT 0,
            blockbogons INTEGER DEFAULT 0,
            track6_interface TEXT,
            track6_prefix_id TEXT,
            media TEXT,
            mediaopt TEXT,
            raw_xml TEXT,
            migration_status TEXT DEFAULT 'pending',
            UNIQUE(if_name)
        );

        CREATE TABLE IF NOT EXISTS firewall_rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            import_id INTEGER NOT NULL REFERENCES imports(id),
            tracker TEXT NOT NULL,
            type TEXT,
            interface TEXT,
            ipprotocol TEXT,
            protocol TEXT,
            source_type TEXT,
            source_value TEXT,
            source_port TEXT,
            source_not INTEGER DEFAULT 0,
            destination_type TEXT,
            destination_value TEXT,
            destination_port TEXT,
            destination_not INTEGER DEFAULT 0,
            descr TEXT,
            disabled INTEGER DEFAULT 0,
            log INTEGER DEFAULT 0,
            statetype TEXT,
            tag TEXT,
            tagged TEXT,
            associated_rule_id TEXT,
            created_time TEXT,
            created_username TEXT,
            updated_time TEXT,
            updated_username TEXT,
            raw_xml TEXT,
            migration_status TEXT DEFAULT 'pending',
            UNIQUE(tracker)
        );

        CREATE TABLE IF NOT EXISTS nat_rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            import_id INTEGER NOT NULL REFERENCES imports(id),
            associated_rule_id TEXT NOT NULL,
            interface TEXT,
            ipprotocol TEXT,
            protocol TEXT,
            source_type TEXT,
            source_value TEXT,
            source_port TEXT,
            destination_type TEXT,
            destination_value TEXT,
            destination_port TEXT,
            target TEXT,
            local_port TEXT,
            descr TEXT,
            disabled INTEGER DEFAULT 0,
            created_time TEXT,
            created_username TEXT,
            updated_time TEXT,
            updated_username TEXT,
            raw_xml TEXT,
            migration_status TEXT DEFAULT 'pending',
            UNIQUE(associated_rule_id)
        );

        CREATE TABLE IF NOT EXISTS nat_separators (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            import_id INTEGER NOT NULL REFERENCES imports(id),
            sep_key TEXT NOT NULL,
            row_ref TEXT,
            text TEXT,
            color TEXT,
            if_ref TEXT,
            raw_xml TEXT,
            UNIQUE(sep_key)
        );

        CREATE TABLE IF NOT EXISTS nat_outbound (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            import_id INTEGER NOT NULL REFERENCES imports(id),
            mode TEXT
        );

        CREATE TABLE IF NOT EXISTS aliases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            import_id INTEGER NOT NULL REFERENCES imports(id),
            name TEXT NOT NULL,
            type TEXT,
            address TEXT,
            descr TEXT,
            detail TEXT,
            raw_xml TEXT,
            migration_status TEXT DEFAULT 'pending',
            UNIQUE(name)
        );

        CREATE TABLE IF NOT EXISTS virtual_ips (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            import_id INTEGER NOT NULL REFERENCES imports(id),
            uniqid TEXT NOT NULL,
            mode TEXT,
            interface TEXT,
            descr TEXT,
            type TEXT,
            subnet TEXT,
            subnet_bits TEXT,
            raw_xml TEXT,
            migration_status TEXT DEFAULT 'pending',
            UNIQUE(uniqid)
        );

        CREATE TABLE IF NOT EXISTS gateways (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            import_id INTEGER NOT NULL REFERENCES imports(id),
            name TEXT NOT NULL,
            interface TEXT,
            gateway TEXT,
            ipprotocol TEXT,
            weight TEXT,
            descr TEXT,
            default_v4 INTEGER DEFAULT 0,
            default_v6 INTEGER DEFAULT 0,
            raw_xml TEXT,
            migration_status TEXT DEFAULT 'pending',
            UNIQUE(name)
        );

        CREATE TABLE IF NOT EXISTS static_routes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            import_id INTEGER NOT NULL REFERENCES imports(id),
            network TEXT NOT NULL,
            gateway TEXT NOT NULL,
            descr TEXT,
            raw_xml TEXT,
            migration_status TEXT DEFAULT 'pending',
            UNIQUE(network, gateway)
        );

        CREATE TABLE IF NOT EXISTS dhcp_config (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            import_id INTEGER NOT NULL REFERENCES imports(id),
            interface TEXT NOT NULL,
            version INTEGER NOT NULL,
            range_from TEXT,
            range_to TEXT,
            ramode TEXT,
            rapriority TEXT,
            raw_xml TEXT,
            migration_status TEXT DEFAULT 'pending',
            UNIQUE(interface, version)
        );

        CREATE TABLE IF NOT EXISTS dns_host_overrides (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            import_id INTEGER NOT NULL REFERENCES imports(id),
            host TEXT NOT NULL,
            domain TEXT NOT NULL,
            ip TEXT,
            descr TEXT,
            aliases_xml TEXT,
            raw_xml TEXT,
            migration_status TEXT DEFAULT 'pending',
            UNIQUE(host, domain)
        );

        CREATE TABLE IF NOT EXISTS unbound_settings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            import_id INTEGER NOT NULL REFERENCES imports(id),
            enable INTEGER DEFAULT 0,
            dnssec INTEGER DEFAULT 0,
            active_interface TEXT,
            outgoing_interface TEXT,
            custom_options TEXT,
            port TEXT,
            sslcertref TEXT,
            system_domain_local_zone_type TEXT,
            raw_xml TEXT
        );

        CREATE TABLE IF NOT EXISTS ipsec_phase1 (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            import_id INTEGER NOT NULL REFERENCES imports(id),
            ikeid TEXT NOT NULL,
            iketype TEXT,
            mode TEXT,
            interface TEXT,
            remote_gateway TEXT,
            protocol TEXT,
            authentication_method TEXT,
            pre_shared_key TEXT,
            descr TEXT,
            disabled INTEGER DEFAULT 0,
            nat_traversal TEXT,
            dpd_delay TEXT,
            dpd_maxfail TEXT,
            lifetime TEXT,
            encryption_xml TEXT,
            raw_xml TEXT,
            migration_status TEXT DEFAULT 'pending',
            UNIQUE(ikeid)
        );

        CREATE TABLE IF NOT EXISTS ipsec_phase2 (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            import_id INTEGER NOT NULL REFERENCES imports(id),
            ikeid TEXT NOT NULL,
            uniqid TEXT NOT NULL,
            mode TEXT,
            reqid TEXT,
            protocol TEXT,
            descr TEXT,
            localid_type TEXT,
            localid_address TEXT,
            localid_netbits TEXT,
            remoteid_type TEXT,
            remoteid_address TEXT,
            remoteid_netbits TEXT,
            lifetime TEXT,
            pfsgroup TEXT,
            encryption_xml TEXT,
            hash_algorithm TEXT,
            raw_xml TEXT,
            migration_status TEXT DEFAULT 'pending',
            UNIQUE(ikeid, uniqid)
        );

        CREATE TABLE IF NOT EXISTS openvpn_servers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            import_id INTEGER NOT NULL REFERENCES imports(id),
            vpnid TEXT NOT NULL,
            mode TEXT,
            authmode TEXT,
            protocol TEXT,
            dev_mode TEXT,
            interface TEXT,
            local_port TEXT,
            description TEXT,
            tls TEXT,
            tls_type TEXT,
            caref TEXT,
            certref TEXT,
            dh_length TEXT,
            digest TEXT,
            data_ciphers TEXT,
            data_ciphers_fallback TEXT,
            tunnel_network TEXT,
            tunnel_networkv6 TEXT,
            local_network TEXT,
            local_networkv6 TEXT,
            remote_network TEXT,
            remote_networkv6 TEXT,
            maxclients TEXT,
            compression TEXT,
            topology TEXT,
            raw_xml TEXT,
            migration_status TEXT DEFAULT 'pending',
            UNIQUE(vpnid)
        );

        CREATE TABLE IF NOT EXISTS openvpn_csc (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            import_id INTEGER NOT NULL REFERENCES imports(id),
            common_name TEXT NOT NULL,
            description TEXT,
            server_list TEXT,
            tunnel_network TEXT,
            tunnel_networkv6 TEXT,
            local_network TEXT,
            local_networkv6 TEXT,
            remote_network TEXT,
            remote_networkv6 TEXT,
            block INTEGER DEFAULT 0,
            gwredir INTEGER DEFAULT 0,
            push_reset INTEGER DEFAULT 0,
            raw_xml TEXT,
            migration_status TEXT DEFAULT 'pending',
            UNIQUE(common_name)
        );

        CREATE TABLE IF NOT EXISTS certificates (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            import_id INTEGER NOT NULL REFERENCES imports(id),
            refid TEXT NOT NULL,
            descr TEXT,
            crt TEXT,
            prv TEXT,
            serial TEXT,
            raw_xml TEXT,
            migration_status TEXT DEFAULT 'pending',
            UNIQUE(refid)
        );

        CREATE TABLE IF NOT EXISTS certificate_authorities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            import_id INTEGER NOT NULL REFERENCES imports(id),
            refid TEXT NOT NULL,
            descr TEXT,
            crt TEXT,
            prv TEXT,
            serial TEXT,
            raw_xml TEXT,
            migration_status TEXT DEFAULT 'pending',
            UNIQUE(refid)
        );

        CREATE TABLE IF NOT EXISTS syslog_config (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            import_id INTEGER NOT NULL REFERENCES imports(id),
            raw_xml TEXT,
            migration_status TEXT DEFAULT 'pending'
        );

        CREATE TABLE IF NOT EXISTS snmp_config (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            import_id INTEGER NOT NULL REFERENCES imports(id),
            syslocation TEXT,
            syscontact TEXT,
            rocommunity TEXT,
            raw_xml TEXT,
            migration_status TEXT DEFAULT 'pending'
        );

        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            import_id INTEGER NOT NULL REFERENCES imports(id),
            name TEXT NOT NULL,
            uid TEXT,
            descr TEXT,
            scope TEXT,
            certref TEXT,
            raw_xml TEXT,
            UNIQUE(name)
        );

        CREATE TABLE IF NOT EXISTS groups (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            import_id INTEGER NOT NULL REFERENCES imports(id),
            name TEXT NOT NULL,
            gid TEXT,
            description TEXT,
            scope TEXT,
            members TEXT,
            raw_xml TEXT,
            UNIQUE(name)
        );

        CREATE TABLE IF NOT EXISTS packages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            import_id INTEGER NOT NULL REFERENCES imports(id),
            internal_name TEXT NOT NULL,
            name TEXT,
            version TEXT,
            descr TEXT,
            raw_xml TEXT,
            UNIQUE(internal_name)
        );

        CREATE TABLE IF NOT EXISTS filter_separators (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            import_id INTEGER NOT NULL REFERENCES imports(id),
            interface TEXT NOT NULL,
            sep_key TEXT NOT NULL,
            row_ref TEXT,
            text TEXT,
            color TEXT,
            raw_xml TEXT,
            UNIQUE(interface, sep_key)
        );

        CREATE TABLE IF NOT EXISTS nat_onetoone (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            import_id INTEGER NOT NULL REFERENCES imports(id),
            interface TEXT,
            ipprotocol TEXT,
            external TEXT NOT NULL,
            source_type TEXT,
            source_value TEXT,
            destination_type TEXT,
            destination_value TEXT,
            descr TEXT,
            disabled INTEGER DEFAULT 0,
            raw_xml TEXT,
            migration_status TEXT DEFAULT 'pending',
            UNIQUE(external)
        );

        CREATE TABLE IF NOT EXISTS zone_mappings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            pfsense_interface TEXT NOT NULL UNIQUE,
            sophos_zone TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS network_alias_mappings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            pfsense_value TEXT NOT NULL UNIQUE,
            sophos_object TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS public_ip_mappings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            public_ip TEXT NOT NULL UNIQUE,
            sophos_object TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS activity_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            action_type TEXT NOT NULL,
            category TEXT NOT NULL,
            item_name TEXT,
            item_id INTEGER,
            details TEXT,
            result TEXT NOT NULL,
            error_message TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_activity_log_timestamp ON activity_log(timestamp);
        CREATE INDEX IF NOT EXISTS idx_activity_log_category ON activity_log(category);
        CREATE INDEX IF NOT EXISTS idx_activity_log_item_name ON activity_log(item_name);

        CREATE TABLE IF NOT EXISTS sophos_objects (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_table TEXT NOT NULL,
            source_id INTEGER NOT NULL,
            sophos_name TEXT NOT NULL,
            sophos_type TEXT NOT NULL,
            is_member INTEGER DEFAULT 0,
            parent_sophos_id INTEGER,
            created_at TEXT NOT NULL,
            FOREIGN KEY (parent_sophos_id) REFERENCES sophos_objects(id)
        );
        CREATE INDEX IF NOT EXISTS idx_sophos_objects_source ON sophos_objects(source_table, source_id);
        CREATE INDEX IF NOT EXISTS idx_sophos_objects_parent ON sophos_objects(parent_sophos_id);

        CREATE TABLE IF NOT EXISTS app_settings (
            key TEXT PRIMARY KEY,
            value TEXT,
            updated_at TEXT NOT NULL
        );
    """)

    # Columns added after the first release
    for table in CHANGE_TRACKED_COLUMNS:
        cols = {r[1] for r in cur.execute(f"PRAGMA table_info({table})")}
        if "change_info" not in cols:
            cur.execute(f"ALTER TABLE {table} ADD COLUMN change_info TEXT")

    conn.commit()
    conn.close()

    backfill_sophos_objects(db_path)


def backfill_sophos_objects(db_path):
    """Backfill sophos_objects from activity_log for migrations without tracking.

    Finds successful migrations in activity_log that have no corresponding
    sophos_objects rows, and creates tracking entries for them.
    Backfilled entries lack parent/child relationships and precise type info for aliases.
    """
    conn = get_db(db_path)

    # Find successful migrations that have NO tracking rows yet
    rows = conn.execute(
        "SELECT al.category, al.item_id, al.item_name, al.details "
        "FROM activity_log al "
        "WHERE al.action_type = 'migrate' AND al.result = 'success' AND al.details IS NOT NULL "
        "AND NOT EXISTS ("
        "  SELECT 1 FROM sophos_objects so "
        "  WHERE so.source_table = REPLACE(al.category, '-', '_') "
        "  AND so.source_id = al.item_id"
        ")"
    ).fetchall()

    if not rows:
        conn.close()
        return

    now = datetime.now(timezone.utc).isoformat()
    inserted = 0
    seen = set()  # Track (source_table, source_id) to skip duplicates within same batch

    for row in rows:
        try:
            details = json.loads(row["details"])
        except (json.JSONDecodeError, TypeError):
            continue

        category = row["category"]
        item_id = row["item_id"]

        # Skip if we already processed this item in this batch
        batch_key = (category, item_id)
        if batch_key in seen:
            continue
        seen.add(batch_key)

        if category == "aliases":
            objects_created = details.get("objects_created", [])
            for name in objects_created:
                # Best-effort type inference for backfill
                if name.startswith("pf_svc_") or name.startswith("pf_range_"):
                    sophos_type = "Service"
                elif name.endswith("_group"):
                    sophos_type = "ServiceGroup"
                else:
                    sophos_type = "IPHost"
                conn.execute(
                    "INSERT INTO sophos_objects (source_table, source_id, sophos_name, "
                    "sophos_type, is_member, parent_sophos_id, created_at) "
                    "VALUES (?, ?, ?, ?, 0, NULL, ?)",
                    ("aliases", item_id, name, sophos_type, now),
                )
                inserted += 1

        elif category == "firewall_rules":
            rule_name = details.get("rule_name")
            if rule_name:
                conn.execute(
                    "INSERT INTO sophos_objects (source_table, source_id, sophos_name, "
                    "sophos_type, is_member, parent_sophos_id, created_at) "
                    "VALUES (?, ?, ?, 'FirewallRule', 0, NULL, ?)",
                    ("firewall_rules", item_id, rule_name, now),
                )
                inserted += 1

        elif category == "nat_rules":
            rule_name = details.get("rule_name")
            if rule_name:
                conn.execute(
                    "INSERT INTO sophos_objects (source_table, source_id, sophos_name, "
                    "sophos_type, is_member, parent_sophos_id, created_at) "
                    "VALUES (?, ?, ?, 'NATRule', 0, NULL, ?)",
                    ("nat_rules", item_id, rule_name, now),
                )
                inserted += 1

    conn.commit()
    conn.close()

    if inserted:
        logger.info("Backfilled %d sophos_objects from activity_log", inserted)


# All data tables that hold imported config items
DATA_TABLES = [
    "interfaces", "firewall_rules", "nat_rules", "nat_onetoone",
    "nat_separators", "nat_outbound", "filter_separators",
    "aliases", "virtual_ips", "gateways", "static_routes",
    "dhcp_config", "dns_host_overrides", "unbound_settings",
    "ipsec_phase1", "ipsec_phase2", "openvpn_servers", "openvpn_csc",
    "certificates", "certificate_authorities",
    "syslog_config", "snmp_config",
    "users", "groups", "packages",
]

# Detail page configuration: which tables get detail pages and what columns to show
DETAIL_TABLES = {
    "interfaces": {
        "label": "Interfaces",
        "columns": [
            ("if_name", "Interface"), ("device", "Device"), ("descr", "Description"),
            ("enable", "Enabled"), ("ipaddr", "IP Address"), ("subnet", "Subnet"), ("gateway", "Gateway"),
        ],
        "has_status": True,
    },
    "firewall_rules": {
        "label": "Firewall Rules",
        "columns": [
            ("interface", "Interface"), ("protocol", "Protocol"),
            ("source_value", "Source"), ("source_port", "Src Port"),
            ("destination_value", "Destination"), ("destination_port", "Dst Port"),
            ("descr", "Description"), ("disabled", "Disabled"),
        ],
        "has_status": True,
    },
    "nat_rules": {
        "label": "NAT Port Forward",
        "columns": [
            ("interface", "Interface"), ("protocol", "Protocol"),
            ("source_value", "Source"), ("destination_value", "Destination"),
            ("destination_port", "Dst Port"), ("target", "Target"), ("local_port", "Local Port"),
            ("descr", "Description"), ("disabled", "Disabled"),
        ],
        "has_status": True,
    },
    "nat_onetoone": {
        "label": "NAT 1:1",
        "columns": [
            ("interface", "Interface"), ("external", "External IP"),
            ("source_value", "Source"), ("destination_value", "Destination"),
            ("descr", "Description"), ("disabled", "Disabled"),
        ],
        "has_status": True,
    },
    "aliases": {
        "label": "Aliases",
        "columns": [
            ("name", "Name"), ("type", "Type"), ("address", "Address"), ("descr", "Description"),
        ],
        "has_status": True,
    },
    "virtual_ips": {
        "label": "Virtual IPs",
        "columns": [
            ("mode", "Mode"), ("interface", "Interface"), ("subnet", "Subnet"),
            ("subnet_bits", "Bits"), ("descr", "Description"),
        ],
        "has_status": True,
    },
    "gateways": {
        "label": "Gateways",
        "columns": [
            ("name", "Name"), ("interface", "Interface"), ("gateway", "Gateway"),
            ("ipprotocol", "Protocol"), ("descr", "Description"),
            ("default_v4", "Default v4"), ("default_v6", "Default v6"),
        ],
        "has_status": True,
    },
    "static_routes": {
        "label": "Static Routes",
        "columns": [
            ("network", "Network"), ("gateway", "Gateway"), ("descr", "Description"),
        ],
        "has_status": True,
    },
    "dhcp_config": {
        "label": "DHCP",
        "columns": [
            ("interface", "Interface"), ("version", "Version"),
            ("range_from", "Range From"), ("range_to", "Range To"),
        ],
        "has_status": True,
    },
    "dns_host_overrides": {
        "label": "DNS Overrides",
        "columns": [
            ("host", "Host"), ("domain", "Domain"), ("ip", "IP Address"), ("descr", "Description"),
        ],
        "has_status": True,
    },
    "ipsec_phase1": {
        "label": "IPsec Phase 1",
        "columns": [
            ("ikeid", "IKE ID"), ("iketype", "Type"), ("mode", "Mode"),
            ("interface", "Interface"), ("remote_gateway", "Remote Gateway"),
            ("descr", "Description"), ("disabled", "Disabled"),
        ],
        "has_status": True,
    },
    "ipsec_phase2": {
        "label": "IPsec Phase 2",
        "columns": [
            ("ikeid", "IKE ID"), ("uniqid", "Unique ID"), ("mode", "Mode"),
            ("descr", "Description"), ("localid_address", "Local"), ("remoteid_address", "Remote"),
        ],
        "has_status": True,
    },
    "openvpn_servers": {
        "label": "OpenVPN Servers",
        "columns": [
            ("vpnid", "VPN ID"), ("mode", "Mode"), ("protocol", "Protocol"),
            ("interface", "Interface"), ("local_port", "Port"),
            ("tunnel_network", "Tunnel Network"), ("description", "Description"),
        ],
        "has_status": True,
    },
    "openvpn_csc": {
        "label": "OpenVPN CSC",
        "columns": [
            ("common_name", "Common Name"), ("description", "Description"),
            ("tunnel_network", "Tunnel Network"), ("local_network", "Local Network"),
        ],
        "has_status": True,
    },
    "certificates": {
        "label": "Certificates",
        "columns": [
            ("refid", "Ref ID"), ("descr", "Description"), ("serial", "Serial"),
        ],
        "has_status": True,
    },
    "certificate_authorities": {
        "label": "Certificate Authorities",
        "columns": [
            ("refid", "Ref ID"), ("descr", "Description"), ("serial", "Serial"),
        ],
        "has_status": True,
    },
    "users": {
        "label": "Users",
        "columns": [
            ("name", "Name"), ("uid", "UID"), ("descr", "Description"), ("scope", "Scope"),
        ],
        "has_status": False,
    },
    "groups": {
        "label": "Groups",
        "columns": [
            ("name", "Name"), ("gid", "GID"), ("description", "Description"), ("scope", "Scope"),
        ],
        "has_status": False,
    },
    "packages": {
        "label": "Packages",
        "columns": [
            ("internal_name", "Internal Name"), ("name", "Name"),
            ("version", "Version"), ("descr", "Description"),
        ],
        "has_status": False,
    },
}


# Tables shown in the summary with display labels
SUMMARY_TABLES = [
    ("interfaces", "Interfaces"),
    ("firewall_rules", "Firewall Rules"),
    ("nat_rules", "NAT Port Forward"),
    ("nat_onetoone", "NAT 1:1"),
    ("aliases", "Aliases"),
    ("virtual_ips", "Virtual IPs"),
    ("gateways", "Gateways"),
    ("static_routes", "Static Routes"),
    ("dhcp_config", "DHCP"),
    ("dns_host_overrides", "DNS Overrides"),
    ("ipsec_phase1", "IPsec Phase 1"),
    ("ipsec_phase2", "IPsec Phase 2"),
    ("openvpn_servers", "OpenVPN Servers"),
    ("openvpn_csc", "OpenVPN CSC"),
    ("certificates", "Certificates"),
    ("certificate_authorities", "Certificate Authorities"),
    ("users", "Users"),
    ("groups", "Groups"),
    ("packages", "Packages"),
]


def get_last_import(db_path):
    """Get the most recent import record, or None."""
    conn = get_db(db_path)
    row = conn.execute(
        "SELECT * FROM imports ORDER BY id DESC LIMIT 1"
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def _upsert_list(cur, table, unique_cols, data_cols, items, import_id):
    """Upsert a list of items into a table. Preserves migration_status on conflict."""
    if not items:
        return 0

    all_cols = ["import_id"] + unique_cols + data_cols
    placeholders = ", ".join("?" for _ in all_cols)
    col_names = ", ".join(all_cols)

    # Build ON CONFLICT update clause (update data_cols + import_id, NOT migration_status)
    update_cols = ["import_id"] + data_cols
    update_set = ", ".join(f"{c}=excluded.{c}" for c in update_cols)
    # An item flagged 'removed' that is back in this backup is migrated again
    table_cols = {r[1] for r in cur.execute(f"PRAGMA table_info({table})")}
    if "migration_status" in table_cols:
        update_set += (", migration_status = CASE WHEN migration_status = 'removed' "
                       "THEN 'migrated' ELSE migration_status END")
    conflict_cols = ", ".join(unique_cols)

    sql = (
        f"INSERT INTO {table} ({col_names}) VALUES ({placeholders}) "
        f"ON CONFLICT({conflict_cols}) DO UPDATE SET {update_set}"
    )

    tracked_cols = CHANGE_TRACKED_COLUMNS.get(table)
    before = _load_tracked_rows(cur, table, unique_cols, tracked_cols) if tracked_cols else {}

    count = 0
    for item in items:
        values = [import_id] + [item[c] for c in unique_cols] + [item[c] for c in data_cols]
        cur.execute(sql, values)
        count += 1
        if tracked_cols:
            old = before.get(tuple(_norm(item[c]) for c in unique_cols))
            if old:
                _flag_change(cur, table, tracked_cols, old, item)
    return count


# --- Change detection on re-import ---

# Status for migrated items whose pfSense config changed in a newer backup:
# the Sophos object still holds the old version and must be updated.
CHANGED_STATUS = "changed"

# Per table: the columns whose change matters for Sophos (timestamps, raw XML
# and pfSense-only fields are left out to avoid false positives)
CHANGE_TRACKED_COLUMNS = {
    "aliases": ["type", "address", "descr"],
    "firewall_rules": [
        "type", "interface", "ipprotocol", "protocol",
        "source_type", "source_value", "source_port", "source_not",
        "destination_type", "destination_value", "destination_port", "destination_not",
        "descr", "disabled", "log", "associated_rule_id"],
    "nat_rules": [
        "interface", "ipprotocol", "protocol",
        "source_type", "source_value", "source_port",
        "destination_type", "destination_value", "destination_port",
        "target", "local_port", "descr", "disabled"],
    "virtual_ips": ["mode", "interface", "descr", "type", "subnet", "subnet_bits"],
}

# Statuses whose items exist (or were handled) on Sophos, so a change in
# pfSense needs action. Virtual IPs are configured by hand: 'skipped' there
# usually means "done manually".
_CHANGE_WATCHED_STATUSES = {
    "aliases": {"migrated"},
    "firewall_rules": {"migrated"},
    "nat_rules": {"migrated"},
    "virtual_ips": {"migrated", "skipped"},
}


def _norm(value, col=None):
    """Normalize a column value for comparison."""
    value = "" if value is None else str(value)
    if col == "ipprotocol" and not value:
        return "inet"  # pfSense leaves it out for IPv4
    return value


def _load_tracked_rows(cur, table, unique_cols, tracked_cols):
    """Rows of a table before the upsert, keyed by their unique key."""
    cols = ", ".join(["id", "migration_status", "change_info"] + unique_cols + tracked_cols)
    rows = {}
    for r in cur.execute(f"SELECT {cols} FROM {table}"):
        r = dict(r)
        rows[tuple(_norm(r[c]) for c in unique_cols)] = r
    return rows


def _flag_change(cur, table, tracked_cols, old, item):
    """Mark an item 'changed' when its tracked columns differ from before.

    change_info keeps the value from the version on Sophos (the first one
    seen), so several imports in a row still show the full change, and a
    change that is reverted in pfSense clears the flag again.
    """
    status = old["migration_status"]
    info = json.loads(old["change_info"]) if old.get("change_info") else None
    if status == CHANGED_STATUS and info:
        previous_status = info.get("previous_status", "migrated")
        fields = info.get("fields", {})
    elif status == REMOVED_STATUS or status in _CHANGE_WATCHED_STATUSES[table]:
        previous_status = "migrated" if status == REMOVED_STATUS else status
        fields = {}
    else:
        return

    for col in tracked_cols:
        old_value = fields[col][0] if col in fields else _norm(old[col], col)
        new_value = _norm(item.get(col), col)
        if _norm(old_value, col) != new_value:
            fields[col] = [old_value, new_value]
        else:
            fields.pop(col, None)

    if fields:
        cur.execute(
            f"UPDATE {table} SET migration_status = ?, change_info = ? WHERE id = ?",
            (CHANGED_STATUS, json.dumps({"previous_status": previous_status,
                                         "fields": fields}), old["id"]))
    elif status == CHANGED_STATUS:
        # Changed back to what is on Sophos
        cur.execute(
            f"UPDATE {table} SET migration_status = ?, change_info = NULL WHERE id = ?",
            (previous_status, old["id"]))


# Unique key per change-tracked table, as in store_import
_CHANGE_KEYS = {
    "aliases": "name",
    "firewall_rules": "tracker",
    "nat_rules": "associated_rule_id",
}

CHANGE_BACKFILL_SETTING = "change_backfill_done"


def backfill_changes_from_history(db_path, upload_folder):
    """One-time check of migrated items against the backup they came from.

    Change detection only works between imports made after it existed. For
    items migrated earlier, find the backup that was loaded when the item was
    last migrated (activity log + import history), and flag the item
    'changed' when the current data differs from that backup.
    Runs once per database. Returns {table: flagged_count}.
    """
    if get_setting(db_path, CHANGE_BACKFILL_SETTING):
        return {}
    from app.services.parser import ParseError, parse_pfsense_backup

    conn = get_db(db_path)
    imports = [dict(r) for r in conn.execute(
        "SELECT id, filename, imported_at FROM imports ORDER BY imported_at")]
    flagged = {}
    if len(imports) > 1:
        latest = imports[-1]
        parsed_cache = {}

        def backup_items(imp, table):
            if imp["filename"] not in parsed_cache:
                path = os.path.join(upload_folder, imp["filename"])
                try:
                    parsed_cache[imp["filename"]] = parse_pfsense_backup(path)
                except (OSError, ParseError, Exception) as e:  # missing or unreadable file
                    logger.warning("Change backfill: cannot read %s: %s", path, e)
                    parsed_cache[imp["filename"]] = None
            parsed = parsed_cache[imp["filename"]]
            if not parsed:
                return {}
            key = _CHANGE_KEYS[table]
            return {_norm(i.get(key)): i for i in parsed.get(table, [])}

        events = conn.execute(
            "SELECT category, item_id, MAX(timestamp) AS ts FROM activity_log "
            "WHERE action_type IN ('migrate', 'check_duplicates') AND result = 'success' "
            "AND item_id IS NOT NULL GROUP BY category, item_id").fetchall()
        for ev in events:
            table = ev["category"]
            if table not in _CHANGE_KEYS:
                continue
            # The backup that was loaded at migration time
            source = None
            for imp in imports:
                if imp["imported_at"] <= ev["ts"]:
                    source = imp
            if source is None or source["filename"] == latest["filename"]:
                continue
            tracked = CHANGE_TRACKED_COLUMNS[table]
            row = conn.execute(
                f"SELECT * FROM {table} WHERE id = ? AND migration_status = 'migrated'",
                (ev["item_id"],)).fetchone()
            if not row:
                continue
            row = dict(row)
            old = backup_items(source, table).get(_norm(row[_CHANGE_KEYS[table]]))
            if not old:
                continue
            fields = {}
            for col in tracked:
                if _norm(old.get(col), col) != _norm(row[col], col):
                    fields[col] = [_norm(old.get(col), col), _norm(row[col], col)]
            if fields:
                conn.execute(
                    f"UPDATE {table} SET migration_status = ?, change_info = ? WHERE id = ?",
                    (CHANGED_STATUS, json.dumps({"previous_status": "migrated",
                                                 "fields": fields}), row["id"]))
                flagged[table] = flagged.get(table, 0) + 1
        conn.commit()
    conn.close()
    set_setting(db_path, CHANGE_BACKFILL_SETTING, datetime.now(timezone.utc).isoformat())
    if flagged:
        logger.info("Change backfill flagged items as changed: %s", flagged)
    return flagged


def describe_changes(change_info):
    """Readable list of changes from a change_info JSON string.

    Returns e.g. ["target: web01 → web02"]; [] when there are none.
    """
    if not change_info:
        return []
    try:
        fields = json.loads(change_info).get("fields", {})
    except (ValueError, AttributeError):
        return []
    return [f"{col}: {old or '(empty)'} → {new or '(empty)'}"
            for col, (old, new) in fields.items()]


def get_change_fields(change_info):
    """{column: [old, new]} from a change_info JSON string."""
    if not change_info:
        return {}
    try:
        return json.loads(change_info).get("fields", {})
    except (ValueError, AttributeError):
        return {}


def acknowledge_changes(db_path, table_name, item_ids):
    """Accept the pfSense changes of 'changed' items without a migration.

    Used for items handled by hand on Sophos (e.g. virtual IPs): the status
    goes back to what it was before the change. Returns rows updated.
    """
    if table_name not in CHANGE_TRACKED_COLUMNS or not item_ids:
        return 0
    conn = get_db(db_path)
    placeholders = ", ".join("?" for _ in item_ids)
    rows = conn.execute(
        f"SELECT id, change_info FROM {table_name} WHERE migration_status = ? "
        f"AND id IN ({placeholders})", [CHANGED_STATUS] + list(item_ids)).fetchall()
    for r in rows:
        try:
            previous = json.loads(r["change_info"] or "{}").get("previous_status", "migrated")
        except ValueError:
            previous = "migrated"
        conn.execute(
            f"UPDATE {table_name} SET migration_status = ?, change_info = NULL WHERE id = ?",
            (previous, r["id"]))
    conn.commit()
    conn.close()
    return len(rows)


# Tables filled per item by store_import (via _upsert_list)
UPSERT_TABLES = [
    "interfaces", "firewall_rules", "nat_rules", "nat_onetoone", "nat_separators",
    "filter_separators", "aliases", "virtual_ips", "gateways", "static_routes",
    "dhcp_config", "dns_host_overrides", "ipsec_phase1", "ipsec_phase2",
    "openvpn_servers", "openvpn_csc", "certificates", "certificate_authorities",
    "users", "groups", "packages",
]

# Status for items that were migrated but no longer exist in the latest pfSense
# backup: kept so their Sophos objects can still be rolled back.
REMOVED_STATUS = "removed"


def _handle_removed_items(cur, import_id):
    """Clean up items that are missing from the backup just imported.

    The upsert keeps rows from earlier imports, so items deleted in pfSense
    would otherwise linger and be offered for migration. For each table:
    - not migrated (pending/skipped/no status): delete the row
    - migrated or failed (may have objects on Sophos): keep it, with status
      'removed', so it can still be rolled back
    Returns {table: (deleted, flagged)} for tables where something changed.
    """
    changes = {}
    for table in UPSERT_TABLES:
        cols = {r[1] for r in cur.execute(f"PRAGMA table_info({table})")}
        if "import_id" not in cols:
            continue
        stale = "import_id IS NOT ?"  # also matches NULL
        if "migration_status" in cols:
            deleted = cur.execute(
                f"DELETE FROM {table} WHERE {stale} AND (migration_status IS NULL "
                "OR migration_status IN ('pending', 'skipped', ''))",
                (import_id,)).rowcount
            flagged = cur.execute(
                f"UPDATE {table} SET migration_status = ? WHERE {stale} "
                "AND migration_status != ?",
                (REMOVED_STATUS, import_id, REMOVED_STATUS)).rowcount
        else:
            deleted = cur.execute(f"DELETE FROM {table} WHERE {stale}",
                                  (import_id,)).rowcount
            flagged = 0
        if deleted or flagged:
            changes[table] = (deleted, flagged)
    return changes


def store_import(db_path, filename, file_hash, parsed_data):
    """Store parsed pfSense data into the database.

    Uses upsert: new items are inserted, existing items (by natural key) are updated.
    migration_status is preserved for existing items.
    Returns the import ID.
    """
    conn = get_db(db_path)
    cur = conn.cursor()
    now = datetime.now(timezone.utc).isoformat()
    meta = parsed_data["metadata"]

    cur.execute(
        "INSERT INTO imports (filename, file_hash, pfsense_version, hostname, domain, imported_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (filename, file_hash, meta["version"], meta["hostname"], meta["domain"], now),
    )
    import_id = cur.lastrowid
    total = 0

    # Interfaces
    total += _upsert_list(cur, "interfaces",
        ["if_name"],
        ["device", "descr", "enable", "ipaddr", "subnet", "ipaddrv6", "subnetv6",
         "gateway", "gatewayv6", "spoofmac", "blockpriv", "blockbogons",
         "track6_interface", "track6_prefix_id", "media", "mediaopt", "raw_xml"],
        parsed_data["interfaces"], import_id)

    # Firewall rules
    total += _upsert_list(cur, "firewall_rules",
        ["tracker"],
        ["type", "interface", "ipprotocol", "protocol",
         "source_type", "source_value", "source_port", "source_not",
         "destination_type", "destination_value", "destination_port", "destination_not",
         "descr", "disabled", "log", "statetype", "tag", "tagged",
         "associated_rule_id", "created_time", "created_username",
         "updated_time", "updated_username", "raw_xml"],
        parsed_data["firewall_rules"], import_id)

    # NAT rules
    total += _upsert_list(cur, "nat_rules",
        ["associated_rule_id"],
        ["interface", "ipprotocol", "protocol",
         "source_type", "source_value", "source_port",
         "destination_type", "destination_value", "destination_port",
         "target", "local_port", "descr", "disabled",
         "created_time", "created_username", "updated_time", "updated_username", "raw_xml"],
        parsed_data["nat_rules"], import_id)

    # NAT 1:1
    total += _upsert_list(cur, "nat_onetoone",
        ["external"],
        ["interface", "ipprotocol", "source_type", "source_value",
         "destination_type", "destination_value", "descr", "disabled", "raw_xml"],
        parsed_data["nat_onetoone"], import_id)

    # NAT separators
    total += _upsert_list(cur, "nat_separators",
        ["sep_key"],
        ["row_ref", "text", "color", "if_ref", "raw_xml"],
        parsed_data["nat_separators"], import_id)

    # NAT outbound mode
    cur.execute("DELETE FROM nat_outbound")
    cur.execute(
        "INSERT INTO nat_outbound (import_id, mode) VALUES (?, ?)",
        (import_id, parsed_data["nat_outbound_mode"]),
    )

    # Filter separators
    total += _upsert_list(cur, "filter_separators",
        ["interface", "sep_key"],
        ["row_ref", "text", "color", "raw_xml"],
        parsed_data["filter_separators"], import_id)

    # Aliases
    total += _upsert_list(cur, "aliases",
        ["name"],
        ["type", "address", "descr", "detail", "raw_xml"],
        parsed_data["aliases"], import_id)

    # Virtual IPs
    total += _upsert_list(cur, "virtual_ips",
        ["uniqid"],
        ["mode", "interface", "descr", "type", "subnet", "subnet_bits", "raw_xml"],
        parsed_data["virtual_ips"], import_id)

    # Gateways
    total += _upsert_list(cur, "gateways",
        ["name"],
        ["interface", "gateway", "ipprotocol", "weight", "descr",
         "default_v4", "default_v6", "raw_xml"],
        parsed_data["gateways"], import_id)

    # Static routes
    total += _upsert_list(cur, "static_routes",
        ["network", "gateway"],
        ["descr", "raw_xml"],
        parsed_data["static_routes"], import_id)

    # DHCP v4 + v6
    dhcp_items = parsed_data["dhcp_v4"] + parsed_data["dhcp_v6"]
    total += _upsert_list(cur, "dhcp_config",
        ["interface", "version"],
        ["range_from", "range_to", "ramode", "rapriority", "raw_xml"],
        dhcp_items, import_id)

    # DNS host overrides
    total += _upsert_list(cur, "dns_host_overrides",
        ["host", "domain"],
        ["ip", "descr", "aliases_xml", "raw_xml"],
        parsed_data["dns_host_overrides"], import_id)

    # Unbound settings (singleton — replace)
    ub = parsed_data["unbound_settings"]
    if ub:
        cur.execute("DELETE FROM unbound_settings")
        cur.execute(
            "INSERT INTO unbound_settings (import_id, enable, dnssec, active_interface, "
            "outgoing_interface, custom_options, port, sslcertref, system_domain_local_zone_type, raw_xml) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (import_id, ub["enable"], ub["dnssec"], ub["active_interface"],
             ub["outgoing_interface"], ub["custom_options"], ub["port"],
             ub["sslcertref"], ub["system_domain_local_zone_type"], ub["raw_xml"]),
        )

    # IPsec phase 1
    total += _upsert_list(cur, "ipsec_phase1",
        ["ikeid"],
        ["iketype", "mode", "interface", "remote_gateway", "protocol",
         "authentication_method", "pre_shared_key", "descr", "disabled",
         "nat_traversal", "dpd_delay", "dpd_maxfail", "lifetime", "encryption_xml", "raw_xml"],
        parsed_data["ipsec_phase1"], import_id)

    # IPsec phase 2
    total += _upsert_list(cur, "ipsec_phase2",
        ["ikeid", "uniqid"],
        ["mode", "reqid", "protocol", "descr",
         "localid_type", "localid_address", "localid_netbits",
         "remoteid_type", "remoteid_address", "remoteid_netbits",
         "lifetime", "pfsgroup", "encryption_xml", "hash_algorithm", "raw_xml"],
        parsed_data["ipsec_phase2"], import_id)

    # OpenVPN servers
    total += _upsert_list(cur, "openvpn_servers",
        ["vpnid"],
        ["mode", "authmode", "protocol", "dev_mode", "interface", "local_port",
         "description", "tls", "tls_type", "caref", "certref", "dh_length", "digest",
         "data_ciphers", "data_ciphers_fallback",
         "tunnel_network", "tunnel_networkv6", "local_network", "local_networkv6",
         "remote_network", "remote_networkv6", "maxclients", "compression", "topology", "raw_xml"],
        parsed_data["openvpn_servers"], import_id)

    # OpenVPN CSC
    total += _upsert_list(cur, "openvpn_csc",
        ["common_name"],
        ["description", "server_list", "tunnel_network", "tunnel_networkv6",
         "local_network", "local_networkv6", "remote_network", "remote_networkv6",
         "block", "gwredir", "push_reset", "raw_xml"],
        parsed_data["openvpn_csc"], import_id)

    # Certificates
    total += _upsert_list(cur, "certificates",
        ["refid"],
        ["descr", "crt", "prv", "serial", "raw_xml"],
        parsed_data["certificates"], import_id)

    # Certificate Authorities
    total += _upsert_list(cur, "certificate_authorities",
        ["refid"],
        ["descr", "crt", "prv", "serial", "raw_xml"],
        parsed_data["cas"], import_id)

    # Syslog (singleton — replace)
    sl = parsed_data["syslog"]
    if sl:
        cur.execute("DELETE FROM syslog_config")
        cur.execute(
            "INSERT INTO syslog_config (import_id, raw_xml) VALUES (?, ?)",
            (import_id, sl["raw_xml"]),
        )

    # SNMP (singleton — replace)
    snmp = parsed_data["snmp"]
    if snmp:
        cur.execute("DELETE FROM snmp_config")
        cur.execute(
            "INSERT INTO snmp_config (import_id, syslocation, syscontact, rocommunity, raw_xml) "
            "VALUES (?, ?, ?, ?, ?)",
            (import_id, snmp["syslocation"], snmp["syscontact"], snmp["rocommunity"], snmp["raw_xml"]),
        )

    # Users
    total += _upsert_list(cur, "users",
        ["name"],
        ["uid", "descr", "scope", "certref", "raw_xml"],
        parsed_data["users"], import_id)

    # Groups
    total += _upsert_list(cur, "groups",
        ["name"],
        ["gid", "description", "scope", "members", "raw_xml"],
        parsed_data["groups"], import_id)

    # Packages
    total += _upsert_list(cur, "packages",
        ["internal_name"],
        ["name", "version", "descr", "raw_xml"],
        parsed_data["packages"], import_id)

    # Items no longer in this backup were removed in pfSense
    _handle_removed_items(cur, import_id)

    # Update total item count
    cur.execute("UPDATE imports SET item_count = ? WHERE id = ?", (total, import_id))

    conn.commit()
    conn.close()
    return import_id


def get_import_summary(db_path):
    """Get summary of the current import state.

    Returns dict with import metadata and per-table counts, or None if no imports.
    """
    last = get_last_import(db_path)
    if not last:
        return None

    conn = get_db(db_path)
    counts = []
    total = 0
    for table, label in SUMMARY_TABLES:
        row = conn.execute(f"SELECT COUNT(*) as cnt FROM {table}").fetchone()
        count = row["cnt"]
        counts.append({"table": table, "label": label, "count": count})
        total += count
    conn.close()

    return {
        "import": last,
        "counts": counts,
        "total": total,
    }


def get_table_items(db_path, table_name):
    """Get all items from a specific table.

    Validates table_name against DETAIL_TABLES to prevent SQL injection.
    Returns list of dicts, or empty list if table_name is invalid.
    """
    if table_name not in DETAIL_TABLES:
        return []
    conn = get_db(db_path)
    rows = conn.execute(f"SELECT * FROM {table_name}").fetchall()
    conn.close()
    items = [dict(r) for r in rows]
    for item in items:
        if "change_info" in item:
            item["changes"] = describe_changes(item["change_info"])
    return items


def get_import_summary_with_status(db_path):
    """Get summary with per-table migration status breakdown.

    Extends get_import_summary with status counts per table.
    Returns None if no imports exist.
    """
    last = get_last_import(db_path)
    if not last:
        return None

    conn = get_db(db_path)
    counts = []
    total = 0
    for table, label in SUMMARY_TABLES:
        row = conn.execute(f"SELECT COUNT(*) as cnt FROM {table}").fetchone()
        count = row["cnt"]

        statuses = {}
        has_status = DETAIL_TABLES.get(table, {}).get("has_status", False)
        if has_status and count > 0:
            status_rows = conn.execute(
                f"SELECT migration_status, COUNT(*) as cnt FROM {table} GROUP BY migration_status"
            ).fetchall()
            for sr in status_rows:
                statuses[sr["migration_status"]] = sr["cnt"]

        counts.append({
            "table": table,
            "label": label,
            "count": count,
            "has_status": has_status,
            "statuses": statuses,
        })
        total += count
    conn.close()

    return {
        "import": last,
        "counts": counts,
        "total": total,
    }


VALID_STATUSES = ("pending", "migrated", "skipped", "failed")


def update_migration_status(db_path, table_name, item_ids, status,
                            delete_removed=False):
    """Update migration_status for specific items in a table.

    Validates table_name against DETAIL_TABLES (has_status=True) and status
    against VALID_STATUSES to prevent SQL injection and invalid data.
    Clears change_info (a pending pfSense change) on tables that track it.
    Items with status 'removed' (no longer in pfSense) are never changed; with
    delete_removed=True (after a successful rollback) they are deleted instead.
    Returns number of rows updated (or deleted).
    """
    config = DETAIL_TABLES.get(table_name)
    if not config or not config.get("has_status"):
        return 0
    if status not in VALID_STATUSES:
        return 0
    if not item_ids:
        return 0

    conn = get_db(db_path)
    placeholders = ", ".join("?" for _ in item_ids)
    deleted = 0
    if delete_removed:
        deleted = conn.execute(
            f"DELETE FROM {table_name} WHERE migration_status = ? AND id IN ({placeholders})",
            [REMOVED_STATUS] + list(item_ids),
        ).rowcount
    # A new status settles a pending pfSense change (re-migrated, reset, skipped)
    clear_change = ", change_info = NULL" if table_name in CHANGE_TRACKED_COLUMNS else ""
    cur = conn.execute(
        f"UPDATE {table_name} SET migration_status = ?{clear_change} "
        f"WHERE id IN ({placeholders}) AND migration_status IS NOT ?",
        [status] + list(item_ids) + [REMOVED_STATUS],
    )
    conn.commit()
    updated = cur.rowcount + deleted
    conn.close()
    return updated


def get_aliases_by_ids(db_path, alias_ids):
    """Fetch specific alias rows by ID list. Returns list of dicts."""
    if not alias_ids:
        return []
    conn = get_db(db_path)
    placeholders = ", ".join("?" for _ in alias_ids)
    rows = conn.execute(
        f"SELECT * FROM aliases WHERE id IN ({placeholders})",
        list(alias_ids),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_firewall_rules_by_ids(db_path, rule_ids):
    """Fetch specific firewall rule rows by ID list. Returns list of dicts."""
    if not rule_ids:
        return []
    conn = get_db(db_path)
    placeholders = ", ".join("?" for _ in rule_ids)
    rows = conn.execute(
        f"SELECT * FROM firewall_rules WHERE id IN ({placeholders})",
        list(rule_ids),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_nat_rules_by_ids(db_path, rule_ids):
    """Fetch specific NAT rule rows by ID list. Returns list of dicts."""
    if not rule_ids:
        return []
    conn = get_db(db_path)
    placeholders = ", ".join("?" for _ in rule_ids)
    rows = conn.execute(
        f"SELECT * FROM nat_rules WHERE id IN ({placeholders})",
        list(rule_ids),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_nat_destination_lookup(db_path):
    """Build lookup: associated_rule_id → NAT destination_value.

    Used to show the public IP from linked NAT rules in the firewall rules table
    and auto-fill it as Sophos Dst Network during migration.

    Returns:
        dict: {associated_rule_id: destination_value}
    """
    conn = get_db(db_path)
    rows = conn.execute(
        "SELECT associated_rule_id, destination_value FROM nat_rules "
        "WHERE destination_value IS NOT NULL AND destination_value != ''"
    ).fetchall()
    conn.close()
    return {r["associated_rule_id"]: r["destination_value"] for r in rows}


def get_nat_rule_lookup(db_path):
    """Build lookup: associated_rule_id -> linked NAT rule (protocol and ports).

    Port-forward firewall rules in pfSense match after NAT (internal port);
    on Sophos they must match the original public port of the NAT rule.

    Returns:
        dict: {associated_rule_id: {"protocol", "destination_port", "local_port"}}
    """
    conn = get_db(db_path)
    rows = conn.execute(
        "SELECT associated_rule_id, protocol, destination_port, local_port FROM nat_rules "
        "WHERE associated_rule_id IS NOT NULL AND associated_rule_id != ''"
    ).fetchall()
    conn.close()
    return {r["associated_rule_id"]: {
        "protocol": r["protocol"] or "",
        "destination_port": r["destination_port"] or "",
        "local_port": r["local_port"] or "",
    } for r in rows}


def get_zone_mappings(db_path):
    """Get all zone mappings. Returns list of dicts."""
    conn = get_db(db_path)
    rows = conn.execute("SELECT * FROM zone_mappings ORDER BY pfsense_interface").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def save_zone_mapping(db_path, pfsense_interface, sophos_zone):
    """Save or update a zone mapping. Returns the row id."""
    conn = get_db(db_path)
    cur = conn.execute(
        "INSERT INTO zone_mappings (pfsense_interface, sophos_zone) VALUES (?, ?) "
        "ON CONFLICT(pfsense_interface) DO UPDATE SET sophos_zone=excluded.sophos_zone",
        (pfsense_interface, sophos_zone),
    )
    conn.commit()
    row_id = cur.lastrowid
    conn.close()
    return row_id


def delete_zone_mapping(db_path, mapping_id):
    """Delete a zone mapping by ID. Returns number of rows deleted."""
    conn = get_db(db_path)
    cur = conn.execute("DELETE FROM zone_mappings WHERE id = ?", (mapping_id,))
    conn.commit()
    deleted = cur.rowcount
    conn.close()
    return deleted


def get_network_alias_mappings(db_path):
    """Get all network alias mappings. Returns list of dicts."""
    conn = get_db(db_path)
    rows = conn.execute("SELECT * FROM network_alias_mappings ORDER BY pfsense_value").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def save_network_alias_mapping(db_path, pfsense_value, sophos_object):
    """Save or update a network alias mapping. Returns the row id."""
    conn = get_db(db_path)
    cur = conn.execute(
        "INSERT INTO network_alias_mappings (pfsense_value, sophos_object) VALUES (?, ?) "
        "ON CONFLICT(pfsense_value) DO UPDATE SET sophos_object=excluded.sophos_object",
        (pfsense_value, sophos_object),
    )
    conn.commit()
    row_id = cur.lastrowid
    conn.close()
    return row_id


def delete_network_alias_mapping(db_path, mapping_id):
    """Delete a network alias mapping by ID. Returns number of rows deleted."""
    conn = get_db(db_path)
    cur = conn.execute("DELETE FROM network_alias_mappings WHERE id = ?", (mapping_id,))
    conn.commit()
    deleted = cur.rowcount
    conn.close()
    return deleted


def get_public_ip_mappings(db_path):
    """Get public IP mappings as dict {public_ip: sophos_object}.

    Maps NAT destination (public) IPs to Sophos interface/alias objects,
    used by NAT rules and their linked firewall rules.
    """
    conn = get_db(db_path)
    rows = conn.execute("SELECT public_ip, sophos_object FROM public_ip_mappings").fetchall()
    conn.close()
    return {r["public_ip"]: r["sophos_object"] for r in rows}


def save_public_ip_mapping(db_path, public_ip, sophos_object):
    """Save or update a public IP mapping."""
    conn = get_db(db_path)
    conn.execute(
        "INSERT INTO public_ip_mappings (public_ip, sophos_object) VALUES (?, ?) "
        "ON CONFLICT(public_ip) DO UPDATE SET sophos_object=excluded.sophos_object",
        (public_ip, sophos_object),
    )
    conn.commit()
    conn.close()


def delete_public_ip_mapping(db_path, public_ip):
    """Delete the mapping for a public IP. Returns number of rows deleted."""
    conn = get_db(db_path)
    cur = conn.execute("DELETE FROM public_ip_mappings WHERE public_ip = ?", (public_ip,))
    conn.commit()
    deleted = cur.rowcount
    conn.close()
    return deleted


# --- Sophos object tracking (rollback support) ---


def insert_sophos_object(db_path, source_table, source_id, sophos_name,
                         sophos_type, is_member=False, parent_sophos_id=None):
    """Insert a tracked Sophos object. Returns the inserted row ID."""
    conn = get_db(db_path)
    cur = conn.execute(
        "INSERT INTO sophos_objects (source_table, source_id, sophos_name, "
        "sophos_type, is_member, parent_sophos_id, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (source_table, source_id, sophos_name, sophos_type,
         1 if is_member else 0, parent_sophos_id,
         datetime.now(timezone.utc).isoformat()),
    )
    conn.commit()
    row_id = cur.lastrowid
    conn.close()
    return row_id


def insert_sophos_objects_bulk(db_path, objects_list):
    """Bulk insert tracked Sophos objects.

    Each item in objects_list is a dict with keys:
        source_table, source_id, sophos_name, sophos_type,
        is_member (bool), parent_sophos_id (int or None)

    Returns list of inserted row IDs.
    """
    conn = get_db(db_path)
    now = datetime.now(timezone.utc).isoformat()
    ids = []
    for obj in objects_list:
        cur = conn.execute(
            "INSERT INTO sophos_objects (source_table, source_id, sophos_name, "
            "sophos_type, is_member, parent_sophos_id, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (obj["source_table"], obj["source_id"], obj["sophos_name"],
             obj["sophos_type"], 1 if obj.get("is_member") else 0,
             obj.get("parent_sophos_id"), now),
        )
        ids.append(cur.lastrowid)
    conn.commit()
    conn.close()
    return ids


def get_sophos_objects_for_items(db_path, source_table, source_ids):
    """Get tracked Sophos objects grouped by source_id.

    Returns dict: {source_id: [dict, ...]}
    """
    if not source_ids:
        return {}
    conn = get_db(db_path)
    placeholders = ",".join("?" * len(source_ids))
    rows = conn.execute(
        f"SELECT * FROM sophos_objects WHERE source_table = ? "
        f"AND source_id IN ({placeholders}) ORDER BY id",
        [source_table] + list(source_ids),
    ).fetchall()
    conn.close()

    result = {}
    for row in rows:
        d = dict(row)
        result.setdefault(d["source_id"], []).append(d)
    return result


def delete_sophos_object_rows(db_path, sophos_object_ids):
    """Delete tracking rows from sophos_objects by their IDs."""
    if not sophos_object_ids:
        return 0
    conn = get_db(db_path)
    placeholders = ",".join("?" * len(sophos_object_ids))
    # Detach members first: their parent_sophos_id references these rows
    conn.execute(
        f"UPDATE sophos_objects SET parent_sophos_id = NULL "
        f"WHERE parent_sophos_id IN ({placeholders})",
        list(sophos_object_ids),
    )
    cur = conn.execute(
        f"DELETE FROM sophos_objects WHERE id IN ({placeholders})",
        list(sophos_object_ids),
    )
    conn.commit()
    deleted = cur.rowcount
    conn.close()
    return deleted


def delete_sophos_object_by_name(db_path, sophos_name, sophos_type):
    """Delete ALL tracking rows for a Sophos object by name and type.

    Used when an object is successfully deleted from Sophos to clean up
    all references across multiple rules that shared it.
    """
    conn = get_db(db_path)
    # Detach members first: their parent_sophos_id references these rows
    conn.execute(
        "UPDATE sophos_objects SET parent_sophos_id = NULL WHERE parent_sophos_id IN "
        "(SELECT id FROM sophos_objects WHERE sophos_name = ? AND sophos_type = ?)",
        (sophos_name, sophos_type),
    )
    cur = conn.execute(
        "DELETE FROM sophos_objects WHERE sophos_name = ? AND sophos_type = ?",
        (sophos_name, sophos_type),
    )
    conn.commit()
    deleted = cur.rowcount
    conn.close()
    return deleted


def cleanup_all(db_path, upload_folder):
    """Delete all imported data, imports log, and uploaded files."""
    conn = get_db(db_path)
    cur = conn.cursor()

    for table in DATA_TABLES:
        cur.execute(f"DELETE FROM {table}")
    cur.execute("DELETE FROM activity_log")
    cur.execute("DELETE FROM sophos_objects")
    cur.execute("DELETE FROM imports")

    conn.commit()
    conn.close()

    # Remove uploaded files
    for f in globmod.glob(os.path.join(upload_folder, "*.xml")):
        os.remove(f)


# --- App settings (key/value store) ---


def get_setting(db_path, key, default=None):
    """Get a single app setting by key. Returns default if not found."""
    conn = get_db(db_path)
    row = conn.execute(
        "SELECT value FROM app_settings WHERE key = ?", (key,)
    ).fetchone()
    conn.close()
    if row is None:
        return default
    return row["value"]


def set_setting(db_path, key, value):
    """Insert or update an app setting."""
    conn = get_db(db_path)
    conn.execute(
        "INSERT INTO app_settings (key, value, updated_at) VALUES (?, ?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
        (key, value, datetime.now(timezone.utc).isoformat()),
    )
    conn.commit()
    conn.close()


def get_all_settings(db_path):
    """Return all app_settings as a dict."""
    conn = get_db(db_path)
    rows = conn.execute("SELECT key, value FROM app_settings").fetchall()
    conn.close()
    return {r["key"]: r["value"] for r in rows}


# --- Reporting helpers ---


def get_last_activity_per_item(db_path, category, item_ids):
    """Return latest activity_log entry per item_id for the given category.

    Result: {item_id: {"timestamp": str, "result": str, "error_message": str|None, "action_type": str}}
    Only considers action_types relevant to migration state changes.
    """
    if not item_ids:
        return {}
    conn = get_db(db_path)
    placeholders = ",".join("?" * len(item_ids))
    rows = conn.execute(
        f"SELECT item_id, timestamp, result, error_message, action_type "
        f"FROM activity_log "
        f"WHERE category = ? AND item_id IN ({placeholders}) "
        f"AND action_type IN ('migrate','skip','reset') "
        f"ORDER BY item_id, timestamp DESC",
        [category] + list(item_ids),
    ).fetchall()
    conn.close()

    result = {}
    for row in rows:
        iid = row["item_id"]
        if iid in result:
            continue  # already have the latest (DESC order)
        result[iid] = {
            "timestamp": row["timestamp"],
            "result": row["result"],
            "error_message": row["error_message"],
            "action_type": row["action_type"],
        }
    return result


def get_activity_items_in_range(db_path, date_from, date_to, category=None):
    """Return (category, item_id) tuples of items with activity in the given range.

    Used for date-range report mode to filter which items to include.
    """
    conn = get_db(db_path)
    query = (
        "SELECT DISTINCT category, item_id FROM activity_log "
        "WHERE item_id IS NOT NULL AND timestamp >= ? AND timestamp <= ? "
        "AND action_type IN ('migrate','skip','reset')"
    )
    params = [date_from, date_to]
    if category:
        query += " AND category = ?"
        params.append(category)
    rows = conn.execute(query, params).fetchall()
    conn.close()
    return [(r["category"], r["item_id"]) for r in rows]
