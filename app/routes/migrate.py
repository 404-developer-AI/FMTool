"""Migration routes for pfSense to Sophos XGS."""

import json

from flask import Blueprint, Response, current_app, jsonify, render_template, request
from app.models.database import (
    get_db, get_table_items, get_aliases_by_ids, get_firewall_rules_by_ids,
    get_nat_rules_by_ids, get_nat_destination_lookup, get_nat_rule_lookup,
    update_migration_status,
    get_zone_mappings, save_zone_mapping, delete_zone_mapping,
    get_network_alias_mappings, save_network_alias_mapping, delete_network_alias_mapping,
    get_public_ip_mappings, save_public_ip_mapping, delete_public_ip_mapping,
    REMOVED_STATUS, CHANGED_STATUS, describe_changes, get_change_fields,
    acknowledge_changes,
    insert_sophos_object, insert_sophos_objects_bulk,
    get_sophos_objects_for_items, delete_sophos_object_rows,
)
from app.services.sophos_client import (
    is_configured, get_client, get_existing_object_names,
    get_existing_fw_rule_names, get_existing_nat_rule_names,
    get_zone_names, get_existing_services_with_details,
    get_interface_details, parallel_fetch_sophos_data,
    SophosConnectionError, _retry_on_rate_limit, remove_object,
)
from app.services.sophos_cache import cache_invalidate
from app.services.migration_engine import (
    plan_alias_migration, plan_alias_update, execute_alias_migration,
    build_alias_usage, alias_usage_summary, SOPHOS_TYPE_MAP,
    plan_to_dict, result_to_dict,
    plan_fwrule_migration, execute_fwrule_migration,
    planned_rule_to_dict, rule_result_to_dict,
    plan_nat_migration, execute_nat_migration,
    planned_nat_to_dict, nat_result_to_dict,
    sanitize_sophos_name, analyze_required_services, build_service_list,
    _is_ip_address,
)
from app.services.activity_logger import log_activity
from app.services.rollback_engine import (
    plan_rollback, plan_to_dict as rollback_plan_to_dict, execute_rollback,
)

migrate_bp = Blueprint("migrate", __name__)

# Map URL category slugs to database table names
CATEGORY_TABLE_MAP = {
    "aliases": "aliases",
    "firewall-rules": "firewall_rules",
    "nat-rules": "nat_rules",
    "services": "services",
}


def _sse_event(data):
    """Format a dict as an SSE data line."""
    return f"data: {json.dumps(data)}\n\n"


def _build_sophos_ip_lookup(interfaces):
    """Build IP → #InterfaceName lookup from Sophos interface details."""
    lookup = {}
    for iface in interfaces:
        name = iface.get("name", "")
        if not name:
            continue
        ref = f"#{name}"
        ip = iface.get("ip", "")
        if ip:
            lookup[ip] = ref
        for alias in iface.get("alias_ips", []):
            alias_ip = alias.get("ip", "")
            alias_name = alias.get("name", "")
            if alias_ip and alias_name:
                lookup[alias_ip] = f"#{alias_name}"
    return lookup


# --- Alias Migration ---


@migrate_bp.route("/migrate/aliases")
def migrate_aliases():
    """Render the alias migration page."""
    db_path = current_app.config["DATABASE_PATH"]
    aliases = get_table_items(db_path, "aliases")
    usage = _alias_usage(db_path, aliases)
    for alias in aliases:
        alias["usage"] = alias_usage_summary(usage.get(alias["name"]))
    configured = is_configured(current_app.config)
    # Get auto-created NAT hosts from sophos_objects
    conn = get_db(db_path)
    nat_hosts = [dict(r) for r in conn.execute(
        "SELECT * FROM sophos_objects WHERE sophos_type = 'IPHost' "
        "AND source_table = 'nat_rules' ORDER BY sophos_name"
    ).fetchall()]
    conn.close()
    return render_template(
        "migrate_aliases.html",
        aliases=aliases,
        configured=configured,
        nat_hosts=nat_hosts,
    )


@migrate_bp.route("/migrate/aliases/check-duplicates", methods=["POST"])
def check_duplicates():
    """AJAX: Check which aliases already exist on Sophos by name."""
    if not is_configured(current_app.config):
        return jsonify({"success": False, "message": "Sophos API not configured"}), 400

    db_path = current_app.config["DATABASE_PATH"]
    aliases = get_table_items(db_path, "aliases")
    if not aliases:
        return jsonify({"success": True, "duplicates": []})

    try:
        existing_names = get_existing_object_names(current_app.config)
    except Exception as e:
        return jsonify({"success": False, "message": f"Failed to fetch Sophos objects: {e}"}), 500

    existing_lower = {}
    for category, names in existing_names.items():
        for name in names:
            existing_lower[name.lower()] = category

    duplicates = []
    for alias in aliases:
        if alias.get("migration_status") in ("migrated", "skipped", CHANGED_STATUS, REMOVED_STATUS):
            continue
        sophos_name = sanitize_sophos_name(alias["name"])
        if sophos_name.lower() in existing_lower:
            category = existing_lower[sophos_name.lower()]
            duplicates.append({
                "alias_id": alias["id"],
                "alias_name": alias["name"],
                "sophos_type": category,
            })

    if duplicates:
        dup_ids = [d["alias_id"] for d in duplicates]
        update_migration_status(db_path, "aliases", dup_ids, "migrated")
        for d in duplicates:
            log_activity(db_path, "check_duplicates", "aliases",
                         d["alias_name"], d["alias_id"],
                         {"sophos_type": d["sophos_type"]}, "success")

    return jsonify({"success": True, "duplicates": duplicates})


@migrate_bp.route("/migrate/aliases/plan", methods=["POST"])
def plan_aliases():
    """AJAX: Generate dry-run migration plan for selected aliases."""
    data = request.get_json()
    if not data or "alias_ids" not in data:
        return jsonify({"success": False, "message": "No alias IDs provided"}), 400

    db_path = current_app.config["DATABASE_PATH"]
    alias_ids = data["alias_ids"]
    fqdn_overrides = data.get("fqdn_overrides", {})
    drop_invalid_ids = {int(i) for i in data.get("drop_invalid_ids", [])}

    aliases = get_aliases_by_ids(db_path, alias_ids)
    if not aliases:
        return jsonify({"success": False, "message": "No aliases found"}), 404

    if not is_configured(current_app.config):
        return jsonify({"success": False, "message": "Sophos API not configured"}), 400

    try:
        existing_names = get_existing_object_names(current_app.config)
    except SophosConnectionError as e:
        return jsonify({"success": False, "message": str(e)}), 500
    except Exception as e:
        return jsonify({"success": False, "message": f"Failed to fetch Sophos objects: {e}"}), 500

    alias_usage = _alias_usage(db_path)
    tracked = _tracked_alias_objects(db_path, aliases)
    plans = []
    for alias in aliases:
        fqdn_override = fqdn_overrides.get(alias["name"])
        plan = plan_alias_migration(alias, existing_names, fqdn_override=fqdn_override,
                                    drop_invalid=alias["id"] in drop_invalid_ids,
                                    usage=alias_usage.get(alias["name"]))
        if alias.get("migration_status") == CHANGED_STATUS:
            plan_alias_update(plan, existing_names, tracked.get(alias["id"], []),
                              describe_changes(alias.get("change_info")))
        plans.append(_mark_removed(plan_to_dict(plan), alias))

    log_activity(db_path, "dry_run", "aliases", details={"count": len(plans)})
    return jsonify({"success": True, "plans": plans})


@migrate_bp.route("/migrate/aliases/execute", methods=["POST"])
def execute_aliases():
    """SSE: Execute migration for selected aliases with real-time progress."""
    data = request.get_json()
    if not data or "alias_ids" not in data:
        return jsonify({"success": False, "message": "No alias IDs provided"}), 400

    db_path = current_app.config["DATABASE_PATH"]
    app_config = dict(current_app.config)
    alias_ids = data["alias_ids"]
    fqdn_overrides = data.get("fqdn_overrides", {})
    drop_invalid_ids = {int(i) for i in data.get("drop_invalid_ids", [])}

    aliases = _without_removed(get_aliases_by_ids(db_path, alias_ids))
    if not aliases:
        return jsonify({"success": False, "message": "No aliases found"}), 404

    if not is_configured(app_config):
        return jsonify({"success": False, "message": "Sophos API not configured"}), 400

    def generate():
        try:
            yield _sse_event({"type": "phase", "phase": "fetching", "message": "Fetching Sophos data..."})
            client = get_client(app_config)
            existing_names = get_existing_object_names(app_config)
            alias_usage = _alias_usage(db_path)
            tracked = _tracked_alias_objects(db_path, aliases)

            total = len(aliases)
            migrated = 0
            failed = 0

            for i, alias in enumerate(aliases):
                yield _sse_event({"type": "progress", "index": i, "total": total,
                                  "item_id": alias["id"], "item_name": alias["name"],
                                  "status": "migrating"})

                fqdn_override = fqdn_overrides.get(alias["name"])
                plan = plan_alias_migration(alias, existing_names, fqdn_override=fqdn_override,
                                            drop_invalid=alias["id"] in drop_invalid_ids,
                                            usage=alias_usage.get(alias["name"]))
                was_changed = alias.get("migration_status") == CHANGED_STATUS
                if was_changed:
                    plan_alias_update(plan, existing_names, tracked.get(alias["id"], []),
                                      describe_changes(alias.get("change_info")))
                result = execute_alias_migration(client, plan)
                # A changed alias that cannot be migrated keeps its 'changed' flag
                if not (was_changed and result.status == "skipped"):
                    update_migration_status(db_path, "aliases", [alias["id"]], result.status)

                details = result_to_dict(result)
                if plan.drop_invalid and plan.invalid_entries:
                    details["dropped_invalid_entries"] = plan.invalid_entries
                if result.success and plan.obsolete_objects:
                    details["obsolete_removed"], details["obsolete_failed"] = \
                        _remove_obsolete_alias_objects(app_config, db_path, alias["id"],
                                                       plan.obsolete_objects)
                    if details["obsolete_failed"]:
                        result.error = "Updated; could not delete old object(s): " + "; ".join(
                            f"{f['name']}: {f['error']}" for f in details["obsolete_failed"])
                if was_changed:
                    details["changes"] = get_change_fields(alias.get("change_info"))
                log_activity(db_path, "update" if plan.action == "update" else "migrate",
                             "aliases", alias["name"], alias["id"],
                             json.dumps(details),
                             "success" if result.success else "fail",
                             result.error if hasattr(result, "error") else None)

                # Track created Sophos objects for rollback — also after a
                # partial failure, so leftover members can be rolled back.
                if plan.action in ("create", "update") and (
                        result.objects_created or result.objects_reused or result.objects_updated):
                    _track_alias_objects(db_path, alias["id"], plan, result)
                if result.objects_created or result.objects_updated:
                    cache_invalidate("existing_object_names")

                if result.success:
                    migrated += 1
                else:
                    failed += 1

                yield _sse_event({"type": "progress", "index": i, "total": total,
                                  "item_id": alias["id"], "item_name": alias["name"],
                                  "status": result.status, "success": result.success,
                                  "error": getattr(result, "error", None)})

            yield _sse_event({"type": "done", "total": total,
                              "migrated": migrated, "failed": failed})
        except Exception as e:
            yield _sse_event({"type": "error", "message": str(e)})

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


def _alias_usage(db_path, aliases=None):
    """Which imported pfSense rules use each alias (see build_alias_usage)."""
    return build_alias_usage(
        aliases if aliases is not None else get_table_items(db_path, "aliases"),
        get_table_items(db_path, "firewall_rules"),
        get_table_items(db_path, "nat_rules"),
    )


def _without_removed(items):
    """Leave out items removed in pfSense: they must not be migrated."""
    return [i for i in items if i.get("migration_status") != REMOVED_STATUS]


def _mark_removed(plan_dict, item):
    """Show an item removed in pfSense as 'skip' in the dry run."""
    if item.get("migration_status") == REMOVED_STATUS:
        plan_dict["action"] = "skip"
        plan_dict["reason"] = "Removed in pfSense (not in the latest backup) — not migrated. Roll it back on Sophos if it was migrated."
    return plan_dict


def _tracked_alias_objects(db_path, aliases):
    """Sophos objects created earlier per alias: {alias_id: [(name, type, is_member)]}."""
    rows = get_sophos_objects_for_items(db_path, "aliases", [a["id"] for a in aliases])
    return {
        alias_id: [(r["sophos_name"], r["sophos_type"], bool(r["is_member"])) for r in objs]
        for alias_id, objs in rows.items()
    }


def _remove_obsolete_alias_objects(app_config, db_path, alias_id, obsolete):
    """Delete objects an updated alias no longer uses (groups first).

    Returns (removed names, [{"name", "error"}]). An object still used
    elsewhere on Sophos stays, with its error reported.
    """
    order = {"IPHostGroup": 0, "FQDNHostGroup": 0, "ServiceGroup": 0}
    removed, failed = [], []
    for name, sophos_type in sorted(obsolete, key=lambda o: order.get(o[1], 1)):
        ok, error = remove_object(app_config, sophos_type, name)
        if ok:
            removed.append(name)
            conn = get_db(db_path)
            conn.execute(
                "DELETE FROM sophos_objects WHERE source_table = 'aliases' AND source_id = ? "
                "AND sophos_name = ? AND sophos_type = ?", (alias_id, name, sophos_type))
            conn.commit()
            conn.close()
        else:
            failed.append({"name": name, "error": error})
    return removed, failed


def _changed_rule_target(db_path, table, sophos_type, rule, existing_names, name_fn):
    """Update target and change list for a rule changed in pfSense.

    The target is the rule's name on Sophos: the tracked name from its
    migration, else the name its old (migrated) description gives, else its
    current name — whichever exists on Sophos. Returns (target or None,
    changes); (None, None) for a rule that is not 'changed'.
    """
    if rule.get("migration_status") != CHANGED_STATUS:
        return None, None
    changes = describe_changes(rule.get("change_info"))
    old_rule = dict(rule)
    for col, (old, _new) in get_change_fields(rule.get("change_info")).items():
        old_rule[col] = old
    conn = get_db(db_path)
    tracked = [r["sophos_name"] for r in conn.execute(
        "SELECT sophos_name FROM sophos_objects WHERE source_table = ? AND source_id = ? "
        "AND sophos_type = ? ORDER BY id DESC", (table, rule["id"], sophos_type))]
    conn.close()
    existing_lower = {n.lower(): n for n in existing_names}
    for candidate in tracked + [name_fn(old_rule), name_fn(rule)]:
        if candidate and candidate.lower() in existing_lower:
            return existing_lower[candidate.lower()], changes
    return None, changes


def _fw_rule_name(rule):
    """Sophos name of a firewall rule (as plan_fwrule_migration builds it)."""
    base = rule.get("descr") or f"pf_rule_{rule.get('tracker') or rule['id']}"
    return sanitize_sophos_name(base) or f"pf_rule_{rule['id']}"


def _nat_rule_name(rule):
    """Sophos name of a NAT rule (as plan_nat_migration builds it)."""
    return sanitize_sophos_name(rule.get("descr") or f"pf_nat_{rule['id']}") or f"pf_nat_{rule['id']}"


def _track_rule(db_path, table, item_id, sophos_type, result):
    """Track the Sophos rule of a created/updated rule for rollback."""
    conn = get_db(db_path)
    if result.replaced_name:
        conn.execute(
            "DELETE FROM sophos_objects WHERE source_table = ? AND source_id = ? "
            "AND sophos_type = ? AND sophos_name = ?",
            (table, item_id, sophos_type, result.replaced_name))
        conn.commit()
    tracked = {r["sophos_name"].lower() for r in conn.execute(
        "SELECT sophos_name FROM sophos_objects WHERE source_table = ? AND source_id = ? "
        "AND sophos_type = ?", (table, item_id, sophos_type))}
    conn.close()
    if result.rule_name and result.rule_name.lower() not in tracked:
        insert_sophos_object(db_path, table, item_id, result.rule_name, sophos_type)


def _track_alias_objects(db_path, alias_id, plan, result):
    """Track Sophos objects of an alias migration for rollback.

    Tracks objects created in this run, plus reused members (left over from an
    earlier partial migration) that are not tracked for this alias yet.
    Members are linked to the parent group once the group exists.
    """
    conn = get_db(db_path)
    already_tracked = {
        (r["sophos_name"].lower(), r["sophos_type"]): r["id"]
        for r in conn.execute(
            "SELECT id, sophos_name, sophos_type FROM sophos_objects "
            "WHERE source_table = 'aliases' AND source_id = ?", (alias_id,)
        ).fetchall()
    }
    conn.close()

    to_track = (set(result.objects_created) | set(result.objects_reused)
                | set(result.objects_updated))
    member_ids = []
    parent_id = None

    for obj in plan.objects:
        if obj.sophos_name not in to_track:
            continue
        sophos_type = SOPHOS_TYPE_MAP.get(obj.sophos_type, obj.sophos_type)
        row_id = already_tracked.get((obj.sophos_name.lower(), sophos_type))
        if row_id is None:
            row_id = insert_sophos_object(
                db_path, "aliases", alias_id, obj.sophos_name,
                sophos_type, is_member=obj.is_member)
        if obj.is_member:
            member_ids.append(row_id)
        else:
            # This is the parent (group or standalone object)
            parent_id = row_id

    # Link members to parent if both exist
    if parent_id and member_ids:
        conn = get_db(db_path)
        placeholders = ",".join("?" * len(member_ids))
        conn.execute(
            f"UPDATE sophos_objects SET parent_sophos_id = ? WHERE id IN ({placeholders})",
            [parent_id] + member_ids,
        )
        conn.commit()
        conn.close()


@migrate_bp.route("/migrate/aliases/skip", methods=["POST"])
def skip_aliases():
    """AJAX: Mark selected aliases as skipped."""
    data = request.get_json()
    if not data or "alias_ids" not in data:
        return jsonify({"success": False, "message": "No alias IDs provided"}), 400

    db_path = current_app.config["DATABASE_PATH"]
    alias_ids = data["alias_ids"]
    updated = update_migration_status(db_path, "aliases", alias_ids, "skipped")

    aliases = get_aliases_by_ids(db_path, alias_ids)
    for alias in aliases:
        log_activity(db_path, "skip", "aliases", alias["name"], alias["id"])

    return jsonify({"success": True, "updated": updated})


@migrate_bp.route("/migrate/virtual-ips")
def migrate_virtual_ips():
    """Render the Virtual IPs documentation page."""
    db_path = current_app.config["DATABASE_PATH"]
    vips = get_table_items(db_path, "virtual_ips")
    return render_template("migrate_virtualips.html", vips=vips)


@migrate_bp.route("/migrate/virtual-ips/acknowledge", methods=["POST"])
def acknowledge_virtual_ips():
    """AJAX: Mark pfSense changes of virtual IPs as handled on Sophos."""
    data = request.get_json() or {}
    db_path = current_app.config["DATABASE_PATH"]
    vips = get_table_items(db_path, "virtual_ips")
    ids = [int(i) for i in data.get("vip_ids", [])] or [
        v["id"] for v in vips if v.get("migration_status") == CHANGED_STATUS]
    by_id = {v["id"]: v for v in vips}
    updated = acknowledge_changes(db_path, "virtual_ips", ids)
    for vip_id in ids:
        vip = by_id.get(vip_id)
        if vip and vip.get("migration_status") == CHANGED_STATUS:
            log_activity(db_path, "acknowledge_change", "virtual_ips",
                         vip.get("descr") or vip.get("subnet"), vip_id,
                         {"changes": get_change_fields(vip.get("change_info"))})
    return jsonify({"success": True, "updated": updated})


@migrate_bp.route("/migrate/virtual-ips/skip", methods=["POST"])
def skip_virtual_ips():
    """AJAX: Mark all Virtual IPs as skipped."""
    db_path = current_app.config["DATABASE_PATH"]
    vips = get_table_items(db_path, "virtual_ips")
    vip_ids = [v["id"] for v in vips]
    updated = update_migration_status(db_path, "virtual_ips", vip_ids, "skipped")
    log_activity(db_path, "skip", "system", details={"table": "virtual_ips", "count": updated})
    return jsonify({"success": True, "updated": updated})


# --- Services Migration ---


@migrate_bp.route("/migrate/services")
def migrate_services():
    """Render the Services migration page."""
    configured = is_configured(current_app.config)
    return render_template("migrate_services.html", configured=configured)


@migrate_bp.route("/migrate/services/analyze", methods=["POST"])
def analyze_services():
    """AJAX: Analyze all FW/NAT rules to build service dependency overview."""
    db_path = current_app.config["DATABASE_PATH"]
    app_config = dict(current_app.config)

    if not is_configured(app_config):
        return jsonify({"success": False, "message": "Sophos API not configured"}), 400

    try:
        fw_rules = get_table_items(db_path, "firewall_rules")
        nat_rules = get_table_items(db_path, "nat_rules")
        existing_services = get_existing_services_with_details(app_config)

        # Get names of services created by FMTool
        from app.models.database import get_db
        conn = get_db(db_path)
        rows = conn.execute(
            "SELECT sophos_name, source_table FROM sophos_objects WHERE sophos_type = 'Service'"
        ).fetchall()
        conn.close()
        created_service_names = {r["sophos_name"] for r in rows}
        # Alias port services are used through their alias, not matched by port
        rule_service_names = {r["sophos_name"] for r in rows if r["source_table"] != "aliases"}

        # Get migrated alias names for service matching
        aliases = get_table_items(db_path, "aliases")
        migrated_alias_names = {a["name"] for a in aliases
                                if a.get("migration_status") == "migrated"}

        services = analyze_required_services(
            fw_rules, nat_rules, existing_services,
            migrated_alias_names, created_service_names, rule_service_names)

        return jsonify({"success": True, "services": services})
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


@migrate_bp.route("/migrate/services/create", methods=["POST"])
def create_services_from_tab():
    """SSE: Create selected pending services on Sophos."""
    data = request.get_json()
    if not data or not data.get("services"):
        return jsonify({"success": False, "message": "No services provided"}), 400

    if not is_configured(current_app.config):
        return jsonify({"success": False, "message": "Sophos API not configured"}), 400

    app_config = dict(current_app.config)
    db_path = current_app.config["DATABASE_PATH"]
    services = data["services"]

    try:
        client = get_client(app_config)
    except SophosConnectionError as e:
        return jsonify({"success": False, "message": str(e)}), 500

    def generate():
        total = len(services)
        created = 0
        failed_count = 0

        for i, svc in enumerate(services):
            name = svc.get("name", "")
            protocol = svc.get("protocol", "TCP")
            port = svc.get("port", "")
            ports = svc.get("ports", None)

            yield _sse_event({"type": "progress", "index": i, "total": total,
                              "item_name": name, "status": "creating"})

            if not name or (not port and not ports):
                failed_count += 1
                yield _sse_event({"type": "progress", "index": i, "total": total,
                                  "item_name": name, "status": "failed", "success": False,
                                  "error": "Missing name or port"})
                continue

            try:
                service_list = build_service_list(protocol, port, ports)

                _retry_on_rate_limit(
                    client.create_service,
                    name=name,
                    service_type="TCPorUDP",
                    service_list=service_list,
                )
                created += 1
                cache_invalidate("existing_services_with_details", "existing_object_names")
                log_activity(db_path, "create_service", "services", name, result="success")
                insert_sophos_object(
                    db_path, "services", 0, name, "Service", is_member=False)
                yield _sse_event({"type": "progress", "index": i, "total": total,
                                  "item_name": name, "status": "created", "success": True})
            except Exception as e:
                failed_count += 1
                log_activity(db_path, "create_service", "services", name,
                             result="fail", error_message=str(e))
                yield _sse_event({"type": "progress", "index": i, "total": total,
                                  "item_name": name, "status": "failed", "success": False,
                                  "error": str(e)})

        yield _sse_event({"type": "done", "total": total, "created": created, "failed": failed_count})

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@migrate_bp.route("/migrate/services/rollback", methods=["POST"])
def rollback_services():
    """SSE: Rollback (delete) selected services from Sophos."""
    data = request.get_json()
    if not data or not data.get("service_names"):
        return jsonify({"success": False, "message": "No services provided"}), 400

    if not is_configured(current_app.config):
        return jsonify({"success": False, "message": "Sophos API not configured"}), 400

    db_path = current_app.config["DATABASE_PATH"]
    app_config = dict(current_app.config)
    service_names = data["service_names"]

    def generate():
        from app.services.sophos_client import remove_object

        total = len(service_names)
        deleted = 0
        failed_count = 0

        yield _sse_event({"type": "phase", "phase": "preparing",
                          "message": "Preparing service rollback..."})

        for i, name in enumerate(service_names):
            yield _sse_event({"type": "progress", "index": i, "total": total,
                              "item_name": name, "status": "deleting"})

            success, error = remove_object(app_config, "Service", name)

            if success:
                deleted += 1
                # Clean up sophos_objects tracking row
                conn = get_db(db_path)
                conn.execute(
                    "DELETE FROM sophos_objects WHERE sophos_name = ? AND sophos_type = 'Service'",
                    (name,))
                conn.commit()
                conn.close()
                cache_invalidate("existing_services_with_details", "existing_object_names")
                log_activity(db_path, "rollback", "services", name, result="success")
                yield _sse_event({"type": "progress", "index": i, "total": total,
                                  "item_name": name, "status": "deleted", "success": True})
            else:
                failed_count += 1
                log_activity(db_path, "rollback", "services", name,
                             result="fail", error_message=error)
                yield _sse_event({"type": "progress", "index": i, "total": total,
                                  "item_name": name, "status": "failed", "success": False,
                                  "error": error})

        yield _sse_event({"type": "done", "total": total,
                          "deleted": deleted, "failed": failed_count})

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@migrate_bp.route("/migrate/hosts/rollback", methods=["POST"])
def rollback_hosts():
    """SSE: Rollback (delete) selected IP host objects from Sophos."""
    data = request.get_json()
    if not data or not data.get("host_names"):
        return jsonify({"success": False, "message": "No hosts provided"}), 400

    if not is_configured(current_app.config):
        return jsonify({"success": False, "message": "Sophos API not configured"}), 400

    db_path = current_app.config["DATABASE_PATH"]
    app_config = dict(current_app.config)
    host_names = data["host_names"]

    def generate():
        from app.services.sophos_client import remove_object

        total = len(host_names)
        deleted = 0
        failed_count = 0

        yield _sse_event({"type": "phase", "phase": "preparing",
                          "message": "Preparing host rollback..."})

        for i, name in enumerate(host_names):
            yield _sse_event({"type": "progress", "index": i, "total": total,
                              "item_name": name, "status": "deleting"})

            success, error = remove_object(app_config, "IPHost", name)

            if success:
                deleted += 1
                conn = get_db(db_path)
                conn.execute(
                    "DELETE FROM sophos_objects WHERE sophos_name = ? AND sophos_type = 'IPHost'",
                    (name,))
                conn.commit()
                conn.close()
                cache_invalidate("existing_object_names")
                log_activity(db_path, "rollback", "hosts", name, result="success")
                yield _sse_event({"type": "progress", "index": i, "total": total,
                                  "item_name": name, "status": "deleted", "success": True})
            else:
                failed_count += 1
                log_activity(db_path, "rollback", "hosts", name,
                             result="fail", error_message=error)
                yield _sse_event({"type": "progress", "index": i, "total": total,
                                  "item_name": name, "status": "failed", "success": False,
                                  "error": error})

        yield _sse_event({"type": "done", "total": total,
                          "deleted": deleted, "failed": failed_count})

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# --- Firewall Rules Migration ---


@migrate_bp.route("/migrate/firewall-rules")
def migrate_firewall_rules():
    """Render the firewall rules migration page."""
    db_path = current_app.config["DATABASE_PATH"]
    rules = get_table_items(db_path, "firewall_rules")
    configured = is_configured(current_app.config)
    zone_maps = get_zone_mappings(db_path)
    network_maps = get_network_alias_mappings(db_path)

    nat_lookup = get_nat_destination_lookup(db_path)
    for rule in rules:
        assoc = rule.get("associated_rule_id") or ""
        rule["nat_destination"] = nat_lookup.get(assoc, "")

    pf_interfaces = sorted({r["interface"] for r in rules if r.get("interface")})

    pf_network_refs = set()
    for r in rules:
        if r.get("source_type") == "network" and r.get("source_value"):
            pf_network_refs.add(r["source_value"])
        if r.get("destination_type") == "network" and r.get("destination_value"):
            pf_network_refs.add(r["destination_value"])
    pf_network_refs = sorted(pf_network_refs)

    return render_template(
        "migrate_firewallrules.html",
        rules=rules,
        configured=configured,
        zone_mappings=zone_maps,
        network_mappings=network_maps,
        pf_interfaces=pf_interfaces,
        pf_network_refs=pf_network_refs,
    )


@migrate_bp.route("/migrate/firewall-rules/check-duplicates", methods=["POST"])
def check_fwrule_duplicates():
    """AJAX: Check which firewall rules already exist on Sophos by name."""
    if not is_configured(current_app.config):
        return jsonify({"success": False, "message": "Sophos API not configured"}), 400

    db_path = current_app.config["DATABASE_PATH"]
    rules = get_table_items(db_path, "firewall_rules")
    if not rules:
        return jsonify({"success": True, "duplicates": []})

    try:
        existing_names = get_existing_fw_rule_names(current_app.config)
    except Exception as e:
        return jsonify({"success": False, "message": f"Failed to fetch Sophos rules: {e}"}), 500

    existing_lower = {n.lower(): n for n in existing_names}

    duplicates = []
    for rule in rules:
        if rule.get("migration_status") in ("migrated", "skipped", CHANGED_STATUS, REMOVED_STATUS):
            continue
        descr = rule.get("descr") or ""
        tracker = rule.get("tracker") or str(rule["id"])
        name_base = descr if descr else f"pf_rule_{tracker}"
        sophos_name = sanitize_sophos_name(name_base)
        if sophos_name and sophos_name.lower() in existing_lower:
            duplicates.append({
                "rule_id": rule["id"],
                "rule_name": sophos_name,
            })

    if duplicates:
        dup_ids = [d["rule_id"] for d in duplicates]
        update_migration_status(db_path, "firewall_rules", dup_ids, "migrated")
        for d in duplicates:
            log_activity(db_path, "check_duplicates", "firewall_rules",
                         d["rule_name"], d["rule_id"], result="success")

    return jsonify({"success": True, "duplicates": duplicates})


@migrate_bp.route("/migrate/firewall-rules/plan", methods=["POST"])
def plan_firewall_rules():
    """AJAX: Generate dry-run migration plan for selected firewall rules."""
    data = request.get_json()
    if not data or "rule_ids" not in data:
        return jsonify({"success": False, "message": "No rule IDs provided"}), 400

    db_path = current_app.config["DATABASE_PATH"]
    rule_ids = data["rule_ids"]

    rules = get_firewall_rules_by_ids(db_path, rule_ids)
    if not rules:
        return jsonify({"success": False, "message": "No rules found"}), 404

    if not is_configured(current_app.config):
        return jsonify({"success": False, "message": "Sophos API not configured"}), 400

    try:
        sophos_data = parallel_fetch_sophos_data(
            current_app.config, "fw_rule_names", "services", "object_names", "interfaces")
    except SophosConnectionError as e:
        return jsonify({"success": False, "message": str(e)}), 500
    except Exception as e:
        return jsonify({"success": False, "message": f"Failed to fetch Sophos data: {e}"}), 500

    existing_rule_names = sophos_data.get("fw_rule_names", set())
    existing_services = sophos_data.get("services", [])
    existing_object_names = sophos_data.get("object_names", {})
    sophos_interfaces = sophos_data.get("interfaces", [])
    sophos_ip_lookup = _build_sophos_ip_lookup(sophos_interfaces)

    zone_maps = {m["pfsense_interface"]: m["sophos_zone"] for m in get_zone_mappings(db_path)}
    network_maps = {m["pfsense_value"]: m["sophos_object"] for m in get_network_alias_mappings(db_path)}
    public_ip_maps = get_public_ip_mappings(db_path)

    aliases = get_table_items(db_path, "aliases")
    migrated_alias_names = {a["name"] for a in aliases if a.get("migration_status") == "migrated"}

    dst_zone_override = data.get("dst_zone") or None
    dst_network_override = data.get("dst_network") or None

    nat_lookup = get_nat_destination_lookup(db_path)
    nat_rule_lookup = get_nat_rule_lookup(db_path)

    rules.sort(key=lambda r: r["id"])

    plans = []
    prev_name = None
    for rule in rules:
        nat_dest = nat_lookup.get(rule.get("associated_rule_id", ""), "")
        update_target, changes = _changed_rule_target(
            db_path, "firewall_rules", "FirewallRule", rule, existing_rule_names, _fw_rule_name)
        plan = plan_fwrule_migration(
            rule, zone_maps, network_maps,
            existing_rule_names, existing_services,
            migrated_alias_names, existing_object_names,
            prev_rule_name=prev_name,
            dst_zone_override=dst_zone_override,
            dst_network_override=dst_network_override,
            nat_destination=nat_dest,
            sophos_ip_lookup=sophos_ip_lookup,
            public_ip_mappings=public_ip_maps,
            nat_rule=nat_rule_lookup.get(rule.get("associated_rule_id") or ""),
            update_target=update_target, changes=changes,
        )
        plans.append(_mark_removed(planned_rule_to_dict(plan), rule))
        if plan.action in ("create", "update"):
            prev_name = plan.rule_name

    log_activity(db_path, "dry_run", "firewall_rules", details={"count": len(plans)})
    return jsonify({"success": True, "plans": plans})


@migrate_bp.route("/migrate/firewall-rules/execute", methods=["POST"])
def execute_firewall_rules():
    """SSE: Execute migration for selected firewall rules with real-time progress."""
    data = request.get_json()
    if not data or "rule_ids" not in data:
        return jsonify({"success": False, "message": "No rule IDs provided"}), 400

    db_path = current_app.config["DATABASE_PATH"]
    app_config = dict(current_app.config)
    rule_ids = data["rule_ids"]
    dst_zone_override = data.get("dst_zone") or None
    dst_network_override = data.get("dst_network") or None

    rules = _without_removed(get_firewall_rules_by_ids(db_path, rule_ids))
    if not rules:
        return jsonify({"success": False, "message": "No rules found"}), 404

    if not is_configured(app_config):
        return jsonify({"success": False, "message": "Sophos API not configured"}), 400

    # Pre-fetch DB data while still in request context
    zone_maps = {m["pfsense_interface"]: m["sophos_zone"] for m in get_zone_mappings(db_path)}
    network_maps = {m["pfsense_value"]: m["sophos_object"] for m in get_network_alias_mappings(db_path)}
    public_ip_maps = get_public_ip_mappings(db_path)
    aliases = get_table_items(db_path, "aliases")
    migrated_alias_names = {a["name"] for a in aliases if a.get("migration_status") == "migrated"}
    nat_lookup = get_nat_destination_lookup(db_path)
    nat_rule_lookup = get_nat_rule_lookup(db_path)
    rules.sort(key=lambda r: r["id"])

    def generate():
        try:
            yield _sse_event({"type": "phase", "phase": "fetching", "message": "Fetching Sophos data..."})
            client = get_client(app_config)
            sophos_data = parallel_fetch_sophos_data(
                app_config, "fw_rule_names", "services", "object_names", "interfaces")

            existing_rule_names = sophos_data.get("fw_rule_names", set())
            existing_services = sophos_data.get("services", [])
            existing_object_names = sophos_data.get("object_names", {})
            sophos_interfaces = sophos_data.get("interfaces", [])
            sophos_ip_lookup = _build_sophos_ip_lookup(sophos_interfaces)

            total = len(rules)
            migrated = 0
            failed = 0
            prev_name = None

            for i, rule in enumerate(rules):
                rule_descr = rule.get("descr") or f"rule_{rule['id']}"
                yield _sse_event({"type": "progress", "index": i, "total": total,
                                  "item_id": rule["id"], "item_name": rule_descr,
                                  "status": "migrating"})

                nat_dest = nat_lookup.get(rule.get("associated_rule_id", ""), "")
                update_target, changes = _changed_rule_target(
                    db_path, "firewall_rules", "FirewallRule", rule,
                    existing_rule_names, _fw_rule_name)
                plan = plan_fwrule_migration(
                    rule, zone_maps, network_maps,
                    existing_rule_names, existing_services,
                    migrated_alias_names, existing_object_names,
                    prev_rule_name=prev_name,
                    dst_zone_override=dst_zone_override,
                    dst_network_override=dst_network_override,
                    nat_destination=nat_dest,
                    sophos_ip_lookup=sophos_ip_lookup,
                    public_ip_mappings=public_ip_maps,
                    nat_rule=nat_rule_lookup.get(rule.get("associated_rule_id") or ""),
                    update_target=update_target, changes=changes,
                )
                result = execute_fwrule_migration(client, plan)
                # A changed rule that cannot be migrated keeps its 'changed' flag
                if not (changes is not None and result.status == "skipped"):
                    update_migration_status(db_path, "firewall_rules", [rule["id"]], result.status)

                details = rule_result_to_dict(result)
                if changes is not None:
                    details["changes"] = get_change_fields(rule.get("change_info"))
                log_activity(db_path, "update" if plan.action == "update" else "migrate",
                             "firewall_rules", rule_descr, rule["id"],
                             json.dumps(details),
                             "success" if result.success else "fail",
                             result.error if hasattr(result, "error") else None)

                if result.success:
                    migrated += 1
                    cache_invalidate("existing_fw_rule_names")
                    if plan.action in ("create", "update"):
                        prev_name = plan.rule_name
                        _track_rule(db_path, "firewall_rules", rule["id"], "FirewallRule", result)
                else:
                    failed += 1

                yield _sse_event({"type": "progress", "index": i, "total": total,
                                  "item_id": rule["id"], "item_name": rule_descr,
                                  "status": result.status, "success": result.success,
                                  "error": getattr(result, "error", None)})

            yield _sse_event({"type": "done", "total": total,
                              "migrated": migrated, "failed": failed})
        except Exception as e:
            yield _sse_event({"type": "error", "message": str(e)})

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@migrate_bp.route("/migrate/firewall-rules/skip", methods=["POST"])
def skip_firewall_rules():
    """AJAX: Mark selected firewall rules as skipped."""
    data = request.get_json()
    if not data or "rule_ids" not in data:
        return jsonify({"success": False, "message": "No rule IDs provided"}), 400

    db_path = current_app.config["DATABASE_PATH"]
    rule_ids = data["rule_ids"]
    updated = update_migration_status(db_path, "firewall_rules", rule_ids, "skipped")

    rules = get_firewall_rules_by_ids(db_path, rule_ids)
    for rule in rules:
        log_activity(db_path, "skip", "firewall_rules",
                     rule.get("descr") or f"rule_{rule['id']}", rule["id"])

    return jsonify({"success": True, "updated": updated})


@migrate_bp.route("/migrate/firewall-rules/reset", methods=["POST"])
def reset_firewall_rules():
    """AJAX: Reset selected firewall rules back to pending status."""
    data = request.get_json()
    if not data or "rule_ids" not in data:
        return jsonify({"success": False, "message": "No rule IDs provided"}), 400

    db_path = current_app.config["DATABASE_PATH"]
    rule_ids = data["rule_ids"]
    updated = update_migration_status(db_path, "firewall_rules", rule_ids, "pending")

    rules = get_firewall_rules_by_ids(db_path, rule_ids)
    for rule in rules:
        log_activity(db_path, "reset", "firewall_rules",
                     rule.get("descr") or f"rule_{rule['id']}", rule["id"])

    return jsonify({"success": True, "updated": updated})


# --- Mapping CRUD ---


@migrate_bp.route("/migrate/firewall-rules/mappings", methods=["GET"])
def get_mappings():
    """Return zone and network alias mappings as JSON."""
    db_path = current_app.config["DATABASE_PATH"]
    return jsonify({
        "zone_mappings": get_zone_mappings(db_path),
        "network_mappings": get_network_alias_mappings(db_path),
    })


@migrate_bp.route("/migrate/firewall-rules/mappings/zones", methods=["POST"])
def save_zone_mapping_route():
    """Save or update a zone mapping."""
    data = request.get_json()
    if not data or not data.get("pfsense_interface") or not data.get("sophos_zone"):
        return jsonify({"success": False, "message": "Missing fields"}), 400

    db_path = current_app.config["DATABASE_PATH"]
    save_zone_mapping(db_path, data["pfsense_interface"], data["sophos_zone"])
    return jsonify({"success": True})


@migrate_bp.route("/migrate/firewall-rules/mappings/zones/delete", methods=["POST"])
def delete_zone_mapping_route():
    """Delete a zone mapping."""
    data = request.get_json()
    if not data or not data.get("id"):
        return jsonify({"success": False, "message": "Missing mapping ID"}), 400

    db_path = current_app.config["DATABASE_PATH"]
    deleted = delete_zone_mapping(db_path, data["id"])
    return jsonify({"success": True, "deleted": deleted})


@migrate_bp.route("/migrate/firewall-rules/mappings/network-aliases", methods=["POST"])
def save_network_alias_mapping_route():
    """Save or update a network alias mapping."""
    data = request.get_json()
    if not data or not data.get("pfsense_value") or not data.get("sophos_object"):
        return jsonify({"success": False, "message": "Missing fields"}), 400

    db_path = current_app.config["DATABASE_PATH"]
    save_network_alias_mapping(db_path, data["pfsense_value"], data["sophos_object"])
    return jsonify({"success": True})


@migrate_bp.route("/migrate/firewall-rules/mappings/network-aliases/delete", methods=["POST"])
def delete_network_alias_mapping_route():
    """Delete a network alias mapping."""
    data = request.get_json()
    if not data or not data.get("id"):
        return jsonify({"success": False, "message": "Missing mapping ID"}), 400

    db_path = current_app.config["DATABASE_PATH"]
    deleted = delete_network_alias_mapping(db_path, data["id"])
    return jsonify({"success": True, "deleted": deleted})


@migrate_bp.route("/migrate/firewall-rules/create-services", methods=["POST"])
def create_missing_services():
    """SSE: Create missing services on Sophos with real-time progress."""
    data = request.get_json()
    if not data or not data.get("services"):
        return jsonify({"success": False, "message": "No services provided"}), 400

    if not is_configured(current_app.config):
        return jsonify({"success": False, "message": "Sophos API not configured"}), 400

    app_config = dict(current_app.config)
    db_path = current_app.config["DATABASE_PATH"]
    services = data["services"]

    try:
        client = get_client(app_config)
    except SophosConnectionError as e:
        return jsonify({"success": False, "message": str(e)}), 500

    def generate():
        total = len(services)
        created = 0
        failed_count = 0

        for i, svc in enumerate(services):
            name = svc.get("name", "")
            protocol = svc.get("protocol", "TCP")
            port = svc.get("port", "")
            ports = svc.get("ports", None)

            yield _sse_event({"type": "progress", "index": i, "total": total,
                              "item_id": None, "item_name": name, "status": "creating"})

            if not name or (not port and not ports):
                failed_count += 1
                log_activity(db_path, "create_service", "services", name,
                             result="fail", error_message="Missing name or port")
                yield _sse_event({"type": "progress", "index": i, "total": total,
                                  "item_name": name, "status": "failed", "success": False,
                                  "error": "Missing name or port"})
                continue

            try:
                service_list = build_service_list(protocol, port, ports)

                _retry_on_rate_limit(
                    client.create_service,
                    name=name,
                    service_type="TCPorUDP",
                    service_list=service_list,
                )
                created += 1
                cache_invalidate("existing_services_with_details", "existing_object_names")
                log_activity(db_path, "create_service", "services", name, result="success")
                # Track for rollback — linked to all rules that use this service
                rule_ids = svc.get("rule_ids") or ([svc["rule_id"]] if svc.get("rule_id") else [0])
                for rid in rule_ids:
                    insert_sophos_object(
                        db_path, "firewall_rules", rid,
                        name, "Service", is_member=True)
                yield _sse_event({"type": "progress", "index": i, "total": total,
                                  "item_name": name, "status": "created", "success": True})
            except Exception as e:
                failed_count += 1
                log_activity(db_path, "create_service", "services", name,
                             result="fail", error_message=str(e))
                yield _sse_event({"type": "progress", "index": i, "total": total,
                                  "item_name": name, "status": "failed", "success": False,
                                  "error": str(e)})

        yield _sse_event({"type": "done", "total": total, "created": created, "failed": failed_count})

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@migrate_bp.route("/migrate/firewall-rules/sophos-zones", methods=["POST"])
def fetch_sophos_zones():
    """AJAX: Fetch zone names from Sophos for dropdown population."""
    if not is_configured(current_app.config):
        return jsonify({"success": False, "message": "Sophos API not configured"}), 400

    try:
        zones = get_zone_names(current_app.config)
        return jsonify({"success": True, "zones": zones})
    except Exception as e:
        return jsonify({"success": False, "message": f"Failed to fetch zones: {e}"}), 500


@migrate_bp.route("/migrate/firewall-rules/sophos-interfaces", methods=["POST"])
def fetch_sophos_interfaces():
    """AJAX: Fetch Sophos interface details for dropdown."""
    if not is_configured(current_app.config):
        return jsonify({"success": False, "message": "Sophos API not configured"}), 400

    try:
        interfaces = get_interface_details(current_app.config)
        return jsonify({"success": True, "interfaces": interfaces})
    except Exception as e:
        return jsonify({"success": False, "message": f"Failed to fetch interfaces: {e}"}), 500


# --- NAT Rules Migration ---


@migrate_bp.route("/migrate/nat-rules")
def migrate_nat_rules():
    """Render the NAT rules migration page."""
    db_path = current_app.config["DATABASE_PATH"]
    rules = get_table_items(db_path, "nat_rules")
    configured = is_configured(current_app.config)

    pf_interfaces = sorted({r["interface"] for r in rules if r.get("interface")})

    return render_template(
        "migrate_nat.html",
        rules=rules,
        configured=configured,
        pf_interfaces=pf_interfaces,
        public_ips=_nat_public_ips(db_path, rules),
    )


def _nat_public_ips(db_path, rules):
    """Public IPs used as destination in NAT rules, with rule count and mapping.

    Only literal IP destinations are listed (e.g. virtual IPs); references
    like 'wanip' go through the network alias mappings instead.
    """
    counts = {}
    for rule in rules:
        value = (rule.get("destination_value") or "").strip()
        if rule.get("destination_type") == "address" and _is_ip_address(value):
            counts[value] = counts.get(value, 0) + 1
    mappings = get_public_ip_mappings(db_path)
    vip_names = {v["subnet"]: v.get("descr") or "" for v in get_table_items(db_path, "virtual_ips")
                 if v.get("subnet")}
    return [
        {"ip": ip, "count": n, "vip": vip_names.get(ip, ""), "sophos_object": mappings.get(ip, "")}
        for ip, n in sorted(counts.items(), key=lambda kv: -kv[1])
    ]


@migrate_bp.route("/migrate/nat-rules/public-ip-mappings", methods=["POST"])
def save_public_ip_mapping_route():
    """Save, change or (with an empty sophos_object) remove a public IP mapping."""
    data = request.get_json() or {}
    public_ip = (data.get("public_ip") or "").strip()
    sophos_object = (data.get("sophos_object") or "").strip()
    if not _is_ip_address(public_ip):
        return jsonify({"success": False, "message": "Invalid public IP"}), 400

    db_path = current_app.config["DATABASE_PATH"]
    if sophos_object:
        save_public_ip_mapping(db_path, public_ip, sophos_object)
    else:
        delete_public_ip_mapping(db_path, public_ip)
    log_activity(db_path, "public_ip_mapping", "nat_rules", public_ip,
                 details={"sophos_object": sophos_object or None})
    return jsonify({"success": True})


@migrate_bp.route("/migrate/nat-rules/check-duplicates", methods=["POST"])
def check_nat_duplicates():
    """AJAX: Check which NAT rules already exist on Sophos by name."""
    if not is_configured(current_app.config):
        return jsonify({"success": False, "message": "Sophos API not configured"}), 400

    db_path = current_app.config["DATABASE_PATH"]
    rules = get_table_items(db_path, "nat_rules")
    if not rules:
        return jsonify({"success": True, "duplicates": []})

    try:
        existing_names = get_existing_nat_rule_names(current_app.config)
    except Exception as e:
        return jsonify({"success": False, "message": f"Failed to fetch Sophos NAT rules: {e}"}), 500

    existing_lower = {n.lower(): n for n in existing_names}

    duplicates = []
    for rule in rules:
        if rule.get("migration_status") in ("migrated", "skipped", CHANGED_STATUS, REMOVED_STATUS):
            continue
        descr = rule.get("descr") or ""
        name_base = descr if descr else f"pf_nat_{rule['id']}"
        sophos_name = sanitize_sophos_name(name_base)
        if sophos_name and sophos_name.lower() in existing_lower:
            duplicates.append({
                "rule_id": rule["id"],
                "rule_name": sophos_name,
            })

    if duplicates:
        dup_ids = [d["rule_id"] for d in duplicates]
        update_migration_status(db_path, "nat_rules", dup_ids, "migrated")
        for d in duplicates:
            log_activity(db_path, "check_duplicates", "nat_rules",
                         d["rule_name"], d["rule_id"], result="success")

    return jsonify({"success": True, "duplicates": duplicates})


@migrate_bp.route("/migrate/nat-rules/plan", methods=["POST"])
def plan_nat_rules():
    """AJAX: Generate dry-run migration plan for selected NAT rules."""
    data = request.get_json()
    if not data or "rule_ids" not in data:
        return jsonify({"success": False, "message": "No rule IDs provided"}), 400

    db_path = current_app.config["DATABASE_PATH"]
    rule_ids = data["rule_ids"]

    rules = get_nat_rules_by_ids(db_path, rule_ids)
    if not rules:
        return jsonify({"success": False, "message": "No rules found"}), 404

    if not is_configured(current_app.config):
        return jsonify({"success": False, "message": "Sophos API not configured"}), 400

    try:
        sophos_data = parallel_fetch_sophos_data(
            current_app.config, "nat_rule_names", "services", "object_names", "interfaces")
    except SophosConnectionError as e:
        return jsonify({"success": False, "message": str(e)}), 500
    except Exception as e:
        return jsonify({"success": False, "message": f"Failed to fetch Sophos data: {e}"}), 500

    existing_nat_names = sophos_data.get("nat_rule_names", set())
    existing_services = sophos_data.get("services", [])
    existing_object_names = sophos_data.get("object_names", {})
    sophos_interfaces = sophos_data.get("interfaces", [])
    sophos_ip_lookup = _build_sophos_ip_lookup(sophos_interfaces)

    aliases = get_table_items(db_path, "aliases")
    migrated_alias_names = {a["name"] for a in aliases if a.get("migration_status") == "migrated"}
    alias_address_lookup = {a["name"]: a.get("address", "") for a in aliases if a.get("address")}

    orig_dest_override = data.get("orig_dest") or None
    public_ip_maps = get_public_ip_mappings(db_path)

    rules.sort(key=lambda r: r["id"])

    plans = []
    prev_name = None
    for rule in rules:
        update_target, changes = _changed_rule_target(
            db_path, "nat_rules", "NATRule", rule, existing_nat_names, _nat_rule_name)
        plan = plan_nat_migration(
            rule, existing_nat_names, existing_services,
            existing_object_names, migrated_alias_names,
            sophos_ip_lookup, prev_rule_name=prev_name,
            alias_address_lookup=alias_address_lookup,
            orig_dest_override=orig_dest_override,
            public_ip_mappings=public_ip_maps,
            update_target=update_target, changes=changes,
        )
        plans.append(_mark_removed(planned_nat_to_dict(plan), rule))
        if plan.action in ("create", "update"):
            prev_name = plan.rule_name

    log_activity(db_path, "dry_run", "nat_rules", details={"count": len(plans)})
    return jsonify({"success": True, "plans": plans})


@migrate_bp.route("/migrate/nat-rules/execute", methods=["POST"])
def execute_nat_rules():
    """SSE: Execute migration for selected NAT rules with real-time progress."""
    data = request.get_json()
    if not data or "rule_ids" not in data:
        return jsonify({"success": False, "message": "No rule IDs provided"}), 400

    db_path = current_app.config["DATABASE_PATH"]
    app_config = dict(current_app.config)
    rule_ids = data["rule_ids"]
    orig_dest_override = data.get("orig_dest") or None

    rules = _without_removed(get_nat_rules_by_ids(db_path, rule_ids))
    if not rules:
        return jsonify({"success": False, "message": "No rules found"}), 404

    if not is_configured(app_config):
        return jsonify({"success": False, "message": "Sophos API not configured"}), 400

    # Pre-fetch DB data while still in request context
    aliases = get_table_items(db_path, "aliases")
    migrated_alias_names = {a["name"] for a in aliases if a.get("migration_status") == "migrated"}
    alias_address_lookup = {a["name"]: a.get("address", "") for a in aliases if a.get("address")}
    public_ip_maps = get_public_ip_mappings(db_path)
    rules.sort(key=lambda r: r["id"])

    def generate():
        try:
            yield _sse_event({"type": "phase", "phase": "fetching", "message": "Fetching Sophos data..."})
            client = get_client(app_config)
            sophos_data = parallel_fetch_sophos_data(
                app_config, "nat_rule_names", "services", "object_names", "interfaces")

            existing_nat_names = sophos_data.get("nat_rule_names", set())
            existing_services = sophos_data.get("services", [])
            existing_object_names = sophos_data.get("object_names", {})
            sophos_interfaces = sophos_data.get("interfaces", [])
            sophos_ip_lookup = _build_sophos_ip_lookup(sophos_interfaces)

            total = len(rules)
            migrated = 0
            failed = 0
            prev_name = None

            for i, rule in enumerate(rules):
                rule_descr = rule.get("descr") or f"nat_{rule['id']}"
                yield _sse_event({"type": "progress", "index": i, "total": total,
                                  "item_id": rule["id"], "item_name": rule_descr,
                                  "status": "migrating"})

                update_target, changes = _changed_rule_target(
                    db_path, "nat_rules", "NATRule", rule, existing_nat_names, _nat_rule_name)
                plan = plan_nat_migration(
                    rule, existing_nat_names, existing_services,
                    existing_object_names, migrated_alias_names,
                    sophos_ip_lookup, prev_rule_name=prev_name,
                    alias_address_lookup=alias_address_lookup,
                    orig_dest_override=orig_dest_override,
                    public_ip_mappings=public_ip_maps,
                    update_target=update_target, changes=changes,
                )
                result = execute_nat_migration(client, plan)
                # A changed rule that cannot be migrated keeps its 'changed' flag
                if not (changes is not None and result.status == "skipped"):
                    update_migration_status(db_path, "nat_rules", [rule["id"]], result.status)

                details = nat_result_to_dict(result)
                if changes is not None:
                    details["changes"] = get_change_fields(rule.get("change_info"))
                log_activity(db_path, "update" if plan.action == "update" else "migrate",
                             "nat_rules", rule_descr, rule["id"],
                             json.dumps(details),
                             "success" if result.success else "fail",
                             result.error if hasattr(result, "error") else None)

                if result.success:
                    migrated += 1
                    cache_invalidate("existing_nat_rule_names")
                    if plan.action in ("create", "update"):
                        prev_name = plan.rule_name
                        _track_rule(db_path, "nat_rules", rule["id"], "NATRule", result)
                else:
                    failed += 1

                yield _sse_event({"type": "progress", "index": i, "total": total,
                                  "item_id": rule["id"], "item_name": rule_descr,
                                  "status": result.status, "success": result.success,
                                  "error": getattr(result, "error", None)})

            yield _sse_event({"type": "done", "total": total,
                              "migrated": migrated, "failed": failed})
        except Exception as e:
            yield _sse_event({"type": "error", "message": str(e)})

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@migrate_bp.route("/migrate/nat-rules/skip", methods=["POST"])
def skip_nat_rules():
    """AJAX: Mark selected NAT rules as skipped."""
    data = request.get_json()
    if not data or "rule_ids" not in data:
        return jsonify({"success": False, "message": "No rule IDs provided"}), 400

    db_path = current_app.config["DATABASE_PATH"]
    rule_ids = data["rule_ids"]
    updated = update_migration_status(db_path, "nat_rules", rule_ids, "skipped")

    rules = get_nat_rules_by_ids(db_path, rule_ids)
    for rule in rules:
        log_activity(db_path, "skip", "nat_rules",
                     rule.get("descr") or f"nat_{rule['id']}", rule["id"])

    return jsonify({"success": True, "updated": updated})


@migrate_bp.route("/migrate/nat-rules/reset", methods=["POST"])
def reset_nat_rules():
    """AJAX: Reset selected NAT rules back to pending status."""
    data = request.get_json()
    if not data or "rule_ids" not in data:
        return jsonify({"success": False, "message": "No rule IDs provided"}), 400

    db_path = current_app.config["DATABASE_PATH"]
    rule_ids = data["rule_ids"]
    updated = update_migration_status(db_path, "nat_rules", rule_ids, "pending")

    rules = get_nat_rules_by_ids(db_path, rule_ids)
    for rule in rules:
        log_activity(db_path, "reset", "nat_rules",
                     rule.get("descr") or f"nat_{rule['id']}", rule["id"])

    return jsonify({"success": True, "updated": updated})


@migrate_bp.route("/migrate/nat-rules/create-services", methods=["POST"])
def create_nat_missing_services():
    """SSE: Create missing services on Sophos for NAT rule migration."""
    data = request.get_json()
    if not data or not data.get("services"):
        return jsonify({"success": False, "message": "No services provided"}), 400

    if not is_configured(current_app.config):
        return jsonify({"success": False, "message": "Sophos API not configured"}), 400

    app_config = dict(current_app.config)
    db_path = current_app.config["DATABASE_PATH"]
    services = data["services"]

    try:
        client = get_client(app_config)
    except SophosConnectionError as e:
        return jsonify({"success": False, "message": str(e)}), 500

    def generate():
        total = len(services)
        created = 0
        failed_count = 0

        for i, svc in enumerate(services):
            name = svc.get("name", "")
            protocol = svc.get("protocol", "TCP")
            port = svc.get("port", "")
            ports = svc.get("ports", None)

            yield _sse_event({"type": "progress", "index": i, "total": total,
                              "item_name": name, "status": "creating"})

            if not name or (not port and not ports):
                failed_count += 1
                log_activity(db_path, "create_service", "services", name,
                             result="fail", error_message="Missing name or port")
                yield _sse_event({"type": "progress", "index": i, "total": total,
                                  "item_name": name, "status": "failed", "success": False,
                                  "error": "Missing name or port"})
                continue

            try:
                service_list = build_service_list(protocol, port, ports)

                _retry_on_rate_limit(
                    client.create_service,
                    name=name,
                    service_type="TCPorUDP",
                    service_list=service_list,
                )
                created += 1
                cache_invalidate("existing_services_with_details", "existing_object_names")
                log_activity(db_path, "create_service", "services", name, result="success")
                # Track for rollback — linked to all rules that use this service
                rule_ids = svc.get("rule_ids") or ([svc["rule_id"]] if svc.get("rule_id") else [0])
                for rid in rule_ids:
                    insert_sophos_object(
                        db_path, "nat_rules", rid,
                        name, "Service", is_member=True)
                yield _sse_event({"type": "progress", "index": i, "total": total,
                                  "item_name": name, "status": "created", "success": True})
            except Exception as e:
                failed_count += 1
                log_activity(db_path, "create_service", "services", name,
                             result="fail", error_message=str(e))
                yield _sse_event({"type": "progress", "index": i, "total": total,
                                  "item_name": name, "status": "failed", "success": False,
                                  "error": str(e)})

        yield _sse_event({"type": "done", "total": total, "created": created, "failed": failed_count})

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@migrate_bp.route("/migrate/nat-rules/create-hosts", methods=["POST"])
def create_nat_missing_hosts():
    """SSE: Create missing IP host objects on Sophos for NAT rule migration."""
    data = request.get_json()
    if not data or not data.get("hosts"):
        return jsonify({"success": False, "message": "No hosts provided"}), 400

    if not is_configured(current_app.config):
        return jsonify({"success": False, "message": "Sophos API not configured"}), 400

    app_config = dict(current_app.config)
    db_path = current_app.config["DATABASE_PATH"]
    hosts = data["hosts"]

    try:
        client = get_client(app_config)
    except SophosConnectionError as e:
        return jsonify({"success": False, "message": str(e)}), 500

    def generate():
        total = len(hosts)
        created = 0
        failed_count = 0

        for i, host in enumerate(hosts):
            name = host.get("name", "")
            ip = host.get("ip", "")

            yield _sse_event({"type": "progress", "index": i, "total": total,
                              "item_name": name, "status": "creating"})

            if not name or not ip:
                failed_count += 1
                log_activity(db_path, "create_host", "hosts", name,
                             result="fail", error_message="Missing name or IP")
                yield _sse_event({"type": "progress", "index": i, "total": total,
                                  "item_name": name, "status": "failed", "success": False,
                                  "error": "Missing name or IP"})
                continue

            try:
                _retry_on_rate_limit(
                    client.create_ip_host,
                    name=name,
                    ip_address=ip,
                    host_type="IP",
                )
                created += 1
                cache_invalidate("existing_object_names")
                log_activity(db_path, "create_host", "hosts", name,
                             details={"ip": ip}, result="success")
                # Track for rollback — linked to all rules that use this host
                rule_ids = host.get("rule_ids") or ([host["rule_id"]] if host.get("rule_id") else [0])
                for rid in rule_ids:
                    insert_sophos_object(
                        db_path, "nat_rules", rid,
                        name, "IPHost", is_member=True)
                yield _sse_event({"type": "progress", "index": i, "total": total,
                                  "item_name": name, "status": "created", "success": True})
            except Exception as e:
                failed_count += 1
                log_activity(db_path, "create_host", "hosts", name,
                             result="fail", error_message=str(e))
                yield _sse_event({"type": "progress", "index": i, "total": total,
                                  "item_name": name, "status": "failed", "success": False,
                                  "error": str(e)})

        yield _sse_event({"type": "done", "total": total, "created": created, "failed": failed_count})

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@migrate_bp.route("/migrate/nat-rules/sophos-interfaces", methods=["POST"])
def fetch_nat_sophos_interfaces():
    """AJAX: Fetch Sophos interface details for NAT rule mapping."""
    if not is_configured(current_app.config):
        return jsonify({"success": False, "message": "Sophos API not configured"}), 400

    try:
        interfaces = get_interface_details(current_app.config)
        return jsonify({"success": True, "interfaces": interfaces})
    except Exception as e:
        return jsonify({"success": False, "message": f"Failed to fetch interfaces: {e}"}), 500


# --- Rollback routes (generic for all categories) ---


def _get_item_names(db_path, source_table, item_ids):
    """Get display names for items by category."""
    if source_table == "aliases":
        items = get_aliases_by_ids(db_path, item_ids)
        return {item["id"]: item["name"] for item in items}
    elif source_table == "firewall_rules":
        items = get_firewall_rules_by_ids(db_path, item_ids)
        return {item["id"]: item.get("descr") or f"rule_{item['id']}" for item in items}
    elif source_table == "nat_rules":
        items = get_nat_rules_by_ids(db_path, item_ids)
        return {item["id"]: item.get("descr") or f"nat_{item['id']}" for item in items}
    return {}


@migrate_bp.route("/migrate/<category>/rollback/plan", methods=["POST"])
def rollback_plan_route(category):
    """AJAX: Preview what will be deleted during rollback."""
    source_table = CATEGORY_TABLE_MAP.get(category)
    if not source_table:
        return jsonify({"success": False, "message": f"Invalid category: {category}"}), 400

    data = request.get_json()
    if not data or "item_ids" not in data:
        return jsonify({"success": False, "message": "No item IDs provided"}), 400

    db_path = current_app.config["DATABASE_PATH"]
    item_ids = data["item_ids"]
    cascade = data.get("cascade", False)

    item_names = _get_item_names(db_path, source_table, item_ids)
    plans = plan_rollback(db_path, source_table, item_ids, item_names, cascade=cascade)

    return jsonify({
        "success": True,
        "plans": [rollback_plan_to_dict(p) for p in plans],
    })


@migrate_bp.route("/migrate/<category>/rollback/execute", methods=["POST"])
def rollback_execute_route(category):
    """SSE: Execute rollback — delete Sophos objects and reset status to pending."""
    source_table = CATEGORY_TABLE_MAP.get(category)
    if not source_table:
        return jsonify({"success": False, "message": f"Invalid category: {category}"}), 400

    data = request.get_json()
    if not data or "item_ids" not in data:
        return jsonify({"success": False, "message": "No item IDs provided"}), 400

    if not is_configured(current_app.config):
        return jsonify({"success": False, "message": "Sophos API not configured"}), 400

    db_path = current_app.config["DATABASE_PATH"]
    app_config = dict(current_app.config)
    item_ids = data["item_ids"]
    cascade = data.get("cascade", False)

    item_names = _get_item_names(db_path, source_table, item_ids)
    plans = plan_rollback(db_path, source_table, item_ids, item_names, cascade=cascade)

    def generate():
        try:
            yield _sse_event({"type": "phase", "phase": "preparing",
                              "message": "Preparing rollback..."})

            total = len(plans)
            deleted_count = 0
            failed_count = 0

            for i, plan in enumerate(plans):
                item_name = plan.item_name
                source_id = plan.source_id

                yield _sse_event({"type": "progress", "index": i, "total": total,
                                  "item_id": source_id, "item_name": item_name,
                                  "status": "deleting"})

                if not plan.primary_objects and not (cascade and plan.member_objects):
                    # Nothing to delete
                    failed_count += 1
                    warning = plan.warnings[0] if plan.warnings else "No objects to delete"
                    log_activity(db_path, "rollback", source_table, item_name, source_id,
                                 json.dumps({"warnings": plan.warnings}),
                                 "fail", warning)
                    yield _sse_event({"type": "progress", "index": i, "total": total,
                                      "item_id": source_id, "item_name": item_name,
                                      "status": "failed", "success": False,
                                      "error": warning})
                    continue

                # Execute deletion
                obj_deleted = []
                obj_failed = []

                for sophos_name, sophos_type, success, error in execute_rollback(
                        app_config, plan, db_path, cascade=cascade):
                    if success:
                        obj_deleted.append(sophos_name)
                    else:
                        obj_failed.append({"name": sophos_name, "error": error})

                # Determine overall success: at least primary objects deleted
                primary_names = {o["sophos_name"] for o in plan.primary_objects}
                primary_deleted = primary_names.issubset(set(obj_deleted))

                if primary_deleted:
                    update_migration_status(db_path, source_table, [source_id], "pending",
                                            delete_removed=True)
                    deleted_count += 1
                    status = "deleted"
                else:
                    failed_count += 1
                    status = "failed"

                log_activity(
                    db_path, "rollback", source_table, item_name, source_id,
                    json.dumps({"objects_deleted": obj_deleted,
                                "objects_failed": obj_failed,
                                "cascade": cascade}),
                    "success" if primary_deleted else "fail",
                    obj_failed[0]["error"] if obj_failed else None,
                )

                yield _sse_event({"type": "progress", "index": i, "total": total,
                                  "item_id": source_id, "item_name": item_name,
                                  "status": status,
                                  "success": primary_deleted,
                                  "objects_deleted": obj_deleted,
                                  "objects_failed": obj_failed})

            # Invalidate relevant caches
            if source_table == "aliases":
                cache_invalidate("existing_object_names")
            elif source_table == "firewall_rules":
                cache_invalidate("existing_fw_rule_names")
            elif source_table == "nat_rules":
                cache_invalidate("existing_nat_rule_names")

            yield _sse_event({"type": "done", "total": total,
                              "deleted": deleted_count, "failed": failed_count})
        except Exception as e:
            yield _sse_event({"type": "error", "message": str(e)})

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})
