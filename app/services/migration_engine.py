"""Migration engine: maps pfSense aliases to Sophos XGS objects."""

import copy
import ipaddress
import logging
import re
from dataclasses import dataclass, field

import xmltodict

from app.services.sophos_client import _retry_on_rate_limit, get_rule, update_mode

logger = logging.getLogger(__name__)

MAX_SOPHOS_NAME_LENGTH = 60


@dataclass
class PlannedObject:
    sophos_type: str        # ip_host, ip_host_group, fqdn_host, fqdn_host_group, service, service_group
    sophos_name: str
    method: str             # SDK method name
    kwargs: dict
    is_member: bool = False
    exists: bool = False    # member already on Sophos — reuse instead of create
    update: bool = False    # already on Sophos — update it in place (action "update")


@dataclass
class MigrationPlan:
    alias_id: int
    alias_name: str
    alias_type: str
    action: str             # create, update, skip, exists, manual
    reason: str
    objects: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    invalid_entries: list = field(default_factory=list)  # unusable address entries
    drop_invalid: bool = False  # user chose to migrate without invalid entries
    # update: objects created earlier for this alias that the new version no
    # longer uses — [(sophos_name, sophos_type)], removed after the update
    obsolete_objects: list = field(default_factory=list)


@dataclass
class MigrationResult:
    alias_id: int
    success: bool
    status: str             # migrated, failed, skipped
    objects_created: list = field(default_factory=list)
    objects_reused: list = field(default_factory=list)
    objects_updated: list = field(default_factory=list)
    error: str = None


def sanitize_sophos_name(name):
    """Clean a pfSense alias name for Sophos naming rules.

    - Replace spaces with underscores
    - Strip characters not in [a-zA-Z0-9_-]
    - Prefix with pf_ if starts with digit
    - Truncate to 60 characters
    """
    name = name.replace(" ", "_")
    name = re.sub(r"[^a-zA-Z0-9_\-]", "", name)
    if name and name[0].isdigit():
        name = "pf_" + name
    return name[:MAX_SOPHOS_NAME_LENGTH]


def plan_alias_migration(alias_row, existing_names, fqdn_override=None,
                         drop_invalid=False, usage=None):
    """Generate a migration plan for a single pfSense alias.

    Args:
        alias_row: dict from aliases table
        existing_names: dict of sets from get_existing_object_names()
        fqdn_override: optional FQDN string for url/urltable aliases
        drop_invalid: migrate without unusable address entries instead of
            blocking the whole alias
        usage: this alias's entry from build_alias_usage(); used for
            unused-alias warnings and, for port aliases, TCP and/or UDP.
            None = unknown.

    Returns:
        MigrationPlan
    """
    alias_id = alias_row["id"]
    alias_name = alias_row["name"]
    alias_type = alias_row.get("type", "")
    address = alias_row.get("address", "") or ""
    descr = alias_row.get("descr", "") or ""

    plan = MigrationPlan(
        alias_id=alias_id,
        alias_name=alias_name,
        alias_type=alias_type,
        action="create",
        reason="",
        drop_invalid=drop_invalid,
    )

    sophos_name = sanitize_sophos_name(alias_name)
    if not sophos_name:
        plan.action = "skip"
        plan.reason = "Alias name is empty after sanitization"
        return plan

    if not address and alias_type not in ("url", "urltable"):
        plan.action = "skip"
        plan.reason = "No address defined"
        return plan

    # MAC aliases: not supported
    if alias_type == "mac":
        plan.action = "skip"
        plan.reason = "MAC aliases are not supported on Sophos XGS"
        return plan

    # URL/urltable aliases: manual handling
    if alias_type in ("url", "urltable"):
        if fqdn_override:
            plan.action = "create"
            plan.reason = f"Manual FQDN mapping: {fqdn_override}"
            plan.objects.append(PlannedObject(
                sophos_type="fqdn_host",
                sophos_name=sophos_name,
                method="create_fqdn_host",
                kwargs={"name": sophos_name, "fqdn": fqdn_override, "description": descr},
            ))
            _check_duplicate(plan, existing_names, "fqdn_hosts", sophos_name)
            return plan
        else:
            plan.action = "manual"
            plan.reason = "URL alias — enter an FQDN to create, or skip"
            return plan

    # Parse addresses
    addresses = _parse_addresses(address)

    # Host aliases
    if alias_type == "host":
        _plan_host_alias(plan, sophos_name, addresses, descr, existing_names)
    elif alias_type == "network":
        _plan_network_alias(plan, sophos_name, addresses, descr, existing_names)
    elif alias_type == "port":
        _plan_port_alias(plan, sophos_name, addresses, descr, existing_names, usage)
    else:
        plan.action = "skip"
        plan.reason = f"Unknown alias type: {alias_type}"

    if plan.action == "create":
        _mark_existing_members(plan, existing_names)
    if plan.action in ("create", "manual"):
        _add_usage_warnings(plan, usage)

    return plan


# Maps PlannedObject.sophos_type to the get_existing_object_names() category
_EXISTING_CATEGORY = {
    "ip_host": "ip_hosts",
    "ip_host_group": "ip_host_groups",
    "fqdn_host": "fqdn_hosts",
    "fqdn_host_group": "fqdn_host_groups",
    "service": "services",
    "service_group": "service_groups",
}


# PlannedObject.sophos_type -> Sophos XML tag (as stored in sophos_objects)
SOPHOS_TYPE_MAP = {
    "ip_host": "IPHost",
    "ip_host_group": "IPHostGroup",
    "fqdn_host": "FQDNHost",
    "fqdn_host_group": "FQDNHostGroup",
    "service": "Service",
    "service_group": "ServiceGroup",
}


def plan_alias_update(plan, existing_names, tracked_objects, changes=None):
    """Turn a create plan into an update of the alias already on Sophos.

    For an alias whose pfSense config changed after it was migrated. Objects
    that already exist on Sophos are updated in place (so rules using them
    keep working), new members are created, and members created earlier that
    the new version no longer uses are removed afterwards.

    Args:
        plan: MigrationPlan from plan_alias_migration()
        existing_names: dict of sets from get_existing_object_names()
        tracked_objects: [(sophos_name, sophos_type, is_member)] created
            earlier for this alias (sophos_objects)
        changes: optional readable change list for the plan warnings
    """
    if changes:
        plan.warnings.insert(0, "Changed in pfSense since the migration: " + "; ".join(changes))
    if plan.action not in ("create", "exists"):
        # skip/manual: the new version cannot be migrated as is
        if plan.action in ("skip", "manual"):
            plan.reason += " — the old version is still on Sophos; roll it back if it is no longer needed."
        return plan

    primary = next((o for o in plan.objects if not o.is_member), None)
    tracked_primary = next((t for t in tracked_objects if not t[2]), None)
    if primary and tracked_primary and primary.sophos_name.lower() == tracked_primary[0].lower():
        new_type = SOPHOS_TYPE_MAP.get(primary.sophos_type, primary.sophos_type)
        if (new_type, tracked_primary[1]) == ("IPHostGroup", "IPHost") and _as_ip_list(
                plan, primary, tracked_objects, existing_names):
            return plan
        if new_type != tracked_primary[1]:
            plan.action = "manual"
            plan.reason = (
                f"Type changed on pfSense: Sophos has {tracked_primary[1]} '{tracked_primary[0]}', "
                f"the new version needs {new_type}. Sophos cannot change the type of an "
                "object in place — roll it back (remove it from the rules first) and migrate again."
            )
            return plan

    existing_any = 0
    for obj in plan.objects:
        category = _EXISTING_CATEGORY.get(obj.sophos_type)
        existing_lower = {n.lower() for n in existing_names.get(category, set())}
        obj.exists = False
        obj.update = obj.sophos_name.lower() in existing_lower
        existing_any += obj.update

    planned = {(o.sophos_name.lower(), SOPHOS_TYPE_MAP.get(o.sophos_type, o.sophos_type))
               for o in plan.objects}
    plan.obsolete_objects = [(name, sophos_type) for name, sophos_type, _ in tracked_objects
                             if (name.lower(), sophos_type) not in planned]

    # Drop the "member objects already exist" note from the create planning
    plan.warnings = [w for w in plan.warnings
                     if not (isinstance(w, str) and "will be reused" in w)]

    if not existing_any:
        plan.action = "create"
        plan.reason = "Not found on Sophos — will be created again. " + plan.reason
        return plan

    n_update = sum(o.update for o in plan.objects)
    n_create = len(plan.objects) - n_update
    parts = [f"{n_update} updated"]
    if n_create:
        parts.append(f"{n_create} created")
    if plan.obsolete_objects:
        parts.append(f"{len(plan.obsolete_objects)} removed")
    plan.action = "update"
    plan.reason = f"Update on Sophos: {', '.join(parts)}"
    if plan.obsolete_objects:
        plan.warnings.append(
            "No longer used by this alias, removed after the update: "
            + ", ".join(n for n, _ in plan.obsolete_objects))
    return plan


def _as_ip_list(plan, group, tracked_objects, existing_names):
    """Update an IP host that became a group in pfSense to an IP list instead.

    Sophos cannot turn an IPHost into an IPHostGroup, but an IPHost can hold
    a list of addresses (HostType IPList). Keeping the object and its name
    means the rules using it keep working. Only for plain IP addresses.
    Returns True when the plan was converted.
    """
    members = [o for o in plan.objects if o.is_member]
    ips = [o.kwargs.get("ip_address") for o in members]
    if not members or any(o.sophos_type != "ip_host" or o.kwargs.get("host_type") != "IP"
                          or not _is_ip_address(ips[i] or "") for i, o in enumerate(members)):
        return False
    if group.sophos_name.lower() not in {n.lower() for n in existing_names.get("ip_hosts", set())}:
        return False
    plan.objects = [PlannedObject(
        sophos_type="ip_host",
        sophos_name=group.sophos_name,
        method=IP_LIST_METHOD,
        kwargs={"name": group.sophos_name, "ip_addresses": ips},
        update=True,
    )]
    planned = group.sophos_name.lower()
    plan.obsolete_objects = [(name, sophos_type) for name, sophos_type, _ in tracked_objects
                             if name.lower() != planned]
    plan.action = "update"
    plan.reason = (f"Update on Sophos: IP host becomes an IP list with {len(ips)} addresses "
                   "(same object, rules using it keep working)")
    plan.warnings = [w for w in plan.warnings
                     if not (isinstance(w, str) and "will be reused" in w)]
    return True


# PlannedObject.method for an IPHost of type IPList (no SDK method for it)
IP_LIST_METHOD = "update_ip_list"


def _ip_list_xml(name, ip_addresses):
    """IPHost XML of type IPList (comma-separated addresses)."""
    return (f"<IPHost><Name>{_xml_escape(name)}</Name><IPFamily>IPv4</IPFamily>"
            f"<HostType>IPList</HostType>"
            f"<ListOfIPAddresses>{_xml_escape(','.join(ip_addresses))}</ListOfIPAddresses>"
            f"</IPHost>")


def _mark_existing_members(plan, existing_names):
    """Flag member objects that already exist on Sophos so they are reused.

    This makes a retry after a partial failure possible: members created by
    the earlier attempt are not created again (which Sophos would reject).
    """
    reused = []
    for obj in plan.objects:
        if not obj.is_member:
            continue
        category = _EXISTING_CATEGORY.get(obj.sophos_type)
        existing_lower = {n.lower() for n in existing_names.get(category, set())}
        if obj.sophos_name.lower() in existing_lower:
            obj.exists = True
            reused.append(obj.sophos_name)
    if reused:
        plan.warnings.append(
            f"{len(reused)} member object(s) already exist on Sophos and will be "
            f"reused (probably from an earlier partial migration): {', '.join(reused)}. "
            "Verify they hold the expected address."
        )


def _plan_host_alias(plan, sophos_name, addresses, descr, existing_names):
    """Plan migration for a host-type alias."""
    ips = []
    fqdns = []
    nested = []
    invalid = []

    for addr in addresses:
        if _is_ip_address(addr):
            ips.append(addr)
        elif _is_cidr(addr):
            # Host alias containing a network — treat as IP host with network type.
            # Normalize to the network address: Sophos rejects host bits.
            parsed = _parse_network(addr)
            if parsed is None:
                invalid.append(addr)
                continue
            normalized = parsed[2]
            if normalized != addr:
                plan.warnings.append(
                    f"Normalized {addr} to network address {normalized}")
            ips.append(normalized)
        elif _looks_like_fqdn(addr):
            fqdns.append(addr)
        else:
            nested.append(addr)

    if invalid and _mark_invalid(plan, invalid):
        return

    if nested:
        plan.warnings.append(
            f"Contains references to other aliases: {', '.join(nested)}. "
            "Migrate those aliases first."
        )

    total_items = len(ips) + len(fqdns)

    if total_items == 0 and not nested:
        plan.action = "skip"
        plan.reason = "No valid addresses found"
        return

    if total_items == 1 and not nested:
        # Single address — create one object
        if ips:
            addr = ips[0]
            if _is_cidr(addr):
                ip, bits = addr.split("/")
                mask = _cidr_to_mask(int(bits))
                plan.objects.append(PlannedObject(
                    sophos_type="ip_host",
                    sophos_name=sophos_name,
                    method="create_ip_host",
                    kwargs={"name": sophos_name, "ip_address": ip, "mask": mask, "host_type": "Network"},
                ))
                _check_duplicate(plan, existing_names, "ip_hosts", sophos_name)
            else:
                plan.objects.append(PlannedObject(
                    sophos_type="ip_host",
                    sophos_name=sophos_name,
                    method="create_ip_host",
                    kwargs={"name": sophos_name, "ip_address": addr, "host_type": "IP"},
                ))
                _check_duplicate(plan, existing_names, "ip_hosts", sophos_name)
        else:
            plan.objects.append(PlannedObject(
                sophos_type="fqdn_host",
                sophos_name=sophos_name,
                method="create_fqdn_host",
                kwargs={"name": sophos_name, "fqdn": fqdns[0], "description": descr},
            ))
            _check_duplicate(plan, existing_names, "fqdn_hosts", sophos_name)
        plan.reason = "Single host object"
        return

    # Multiple addresses — create individual objects + group.
    # Sophos keeps IP hosts and FQDN hosts in separate group types, so an
    # alias mixing both cannot become one group (rules reference one name).
    if ips and fqdns:
        plan.action = "manual"
        plan.reason = (
            f"Mixes {len(ips)} IP address(es) and {len(fqdns)} FQDN(s). Sophos cannot "
            "put IP hosts and FQDN hosts in one group — split the alias in pfSense "
            "and re-import, or skip it."
        )
        return

    member_names = []

    for i, addr in enumerate(ips, 1):
        member_name = _member_name(sophos_name, i, len(ips) + len(fqdns))
        if _is_cidr(addr):
            ip, bits = addr.split("/")
            mask = _cidr_to_mask(int(bits))
            plan.objects.append(PlannedObject(
                sophos_type="ip_host",
                sophos_name=member_name,
                method="create_ip_host",
                kwargs={"name": member_name, "ip_address": ip, "mask": mask, "host_type": "Network"},
                is_member=True,
            ))
        else:
            plan.objects.append(PlannedObject(
                sophos_type="ip_host",
                sophos_name=member_name,
                method="create_ip_host",
                kwargs={"name": member_name, "ip_address": addr, "host_type": "IP"},
                is_member=True,
            ))
        member_names.append(member_name)

    for i, fqdn in enumerate(fqdns, len(ips) + 1):
        member_name = _member_name(sophos_name, i, len(ips) + len(fqdns))
        plan.objects.append(PlannedObject(
            sophos_type="fqdn_host",
            sophos_name=member_name,
            method="create_fqdn_host",
            kwargs={"name": member_name, "fqdn": fqdn, "description": descr},
            is_member=True,
        ))
        member_names.append(member_name)

    # Create the group
    if fqdns:
        plan.objects.append(PlannedObject(
            sophos_type="fqdn_host_group",
            sophos_name=sophos_name,
            method="create_fqdn_hostgroup",
            kwargs={"name": sophos_name, "fqdn_host_list": member_names,
                    "description": descr},
        ))
        _check_duplicate(plan, existing_names, "fqdn_host_groups", sophos_name)
        if plan.action == "create":
            plan.reason = f"FQDN host group with {len(member_names)} members"
        return

    plan.objects.append(PlannedObject(
        sophos_type="ip_host_group",
        sophos_name=sophos_name,
        method="create_ip_hostgroup",
        kwargs={"name": sophos_name, "host_list": member_names, "description": descr},
    ))
    _check_duplicate(plan, existing_names, "ip_host_groups", sophos_name)
    if plan.action == "create":
        plan.reason = f"Host group with {len(member_names)} members"


def _plan_network_alias(plan, sophos_name, addresses, descr, existing_names):
    """Plan migration for a network-type alias."""
    networks = []       # (ip, mask), normalized and de-duplicated
    seen = set()
    invalid = []

    for addr in addresses:
        parsed = _parse_network(addr)
        if parsed is None:
            invalid.append(addr)
            continue
        ip, mask, normalized = parsed
        if "/" not in addr:
            plan.warnings.append(f"Network without CIDR notation, using /32: {addr}")
        elif normalized != addr:
            # pfSense accepts host bits (e.g. 10.0.0.5/24) and uses the whole
            # network; Sophos rejects them, so send the network address.
            plan.warnings.append(f"Normalized {addr} to network address {normalized}")
        if normalized in seen:
            plan.warnings.append(f"Duplicate entry removed: {addr}")
            continue
        seen.add(normalized)
        networks.append((ip, mask))

    if invalid and _mark_invalid(plan, invalid):
        return

    if not networks:
        plan.action = "skip"
        plan.reason = "No valid addresses found"
        return

    if len(networks) == 1:
        ip, mask = networks[0]
        plan.objects.append(PlannedObject(
            sophos_type="ip_host",
            sophos_name=sophos_name,
            method="create_ip_host",
            kwargs={"name": sophos_name, "ip_address": ip, "mask": mask, "host_type": "Network"},
        ))
        _check_duplicate(plan, existing_names, "ip_hosts", sophos_name)
        plan.reason = "Single network object"
        return

    # Multiple networks — individual hosts + group
    member_names = []
    for i, (ip, mask) in enumerate(networks, 1):
        member_name = _member_name(sophos_name, i, len(networks))
        plan.objects.append(PlannedObject(
            sophos_type="ip_host",
            sophos_name=member_name,
            method="create_ip_host",
            kwargs={"name": member_name, "ip_address": ip, "mask": mask, "host_type": "Network"},
            is_member=True,
        ))
        member_names.append(member_name)

    plan.objects.append(PlannedObject(
        sophos_type="ip_host_group",
        sophos_name=sophos_name,
        method="create_ip_hostgroup",
        kwargs={"name": sophos_name, "host_list": member_names, "description": descr},
    ))
    _check_duplicate(plan, existing_names, "ip_host_groups", sophos_name)
    plan.reason = f"Network group with {len(member_names)} members"


def _plan_port_alias(plan, sophos_name, addresses, descr, existing_names, port_usage=None):
    """Plan migration for a port-type alias.

    pfSense port aliases carry no protocol; the rules using them do. The
    protocols come from port_usage (see build_alias_usage).
    """
    protocols, proto_note = _port_alias_protocols(plan, port_usage)

    def service_list(port):
        return [{"dst_port": port, "protocol": proto} for proto in protocols]

    if len(addresses) == 1:
        port = addresses[0]
        plan.objects.append(PlannedObject(
            sophos_type="service",
            sophos_name=sophos_name,
            method="create_service",
            kwargs={
                "name": sophos_name,
                "service_type": "TCPorUDP",
                "service_list": service_list(port),
            },
        ))
        _check_duplicate(plan, existing_names, "services", sophos_name)
        if plan.action == "create":
            plan.reason = f"Single service ({proto_note})"
        return

    # Multiple ports — individual services + group
    member_names = []
    for i, port in enumerate(addresses, 1):
        member_name = _member_name(sophos_name, i, len(addresses))
        plan.objects.append(PlannedObject(
            sophos_type="service",
            sophos_name=member_name,
            method="create_service",
            kwargs={
                "name": member_name,
                "service_type": "TCPorUDP",
                "service_list": service_list(port),
            },
            is_member=True,
        ))
        member_names.append(member_name)

    plan.objects.append(PlannedObject(
        sophos_type="service_group",
        sophos_name=sophos_name,
        method="create_service_group",
        kwargs={"name": sophos_name, "service_list": member_names, "description": descr},
    ))
    _check_duplicate(plan, existing_names, "service_groups", sophos_name)
    if plan.action == "create":
        plan.reason = f"Service group with {len(member_names)} members ({proto_note})"


# pfSense rule protocol -> Sophos service protocols
_PF_PORT_PROTOCOLS = {
    "tcp": {"TCP"},
    "udp": {"UDP"},
    "tcp/udp": {"TCP", "UDP"},
}


def _port_alias_protocols(plan, usage):
    """Pick the Sophos protocols for a port alias from its rule usage.

    Returns (sorted list of protocols, short note for the plan reason).
    Adds a warning when the protocol could not be derived.
    """
    if usage is None:
        plan.warnings.append(
            "Port aliases default to TCP protocol. If UDP is also needed, "
            "create the services manually on Sophos."
        )
        return ["TCP"], "TCP, default"
    rule_count = len(usage["rules"])
    if rule_count == 0:
        plan.warnings.append(
            "Not used by any firewall or NAT rule in the pfSense config — "
            "defaulting to TCP. Consider skipping this alias."
        )
        return ["TCP"], "TCP, default — unused"
    if not usage["protocols"]:
        plan.warnings.append(
            f"Used by {rule_count} rule(s), but none of them specifies TCP or UDP — "
            "defaulting to TCP. Check the rules on pfSense."
        )
        return ["TCP"], "TCP, default"
    protocols = sorted(usage["protocols"])
    return protocols, f"{' + '.join(protocols)}, from {rule_count} rule(s)"


# Rule columns that can reference an alias, per rule kind
_ALIAS_REF_COLUMNS = {
    "fw": ("source_value", "destination_value", "source_port", "destination_port"),
    "nat": ("source_value", "destination_value", "source_port", "destination_port",
            "target", "local_port"),
}


def build_alias_usage(aliases, fw_rules, nat_rules):
    """Find which firewall and NAT rules use each alias.

    Follows nesting: an alias listed inside another alias inherits the usage
    of that parent. For port aliases it also collects the rule protocols.

    Returns:
        {alias_name: {
            "rules": {(kind, rule_id)},        # all referencing rules
            "active_rules": {(kind, rule_id)}, # enabled ones only
            "protocols": {"TCP", "UDP"},       # from the rules' protocol
        }}
    """
    by_name = {a["name"]: a for a in aliases}
    usage = {name: {"rules": set(), "active_rules": set(), "protocols": set()}
             for name in by_name}

    def scan(rules, kind):
        for rule in rules:
            key = (kind, rule.get("id"))
            active = str(rule.get("disabled") or "0") in ("0", "", "False")
            protos = _PF_PORT_PROTOCOLS.get((rule.get("protocol") or "").lower(), set())
            for col in _ALIAS_REF_COLUMNS[kind]:
                value = (rule.get(col) or "").strip()
                if value in usage:
                    entry = usage[value]
                    entry["rules"].add(key)
                    if active:
                        entry["active_rules"].add(key)
                    if col.endswith("_port"):
                        entry["protocols"] |= protos

    scan(fw_rules, "fw")
    scan(nat_rules, "nat")

    # Propagate usage from a parent alias to the aliases nested in it
    changed = True
    while changed:
        changed = False
        for parent_name, parent in by_name.items():
            for child in _parse_addresses(parent.get("address") or ""):
                if child not in usage or child == parent_name:
                    continue
                for k in ("rules", "active_rules", "protocols"):
                    before = len(usage[child][k])
                    usage[child][k] |= usage[parent_name][k]
                    changed |= len(usage[child][k]) != before
    return usage


def alias_usage_summary(usage):
    """Short display info for one alias's usage entry (for the aliases page)."""
    if usage is None:
        return {"label": "", "sort": -1, "state": "unknown"}
    active = usage["active_rules"]
    fw = sum(1 for kind, _ in active if kind == "fw")
    nat = sum(1 for kind, _ in active if kind == "nat")
    if not usage["rules"]:
        return {"label": "unused", "sort": 0, "state": "unused"}
    if not active:
        return {"label": f"disabled only ({len(usage['rules'])})", "sort": 0,
                "state": "disabled"}
    parts = []
    if fw:
        parts.append(f"{fw} FW")
    if nat:
        parts.append(f"{nat} NAT")
    return {"label": " · ".join(parts), "sort": fw + nat, "state": "used"}


def _add_usage_warnings(plan, usage):
    """Warn in the dry run when an alias is unused or only in disabled rules."""
    if usage is None:
        return
    if not usage["rules"]:
        # Port aliases already get this warning from _port_alias_protocols
        if plan.alias_type != "port":
            plan.warnings.append(
                "Not used by any firewall or NAT rule in the pfSense config — "
                "consider skipping this alias."
            )
    elif not usage["active_rules"]:
        plan.warnings.append(
            f"Only used by {len(usage['rules'])} disabled rule(s) — "
            "consider skipping this alias."
        )


def execute_alias_migration(client, plan):
    """Execute a migration plan by calling Sophos SDK methods.

    Args:
        client: SophosFirewall SDK client
        plan: MigrationPlan with action="create"

    Returns:
        MigrationResult
    """
    if plan.action not in ("create", "update"):
        return MigrationResult(
            alias_id=plan.alias_id,
            success=plan.action == "exists",
            status="migrated" if plan.action == "exists" else "skipped",
            error=None if plan.action == "exists" else plan.reason,
        )

    created = []
    reused = []
    updated = []
    try:
        for obj in plan.objects:
            if obj.exists:
                reused.append(obj.sophos_name)
                logger.info("Reusing existing %s: %s", obj.sophos_type, obj.sophos_name)
                continue
            if obj.method == IP_LIST_METHOD:
                _retry_on_rate_limit(
                    client.submit_xml,
                    _ip_list_xml(obj.kwargs["name"], obj.kwargs["ip_addresses"]),
                    set_operation="update")
                updated.append(obj.sophos_name)
                logger.info("Updated %s to IP list: %s", obj.sophos_type, obj.sophos_name)
                continue
            method = getattr(client, obj.method)
            if obj.update:
                with update_mode(client):
                    _retry_on_rate_limit(method, **obj.kwargs)
                updated.append(obj.sophos_name)
                logger.info("Updated %s: %s", obj.sophos_type, obj.sophos_name)
                continue
            _retry_on_rate_limit(method, **obj.kwargs)
            created.append(obj.sophos_name)
            logger.info("Created %s: %s", obj.sophos_type, obj.sophos_name)

        return MigrationResult(
            alias_id=plan.alias_id,
            success=True,
            status="migrated",
            objects_created=created,
            objects_reused=reused,
            objects_updated=updated,
        )
    except Exception as e:
        logger.error("Migration failed for alias %s: %s", plan.alias_name, e)
        error_msg = str(e)
        done = created + updated
        if done:
            error_msg = f"Partial failure — created/updated {', '.join(done)} before error: {e}"
        return MigrationResult(
            alias_id=plan.alias_id,
            # An update that fails leaves the old version on Sophos: keep 'changed'
            success=False,
            status="failed" if plan.action == "create" else "changed",
            objects_created=created,
            objects_reused=reused,
            objects_updated=updated,
            error=error_msg,
        )


def plan_to_dict(plan):
    """Serialize a MigrationPlan to a JSON-safe dict."""
    return {
        "alias_id": plan.alias_id,
        "alias_name": plan.alias_name,
        "alias_type": plan.alias_type,
        "action": plan.action,
        "reason": plan.reason,
        "warnings": plan.warnings,
        "invalid_entries": plan.invalid_entries,
        "drop_invalid": plan.drop_invalid,
        "obsolete_objects": [{"sophos_name": n, "sophos_type": t} for n, t in plan.obsolete_objects],
        "objects": [
            {
                "sophos_type": obj.sophos_type,
                "sophos_name": obj.sophos_name,
                "method": obj.method,
                "is_member": obj.is_member,
                "exists": obj.exists,
                "update": obj.update,
            }
            for obj in plan.objects
        ],
    }


def result_to_dict(result):
    """Serialize a MigrationResult to a JSON-safe dict."""
    return {
        "alias_id": result.alias_id,
        "success": result.success,
        "status": result.status,
        "objects_created": result.objects_created,
        "objects_reused": result.objects_reused,
        "objects_updated": result.objects_updated,
        "error": result.error,
    }


# --- Helpers ---

def _parse_addresses(address_str):
    """Split comma-separated address string, trim whitespace, filter empty."""
    if not address_str:
        return []
    return [a.strip() for a in address_str.split(" ") if a.strip()]


def _is_ip_address(value):
    """Check if value is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _is_cidr(value):
    """Check if value is a valid CIDR notation (e.g. 10.0.0.0/24)."""
    try:
        ipaddress.ip_network(value, strict=False)
        return "/" in value
    except ValueError:
        return False


def _looks_like_fqdn(value):
    """Check if value looks like a domain name."""
    return bool(re.match(r"^[a-zA-Z0-9]([a-zA-Z0-9\-]*\.)+[a-zA-Z]{2,}$", value))


def _parse_network(value):
    """Parse an IPv4 address or network, normalizing host bits away.

    Returns (network_ip, dotted_mask, "network/prefix") or None if the value
    is not a valid IPv4 address/network (typos, IPv6, FQDNs, alias names).
    A bare IP is treated as /32.
    """
    try:
        net = ipaddress.IPv4Network(value, strict=False)
    except ValueError:
        return None
    return str(net.network_address), str(net.netmask), net.with_prefixlen


def _mark_invalid(plan, invalid):
    """Handle unusable address entries.

    Blocks the alias (action "manual") unless the user chose to drop the
    invalid entries. Returns True when the alias is blocked.
    """
    plan.invalid_entries = list(invalid)
    if plan.drop_invalid:
        plan.warnings.append(
            f"NOT migrated — invalid or unsupported address(es) dropped: "
            f"{', '.join(invalid)}. Traffic to/from these addresses will not "
            "match this object on Sophos; add them manually if needed."
        )
        return False
    plan.action = "manual"
    plan.reason = (
        f"Invalid or unsupported address(es): {', '.join(invalid)}. "
        "Correct them in the pfSense config and re-import, migrate without "
        "them, or skip this alias."
    )
    return True


def _cidr_to_mask(bits):
    """Convert CIDR prefix length to dotted decimal netmask."""
    mask = (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF
    return f"{(mask >> 24) & 0xFF}.{(mask >> 16) & 0xFF}.{(mask >> 8) & 0xFF}.{mask & 0xFF}"


def _member_name(base_name, index, total):
    """Generate a member name for multi-address aliases."""
    if total <= 1:
        return base_name
    return f"{base_name}_{index}"[:MAX_SOPHOS_NAME_LENGTH]


# --- Firewall Rule Migration ---


@dataclass
class PlannedRule:
    rule_id: int
    rule_name: str
    pf_description: str
    action: str             # create, update, skip, exists
    reason: str
    rule_params: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)
    update_target: str = None   # update: name of the rule on Sophos


@dataclass
class RuleMigrationResult:
    rule_id: int
    success: bool
    status: str             # migrated, failed, skipped, changed (update failed)
    rule_name: str = None
    error: str = None
    replaced_name: str = None   # update with a new name: the old rule's name


def plan_fwrule_migration(rule_row, zone_mappings, network_mappings,
                          existing_rule_names, existing_services,
                          migrated_alias_names, existing_object_names,
                          prev_rule_name=None, dst_zone_override=None,
                          dst_network_override=None, nat_destination=None,
                          sophos_ip_lookup=None, public_ip_mappings=None,
                          nat_rule=None, update_target=None, changes=None):
    """Generate a migration plan for a single pfSense firewall rule.

    Args:
        rule_row: dict from firewall_rules table
        zone_mappings: dict {pfsense_interface: sophos_zone}
        network_mappings: dict {pfsense_value: sophos_object}
        existing_rule_names: set of existing Sophos FW rule names
        existing_services: list of service dicts with details
        migrated_alias_names: set of alias names migrated to Sophos
        existing_object_names: dict of sets from get_existing_object_names()
        prev_rule_name: Sophos name of previously planned rule (for ordering)
        dst_zone_override: optional Sophos zone name for destination (bulk override)
        dst_network_override: optional Sophos object name for destination network (bulk override)
        nat_destination: optional NAT rule destination_value (public IP for port forwards)
        sophos_ip_lookup: optional dict {ip: "#InterfaceName"} for matching raw IPs to Sophos interfaces
        public_ip_mappings: optional dict {public_ip: sophos_object} set on the
            NAT page; used for the NAT destination of port-forward rules
        nat_rule: optional linked NAT rule {"protocol", "destination_port",
            "local_port"}; its public port becomes the service (see
            fw_rule_service_spec)
        update_target: for a rule changed in pfSense after its migration, the
            name of the rule on Sophos: the plan updates it (action "update")
        changes: optional readable change list for the plan warnings

    Returns:
        PlannedRule
    """
    rule_id = rule_row["id"]
    descr = rule_row.get("descr") or ""
    tracker = rule_row.get("tracker") or str(rule_id)

    plan = PlannedRule(
        rule_id=rule_id,
        rule_name="",
        pf_description=descr,
        action="create",
        reason="",
    )

    # Generate Sophos name
    name_base = descr if descr else f"pf_rule_{tracker}"
    sophos_name = sanitize_sophos_name(name_base)
    if not sophos_name:
        sophos_name = f"pf_rule_{rule_id}"
    plan.rule_name = sophos_name
    if changes:
        plan.warnings.append({"level": "orange", "text":
            "Changed in pfSense since the migration: " + "; ".join(changes)})

    # Check duplicate
    if _duplicate_rule_name(plan, sophos_name, existing_rule_names, update_target):
        return plan

    # Resolve source zone
    interface = rule_row.get("interface") or ""
    src_zone = zone_mappings.get(interface)
    if not src_zone:
        plan.action = "skip"
        plan.reason = f"Unmapped interface: '{interface}'. Configure zone mapping first."
        plan.warnings.append({"level": "red", "text": f"pfSense interface '{interface}' has no zone mapping"})
        return plan

    # Destination zone: use override if provided, else default to Any
    dst_zone = dst_zone_override or "Any"
    if not dst_zone_override:
        plan.warnings.append({"level": "orange", "text": "Destination zone set to 'Any' — select a destination zone or verify on Sophos after migration", "acknowledgeable": True})

    # Resolve source network
    src_networks, src_warnings = _resolve_network(
        rule_row.get("source_type", ""),
        rule_row.get("source_value", ""),
        rule_row.get("source_not", 0),
        network_mappings, migrated_alias_names, existing_object_names,
        sophos_ip_lookup=sophos_ip_lookup,
    )
    plan.warnings.extend(src_warnings)

    # Resolve destination network: priority is UI override > NAT destination > rule's own destination
    if dst_network_override:
        dst_networks = [dst_network_override]
        dst_warnings = []
    elif nat_destination and public_ip_mappings and nat_destination in public_ip_mappings:
        dst_networks = [public_ip_mappings[nat_destination]]
        dst_warnings = []
        plan.warnings.append({"level": "green", "text":
            f"NAT destination '{nat_destination}' → {dst_networks[0]} (public IP mapping)"})
    elif nat_destination:
        # NAT-linked rule: use NAT dest address (public IP) as dst_network
        dst_networks, dst_warnings = _resolve_network(
            "address", nat_destination, 0,
            network_mappings, migrated_alias_names, existing_object_names,
            sophos_ip_lookup=sophos_ip_lookup,
        )
        # Check if IP was matched to a Sophos interface (green) or left as raw (red)
        matched_iface = any(
            isinstance(w, dict) and w.get("level") == "green" and "Matched IP" in w.get("text", "")
            for w in dst_warnings
        )
        if matched_iface:
            # Merge NAT dest + matched interface into one green warning
            iface_warning = next(w for w in dst_warnings if isinstance(w, dict) and "Matched IP" in w.get("text", ""))
            dst_warnings = [w for w in dst_warnings if w is not iface_warning]
            plan.warnings.append({"level": "green", "text": f"NAT destination '{nat_destination}' → {dst_networks[0]} (port forward public IP)"})
        else:
            plan.warnings.append(
                {"level": "orange", "text": f"Using NAT destination '{nat_destination}' as Dst Network (port forward public IP)"}
            )
    else:
        dst_networks, dst_warnings = _resolve_network(
            rule_row.get("destination_type", ""),
            rule_row.get("destination_value", ""),
            rule_row.get("destination_not", 0),
            network_mappings, migrated_alias_names, existing_object_names,
            sophos_ip_lookup=sophos_ip_lookup,
        )
    plan.warnings.extend(dst_warnings)

    # Resolve service: dst_port should map to a Sophos service.
    # Port-forward rules use the NAT rule's public port (see fw_rule_service_spec).
    protocol, dst_port = fw_rule_service_spec(rule_row, nat_rule)
    pf_port = rule_row.get("destination_port") or ""
    if nat_rule and dst_port and dst_port != pf_port:
        plan.warnings.append({"level": "green", "text":
            f"Service uses public port {dst_port} from the NAT rule "
            f"(pfSense rule matches internal port {pf_port or 'any'} after NAT)"})
    missing_service_info = None
    service_list = _resolve_service(protocol, dst_port, existing_services, migrated_alias_names)
    if service_list is None:
        # Build proposed service names for auto-creation
        proposed = _propose_services(protocol, dst_port)
        plan.warnings.append({"level": "red", "text":
            f"No matching Sophos service for {protocol}/{dst_port}. "
            "Create the service on Sophos first, then retry."
        })
        missing_service_info = {
            "protocol": protocol,
            "port": dst_port,
            "proposed": proposed,
        }
        service_list = []

    # Check for schedule
    raw_xml = rule_row.get("raw_xml") or ""
    if "<sched>" in raw_xml:
        plan.warnings.append({"level": "orange", "text": "Rule has a schedule in pfSense. Schedules are not migrated — configure manually on Sophos."})

    # Map action
    pf_type = rule_row.get("type") or "pass"
    sophos_action = "Accept" if pf_type == "pass" else "Drop"

    # Map status
    disabled = rule_row.get("disabled", 0)
    sophos_status = "Disable" if disabled else "Enable"

    # Map logging
    log_enabled = rule_row.get("log", 0)
    sophos_log = "Enable" if log_enabled else "Disable"

    # Build rule_params (Position/After must be capitalized per SDK template)
    rule_params = {
        "rulename": sophos_name,
        "status": sophos_status,
        "position": "After" if prev_rule_name else "Bottom",
        "action": sophos_action,
        "description": descr[:200],
        "log": sophos_log,
        "src_zones": [src_zone],
        "dst_zones": [dst_zone],
        "src_networks": src_networks,
        "dst_networks": dst_networks,
        "service_list": service_list,
    }
    if prev_rule_name:
        rule_params["after_rulename"] = prev_rule_name
    if missing_service_info:
        rule_params["_missing_service"] = missing_service_info
    if not dst_zone_override:
        rule_params["_dst_zone_default"] = True

    plan.rule_params = rule_params
    plan.reason = f"Create rule: {sophos_action} from {src_zone} to {dst_zone}"

    if disabled:
        plan.warnings.append({"level": "green", "text": "Rule is disabled in pfSense — will be created as disabled on Sophos"})

    if update_target:
        _as_rule_update(plan, update_target, ("position", "after_rulename", "before_rulename"))
        if plan.action == "update" and not dst_zone_override:
            # The zone chosen at migration time stays (see _merge_fwrule)
            plan.warnings = [w for w in plan.warnings
                             if not (isinstance(w, dict) and w.get("acknowledgeable"))]
            plan.warnings.append({"level": "green", "text":
                "Destination zone: keeps the zone set on Sophos (select one to change it)"})
            plan.rule_params["dst_zones"] = ["(keep current)"]
            plan.reason = plan.reason.replace(" to Any", " (destination zone unchanged)")
    return plan


def _duplicate_rule_name(plan, sophos_name, existing_names, update_target):
    """Stop the plan when its rule name is taken on Sophos. Returns True if so.

    For an update the rule's own (old) name is not a clash; a new name that
    another Sophos rule already uses is.
    """
    existing_lower = {n.lower() for n in existing_names}
    if sophos_name.lower() not in existing_lower:
        return False
    if update_target is None:
        plan.action = "exists"
        plan.reason = f"Rule '{sophos_name}' already exists on Sophos"
        return True
    if sophos_name.lower() == update_target.lower():
        return False
    plan.action = "skip"
    plan.reason = (f"Renamed in pfSense to '{sophos_name}', but another Sophos rule already "
                   f"has that name. The old version '{update_target}' is still on Sophos.")
    return True


def _as_rule_update(plan, update_target, position_keys):
    """Turn a create plan for a firewall/NAT rule into an update on Sophos.

    The rule keeps its current place in the Sophos rule order: the position
    is read from Sophos at execution time, so it is left out of the plan.
    """
    if plan.action != "create":
        if plan.action == "skip":
            plan.reason += f" — the old version '{update_target}' is still on Sophos."
        return
    plan.action = "update"
    plan.update_target = update_target
    for key in position_keys:
        plan.rule_params.pop(key, None)
    plan.reason = "Update on Sophos: " + plan.reason.split(": ", 1)[-1]
    if plan.rule_name.lower() != update_target.lower():
        plan.warnings.append({"level": "orange", "text":
            f"Renamed in pfSense: the new rule '{plan.rule_name}' is placed right after "
            f"'{update_target}', which is then deleted"})
    else:
        plan.warnings.append({"level": "green", "text":
            "Keeps its position in the Sophos rule order and the settings made on Sophos"})


def _sophos_list(child_tag, values, any_means_empty=True):
    """{child_tag: values} for a Sophos list element, or None for none/'Any'."""
    values = [v for v in (values or []) if v]
    if not values or (any_means_empty and "Any" in values):
        return None
    return {child_tag: values[0] if len(values) == 1 else values}


def _merge_ordered(data, updates, order):
    """Apply updates to a Sophos element dict, keeping element order.

    A None value removes the element. A new element is placed after the
    element that precedes it in `order` (the SDK template order).
    """
    result = dict(data)
    for key, value in updates.items():
        if value is None:
            result.pop(key, None)
        else:
            result[key] = value
    rank = {k: i for i, k in enumerate(order)}
    keys = [k for k in data if k in result]
    for key in result:
        if key in keys:
            continue
        pos = len(keys)
        if key in rank:
            # after the last existing key that comes before it in the template
            for i, existing in enumerate(keys):
                if existing in rank and rank[existing] > rank[key]:
                    pos = i
                    break
        keys.insert(pos, key)
    return {k: result[k] for k in keys}


_FW_POLICY_ORDER = [
    "Action", "LogTraffic", "SkipLocalDestined", "SourceZones", "DestinationZones",
    "Schedule", "SourceNetworks", "DestinationNetworks", "Services",
]

_NAT_ORDER = [
    "Name", "Description", "IPFamily", "Status", "Position", "After", "Before",
    "LinkedFirewallrule", "OriginalDestinationNetworks", "TranslatedDestination",
    "OriginalServices", "TranslatedService",
]


def _merge_fwrule(data, params):
    """Put the pfSense-derived fields of a rule plan into the Sophos rule.

    Everything else (security features, schedule, a destination zone chosen
    at migration time) stays as it is on Sophos.
    """
    data["Description"] = params.get("description", "")
    data["Status"] = params.get("status", "Enable")
    updates = {
        "Action": params.get("action"),
        "LogTraffic": params.get("log"),
        "SourceZones": _sophos_list("Zone", params.get("src_zones")),
        "SourceNetworks": _sophos_list("Network", params.get("src_networks")),
        "DestinationNetworks": _sophos_list("Network", params.get("dst_networks")),
        "Services": _sophos_list("Service", params.get("service_list")),
    }
    if not params.get("_dst_zone_default"):
        updates["DestinationZones"] = _sophos_list("Zone", params.get("dst_zones"))
    data["NetworkPolicy"] = _merge_ordered(data.get("NetworkPolicy") or {}, updates,
                                           _FW_POLICY_ORDER)
    return data


def _merge_natrule(data, params):
    """Put the pfSense-derived fields of a NAT plan into the Sophos NAT rule."""
    orig_svc = params.get("original_service")
    updates = {
        "Description": params.get("description", ""),
        "IPFamily": params.get("ip_family", "IPv4"),
        "Status": params.get("status", "Enable"),
        "OriginalDestinationNetworks": _sophos_list(
            "Network", [params.get("original_destination")], any_means_empty=False),
        "TranslatedDestination": params.get("translated_destination") or "",
        "OriginalServices": {"Service": orig_svc} if orig_svc else None,
        "TranslatedService": params.get("translated_service") or "Original",
    }
    return _merge_ordered(data, updates, _NAT_ORDER)


def _update_rule_on_sophos(client, plan, xml_tag, merge):
    """Update a firewall/NAT rule on Sophos (read, change, write back).

    Only the fields that come from pfSense change; the rule keeps its
    position and any settings made on Sophos. When the rule was renamed in
    pfSense (Sophos cannot rename), a copy with the new name is added right
    after the old rule, and the old rule is deleted.

    Returns:
        (replaced_name or None, warning or None)
    """
    old = plan.update_target
    existing = get_rule(client, xml_tag, old)
    if existing is None:
        raise RuntimeError(f"Rule '{old}' not found on Sophos — reset it to pending "
                           "and migrate it again")
    data = merge(copy.deepcopy(existing), plan.rule_params)
    data.pop("@transactionid", None)
    renamed = plan.rule_name.lower() != old.lower()
    if renamed:
        data["Name"] = plan.rule_name
        data.pop("Before", None)
        data.pop("After", None)
        data["Position"] = "After"
        # <After> goes right after <Position>
        keys = list(data)
        at = keys.index("Position") + 1
        data = {k: data[k] for k in keys[:at]} | {"After": {"Name": old}} | {
            k: data[k] for k in keys[at:]}
    xml = xmltodict.unparse({xml_tag: data}, full_document=False)
    _retry_on_rate_limit(client.submit_xml, xml, set_operation="add" if renamed else "update")
    if not renamed:
        return None, None
    try:
        _retry_on_rate_limit(client.remove, xml_tag, old)
    except Exception as e:  # new rule is in place; the old one must go by hand
        return old, f"New rule created, but the old rule '{old}' could not be deleted: {e}"
    return old, None


def execute_fwrule_migration(client, planned_rule):
    """Execute a firewall rule migration plan.

    Args:
        client: SophosFirewall SDK client
        planned_rule: PlannedRule with action="create"

    Returns:
        RuleMigrationResult
    """
    if planned_rule.action == "update":
        try:
            replaced, warning = _update_rule_on_sophos(
                client, planned_rule, "FirewallRule", _merge_fwrule)
            logger.info("Updated firewall rule: %s", planned_rule.rule_name)
            return RuleMigrationResult(
                rule_id=planned_rule.rule_id, success=True, status="migrated",
                rule_name=planned_rule.rule_name, error=warning, replaced_name=replaced)
        except Exception as e:
            logger.error("Failed to update rule %s: %s", planned_rule.update_target, e)
            return RuleMigrationResult(
                rule_id=planned_rule.rule_id, success=False, status="changed",
                rule_name=planned_rule.rule_name, error=str(e))

    if planned_rule.action != "create":
        return RuleMigrationResult(
            rule_id=planned_rule.rule_id,
            success=planned_rule.action == "exists",
            status="migrated" if planned_rule.action == "exists" else "skipped",
            rule_name=planned_rule.rule_name,
            error=None if planned_rule.action == "exists" else planned_rule.reason,
        )

    try:
        _retry_on_rate_limit(client.create_rule, planned_rule.rule_params)
        logger.info("Created firewall rule: %s", planned_rule.rule_name)
        return RuleMigrationResult(
            rule_id=planned_rule.rule_id,
            success=True,
            status="migrated",
            rule_name=planned_rule.rule_name,
        )
    except Exception as e:
        logger.error("Failed to create rule %s: %s", planned_rule.rule_name, e)
        return RuleMigrationResult(
            rule_id=planned_rule.rule_id,
            success=False,
            status="failed",
            rule_name=planned_rule.rule_name,
            error=str(e),
        )


def planned_rule_to_dict(plan):
    """Serialize a PlannedRule to a JSON-safe dict."""
    return {
        "rule_id": plan.rule_id,
        "rule_name": plan.rule_name,
        "pf_description": plan.pf_description,
        "action": plan.action,
        "reason": plan.reason,
        "rule_params": plan.rule_params,
        "warnings": plan.warnings,
        "update_target": plan.update_target,
    }


def rule_result_to_dict(result):
    """Serialize a RuleMigrationResult to a JSON-safe dict."""
    return {
        "rule_id": result.rule_id,
        "success": result.success,
        "status": result.status,
        "rule_name": result.rule_name,
        "error": result.error,
        "replaced_name": result.replaced_name,
    }


def _resolve_network(type_field, value_field, not_field,
                     network_mappings, migrated_alias_names, existing_object_names,
                     sophos_ip_lookup=None):
    """Resolve a pfSense source/destination reference to Sophos object names.

    Args:
        sophos_ip_lookup: optional dict {ip_address: "#InterfaceName"} for matching raw IPs

    Returns:
        (list of network names, list of warning strings)
    """
    warnings = []

    if not_field:
        warnings.append({"level": "orange", "text":
            f"Negation ('not') on '{value_field}' is not directly supported on Sophos. "
            "Verify rule logic after migration."
        })

    if type_field == "any" or not type_field:
        return ["Any"], warnings

    value = value_field or ""

    if type_field == "network":
        # pfSense network refs: wanip, lanip, (self), opt1ip, etc.
        mapped = network_mappings.get(value)
        if mapped:
            return [mapped], warnings
        warnings.append({"level": "red", "text": f"Unmapped network reference: '{value}'. Configure in network alias mappings."})
        return [value], warnings

    if type_field == "address":
        # Check if it's a migrated alias
        sophos_name = sanitize_sophos_name(value)
        if sophos_name.lower() in {n.lower() for n in migrated_alias_names}:
            return [sophos_name], warnings

        # Check if it exists as a Sophos object
        all_names = set()
        for names_set in existing_object_names.values():
            all_names.update(n.lower() for n in names_set)
        if sophos_name.lower() in all_names:
            return [sophos_name], warnings

        # Check if it's a raw IP address — match against Sophos interface IPs
        if _is_ip_address(value) or _is_cidr(value):
            if sophos_ip_lookup and value in sophos_ip_lookup:
                iface_name = sophos_ip_lookup[value]
                warnings.append({"level": "green", "text": f"Matched IP '{value}' to Sophos interface '{iface_name}'"})
                return [iface_name], warnings
            warnings.append({"level": "red", "text": f"Raw IP '{value}' used — create an IP Host object on Sophos or use an existing one"})
            return [value], warnings

        warnings.append({"level": "red", "text": f"Unknown reference: '{value}'. Migrate the alias first or configure a mapping."})
        return [sophos_name], warnings

    return ["Any"], warnings


def _resolve_service(protocol, dst_port, existing_services, migrated_alias_names):
    """Match protocol+port against existing Sophos services.

    Returns:
        list of service names, or None if no match found
    """
    if not protocol:
        return []

    protocol_upper = protocol.upper()

    # ICMP special case
    if protocol_upper == "ICMP":
        return ["ICMP"]
    if protocol_upper == "ICMPV6":
        return ["ICMPv6"]

    if not dst_port:
        # Protocol-only rule (no port)
        return []

    # Try to match the full port spec against existing Sophos services
    match = _match_sophos_service(protocol_upper, dst_port, existing_services)
    if match:
        return [match]

    # Check if a migrated alias-service matches by name
    sophos_name = sanitize_sophos_name(dst_port)
    if sophos_name and sophos_name.lower() in {n.lower() for n in migrated_alias_names}:
        return [sophos_name]

    # For port ranges: first try the new range service name
    if "-" in dst_port:
        range_name = sanitize_sophos_name(f"pf_range_{protocol_upper}_{dst_port}")
        all_existing = {s["name"].lower(): s["name"] for s in existing_services}
        if range_name.lower() in all_existing:
            return [all_existing[range_name.lower()]]

        # Fallback: check if old-style individual port services exist
        proposed = _propose_services(protocol, dst_port)
        matched = []
        for port in proposed[0].get("ports", [proposed[0]["port"]]):
            old_name = sanitize_sophos_name(f"pf_svc_{protocol_upper}_{port}")
            if old_name.lower() in all_existing:
                matched.append(all_existing[old_name.lower()])
                continue
            port_match = _match_sophos_service(protocol_upper, port, existing_services)
            if port_match:
                matched.append(port_match)
                continue
        if matched and len(matched) == len(proposed[0].get("ports", [proposed[0]["port"]])):
            return matched

    return None


def _rule_protocols(protocol):
    """Sophos protocols a pfSense rule protocol needs ("tcp/udp" -> both)."""
    proto = (protocol or "").upper()
    if proto in ("TCP/UDP", "TCPORUDP"):
        return {"TCP", "UDP"}
    if proto == "UDP":
        return {"UDP"}
    return {"TCP"}


def build_service_list(protocol, port=None, ports=None):
    """Sophos service_list entries for a proposed service.

    One entry per port and protocol, so "TCP/UDP" gets a TCP and a UDP entry.
    """
    protocols = sorted(_rule_protocols(protocol))
    return [{"dst_port": p, "protocol": proto}
            for p in (ports or [port]) for proto in protocols]


def _match_sophos_service(protocol, port, existing_services):
    """Find an existing Sophos service matching protocol+port.

    The service must cover every protocol the rule needs on that port
    (a TCP-only service does not match a UDP or TCP/UDP rule). A service
    with exactly the needed protocols is preferred over a broader one.

    Args:
        protocol: e.g. "TCP", "UDP", "TCP/UDP"
        port: e.g. "80", "443", "10001-20000"

    Returns:
        Service name string, or None
    """
    # Normalize port format: pfSense uses "-" for ranges, Sophos uses ":"
    port_normalized = port.replace("-", ":")
    needed = _rule_protocols(protocol)

    broader = None
    for svc in existing_services:
        covered = set()
        for detail in svc.get("details", []):
            svc_port = (detail.get("dst_port") or "").replace("-", ":")
            if svc_port == port_normalized:
                covered |= _rule_protocols(detail.get("protocol"))
        if covered == needed:
            return svc["name"]
        if broader is None and needed <= covered:
            broader = svc["name"]
    return broader


def _propose_services(protocol, port_str):
    """Generate proposed Sophos service definitions for a port specification.

    For port ranges like '25021-25022', creates ONE service with multiple port entries.
    For single ports, creates one service with one port entry.
    Returns list of dicts with 'name', 'protocol', 'port', and optionally 'ports' (list).
    """
    if not protocol or not port_str:
        return []

    proto_upper = protocol.upper()
    if proto_upper == "TCPORUDP":
        proto_upper = "TCP/UDP"
    if proto_upper not in ("TCP", "UDP", "TCP/UDP"):
        proto_upper = "TCP"
    # Names: "TCP/UDP" becomes "TCPUDP" via sanitize_sophos_name. Creating the
    # service turns "TCP/UDP" into a TCP and a UDP entry (build_service_list).

    if "-" in port_str:
        # Port range → single service with ONE range entry (e.g. "9841:9843")
        # Sophos NAT rules require a single port range, not multiple individual ports
        parts = port_str.split("-")
        try:
            start = int(parts[0])
            end = int(parts[1])
            range_port = f"{start}:{end}"
        except (ValueError, IndexError):
            range_port = port_str.replace("-", ":")
        name = sanitize_sophos_name(f"pf_range_{proto_upper}_{port_str}")
        return [{
            "name": name,
            "protocol": proto_upper,
            "port": range_port,
        }]
    else:
        # Single port → single service, single entry
        name = sanitize_sophos_name(f"pf_svc_{proto_upper}_{port_str}")
        return [{
            "name": name,
            "protocol": proto_upper,
            "port": port_str,
        }]


def _check_duplicate(plan, existing_names, sophos_type, sophos_name):
    """Check if the main object name already exists on Sophos."""
    existing = existing_names.get(sophos_type, set())
    # Case-insensitive comparison
    existing_lower = {n.lower() for n in existing}
    if sophos_name.lower() in existing_lower:
        plan.action = "exists"
        plan.reason = f"Object '{sophos_name}' already exists on Sophos as {sophos_type}"


# --- NAT Rule Migration (DNAT / Port Forward) ---


@dataclass
class PlannedNatRule:
    rule_id: int
    rule_name: str
    pf_description: str
    action: str             # create, update, skip, exists
    reason: str
    nat_xml: str = ""
    rule_params: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)
    update_target: str = None   # update: name of the NAT rule on Sophos


@dataclass
class NatRuleMigrationResult:
    rule_id: int
    success: bool
    status: str             # migrated, failed, skipped, changed (update failed)
    rule_name: str = None
    error: str = None
    replaced_name: str = None   # update with a new name: the old rule's name


def plan_nat_migration(rule_row, existing_nat_names, existing_services,
                       existing_object_names, migrated_alias_names,
                       sophos_ip_lookup, prev_rule_name=None,
                       alias_address_lookup=None, orig_dest_override=None,
                       public_ip_mappings=None, update_target=None, changes=None):
    """Generate a migration plan for a single pfSense NAT (port forward) rule.

    Args:
        rule_row: dict from nat_rules table
        existing_nat_names: set of existing Sophos NAT rule names
        existing_services: list of service dicts with details
        existing_object_names: dict of sets from get_existing_object_names()
        migrated_alias_names: set of alias names migrated to Sophos
        sophos_ip_lookup: dict {ip: "#InterfaceName"} for matching IPs
        prev_rule_name: Sophos name of previously planned NAT rule (for ordering)
        alias_address_lookup: optional dict {alias_name: address_string} for resolving alias IPs
        orig_dest_override: optional Sophos interface reference (e.g. "#Port1:2") to override original destination
        public_ip_mappings: optional dict {public_ip: sophos_object} from the NAT page mapping
        update_target: for a rule changed in pfSense after its migration, the
            name of the NAT rule on Sophos: the plan updates it (action "update")
        changes: optional readable change list for the plan warnings

    Returns:
        PlannedNatRule
    """
    rule_id = rule_row["id"]
    descr = rule_row.get("descr") or ""
    protocol = rule_row.get("protocol") or ""

    plan = PlannedNatRule(
        rule_id=rule_id,
        rule_name="",
        pf_description=descr,
        action="create",
        reason="",
    )

    # Generate Sophos name
    name_base = descr if descr else f"pf_nat_{rule_id}"
    sophos_name = sanitize_sophos_name(name_base)
    if not sophos_name:
        sophos_name = f"pf_nat_{rule_id}"
    plan.rule_name = sophos_name
    if changes:
        plan.warnings.append({"level": "orange", "text":
            "Changed in pfSense since the migration: " + "; ".join(changes)})

    # Check duplicate
    if _duplicate_rule_name(plan, sophos_name, existing_nat_names, update_target):
        if plan.action == "exists":
            plan.reason = f"NAT rule '{sophos_name}' already exists on Sophos"
        return plan

    # Status
    disabled = rule_row.get("disabled", 0)
    sophos_status = "Disable" if disabled else "Enable"
    if disabled:
        plan.warnings.append({"level": "green", "text": "Rule is disabled in pfSense — will be created as disabled on Sophos"})

    # IPFamily
    ipprotocol = rule_row.get("ipprotocol") or "inet"
    ip_family = "IPv6" if ipprotocol == "inet6" else "IPv4"

    # Position
    position = "After" if prev_rule_name else "Top"

    # --- Original Destination (WAN port / public IP) ---
    dest_value = rule_row.get("destination_value") or ""
    orig_dest_network = None
    missing_host_info_orig = None

    if orig_dest_override:
        orig_dest_network = orig_dest_override
        plan.warnings.append({"level": "green", "text": f"Original destination overridden to '{orig_dest_override}'"})
    elif dest_value and public_ip_mappings and dest_value in public_ip_mappings:
        orig_dest_network = public_ip_mappings[dest_value]
        plan.warnings.append({"level": "green", "text": f"Original destination '{dest_value}' → {orig_dest_network} (public IP mapping)"})
    elif dest_value and sophos_ip_lookup and dest_value in sophos_ip_lookup:
        orig_dest_network = sophos_ip_lookup[dest_value]
        plan.warnings.append({"level": "green", "text": f"Original destination '{dest_value}' → {orig_dest_network} (Sophos interface)"})
    elif dest_value and (_is_ip_address(dest_value) or _is_cidr(dest_value)):
        # Check if a host object exists for this IP
        all_names = set()
        for names_set in existing_object_names.values():
            all_names.update(n.lower() for n in names_set)
        host_name = sanitize_sophos_name(f"pf_nat_dest_{dest_value.replace('.', '_')}")
        if host_name.lower() in all_names:
            orig_dest_network = host_name
            plan.warnings.append({"level": "green", "text": f"Original destination '{dest_value}' → existing host '{host_name}'"})
        else:
            orig_dest_network = dest_value
            plan.warnings.append({"level": "red", "text":
                f"Original destination '{dest_value}' not matched to Sophos interface. "
                "Map to an interface or create a host object."
            })
            missing_host_info_orig = {
                "name": host_name,
                "ip": dest_value,
                "type": "original_destination",
            }
    elif dest_value:
        # Could be an alias name
        sophos_ref = sanitize_sophos_name(dest_value)
        if sophos_ref.lower() in {n.lower() for n in migrated_alias_names}:
            orig_dest_network = sophos_ref
        else:
            all_names = set()
            for names_set in existing_object_names.values():
                all_names.update(n.lower() for n in names_set)
            if sophos_ref.lower() in all_names:
                orig_dest_network = sophos_ref
            else:
                orig_dest_network = dest_value
                plan.warnings.append({"level": "red", "text": f"Unknown original destination reference: '{dest_value}'"})
    else:
        plan.action = "skip"
        plan.reason = "No destination value defined"
        plan.warnings.append({"level": "red", "text": "NAT rule has no destination — cannot create DNAT rule"})
        return plan

    # --- Translated Destination (target / internal server) ---
    target = rule_row.get("target") or ""
    translated_dest = None
    missing_host_info_target = None

    if not target:
        plan.action = "skip"
        plan.reason = "No target (translated destination) defined"
        plan.warnings.append({"level": "red", "text": "NAT rule has no target — cannot create DNAT rule"})
        return plan

    if _is_ip_address(target):
        # Check if host object exists
        target_host_name = sanitize_sophos_name(f"pf_nat_target_{target.replace('.', '_')}")
        all_names = set()
        for names_set in existing_object_names.values():
            all_names.update(n.lower() for n in names_set)
        if target_host_name.lower() in all_names:
            translated_dest = target_host_name
            plan.warnings.append({"level": "green", "text": f"Target '{target}' → existing host '{target_host_name}'"})
        else:
            # Check if any existing host matches this name pattern
            alt_name = sanitize_sophos_name(target.replace(".", "_"))
            if alt_name.lower() in all_names:
                translated_dest = alt_name
            else:
                translated_dest = target_host_name
                plan.warnings.append({"level": "red", "text":
                    f"Target '{target}' needs a host object. Create '{target_host_name}' first."
                })
                missing_host_info_target = {
                    "name": target_host_name,
                    "ip": target,
                    "type": "translated_destination",
                }
    else:
        # Alias name
        sophos_ref = sanitize_sophos_name(target)
        if sophos_ref.lower() in {n.lower() for n in migrated_alias_names}:
            translated_dest = sophos_ref
            plan.warnings.append({"level": "green", "text": f"Target '{target}' → migrated alias '{sophos_ref}'"})
        else:
            all_names = set()
            for names_set in existing_object_names.values():
                all_names.update(n.lower() for n in names_set)
            if sophos_ref.lower() in all_names:
                translated_dest = sophos_ref
            else:
                translated_dest = sophos_ref
                # Try to resolve alias IP from pfSense aliases for host creation
                alias_ip = None
                if alias_address_lookup:
                    alias_ip = alias_address_lookup.get(target)
                if alias_ip and _is_ip_address(alias_ip):
                    plan.warnings.append({"level": "red", "text":
                        f"Target alias '{target}' ({alias_ip}) not found on Sophos. Create host or migrate the alias first."
                    })
                    missing_host_info_target = {
                        "name": sophos_ref,
                        "ip": alias_ip,
                        "type": "translated_destination",
                    }
                else:
                    plan.warnings.append({"level": "red", "text":
                        f"Target alias '{target}' not found on Sophos. Migrate the alias first."
                    })

    # --- Original Service (destination port) ---
    dst_port = rule_row.get("destination_port") or ""
    original_service = None
    missing_service_orig = None

    if dst_port:
        service_list = _resolve_service(protocol, dst_port, existing_services, migrated_alias_names)
        if service_list:
            original_service = service_list[0] if len(service_list) == 1 else service_list[0]
        else:
            proposed = _propose_services(protocol, dst_port)
            if proposed:
                original_service = proposed[0]["name"]
                plan.warnings.append({"level": "red", "text":
                    f"No matching Sophos service for {protocol}/{dst_port}. "
                    f"Create '{proposed[0]['name']}' first."
                })
                missing_service_orig = {
                    "protocol": protocol,
                    "port": dst_port,
                    "proposed": proposed,
                    "type": "original_service",
                }
    else:
        plan.warnings.append({"level": "orange", "text": "No destination port — original service will be empty"})

    # --- Translated Service (local port / PAT) ---
    # A public range maps onto an internal range of the same size
    pf_local_port = rule_row.get("local_port") or ""
    local_port = nat_translated_port(dst_port, pf_local_port)
    translated_service = "Original"
    missing_service_trans = None
    if local_port and local_port != pf_local_port:
        plan.warnings.append({"level": "green", "text":
            f"Translated port range {local_port} (pfSense local port {pf_local_port} "
            f"is the start of the range for public ports {dst_port})"})

    if local_port and local_port != dst_port:
        # Different port = PAT, need a separate service
        service_list = _resolve_service(protocol, local_port, existing_services, migrated_alias_names)
        if service_list:
            translated_service = service_list[0]
        else:
            proposed = _propose_services(protocol, local_port)
            if proposed:
                translated_service = proposed[0]["name"]
                plan.warnings.append({"level": "red", "text":
                    f"No matching Sophos service for translated port {protocol}/{local_port}. "
                    f"Create '{proposed[0]['name']}' first."
                })
                missing_service_trans = {
                    "protocol": protocol,
                    "port": local_port,
                    "proposed": proposed,
                    "type": "translated_service",
                }
    elif local_port and local_port == dst_port:
        translated_service = "Original"
        plan.warnings.append({"level": "green", "text": "Translated port same as original — using 'Original'"})

    # Build rule_params for display and XML generation
    rule_params = {
        "name": sophos_name,
        "description": descr[:200],
        "ip_family": ip_family,
        "status": sophos_status,
        "position": position,
        "original_destination": orig_dest_network,
        "translated_destination": translated_dest,
        "original_service": original_service,
        "translated_service": translated_service,
        "protocol": protocol,
    }
    if prev_rule_name:
        rule_params["after_rule_name"] = prev_rule_name

    # Collect missing objects
    missing_services = []
    if missing_service_orig:
        missing_services.append(missing_service_orig)
    if missing_service_trans:
        missing_services.append(missing_service_trans)
    if missing_services:
        rule_params["_missing_services"] = missing_services

    missing_hosts = []
    if missing_host_info_orig:
        missing_hosts.append(missing_host_info_orig)
    if missing_host_info_target:
        missing_hosts.append(missing_host_info_target)
    if missing_hosts:
        rule_params["_missing_hosts"] = missing_hosts

    plan.rule_params = rule_params
    plan.reason = f"Create DNAT: {orig_dest_network} → {translated_dest}"

    # Build XML (an update rebuilds it with the rule's current Sophos position)
    plan.nat_xml = _build_nat_rule_xml(rule_params)
    if update_target:
        _as_rule_update(plan, update_target, ("position", "after_rule_name", "before_rule_name"))

    return plan


def _build_nat_rule_xml(params):
    """Build Sophos NATRule XML from rule_params dict.

    Returns:
        str: XML string for submit_xml()
    """
    name = _xml_escape(params.get("name", ""))
    description = _xml_escape(params.get("description", ""))
    ip_family = _xml_escape(params.get("ip_family", "IPv4"))
    status = _xml_escape(params.get("status", "Enable"))
    position = _xml_escape(params.get("position", "Top"))
    orig_dest = _xml_escape(params.get("original_destination", ""))
    trans_dest = _xml_escape(params.get("translated_destination", ""))
    orig_svc = _xml_escape(params.get("original_service", ""))
    trans_svc = _xml_escape(params.get("translated_service", "Original"))

    xml = f"""<NATRule>
  <Name>{name}</Name>
  <Description>{description}</Description>
  <IPFamily>{ip_family}</IPFamily>
  <Status>{status}</Status>
  <Position>{position}</Position>"""

    if position == "After" and params.get("after_rule_name"):
        after_name = _xml_escape(params["after_rule_name"])
        xml += f"""
  <After><Name>{after_name}</Name></After>"""
    elif position == "Before" and params.get("before_rule_name"):
        before_name = _xml_escape(params["before_rule_name"])
        xml += f"""
  <Before><Name>{before_name}</Name></Before>"""

    xml += f"""
  <LinkedFirewallrule>None</LinkedFirewallrule>
  <OriginalDestinationNetworks><Network>{orig_dest}</Network></OriginalDestinationNetworks>
  <TranslatedDestination>{trans_dest}</TranslatedDestination>"""

    if orig_svc:
        xml += f"""
  <OriginalServices><Service>{orig_svc}</Service></OriginalServices>"""

    xml += f"""
  <TranslatedService>{trans_svc}</TranslatedService>
  <OverrideInterfaceNATPolicy>Disable</OverrideInterfaceNATPolicy>
  <TranslatedSource>Original</TranslatedSource>
  <NATMethod>0</NATMethod>
  <HealthCheck>Disable</HealthCheck>
</NATRule>"""

    return xml


def _xml_escape(value):
    """Escape special XML characters."""
    if not value:
        return ""
    return (str(value)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&apos;"))


def execute_nat_migration(client, planned_nat):
    """Execute a NAT rule migration plan via submit_xml().

    Args:
        client: SophosFirewall SDK client
        planned_nat: PlannedNatRule with action="create"

    Returns:
        NatRuleMigrationResult
    """
    if planned_nat.action == "update":
        try:
            replaced, warning = _update_rule_on_sophos(
                client, planned_nat, "NATRule", _merge_natrule)
            logger.info("Updated NAT rule: %s", planned_nat.rule_name)
            return NatRuleMigrationResult(
                rule_id=planned_nat.rule_id, success=True, status="migrated",
                rule_name=planned_nat.rule_name, error=warning, replaced_name=replaced)
        except Exception as e:
            logger.error("Failed to update NAT rule %s: %s", planned_nat.update_target, e)
            return NatRuleMigrationResult(
                rule_id=planned_nat.rule_id, success=False, status="changed",
                rule_name=planned_nat.rule_name, error=str(e))

    if planned_nat.action != "create":
        return NatRuleMigrationResult(
            rule_id=planned_nat.rule_id,
            success=planned_nat.action == "exists",
            status="migrated" if planned_nat.action == "exists" else "skipped",
            rule_name=planned_nat.rule_name,
            error=None if planned_nat.action == "exists" else planned_nat.reason,
        )

    try:
        _retry_on_rate_limit(client.submit_xml, planned_nat.nat_xml)
        logger.info("Created NAT rule: %s", planned_nat.rule_name)
        return NatRuleMigrationResult(
            rule_id=planned_nat.rule_id,
            success=True,
            status="migrated",
            rule_name=planned_nat.rule_name,
        )
    except Exception as e:
        logger.error("Failed to create NAT rule %s: %s", planned_nat.rule_name, e)
        return NatRuleMigrationResult(
            rule_id=planned_nat.rule_id,
            success=False,
            status="failed",
            rule_name=planned_nat.rule_name,
            error=str(e),
        )


def planned_nat_to_dict(plan):
    """Serialize a PlannedNatRule to a JSON-safe dict."""
    return {
        "rule_id": plan.rule_id,
        "rule_name": plan.rule_name,
        "pf_description": plan.pf_description,
        "action": plan.action,
        "reason": plan.reason,
        "rule_params": plan.rule_params,
        "warnings": plan.warnings,
        "nat_xml": plan.nat_xml,
        "update_target": plan.update_target,
    }


def nat_result_to_dict(result):
    """Serialize a NatRuleMigrationResult to a JSON-safe dict."""
    return {
        "rule_id": result.rule_id,
        "success": result.success,
        "status": result.status,
        "rule_name": result.rule_name,
        "error": result.error,
        "replaced_name": result.replaced_name,
    }


# --- Service dependency analysis ---


def fw_rule_service_spec(rule_row, nat_rule=None):
    """Protocol and port a Sophos firewall rule should use as its service.

    pfSense evaluates port-forward firewall rules after NAT, so they carry the
    internal (translated) port. Sophos evaluates the firewall rule against the
    original destination — the public IP and public port — so for a rule
    linked to a NAT rule, use the NAT rule's protocol and public port.

    Returns:
        (protocol, port)
    """
    if nat_rule and nat_rule.get("destination_port"):
        protocol = nat_rule.get("protocol") or rule_row.get("protocol") or ""
        return protocol, nat_rule["destination_port"]
    return rule_row.get("protocol") or "", rule_row.get("destination_port") or ""


def nat_translated_port(dst_port, local_port):
    """Translated (internal) port spec of a pfSense port forward.

    pfSense stores only the first internal port ("local port") and maps a
    public range onto a range of the same size: 9506-9507 -> 34621 means
    9506->34621 and 9507->34622. Sophos needs that full range as the
    translated service, otherwise every public port lands on the first one.

    Returns the internal port spec, e.g. "34621-34622", or the local port
    unchanged when there is no range to extend.
    """
    local_port = (local_port or "").strip()
    dst_port = (dst_port or "").strip()
    if not local_port:
        return ""
    if "-" in dst_port and "-" not in local_port:
        try:
            start, end = (int(p) for p in dst_port.split("-", 1))
            first = int(local_port)
        except ValueError:
            return local_port
        if end > start:
            return f"{first}-{first + end - start}"
    return local_port


def analyze_required_services(fw_rules, nat_rules, existing_services,
                              migrated_alias_names, created_service_names,
                              rule_service_names=None):
    """Analyze all FW and NAT rules to build a complete service dependency overview.

    Args:
        fw_rules: List of firewall rule dicts from DB
        nat_rules: List of NAT rule dicts from DB
        existing_services: List of Sophos service dicts (with details)
        migrated_alias_names: Set of alias names already migrated
        created_service_names: Set of service names created by FMTool (from sophos_objects)
        rule_service_names: Set of service names FMTool created for rules
            (not for aliases). Those no rule needs any more — e.g. after a
            port changed in pfSense — are listed as 'unused'.

    Returns:
        List of dicts, one per unique service:
        {
            name, protocol, port, ports (optional),
            status: 'exists' | 'migrated' | 'pending' | 'unused',
            used_by: [{type: 'fw'|'nat', id, descr}],
        }
    """
    # Collect all unique service requirements
    service_map = {}  # key: proposed service name → service info
    nat_by_assoc = {r["associated_rule_id"]: r for r in nat_rules
                    if r.get("associated_rule_id")}

    for rule in fw_rules:
        protocol, dst_port = fw_rule_service_spec(
            rule, nat_by_assoc.get(rule.get("associated_rule_id") or ""))
        if not protocol or not dst_port:
            continue

        # Check if this service is already resolved
        resolved = _resolve_service(protocol, dst_port, existing_services,
                                    migrated_alias_names)
        if resolved is not None:
            # Service exists on Sophos — check if it was created by us
            for svc_name in resolved:
                key = svc_name.lower()
                if key not in service_map:
                    is_ours = svc_name in created_service_names
                    service_map[key] = {
                        "name": svc_name,
                        "protocol": protocol.upper(),
                        "port": dst_port,
                        "status": "migrated" if is_ours else "exists",
                        "used_by": [],
                    }
                service_map[key]["used_by"].append({
                    "type": "fw",
                    "id": rule["id"],
                    "descr": rule.get("descr") or f"rule_{rule['id']}",
                })
            continue

        # Service not found — propose creation
        proposed = _propose_services(protocol, dst_port)
        for svc in proposed:
            key = svc["name"].lower()
            if key not in service_map:
                is_ours = svc["name"] in created_service_names
                service_map[key] = {
                    "name": svc["name"],
                    "protocol": svc["protocol"],
                    "port": svc["port"],
                    "status": "migrated" if is_ours else "pending",
                }
                if "ports" in svc:
                    service_map[key]["ports"] = svc["ports"]
                service_map[key]["used_by"] = []
            service_map[key]["used_by"].append({
                "type": "fw",
                "id": rule["id"],
                "descr": rule.get("descr") or f"rule_{rule['id']}",
            })

    # NAT rules: check destination_port and local_port
    for rule in nat_rules:
        protocol = rule.get("protocol", "")
        for port_field in ("destination_port", "local_port"):
            dst_port = rule.get(port_field, "")
            if port_field == "local_port":
                dst_port = nat_translated_port(rule.get("destination_port", ""), dst_port)
            if not protocol or not dst_port:
                continue

            resolved = _resolve_service(protocol, dst_port, existing_services,
                                        migrated_alias_names)
            if resolved is not None:
                for svc_name in resolved:
                    key = svc_name.lower()
                    if key not in service_map:
                        is_ours = svc_name in created_service_names
                        service_map[key] = {
                            "name": svc_name,
                            "protocol": protocol.upper(),
                            "port": dst_port,
                            "status": "migrated" if is_ours else "exists",
                            "used_by": [],
                        }
                    ref = {"type": "nat", "id": rule["id"],
                           "descr": rule.get("descr") or f"nat_{rule['id']}"}
                    if ref not in service_map[key]["used_by"]:
                        service_map[key]["used_by"].append(ref)
                continue

            proposed = _propose_services(protocol, dst_port)
            for svc in proposed:
                key = svc["name"].lower()
                if key not in service_map:
                    is_ours = svc["name"] in created_service_names
                    service_map[key] = {
                        "name": svc["name"],
                        "protocol": svc["protocol"],
                        "port": svc["port"],
                        "status": "migrated" if is_ours else "pending",
                    }
                    if "ports" in svc:
                        service_map[key]["ports"] = svc["ports"]
                    service_map[key]["used_by"] = []
                ref = {"type": "nat", "id": rule["id"],
                       "descr": rule.get("descr") or f"nat_{rule['id']}"}
                if ref not in service_map[key]["used_by"]:
                    service_map[key]["used_by"].append(ref)

    # Services created for rules that no rule uses any more
    details_by_name = {s["name"].lower(): s for s in existing_services}
    for name in sorted(rule_service_names or ()):
        sophos = details_by_name.get(name.lower())
        if name.lower() in service_map or not sophos:
            continue
        detail = (sophos.get("details") or [{}])[0]
        service_map[name.lower()] = {
            "name": sophos["name"],
            "protocol": detail.get("protocol", ""),
            "port": detail.get("dst_port", ""),
            "status": "unused",
            "used_by": [],
        }

    # Sort: pending first, then unused, migrated, exists
    status_order = {"pending": 0, "unused": 1, "migrated": 2, "exists": 3}
    return sorted(service_map.values(),
                  key=lambda s: (status_order.get(s["status"], 9), s["name"].lower()))
