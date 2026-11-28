"""Sophos XGS API client wrapper for FMTool."""

import logging
import os
import re
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

import urllib3
from requests.exceptions import ConnectionError, Timeout
from sophosfirewall_python.firewallapi import SophosFirewall
from sophosfirewall_python.api_client import (
    SophosFirewallAPIError,
    SophosFirewallAuthFailure,
    SophosFirewallZeroRecords,
)

from app.services.sophos_cache import cache_get, cache_set, cache_invalidate

# Suppress InsecureRequestWarning for self-signed certs
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logger = logging.getLogger(__name__)

MAX_RETRIES = 3
RETRY_BACKOFF_BASE = 2


class SophosConnectionError(Exception):
    """Raised when connection to Sophos fails."""


class SophosAuthError(Exception):
    """Raised when authentication fails."""


def is_configured(app_config):
    """Check if Sophos credentials are present in config."""
    return all([
        app_config.get("SOPHOS_HOST"),
        app_config.get("SOPHOS_USERNAME"),
        app_config.get("SOPHOS_PASSWORD"),
    ])


def get_client(app_config):
    """Create a SophosFirewall SDK client from Flask app config.

    Returns:
        SophosFirewall instance

    Raises:
        SophosConnectionError: If credentials are not configured
    """
    host = app_config.get("SOPHOS_HOST")
    username = app_config.get("SOPHOS_USERNAME")
    password = app_config.get("SOPHOS_PASSWORD")
    port = app_config.get("SOPHOS_PORT", 4444)

    if not all([host, username, password]):
        raise SophosConnectionError("Sophos API credentials not configured. "
                                    "Create config.local.py with SOPHOS_HOST, "
                                    "SOPHOS_USERNAME, and SOPHOS_PASSWORD.")

    return SophosFirewall(
        username=username,
        password=password,
        hostname=host,
        port=port,
        verify=False,
    )


def test_connection(app_config):
    """Test the Sophos API connection.

    Returns:
        dict: {success: bool, message: str, firmware_version?, model?}
    """
    if not is_configured(app_config):
        return {
            "success": False,
            "message": "Sophos API credentials not configured.",
        }

    host = app_config.get("SOPHOS_HOST")
    port = app_config.get("SOPHOS_PORT", 4444)

    try:
        client = get_client(app_config)
        # Use login() to verify credentials work
        client.login()
        # Try to fetch device info (non-fatal if it fails)
        info = _get_device_info(client)
        return {
            "success": True,
            "message": "Connection successful",
            **info,
        }
    except SophosFirewallAuthFailure:
        return {
            "success": False,
            "message": "Authentication failed. Check username and password.",
        }
    except (ConnectionError, Timeout, OSError):
        return {
            "success": False,
            "message": f"Cannot reach Sophos at {host}:{port}. "
                       "Check host, port, and network connectivity.",
        }
    except SophosFirewallAPIError as e:
        return {
            "success": False,
            "message": f"API error: {e}",
        }
    except Exception as e:
        logger.exception("Unexpected error testing Sophos connection")
        return {
            "success": False,
            "message": f"Unexpected error: {e}",
        }


def _get_device_info(client):
    """Fetch basic device info from Sophos. Returns dict with available fields."""
    info = {}
    try:
        result = client.get_tag("LicenseDetails")
        if result and "Response" in result:
            response = result["Response"]
            info["firmware_version"] = _extract_nested(response, "Firmware")
            info["serial_number"] = _extract_nested(response, "SerialNumber")
            info["model"] = _extract_nested(response, "Model")
    except (SophosFirewallZeroRecords, SophosFirewallAPIError, Exception):
        pass
    # Filter out None values
    return {k: v for k, v in info.items() if v is not None}


def get_sophos_objects_summary(app_config):
    """Fetch summary counts of existing Sophos objects.

    Returns:
        dict: {category: count} where count is int or None (on error)
    """
    client = get_client(app_config)
    summary = {}

    fetch_map = [
        ("ip_hosts", "get_ip_host", "IP Hosts"),
        ("ip_host_groups", "get_ip_hostgroup", "IP Host Groups"),
        ("fqdn_hosts", "get_fqdn_host", "FQDN Hosts"),
        ("services", "get_service", "Services"),
        ("service_groups", "get_service_group", "Service Groups"),
        ("fw_rules", "get_fw_rule", "Firewall Rules"),
        ("zones", "get_zone", "Zones"),
        ("interfaces", "get_interface", "Interfaces"),
        ("vlans", "get_vlan", "VLANs"),
    ]

    for key, method_name, _label in fetch_map:
        try:
            method = getattr(client, method_name)
            result = _retry_on_rate_limit(method)
            summary[key] = _count_items(result)
        except SophosFirewallZeroRecords:
            summary[key] = 0
        except (SophosFirewallAPIError, Exception) as e:
            logger.warning("Failed to fetch %s: %s", key, e)
            summary[key] = None

    return summary


# Label map for display in templates
SOPHOS_OBJECT_LABELS = {
    "ip_hosts": "IP Hosts",
    "ip_host_groups": "IP Host Groups",
    "fqdn_hosts": "FQDN Hosts",
    "services": "Services",
    "service_groups": "Service Groups",
    "fw_rules": "Firewall Rules",
    "zones": "Zones",
    "interfaces": "Interfaces",
    "vlans": "VLANs",
}


def get_existing_object_names(app_config):
    """Fetch names of existing Sophos objects for duplicate detection.

    Returns:
        dict: {category: set of names} e.g. {"ip_hosts": {"host1", "host2"}, ...}
    """
    cached = cache_get("existing_object_names")
    if cached is not None:
        return cached

    client = get_client(app_config)
    result = {}

    fetch_map = [
        ("ip_hosts", "get_ip_host", "IPHost"),
        ("ip_host_groups", "get_ip_hostgroup", "IPHostGroup"),
        ("fqdn_hosts", "get_fqdn_host", "FQDNHost"),
        ("fqdn_host_groups", "get_fqdn_hostgroup", "FQDNHostGroup"),
        ("services", "get_service", "Services"),
        ("service_groups", "get_service_group", "ServiceGroup"),
    ]

    for key, method_name, xml_tag in fetch_map:
        try:
            method = getattr(client, method_name)
            response = _retry_on_rate_limit(method)
            result[key] = _extract_names(response, xml_tag)
        except SophosFirewallZeroRecords:
            result[key] = set()
        except (SophosFirewallAPIError, Exception) as e:
            logger.warning("Failed to fetch %s names: %s", key, e)
            result[key] = set()

    cache_set("existing_object_names", result)
    return result


def get_existing_fw_rule_names(app_config):
    """Fetch names of existing Sophos firewall rules for duplicate detection.

    Returns:
        set: Set of rule name strings
    """
    cached = cache_get("existing_fw_rule_names")
    if cached is not None:
        return cached

    client = get_client(app_config)
    try:
        response = _retry_on_rate_limit(client.get_fw_rule)
        result = _extract_names(response, "FirewallRule")
    except SophosFirewallZeroRecords:
        result = set()
    except (SophosFirewallAPIError, Exception) as e:
        logger.warning("Failed to fetch firewall rule names: %s", e)
        result = set()

    cache_set("existing_fw_rule_names", result)
    return result


def get_existing_nat_rule_names(app_config):
    """Fetch names of existing Sophos NAT rules for duplicate detection.

    Uses get_tag("NATRule") since the SDK has no native NAT methods.

    Returns:
        set: Set of NAT rule name strings
    """
    cached = cache_get("existing_nat_rule_names")
    if cached is not None:
        return cached

    client = get_client(app_config)
    try:
        response = _retry_on_rate_limit(client.get_tag, "NATRule")
        result = _extract_names(response, "NATRule")
    except SophosFirewallZeroRecords:
        result = set()
    except (SophosFirewallAPIError, Exception) as e:
        logger.warning("Failed to fetch NAT rule names: %s", e)
        result = set()

    cache_set("existing_nat_rule_names", result)
    return result


def get_interface_details(app_config):
    """Fetch Sophos interface details (physical and LAG) including IPs and aliases.

    Interface aliases are a separate API object ('Alias' tag) linked by hardware name.
    Sophos firewall rules accept #InterfaceName and #AliasName as destination networks.

    Returns:
        list: List of dicts with interface info:
              [{"name": "Port1_WAN", "hardware": "Port1", "zone": "WAN",
                "ip": "1.2.3.4", "alias_ips": [{"name": "Port1:0", "ip": "1.2.3.5"}]}]
    """
    cached = cache_get("interface_details")
    if cached is not None:
        return cached

    client = get_client(app_config)

    # Fetch interfaces
    try:
        response = _retry_on_rate_limit(client.get_interface)
    except SophosFirewallZeroRecords:
        return []
    except (SophosFirewallAPIError, Exception) as e:
        logger.warning("Failed to fetch interface details: %s", e)
        return []

    if not response or "Response" not in response:
        return []

    data = response["Response"].get("Interface")
    if not data:
        return []

    items = data if isinstance(data, list) else [data]

    # LAG interfaces are a separate API object ('LAG' tag) and keep their
    # IP in IPv4Address instead of IPAddress
    try:
        lag_resp = _retry_on_rate_limit(client.get_tag, "LAG")
        lag_data = lag_resp.get("Response", {}).get("LAG", [])
        if isinstance(lag_data, dict):
            lag_data = [lag_data]
        for lag in lag_data:
            if isinstance(lag, dict):
                items.append({**lag, "IPAddress": lag.get("IPAddress") or lag.get("IPv4Address")})
    except SophosFirewallZeroRecords:
        pass
    except (SophosFirewallAPIError, Exception) as e:
        logger.warning("Failed to fetch LAG interfaces: %s", e)

    # Fetch interface aliases (separate 'Alias' API tag)
    alias_by_hardware = {}
    try:
        alias_resp = _retry_on_rate_limit(client.get_tag, "Alias")
        alias_data = alias_resp.get("Response", {}).get("Alias", [])
        if isinstance(alias_data, dict):
            alias_data = [alias_data]
        for a in alias_data:
            if not isinstance(a, dict):
                continue
            hw = a.get("Interface", "")
            aip = a.get("IPAddress", "")
            aname = a.get("Name", "")
            if hw and aip:
                alias_by_hardware.setdefault(hw, []).append({
                    "name": aname,
                    "ip": aip,
                })
    except (SophosFirewallZeroRecords, SophosFirewallAPIError, Exception) as e:
        logger.warning("Failed to fetch interface aliases: %s", e)

    interfaces = []
    for item in items:
        if not isinstance(item, dict):
            continue
        name = item.get("Name", "")
        if not name:
            continue

        ip = item.get("IPAddress") or ""
        zone = item.get("NetworkZone", "")
        hardware = item.get("Hardware", "")
        alias_ips = alias_by_hardware.get(hardware, [])

        interfaces.append({
            "name": name,
            "hardware": hardware,
            "zone": zone,
            "ip": ip,
            "alias_ips": alias_ips,
        })

    cache_set("interface_details", interfaces)
    return interfaces


def get_zone_names(app_config):
    """Fetch names of existing Sophos zones.

    Returns:
        list: List of zone name strings, sorted
    """
    cached = cache_get("zone_names")
    if cached is not None:
        return cached

    client = get_client(app_config)
    try:
        response = _retry_on_rate_limit(client.get_zone)
        names = _extract_names(response, "Zone")
        result = sorted(names)
    except SophosFirewallZeroRecords:
        result = []
    except (SophosFirewallAPIError, Exception) as e:
        logger.warning("Failed to fetch zone names: %s", e)
        result = []

    cache_set("zone_names", result)
    return result


def get_existing_services_with_details(app_config):
    """Fetch existing Sophos services with protocol/port details.

    Returns:
        list: List of dicts with 'name' and 'details' keys.
              Each detail has 'protocol' and 'dst_port'.
    """
    cached = cache_get("existing_services_with_details")
    if cached is not None:
        return cached

    client = get_client(app_config)
    try:
        response = _retry_on_rate_limit(client.get_service)
    except SophosFirewallZeroRecords:
        cache_set("existing_services_with_details", [])
        return []
    except (SophosFirewallAPIError, Exception) as e:
        logger.warning("Failed to fetch service details: %s", e)
        return []

    services = []
    if not response or "Response" not in response:
        return services

    data = response["Response"].get("Services")
    if not data:
        return services

    items = data if isinstance(data, list) else [data]
    for item in items:
        if not isinstance(item, dict) or "Name" not in item:
            continue
        details = []
        sd = item.get("ServiceDetails", {})
        if sd:
            detail_list = sd.get("ServiceDetail")
            if detail_list:
                if isinstance(detail_list, dict):
                    detail_list = [detail_list]
                for d in detail_list:
                    if isinstance(d, dict):
                        details.append({
                            "protocol": d.get("Protocol", ""),
                            "dst_port": d.get("DestinationPort", ""),
                        })
        services.append({"name": item["Name"], "details": details})

    cache_set("existing_services_with_details", services)
    return services


def parallel_fetch_sophos_data(app_config, *fetch_keys):
    """Fetch multiple Sophos data sets in parallel using ThreadPoolExecutor.

    Each fetch checks the cache first. Only uncached keys trigger API calls.

    Args:
        app_config: Flask app config dict.
        *fetch_keys: Keys to fetch. Valid keys:
            "object_names", "fw_rule_names", "nat_rule_names",
            "services", "interfaces", "zones"

    Returns:
        dict: keyed by fetch_key with results.
    """
    fetch_map = {
        "object_names": get_existing_object_names,
        "fw_rule_names": get_existing_fw_rule_names,
        "nat_rule_names": get_existing_nat_rule_names,
        "services": get_existing_services_with_details,
        "interfaces": get_interface_details,
        "zones": get_zone_names,
    }

    results = {}
    keys_to_fetch = []
    for key in fetch_keys:
        if key not in fetch_map:
            continue
        keys_to_fetch.append(key)

    if not keys_to_fetch:
        return results

    with ThreadPoolExecutor(max_workers=4) as executor:
        futures = {
            key: executor.submit(fetch_map[key], app_config)
            for key in keys_to_fetch
        }
        for key, future in futures.items():
            try:
                results[key] = future.result(timeout=60)
            except Exception as e:
                logger.warning("Parallel fetch failed for %s: %s", key, e)
                results[key] = set() if "names" in key else []

    return results


def _extract_names(response, xml_tag):
    """Extract object names from SDK response dict."""
    names = set()
    if not response or "Response" not in response:
        return names
    data = response["Response"].get(xml_tag)
    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict) and "Name" in item:
                names.add(item["Name"])
    elif isinstance(data, dict) and "Name" in data:
        names.add(data["Name"])
    return names


def _retry_on_rate_limit(func, *args, **kwargs):
    """Retry a function call with exponential backoff on rate limiting."""
    for attempt in range(MAX_RETRIES):
        try:
            return func(*args, **kwargs)
        except SophosFirewallAPIError as e:
            if "429" in str(e) and attempt < MAX_RETRIES - 1:
                wait = RETRY_BACKOFF_BASE ** (attempt + 1)
                logger.warning("Rate limited, retrying in %ds...", wait)
                time.sleep(wait)
            else:
                raise


def _count_items(result):
    """Count items in SDK response dict."""
    if not result or "Response" not in result:
        return 0
    response = result["Response"]
    for key, value in response.items():
        if key in ("@APIVersion", "@IPS_CAT_VER", "Login"):
            continue
        if isinstance(value, list):
            return len(value)
        if isinstance(value, dict):
            return 1
    return 0


def _verify_object_exists(client, xml_tag, name):
    """Check if an object still exists on Sophos after a failed delete attempt.

    Returns True if the object still exists, False if it's gone.
    """
    try:
        resp = client.get_tag_with_filter(xml_tag=xml_tag, key="Name", value=name,
                                          operator="=")
        # If we get a response with data, the object still exists
        return bool(resp and resp.get("Response", {}).get(xml_tag))
    except (SophosFirewallZeroRecords, SophosFirewallAPIError):
        return False
    except Exception:
        # Can't verify — assume it still exists to be safe
        return True


def remove_object(app_config, xml_tag, name):
    """Delete a Sophos object by xml_tag and name.

    Returns:
        (True, None) on success or if object not found (already deleted).
        (False, error_msg) on failure.
    """
    # SDK uses "Services" (plural) as xml_tag, not "Service"
    if xml_tag == "Service":
        xml_tag = "Services"
    try:
        client = get_client(app_config)
        _retry_on_rate_limit(client.remove, xml_tag, name)
        cache_invalidate("existing_object_names", "existing_fw_rule_names",
                         "existing_nat_rule_names", "existing_services_with_details")
        return True, None
    except SophosFirewallZeroRecords:
        # Object doesn't exist on Sophos — treat as successful deletion
        return True, None
    except SophosFirewallAPIError as e:
        error_str = str(e)
        lower = error_str.lower()
        # "No matching record" also means already deleted
        if "no matching" in lower or "does not exist" in lower:
            return True, None
        # Sophos sometimes returns generic errors even when deletion succeeded.
        # Verify by checking if the object still exists.
        if "operation could not be performed" in lower or "operation failed" in lower:
            still_exists = _verify_object_exists(client, xml_tag, name)
            if not still_exists:
                cache_invalidate("existing_object_names", "existing_fw_rule_names",
                                 "existing_nat_rule_names", "existing_services_with_details")
                return True, None
            return False, "Cannot delete — object is still referenced by other Sophos configuration"
        # Translate common Sophos errors to user-friendly messages
        if "referred by another" in lower or "in use" in lower:
            return False, "Still in use by other rules/objects on Sophos"
        if "deleting entity referred by another" in lower:
            return False, "Still in use by other rules/objects on Sophos"
        return False, error_str
    except (SophosConnectionError, SophosAuthError) as e:
        return False, str(e)
    except Exception as e:
        return False, str(e)


# --- Updating existing objects ---

_UPDATE_TEMPLATE_DIR = None


def _update_template_dir():
    """Directory with copies of the SDK create templates that update instead.

    The SDK create_* methods render a Jinja template with <Set operation="add">.
    Sophos updates an existing object (by Name) from the same XML with
    operation="update", so the copies differ only in that attribute. This
    keeps object building in one place (the SDK) for create and update.
    """
    global _UPDATE_TEMPLATE_DIR
    if _UPDATE_TEMPLATE_DIR and os.path.isdir(_UPDATE_TEMPLATE_DIR):
        return _UPDATE_TEMPLATE_DIR
    # sophosfirewall_python is a namespace package (no __file__): use a module
    from sophosfirewall_python import api_client
    src_dir = os.path.join(os.path.dirname(api_client.__file__), "templates")
    dst_dir = tempfile.mkdtemp(prefix="fmtool_sophos_update_")
    for filename in os.listdir(src_dir):
        if not filename.startswith("create") or not filename.endswith(".j2"):
            continue
        with open(os.path.join(src_dir, filename), encoding="utf-8") as f:
            text = f.read()
        text = re.sub(r'<Set\s+operation="[a-z]+"\s*>', '<Set operation="update">', text)
        with open(os.path.join(dst_dir, filename), "w", encoding="utf-8") as f:
            f.write(text)
    _UPDATE_TEMPLATE_DIR = dst_dir
    return dst_dir


@contextmanager
def update_mode(client):
    """Within this block the client's create_* methods update existing objects.

    Usage:
        with update_mode(client):
            client.create_ip_host(name="x", ip_address="192.0.2.1")
    """
    api = client.client
    original = api.submit_template
    template_dir = _update_template_dir()

    def submit_as_update(filename, template_vars, template_dir_arg=None,
                         timeout=30, debug=False):
        return original(filename, template_vars, template_dir, timeout, debug)

    api.submit_template = submit_as_update
    try:
        yield client
    finally:
        del api.submit_template  # back to the class method


def get_rule(client, xml_tag, name):
    """A FirewallRule or NATRule as it is on Sophos (dict from the XML API).

    Returns None when the rule does not exist.
    """
    try:
        resp = _retry_on_rate_limit(client.get_tag_with_filter, xml_tag=xml_tag,
                                    key="Name", value=name, operator="=")
    except SophosFirewallZeroRecords:
        return None
    data = (resp or {}).get("Response", {}).get(xml_tag)
    if isinstance(data, list):
        data = next((d for d in data if d.get("Name", "").lower() == name.lower()), None)
    if not isinstance(data, dict) or not data.get("Name"):
        return None
    return data


def _extract_nested(data, key):
    """Recursively search for a key in nested dict/list structure."""
    if isinstance(data, dict):
        if key in data:
            return data[key]
        for v in data.values():
            found = _extract_nested(v, key)
            if found is not None:
                return found
    elif isinstance(data, list):
        for item in data:
            found = _extract_nested(item, key)
            if found is not None:
                return found
    return None
