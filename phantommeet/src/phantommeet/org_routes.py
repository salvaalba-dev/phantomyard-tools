"""Derive scheduled meeting routes from published PhantomOrg permissions."""

import re
from copy import deepcopy

from .request_defaults import _rows

MANAGED = "phantomOrgManaged"
TELEGRAM = re.compile(r"[A-Za-z0-9_]{5,32}")


def conveners(org):
    """Return actors and their departments for explicitly authorized roles."""
    policy = org.get("policies", {}).get("phantommeet", {})
    if not isinstance(policy, dict) or set(policy) - {"convening_roles"}:
        raise ValueError("Invalid PhantomOrg meeting policy")
    allowed = policy.get("convening_roles", [])
    if not isinstance(allowed, list) or not all(
        isinstance(role, str) for role in allowed
    ):
        raise ValueError("Invalid PhantomOrg convening roles")
    departments = {row["id"] for row in _rows(org, "departments")}
    roles = {
        row["id"]: row["department"]
        for row in _rows(org, "roles")
        if isinstance(row.get("department"), str) and row["department"] in departments
    }
    if len(allowed) != len(set(allowed)) or set(allowed) - roles.keys():
        raise ValueError("Duplicate or unscoped PhantomOrg convening role")
    return {
        actor["id"]: (roles[actor["role"]], actor)
        for actor in _rows(org, "actors")
        if actor.get("role") in allowed
    }


def derive_routes(org, writer, issuer, access):
    """Reconcile routes for registered service accounts and preserve legacy routes."""
    from .organizer_issuer import native_routes

    writer, access = deepcopy(writer), deepcopy(access)
    if writer["orgFile"] != issuer["orgFile"]:
        raise ValueError("Order writer and issuer must use the same PhantomOrg policy")
    if not writer["orgFile"].startswith("/") or (
        writer["scheduleDirectory"] != issuer["scheduleDirectory"]
        or access["scheduleDirectory"] != issuer["scheduleDirectory"]
        or access["jitsiHost"] != issuer["host"]
    ):
        raise ValueError("Scheduled access configuration does not match the issuer")
    contacts = access["telegramUsernames"]
    previous_contacts = access.get(MANAGED, [])
    previous_writers = {
        uid: principal
        for uid, principal in writer["listeners"].items()
        if principal.get(MANAGED) is True
    }
    for pid in previous_contacts:
        contacts.pop(pid, None)
    for uid in previous_writers:
        del writer["listeners"][uid]
    authorized = conveners(org)
    legacy_uids = {
        principal["persona"]: uid for uid, principal in writer["listeners"].items()
    }
    handles = [
        actor["telegram_bot"].removeprefix("@").casefold()
        for actor in _rows(org, "actors")
        if isinstance(actor.get("telegram_bot"), str)
    ]
    managed_contacts = []
    for route in native_routes(issuer):
        uid, pid = str(route["uid"]), route["persona"]
        if pid not in authorized:
            continue
        if pid in legacy_uids and legacy_uids[pid] != uid:
            raise ValueError("Order writer and issuer disagree on the persona account")
        _, actor = authorized[pid]
        if uid not in writer["listeners"]:
            previous = previous_writers.get(uid, {})
            principal = previous if previous.get("persona") == pid else {}
            writer["listeners"][uid] = {**principal, "persona": pid, MANAGED: True}
        elif writer["listeners"][uid]["persona"] != pid:
            raise ValueError("Order writer and issuer disagree on the persona account")
        handle = actor.get("telegram_bot")
        if not handle:
            continue
        handle = handle.removeprefix("@")
        if not TELEGRAM.fullmatch(handle) or handles.count(handle.casefold()) != 1:
            raise ValueError("Invalid or ambiguous PhantomOrg Telegram route")
        if pid not in contacts:
            contacts[pid] = handle
            managed_contacts.append(pid)
        elif contacts[pid].casefold() != handle.casefold():
            raise ValueError("Existing Telegram route differs from PhantomOrg")
    access[MANAGED] = sorted(managed_contacts)
    return {"writer": writer, "access": access}
