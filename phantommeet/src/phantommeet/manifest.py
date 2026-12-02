"""Manifest loading and validation.

The manifest is the single source of truth for any organization-specific
value. PhantomMeet contains no hardcoded organization data.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml


class ManifestError(Exception):
    """Raised when a manifest is missing or invalid."""


REQUIRED_FIELDS = ("org", "language", "permissions", "roles")

# Mandatory tokens in invite.card (the announcement card). Without these the
# invitation is unusable: what meeting (title), when (datetime) and where
# (link). The remaining tokens (%RECIPIENTS%, %ROOM%, %PASSWORD_LINE%) are
# optional and up to the installer's branding.
REQUIRED_CARD_TOKENS = ("%TITLE%", "%DATETIME%", "%LINK%")
VALID_LANGUAGES = ("en", "es")
VALID_ROLES = ("responsible", "lead", "support")


def load_manifest(path: str | Path) -> dict[str, Any]:
    """Load and validate a PhantomMeet manifest."""
    p = Path(path)
    if not p.exists():
        raise ManifestError(f"manifest not found: {p}")

    try:
        raw = yaml.safe_load(p.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ManifestError(f"invalid YAML in {p}: {exc}") from exc

    if not isinstance(raw, dict):
        raise ManifestError(f"manifest must be a YAML mapping: {p}")

    missing = [f for f in REQUIRED_FIELDS if f not in raw]
    if missing:
        raise ManifestError(f"manifest missing required field(s): {', '.join(missing)}")

    lang = raw["language"]
    if lang not in VALID_LANGUAGES:
        raise ManifestError(f"language must be one of {VALID_LANGUAGES}, got: {lang!r}")

    perms = raw["permissions"]
    if not isinstance(perms, dict) or "full" not in perms:
        raise ManifestError("permissions.full (list of persona ids) is required")

    roles = raw["roles"]
    if not isinstance(roles, dict):
        raise ManifestError("roles must be a mapping persona_id -> role")
    for pid, role in roles.items():
        if role not in VALID_ROLES:
            raise ManifestError(
                f"invalid role {role!r} for persona {pid!r}; "
                f"expected one of {VALID_ROLES}"
            )

    # Normalize defaults so the rest of the code can rely on their shape.
    raw.setdefault("version", "0.0.0")
    raw.setdefault("bridge", {})
    raw.setdefault("rooms", {})
    raw["rooms"].setdefault("suffix", "@conference.example.org")
    raw["rooms"].setdefault("naming", "{YYYY-MM-DD}-{HH-MM}_{topic}")
    raw["rooms"].setdefault("active_room_required", True)
    perms.setdefault("restricted", {})
    perms.setdefault("scoped", {})
    raw.setdefault(
        "storage", {"decided_by": "responsible", "cleanup_after_confirm": True}
    )
    # Recordings: the server-side directory where jibri drops recordings
    # automatically (fixed per deployment), and the default destination
    # folder in Drive where recordings are uploaded (default of the
    # "Destino" variable — the responsible can override it per meeting).
    # A config default (operator-overridable), not an in-process temp file.
    raw["storage"].setdefault("recordings_dir", "/tmp/phantommeet-recordings")  # nosec B108
    raw["storage"].setdefault("drive_folder", "Grabaciones")
    # Persona that performs Drive custody for org-wide meetings (fallback for
    # scoped leads is the same custodian). Empty means "org responsible".
    raw["storage"].setdefault("custodian", "")
    # Per-scope meeting folders: a lead answers with their own project's
    # folder (e.g. example-project -> example-meetings), not the org-wide one.
    raw["storage"].setdefault("meeting_folders", {})
    if not isinstance(raw["storage"]["meeting_folders"], dict):
        raise ManifestError("storage.meeting_folders must be a mapping")
    # Defaults for the meeting-request variables (used when a human request
    # omits a variable — preformatted/normalized before acting).
    raw.setdefault(
        "defaults",
        {
            "title": "reunion",
            "time": "18:00",
            "duration_min": 60,
            "recipients": [],
            "sensitive": False,
        },
    )
    if not isinstance(raw["defaults"], dict):
        raise ManifestError("defaults must be a mapping")
    raw["defaults"].setdefault("title", "reunion")
    raw["defaults"].setdefault("time", "18:00")
    raw["defaults"].setdefault("duration_min", 60)
    raw["defaults"].setdefault("recipients", [])
    raw["defaults"].setdefault("sensitive", False)
    validate_infra_section(raw)

    # Org-specific knowledge appended to the rendered protocol, and legacy
    # kb files superseded by Meetings.md (removed after a successful write).
    raw.setdefault("kb_appendix", [])
    if isinstance(raw["kb_appendix"], str):
        raw["kb_appendix"] = [raw["kb_appendix"]]
    if not isinstance(raw["kb_appendix"], list) or not all(
        isinstance(x, str) for x in raw["kb_appendix"]
    ):
        raise ManifestError("kb_appendix must be a list of markdown strings")
    raw.setdefault("legacy_kb_files", [])

    # Every persona mentioned in roles or permissions must have a role.
    mentioned = set(roles) | set(perms.get("full", []))
    for prefix_ids in perms.get("restricted", {}).values():
        mentioned.update(prefix_ids)
    for prefix_ids in perms.get("scoped", {}).values():
        mentioned.update(prefix_ids)
    for pid in mentioned:
        if pid not in roles:
            raise ManifestError(f"persona {pid!r} is in permissions but has no role")

    normalize_invite_section(raw)
    normalize_tools_section(raw)

    return raw


def normalize_invite_section(raw: dict[str, Any]) -> None:
    """Normalize/validate the optional ``invite`` section.

    ``invite`` configures the meeting invitation tool:

    .. code-block:: yaml

       invite:
         phantombot_bin: phantombot       # binary on PATH (or absolute)
         meet_base_url: https://meet.<domain>
         send_via: phantombot-notify      # mechanism (agnostic)
         tool:                            # tool spec (see apply.install_tools)
           template: tools/meeting-invite.sh.j2
           dest: tools/meeting-invite.sh
           chmod: 0o755
         roles: [<persona_id>, ...]       # decided interactively at install

    ``roles`` is *not* required here: it is decided by the human operator
    at apply time (``--ask-roles``) and persisted back into the manifest.
    """
    invite = raw.get("invite")
    if invite is None:
        return
    if not isinstance(invite, dict):
        raise ManifestError("invite must be a mapping")
    invite.setdefault("send_via", "phantombot-notify")
    if "org_file" in invite:
        org_file = invite["org_file"]
        if not _absolute_invite_path(org_file) or not invite.get("order_writer"):
            raise ManifestError(
                "invite.org_file requires an absolute path and order_writer"
            )
    # An optional deployment-owned adapter persists and verifies meeting orders.
    # Keep credentials and the authoritative department catalog outside this tool.
    if "order_writer" in invite:
        writer = invite["order_writer"]
        if not _invite_argv(writer):
            raise ManifestError("invite.order_writer must be a nonempty argv list")
    if "room_enroller" in invite:
        enroller = invite["room_enroller"]
        if not invite.get("order_writer") or not _invite_argv(enroller):
            raise ManifestError(
                "invite.room_enroller requires order_writer and a nonempty argv list"
            )
    if "scheduled_access_origin" in invite:
        from .organizer_link import HOST

        origin = invite["scheduled_access_origin"]
        if (
            not isinstance(origin, str)
            or not origin.startswith("https://")
            or not HOST.fullmatch(origin.removeprefix("https://"))
            or not invite.get("order_writer")
        ):
            raise ManifestError(
                "invite.scheduled_access_origin requires a bare HTTPS origin and order_writer"
            )
    if "single_link" in invite and type(invite["single_link"]) is not bool:
        raise ManifestError("invite.single_link must be a boolean")
    if invite.get("single_link") and (
        not invite.get("scheduled_access_origin")
        or not isinstance(invite.get("tool"), dict)
        or not invite["tool"].get("dest")
    ):
        raise ManifestError(
            "invite.single_link requires scheduled_access_origin and invite.tool"
        )
    if invite.get("single_link"):
        invite["tool"]["template"] = "tools/meeting-invitation-json.sh.j2"
    if "legacy_scheduled_orders" in invite:
        _validate_legacy_scheduled_orders(invite, raw["roles"])
    if invite.get("send_via") not in ("phantombot-notify", "telegram-api", "manual"):
        raise ManifestError(
            "invite.send_via must be one of phantombot-notify|telegram-api|manual, "
            f"got: {invite.get('send_via')!r}"
        )
    if "roles" in invite:
        roles = invite["roles"]
        if not isinstance(roles, list) or not all(isinstance(r, str) for r in roles):
            raise ManifestError("invite.roles must be a list of persona ids")
        for pid in roles:
            if pid not in raw["roles"]:
                raise ManifestError(
                    f"invite.roles references persona {pid!r} with no role"
                )
    if "card" in invite:
        if not isinstance(invite["card"], str):
            raise ManifestError(
                "invite.card must be a string (announcement card template)"
            )
        missing = [t for t in REQUIRED_CARD_TOKENS if t not in invite["card"]]
        if missing:
            raise ManifestError(
                "invite.card is missing mandatory token(s): "
                + ", ".join(missing)
                + f" (mandatory: {', '.join(REQUIRED_CARD_TOKENS)})"
            )
    if "telegram_bots" in invite:
        bots = invite["telegram_bots"]
        if not isinstance(bots, dict):
            raise ManifestError("invite.telegram_bots must be a mapping")
        for pid, handle in bots.items():
            if pid not in raw["roles"]:
                raise ManifestError(
                    f"invite.telegram_bots references persona {pid!r} with no role"
                )
            if not isinstance(handle, str) or not handle.startswith("@"):
                raise ManifestError(
                    f"invite.telegram_bots[{pid!r}] must be a @handle string"
                )


def _absolute_invite_path(value: object) -> bool:
    return (
        isinstance(value, str)
        and value.startswith("/")
        and not any(ord(c) < 32 for c in value)
    )


def _invite_argv(value: object) -> bool:
    return (
        isinstance(value, list)
        and bool(value)
        and all(
            isinstance(arg, str) and arg.strip() and not any(ord(c) < 32 for c in arg)
            for arg in value
        )
    )


def _validate_legacy_scheduled_orders(invite: dict, roles: dict) -> None:
    key = "invite.legacy_scheduled_orders"
    settings = invite["legacy_scheduled_orders"]
    if not isinstance(settings, dict) or settings.keys() != {
        "order_writer",
        "scheduled_access_origin",
        "routes",
    }:
        raise ManifestError(
            f"{key} requires order_writer, scheduled_access_origin and routes"
        )
    writer = settings["order_writer"]
    if not _invite_argv(writer) or "--legacy-scheduled-order" in writer:
        raise ManifestError(
            f"{key}.order_writer must be an argv list without the route flag"
        )
    from .organizer_link import HOST

    origin = settings["scheduled_access_origin"]
    if (
        not isinstance(origin, str)
        or not origin.startswith("https://")
        or not HOST.fullmatch(origin.removeprefix("https://"))
    ):
        raise ManifestError(
            f"{key}.scheduled_access_origin must be a bare HTTPS origin"
        )
    routes = settings["routes"]
    tool = invite.get("tool")
    if not isinstance(routes, dict) or not routes:
        raise ManifestError(f"{key}.routes must map persona ids to route options")
    if not isinstance(tool, dict) or not tool.get("dest"):
        raise ManifestError(f"{key} requires invite.tool")
    for persona, route in routes.items():
        if persona not in roles:
            raise ManifestError(f"{key} references persona {persona!r} with no role")
        if not isinstance(route, dict) or route.keys() - {
            "fixed_department",
            "org_file",
            "request_resolver",
            "room_enroller",
        }:
            raise ManifestError(f"{key}[{persona!r}] has invalid route options")
        if "fixed_department" in route and (
            not isinstance(route["fixed_department"], str)
            or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,199}", route["fixed_department"])
        ):
            raise ManifestError(f"{key}[{persona!r}].fixed_department is invalid")
        org_file = route.get("org_file", invite.get("org_file"))
        if org_file is not None and not _absolute_invite_path(org_file):
            raise ManifestError(
                f"{key}[{persona!r}].org_file must be an absolute path or null"
            )
        if "request_resolver" in route and (
            not org_file or not _invite_argv(route["request_resolver"])
        ):
            raise ManifestError(
                f"{key}[{persona!r}].request_resolver requires org_file and an argv list"
            )
        if "room_enroller" in route and not _invite_argv(route["room_enroller"]):
            raise ManifestError(
                f"{key}[{persona!r}].room_enroller must be an argv list"
            )


def normalize_tools_section(raw: dict[str, Any]) -> None:
    """Normalize/validate the optional ``tools`` section.

    ``tools`` is a list of additional tool specs (see apply.install_tools)
    installed into *every* persona in the manifest. The meeting-invite tool
    itself is declared under ``invite.tool`` and only installed to
    ``invite.roles``.
    """
    tools = raw.get("tools")
    if tools is None:
        raw["tools"] = []
        return
    if not isinstance(tools, list):
        raise ManifestError("tools must be a list")
    for spec in tools:
        if isinstance(spec, str):
            continue
        if not isinstance(spec, dict) or not spec.get("dest"):
            raise ManifestError(
                "tools entries must be a destination string or a mapping with 'dest'"
            )
        if "template" in spec and not isinstance(spec["template"], str):
            raise ManifestError(
                f"tools[{spec.get('dest')!r}].template must be a string"
            )


def validate_infra_section(raw: dict[str, Any]) -> None:
    """Validate the optional ``infra`` section of a manifest."""
    infra = raw.get("infra")
    if infra is None:
        return
    if not isinstance(infra, dict):
        raise ManifestError("infra must be a mapping")

    for key in ("checks", "persona_checks"):
        if key in infra and not isinstance(infra[key], list):
            raise ManifestError(f"infra.{key} must be a list")

    for check in infra.get("checks", []) or []:
        if not isinstance(check, dict):
            raise ManifestError("infra.checks entries must be mappings")
        name = check.get("name")
        ctype = check.get("type")
        if not name or not isinstance(name, str):
            raise ManifestError("infra.checks entries need a string 'name'")
        if ctype not in ("http", "ws", "command", "file", "env"):
            raise ManifestError(
                f"infra.checks[{name!r}]: type must be http|ws|command|file|env"
            )
        if ctype in ("http", "ws") and not check.get("url"):
            raise ManifestError(f"infra.checks[{name!r}]: '{ctype}' probe needs 'url'")
        if ctype == "command" and not check.get("cmd"):
            raise ManifestError(f"infra.checks[{name!r}]: 'command' probe needs 'cmd'")
        if ctype == "file" and not check.get("path"):
            raise ManifestError(f"infra.checks[{name!r}]: 'file' probe needs 'path'")
        if ctype == "env" and (not check.get("path") or not check.get("key")):
            raise ManifestError(
                f"infra.checks[{name!r}]: 'env' probe needs 'path' and 'key'"
            )

    for check in infra.get("persona_checks", []) or []:
        if not isinstance(check, dict):
            raise ManifestError("infra.persona_checks entries must be mappings")
        if not check.get("persona") or not isinstance(check["persona"], str):
            raise ManifestError("infra.persona_checks entries need a string 'persona'")
        if check.get("type") != "command" or not check.get("cmd"):
            raise ManifestError(
                f"infra.persona_checks[{check.get('persona')!r}]: "
                "type must be 'command' with a 'cmd'"
            )


def access_for(persona_id: str, manifest: dict[str, Any]) -> dict[str, Any]:
    """Return the access descriptor for a persona.

    Result keys: ``kind`` (full|participant|none), ``summary`` (human-readable,
    in the manifest language). Authorization is role-based: room names carry no
    scope. ``full`` personas (responsible) operate any room and list recordings;
    every persona with a role is a ``participant`` (join/speak any room).
    """
    perms = manifest["permissions"]
    lang = manifest["language"]

    if persona_id in perms.get("full", []):
        return {
            "kind": "full",
            "summary": (
                "Full access to all meeting rooms and recordings."
                if lang == "en"
                else "Acceso completo a todas las salas de reunión y a las grabaciones."
            ),
        }

    if persona_id in manifest.get("roles", {}):
        return {
            "kind": "participant",
            "summary": (
                "You can join and speak in any meeting room you are invited to."
                if lang == "en"
                else "Puedes unirte y hablar en cualquier sala de reunión a la que te inviten."
            ),
        }

    return {
        "kind": "none",
        "summary": (
            "No access to meeting rooms."
            if lang == "en"
            else "Sin acceso a salas de reunión."
        ),
    }
