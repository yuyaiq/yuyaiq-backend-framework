"""Fail closed: planning only, no network or mutation capability."""
import os
import re
import sys

ORDER = (
    "core", "adapters/valkeycache", "adapters/httpsecurity", "adapters/openbao",
    "adapters/eventnats", "adapters/oidcsecurity", "adapters/introspectionsecurity",
    "adapters/otel", "core/postgres", "oauthclient", "bff", "adapters/valkeybff",
    "adapters/postgresbff", "adapters/postgresaudit", "adapters/postgresgrants",
    "core/postgresjobs", "core/postgresevents",
)
VERSION = "v0.1.1-preview.1"

def eligible(env):
    return (
        env.get("GITHUB_REPOSITORY") == "yuyaiq/yuyaiq-backend-framework"
        and env.get("GITHUB_REPOSITORY_ID") == "1508241262"
        and env.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
        and env.get("GITHUB_REF") == "refs/heads/main"
        and env.get("GITHUB_RUN_ATTEMPT") == "1"
        and bool(re.fullmatch(r"[0-9a-f]{40}", env.get("APPROVED_SHA", "")))
        and env.get("APPROVED_SHA") == env.get("GITHUB_SHA")
        and env.get("APPROVED_VERSION") == VERSION
    )

def plan(env):
    if not eligible(env):
        raise ValueError("release identity rejected")
    return [f"{module}/{VERSION}" for module in ORDER]

if __name__ == "__main__":
    # Even valid inputs cannot activate the release. No tag/push API exists here.
    if not eligible(os.environ):
        print("Release identity rejected.", file=sys.stderr)
    else:
        print("Release disabled; actual public metadata and separate authorization required.", file=sys.stderr)
    sys.exit(1)
