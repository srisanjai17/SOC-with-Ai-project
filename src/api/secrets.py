"""
Docker Secrets Reader

Reads sensitive configuration from Docker secrets (mounted as files
in /run/secrets/) with fallback to environment variables. This ensures
passwords are never stored in docker-compose.yml, .env files, or
version control.

Priority: Docker secrets file > environment variable > default value
"""
import os
from pathlib import Path
from typing import Optional

# Standard Docker secrets mount point
SECRETS_DIR = Path("/run/secrets")


def read_secret(
    name: str,
    env_var: Optional[str] = None,
    default: Optional[str] = None,
) -> Optional[str]:
    """
    Read a secret value with the following priority:
    1. /run/secrets/<name> file (Docker secrets)
    2. Environment variable <env_var> (or uppercased <name>)
    3. Default value

    Args:
        name: Secret name (matches Docker secrets filename)
        env_var: Environment variable name to check (defaults to name.upper())
        default: Fallback value if neither source is available

    Returns:
        The secret value, or default if not found

    Example:
        # In docker-compose.yml:
        #   secrets:
        #     soc_admin_password:
        #       file: ./secrets/soc_admin_password
        #   services:
        #     soc:
        #       secrets:
        #         - soc_admin_password
        #
        # Then in code:
        password = read_secret("soc_admin_password", "SOC_ADMIN_PASSWORD")
    """
    # 1. Check Docker secrets file
    secret_file = SECRETS_DIR / name
    if secret_file.is_file():
        try:
            value = secret_file.read_text(encoding="utf-8").strip()
            if value:
                return value
        except (OSError, UnicodeDecodeError):
            pass

    # 2. Check environment variable
    env_key = env_var or name.upper()
    value = os.environ.get(env_key)
    if value:
        return value

    # 3. Return default
    return default


def read_secret_file(name: str) -> Optional[str]:
    """
    Read a secret directly from /run/secrets/<name> file.
    Returns None if the file doesn't exist or is empty.
    """
    secret_file = SECRETS_DIR / name
    if not secret_file.is_file():
        return None
    try:
        value = secret_file.read_text(encoding="utf-8").strip()
        return value if value else None
    except (OSError, UnicodeDecodeError):
        return None
