"""The command the operator typed, for the logo, the help and the commands to copy.

AppSec Analyzer's `verify` starts the Verifier and names its own call in `CALLED_AS`. The value only changes
what is shown: it selects no option, target or limit, and anything that is not `<name> verify` is ignored.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping

NAME = "appsec-verifier"
CALLED_AS = "APPSEC_VERIFIER_CALLED_AS"
_CALL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63} verify")
# The name as a command, not in a path, a package extra or an address. `verify` is the Verifier's default command
# there, so it is not repeated; only its help needs it, because `… verify --help` is the overview.
_COMMAND = re.compile(rf"(?<![\w./-]){NAME}(?![\w.\[/-])(?P<command> verify\b(?! --help))?")


def called_as(env: Mapping[str, str] | None = None) -> str:
    """`appsec-verifier`, or the Analyzer's call such as `appsec-analyzer verify`."""
    call = (os.environ if env is None else env).get(CALLED_AS, "")
    return call if _CALL.fullmatch(call) else NAME


def as_called(text: str) -> str:
    """`text` with each Verifier command as the operator can type it."""
    call = called_as()
    return text if call == NAME else _COMMAND.sub(call, text)
