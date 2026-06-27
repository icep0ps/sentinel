from __future__ import annotations
import logging

logging.basicConfig(
    level=logging.WARNING,
    format="%(levelname)s %(name)s: %(message)s",
)

log = logging.getLogger("sentinel")


def set_verbose() -> None:
    log.setLevel(logging.DEBUG)
