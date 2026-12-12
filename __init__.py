"""Binary Ninja entry point: the plugin folder is loaded as a package and registers the commands."""

try:
    from .driver_triage.plugin import register as _r

    _r()
except ImportError as _exc:
    # Only a missing Binary Ninja API (headless tooling, the CLI) is silent; any other import
    # problem reaches Binary Ninja's plugin loader, which reports it.
    if __package__ and (_exc.name or "").partition(".")[0] != "binaryninja":
        raise
