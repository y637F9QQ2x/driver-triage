"""Binary Ninja entry point: the plugin folder is loaded as a package and registers the commands."""

try:
    import binaryninja as _binaryninja
except ImportError:  # not inside Binary Ninja (headless CLI, tooling): nothing to register
    _binaryninja = None

if _binaryninja is not None:
    try:
        from .driver_triage.plugin import register as _register

        _register()
    except Exception as _error:  # keep Binary Ninja usable, but say why the commands are missing
        import sys as _sys
        import traceback as _traceback

        _message = ("[Driver Triage] the plugin failed to load, so its commands are not available:\n"
                    + "".join(_traceback.format_exception(type(_error), _error, _error.__traceback__)))
        _log_error = getattr(_binaryninja, "log_error", None)
        if callable(_log_error):
            _log_error(_message)
        else:
            _sys.stderr.write(_message + "\n")
