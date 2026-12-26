"""Where the installation lives, and where it lived under the old package name `sentinel`.

The upgrade moves the files and rewrites config.yaml, but a template that was not updated can write the old paths back.
Such a value would name a place that is no longer there, so it is read as the new one (with a warning)."""
import os

OLD_TO_NEW = {
    "/opt/Sentinel": "/opt/sentinel-commander",
    "/var/lib/sentinel": "/var/lib/sentinel-commander",
    "/var/log/sentinel": "/var/log/sentinel-commander",
}


def _moved(value, exists):
    for old, new in OLD_TO_NEW.items():
        if value == old or value.startswith(old + "/"):
            target = new + value[len(old):]
            if not exists(value) and (exists(target) or (exists(new) and not exists(old))):
                return target
    return value


def modernize(data, exists=os.path.exists):
    """(data with moved paths replaced, [(old value, new value)])."""
    changed = []

    def walk(obj):
        if isinstance(obj, str):
            got = _moved(obj, exists)
            if got != obj:
                changed.append((obj, got))
            return got
        if isinstance(obj, dict):
            return {k: walk(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [walk(v) for v in obj]
        return obj

    return walk(data), changed
