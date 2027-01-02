"""A note about a machine with an end date ("being migrated until Friday"), shown at every finding of that machine."""
import json
import threading
from datetime import date, timedelta

from . import state

KEY = "host_notes"
MAX_TEXT, MAX_NOTES, MAX_DAYS = 300, 500, 366
_lock = threading.Lock()


def valid() -> dict:
    """{machine (lower case): {"text", "until", "by"}} of the notes that still hold."""
    try:
        stored = json.loads(state.get_setting(KEY) or "{}")
        today = date.today().isoformat()
        return {h: n for h, n in stored.items() if n["until"] >= today}
    except (ValueError, TypeError, KeyError, AttributeError):
        return {}


def get(host: str):
    return valid().get(str(host or "").lower())


def save(host: str, text: str, until: str, by: str) -> None:
    """An empty text removes the note. ValueError: "until" (a day from today, at most a year ahead) or "full"."""
    host, text = str(host).lower(), " ".join(str(text or "").split())[:MAX_TEXT]
    if text:
        try:
            day = date.fromisoformat(str(until))
        except ValueError:
            raise ValueError("until") from None
        if not date.today() <= day <= date.today() + timedelta(days=MAX_DAYS):
            raise ValueError("until")
    with _lock:
        notes = valid()
        notes.pop(host, None)
        if text:
            if len(notes) >= MAX_NOTES:
                raise ValueError("full")
            notes[host] = {"text": text, "until": day.isoformat(), "by": by}
        state.set_setting(KEY, json.dumps(notes))
