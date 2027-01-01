"""#43: a value of a wrong type in config.yaml is left out with a warning, the service starts."""
import copy
import tempfile
from pathlib import Path

import pytest
import yaml

from sentinel import config

BAD = [None, 5, "abc", [1], {"x": 1}, ["a"]]
NESTED = {"smtp": ["port"], "weekly_report": ["day", "hour"], "self_monitor": ["interval_seconds"],
          "api_audit": ["retention_days", "auth_fails", "read_burst", "probe_paths"], "issue_expiry_days": ["a"],
          "lifecycle": ["recheck_fresh_min", "recheck_agent_silence_min", "recheck_source_silence_min"],
          "api_watch": ["paths", "link_paths", "credentials", "records"], "security_center": ["exclude_hosts"]}


@pytest.fixture(autouse=True)
def restore():
    before = {k: copy.deepcopy(v) for k, v in vars(config).items() if k.isupper()}
    loaded, config._loaded = config._loaded, False          # as at the start of the service
    yield
    vars(config).update(before)
    config._loaded = loaded


def load(data, tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(data))
    config.CONFIG_PATH, config.DATA_DIR = Path(path), str(tmp_path / "none")
    return config._load_config_file()


@pytest.mark.parametrize("key", sorted(config._KNOWN_KEYS))
def test_no_wrong_type_stops_the_load(key, tmp_path):
    for bad in BAD:
        load({key: bad}, tmp_path)


def test_no_wrong_type_inside_a_section_stops_the_load(tmp_path):
    for section, keys in NESTED.items():
        for key in keys:
            for bad in BAD:
                load({section: {key: bad}}, tmp_path)
    for rule in ({"channel": "a", "hours": "x"}, {"channel": 1, "hours": 1}):
        load({"sla_rules": [rule]}, tmp_path)
    for whole in ("abc", [1], 5):
        load(whole, tmp_path)


def test_the_wrong_value_is_named_and_the_rest_is_used(tmp_path):
    load({"web": None, "db_retention_days": "hello", "instance_name": "n205"}, tmp_path)
    assert config.INSTANCE_NAME == "n205"
    said = " ".join(w["message"] for w in config.VALIDATION_WARNINGS)
    assert "db_retention_days has a value of a wrong type" in said and "web has" in said
