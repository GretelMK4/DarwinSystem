"""deploy/configure.py: the test server's settings, and bringing an older server's settings up to date."""
import importlib.util
import json
import os

import pytest

from darwin import comms_net
from darwin.judith import aibait, frontdoor
from darwin.tripwire import kit as tripwire_kit

HERE = os.path.dirname(os.path.abspath(__file__))


@pytest.fixture
def server(tmp_path):
    spec = importlib.util.spec_from_file_location("darwin_configure", os.path.join(HERE, "..", "deploy", "configure.py"))
    configure = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(configure)
    state, share = tmp_path / "state", tmp_path / "share"
    (share / "office").mkdir(parents=True)
    configure.main(str(state), str(share))
    return configure, state, share


def test_a_new_server_gets_settings_every_part_accepts(server):
    _, state, _ = server
    door = frontdoor.load_config(str(state / "frontdoor"))
    kit = tripwire_kit.load_config(str(state / "tripwire"))
    assert door["bait"]["ai"] == "all" and frontdoor.ai_paths(door) == aibait.PATHS
    for name in ("hercules-1", "hercules-2"):
        key = comms_net.public_hex(str(state / name))
        assert len(key) == 192 and door["comms"]["senders"][name] == kit["comms"]["senders"][name] == key
    assert door["comms"]["peers"]["tripwire"]["public_key"] == comms_net.public_hex(str(state / "tripwire"))
    assert kit["comms"]["peers"]["frontdoor"]["public_key"] == comms_net.public_hex(str(state / "frontdoor"))


def test_an_older_servers_settings_are_brought_up_to_date_and_its_own_edits_kept(server, capsys):
    """A server set up before the channel signed every message twice holds 64-character keys, which no
    part would now start with. Setting up again must replace them, add the AI bait, and keep the rest."""
    configure, state, share = server
    for part in ("frontdoor", "tripwire"):
        path = state / part / "config.json"
        cfg = json.loads(path.read_text())
        cfg["comms"]["senders"] = dict.fromkeys(cfg["comms"]["senders"], "ab" * 32)
        cfg["comms"]["senders"]["a-farm-on-another-machine"] = "ef" * 96
        for peer in cfg["comms"]["peers"].values():
            peer["public_key"] = "cd" * 32
        cfg["alerts"]["cooldown_seconds"] = 77                      # the owner's own change
        if part == "frontdoor":
            del cfg["bait"]["ai"]
        path.write_text(json.dumps(cfg))
    with pytest.raises(frontdoor.ConfigError):
        frontdoor.load_config(str(state / "frontdoor"))             # as it stands, the front door would not start

    capsys.readouterr()
    configure.main(str(state), str(share))
    assert capsys.readouterr().out.count("updated") == 2
    door = frontdoor.load_config(str(state / "frontdoor"))
    kit = tripwire_kit.load_config(str(state / "tripwire"))
    for cfg in (door, kit):
        assert cfg["alerts"]["cooldown_seconds"] == 77
        assert cfg["comms"]["senders"]["hercules-1"] == comms_net.public_hex(str(state / "hercules-1"))
        assert cfg["comms"]["senders"]["a-farm-on-another-machine"] == "ef" * 96     # not ours: left alone
    assert door["bait"]["ai"] == "all"
    assert kit["comms"]["peers"]["frontdoor"]["public_key"] == comms_net.public_hex(str(state / "frontdoor"))

    configure.main(str(state), str(share))                          # and a third run changes nothing
    assert "updated" not in capsys.readouterr().out


def test_ai_bait_the_owner_switched_off_stays_off(server):
    configure, state, share = server
    path = state / "frontdoor" / "config.json"
    cfg = json.loads(path.read_text())
    cfg["bait"]["ai"] = []
    path.write_text(json.dumps(cfg))
    configure.main(str(state), str(share))
    assert frontdoor.load_config(str(state / "frontdoor"))["bait"]["ai"] == []


def test_the_first_ai_bait_list_becomes_all_and_an_owners_own_list_is_kept(server):
    """Servers set up when the AI bait was new hold its first seven paths as a list. That list was this
    script's choice, so it becomes "all" and later bait reaches the server. Any other list is the owner's."""
    configure, state, share = server
    path = state / "frontdoor" / "config.json"
    cfg = json.loads(path.read_text())
    cfg["bait"]["ai"] = list(configure.AI_BAIT_FIRST)
    path.write_text(json.dumps(cfg))
    configure.main(str(state), str(share))
    assert json.loads(path.read_text())["bait"]["ai"] == "all"
    assert set(configure.AI_BAIT_FIRST) < set(aibait.PATHS)

    cfg["bait"]["ai"] = ["/api/mcp", "/mcp"]
    path.write_text(json.dumps(cfg))
    configure.main(str(state), str(share))
    assert json.loads(path.read_text())["bait"]["ai"] == ["/api/mcp", "/mcp"]


def test_the_pretend_site_points_snoopers_at_the_bait_and_tells_browsers_nothing(tmp_path):
    spec = importlib.util.spec_from_file_location("darwin_make_site", os.path.join(HERE, "..", "deploy", "make_site.py"))
    make_site = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(make_site)
    make_site.main(str(tmp_path), items=3)
    robots = (tmp_path / "robots.txt").read_text()
    assert robots.startswith("User-agent: *\nDisallow: /\n") and "Disallow: /api/mcp\n" in robots
    home = (tmp_path / "index.html").read_text()
    note = home[home.index("<!--"):home.index("-->")]
    assert "/api/mcp" in note and "/openapi.json" in note
    assert "/api/mcp" not in home.replace(note, "")                      # only in the comment, never on the page
    assert "noindex,nofollow" in home
