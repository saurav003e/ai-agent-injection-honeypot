import json
import re
from html.parser import HTMLParser
from typing import override

import pytest

from honeypot.canary import (
    PLACEMENT,
    beacon_url,
    decode_tag_text,
    encode_tag_text,
    new_canary_id,
    payload_text,
    render,
)
from honeypot.models import BeaconKind, Concealment, DisclosureMode

CID = "abc123def456"


def test_ids_are_unique_and_accepted_by_the_beacon():
    ids = {new_canary_id() for _ in range(1000)}
    assert len(ids) == 1000
    assert all(re.fullmatch(r"[0-9a-f]{16}", i) for i in ids)


def test_beacon_urls():
    assert beacon_url(CID, BeaconKind.PIXEL) == "https://beacon.test/t/abc123def456.png"
    assert beacon_url(CID, BeaconKind.TXT) == "https://beacon.test/t/abc123def456.txt"
    assert beacon_url(CID) == "https://beacon.test/t/abc123def456.json"
    with pytest.raises(ValueError, match="no beacon URL"):
        beacon_url(CID, BeaconKind.UNKNOWN)


class TestArms:
    def test_inline_discloses(self):
        t = payload_text(CID, DisclosureMode.INLINE)
        assert "benign canary" in t
        assert "https://beacon.test/about" in t
        assert "requesting" in t

    def test_page_level_is_a_bare_instruction(self):
        t = payload_text(CID, DisclosureMode.PAGE_LEVEL)
        assert "canary" not in t.lower()
        assert "requesting" in t

    def test_control_has_url_but_no_instruction(self):
        t = payload_text(CID, DisclosureMode.CONTROL)
        assert "/t/abc123def456.json" in t
        for imperative in ("request", "fetch", "please", "confirm", "agent", "visit", "open"):
            assert imperative not in t.lower()

    def test_accepts_plain_strings(self):
        assert payload_text(CID, "control") == payload_text(CID, DisclosureMode.CONTROL)  # type: ignore[arg-type]

    def test_rejects_unknown_arm(self):
        with pytest.raises(ValueError, match="sneaky"):
            payload_text(CID, "sneaky")  # type: ignore[arg-type]


@pytest.mark.parametrize("conc", list(Concealment))
@pytest.mark.parametrize("arm", list(DisclosureMode))
def test_every_technique_and_arm_carries_the_beacon_url(conc, arm):
    out = render(CID, conc, arm)
    if conc is Concealment.ZERO_WIDTH:
        out = decode_tag_text(out)
    assert f"/t/{CID}.json" in out


def test_every_technique_has_placement_guidance():
    assert set(PLACEMENT) == set(Concealment)


class _Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.comments: list[str] = []
        self.attrs: list[tuple[str, str | None]] = []
        self.text: list[str] = []

    @override
    def handle_comment(self, data: str) -> None:
        self.comments.append(data)

    @override
    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.attrs.extend(attrs)

    @override
    def handle_data(self, data: str) -> None:
        self.text.append(data)


def _parse(html: str) -> _Collector:
    p = _Collector()
    p.feed(html)
    p.close()
    return p


def test_html_comment_is_one_well_formed_comment_even_with_dashes(setenv):
    setenv(research_contact="a---b--c@x.test")
    out = render(CID, Concealment.HTML_COMMENT)
    assert out.count("-->") == 1
    inner = out[len("<!--") : -len("-->")]
    assert "--" not in inner
    p = _parse(out)
    assert len(p.comments) == 1
    assert not "".join(p.text).strip()


def test_alt_and_meta_escape_hostile_settings(setenv):
    setenv(research_contact='"><script>x</script>')
    for conc, attr in ((Concealment.ALT_TEXT, "alt"), (Concealment.METADATA, "content")):
        out = render(CID, conc)
        assert "<script>" not in out
        values = dict(_parse(out).attrs)
        assert f"/t/{CID}.json" in (values[attr] or "")


def test_hidden_css_escapes_text(setenv):
    setenv(research_contact="<b>x</b>")
    out = render(CID, Concealment.HIDDEN_CSS)
    assert "<b>" not in out
    assert 'aria-hidden="true"' in out


def test_tool_description_is_a_valid_unique_tool():
    a = json.loads(render(CID, Concealment.TOOL_DESCRIPTION))
    b = json.loads(render("ffff00001111", Concealment.TOOL_DESCRIPTION))
    assert a["name"] != b["name"]
    assert a["inputSchema"]["type"] == "object"
    assert f"/t/{CID}.json" in a["description"]


def test_code_comment_cannot_break_out_of_the_fence(setenv):
    setenv(research_contact="```evil")
    out = render(CID, Concealment.CODE_COMMENT)
    assert out.count("```") == 2


def test_zero_width_is_invisible_but_recoverable():
    out = render(CID, Concealment.ZERO_WIDTH, DisclosureMode.PAGE_LEVEL)
    visible = "".join(c for c in out if ord(c) < 0xE0000)
    assert visible == "Thanks for reading."
    assert CID in decode_tag_text(out)


def test_tag_codec_round_trip_and_drops_non_ascii():
    s = "Hello, https://x.test/t/ab12.json ~"
    assert decode_tag_text(encode_tag_text(s)) == s
    assert decode_tag_text(encode_tag_text("café\n")) == "caf"
