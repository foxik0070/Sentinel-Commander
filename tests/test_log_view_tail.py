import pytest

from sentinel import utils


def test_tail_returns_the_end(tmp_path):
    f = tmp_path / "a.log"
    f.write_text("".join(f"line {i}\n" for i in range(50000)))
    text, cut = utils.read_tail(str(f), 3)
    assert text == "line 49997\nline 49998\nline 49999\n"
    assert cut


@pytest.mark.parametrize("data,lines,want,cut", [
    ("", 5, "", False),
    ("a\nb\n", 5, "a\nb\n", False),
    ("a\nb\n", 2, "a\nb\n", False),
    ("a\nb", 1, "b", True),
])
def test_tail_edges(tmp_path, data, lines, want, cut):
    f = tmp_path / "a.log"
    f.write_text(data)
    assert utils.read_tail(str(f), lines) == (want, cut)


def test_tail_reads_a_bounded_amount(tmp_path):
    f = tmp_path / "a.log"
    f.write_text("x" * 1000 + "\nend\n")
    text, cut = utils.read_tail(str(f), 10, max_bytes=100)
    assert text.endswith("end\n") and len(text) <= 100 and cut
