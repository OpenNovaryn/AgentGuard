import pytest

from agentguard.scanners.structured import MAX_CHARS, InvalidData, parse


@pytest.mark.parametrize(
    ("text", "suffix"),
    [
        ('{"servers":\n {"sample": {\n "args": ["hi", "one\\"two"]}}}', ".json"),
        ("servers:\n  sample:\n    args: [hi, 'one\"two']", ".yml"),
        ('# Demo\n[servers.sample]\nargs = ["hi", \'one"two\']', ".toml"),
    ],
)
def test_location_of_fields(text: str, suffix: str) -> None:
    parsed = parse(text.replace("\n", "\r\n"), suffix)
    assert parsed.data == {"servers": {"sample": {"args": ["hi", 'one"two']}}}
    assert parsed.line("servers", "sample", "args", 1) == 3
    assert parsed.line("servers", "sample", "absent") == 2
    assert parsed.line("missing") == 1
    assert "sample" not in repr(parsed)


def test_yaml_strings_and_markers() -> None:
    parsed = parse("on: [push]\nsteps:\n  - run: |\n      echo yes\n      echo done", ".yaml")
    assert parsed.data["on"] == ["push"]
    assert parsed.data["steps"][0]["run"].endswith("echo done")
    assert parsed.line("steps", 0, "run") == 3


@pytest.mark.parametrize(
    ("text", "suffix"),
    [
        ("", ".yaml"),
        ("x: !unsupported value", ".yml"),
        ("x: &a [v]\ny: *a", ".yaml"),
        ("a: 1\na: 2", ".yaml"),
        ("a: *bad", ".yaml"),
        ("a: 1\n---\nb: 2", ".yml"),
        ("<<: {key: value}", ".yaml"),
        ("a: [[", ".yml"),
        ("- one", ".yaml"),
        ('{"a": 1, "a": 2}', ".json"),
        ('{"invalid":NaN}', ".json"),
        ("[", ".toml"),
        ("[1]", ".json"),
        ("{}", ".js"),
        ('{"x":' + "[" * 55 + "]" * 55 + "}", ".json"),
        ("a: " + "[" * 55 + "]" * 55, ".yaml"),
        ("a: [" + ("0," * 20_001) + "0]", ".json"),
        ('{"a":[' + ("1," * 20_001) + "0]}", ".json"),
        ("a" * (MAX_CHARS + 1), ".toml"),
    ],
)
def test_fails_closed(text: str, suffix: str) -> None:
    with pytest.raises(InvalidData):
        parse(text, suffix)
