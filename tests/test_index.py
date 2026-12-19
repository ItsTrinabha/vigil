import random

import pytest

from vigil.detection.index import AhoCorasick, normalise
from vigil.detection.sigma import _parse_key, _to_str, compile_rule


def test_automaton_finds_the_same_words_as_a_plain_search():
    rng = random.Random(1)
    for _ in range(300):
        words = list({"".join(rng.choices("abc", k=rng.randint(1, 5))) for _ in range(rng.randint(1, 12))})
        text = "".join(rng.choices("abcd", k=rng.randint(0, 40)))
        assert {words[i] for i in AhoCorasick(words).search(text)} == {w for w in words if w in text}


def rule(detection):
    r = compile_rule({"title": "t", "id": "t", "logsource": {}, "detection": detection})
    assert r.error is None, r.error
    return r


@pytest.mark.parametrize("detection, clauses", [
    ({"a": {"x|contains": "Mimikatz"}, "condition": "a"}, [{"mimikatz"}]),
    ({"a": {"x|contains": ["one", "two"]}, "condition": "a"}, [{"one", "two"}]),
    ({"a": {"x|contains|all": ["sh", "longer"]}, "condition": "a"}, [{"longer"}, {"sh"}]),
    ({"a": {"x": "ab*cdef?g"}, "condition": "a"}, [{"cdef"}]),
    ({"a": {"x": "needle"}, "b": {"y": "filter"}, "condition": "a and not b"}, [{"needle"}]),
    ({"a": {"x": "one"}, "b": {"y": "two"}, "condition": "1 of them"}, [{"one", "two"}]),
    ({"a": {"EventID": 4625}, "condition": "a"}, [{"4625"}]),
    ({"a": {"x": "one", "y": ["two", "three"]}, "condition": "a"}, [{"one"}, {"two", "three"}]),
    ({"a": {"x|contains": ["😀", "🧑\u200d💻"]}, "condition": "a"}, [{"😀", "🧑\u200d💻"}]),
    ({"a": {"x|contains": "caf\u00e9"}, "condition": "a"}, [{"caf\u00e9"}]),
    ({"a": {"x": "caf\u00e9*"}, "condition": "a"}, []),  # regular expressions ignore case differently
    # Nothing is certain to be present, so these must always be evaluated.
    ({"a": {"x": "one"}, "condition": "not a"}, []),
    ({"a": {"x|re": "one"}, "condition": "a"}, []),
    ({"a": {"x": ["one", None]}, "condition": "a"}, []),
    ({"a": {"x": "one"}, "b": {"y|cidr": "10.0.0.0/8"}, "condition": "a or b"}, []),
])
def test_clauses(detection, clauses):
    assert list(rule(detection).clauses) == clauses


def test_letters_that_only_match_when_ignoring_case_are_not_missed():
    assert normalise("\u017fudo \u212aill") == "sudo kill"


@pytest.mark.parametrize("pattern", ["stra\u00dfe", "\u0130stanbul", "\u03a3\u0391\u03a3", "\u212aill", "caf\u00c9", "\u24c2", "\u017fudo", "i\u0307x"])
@pytest.mark.parametrize("modifier", ["", "|contains", "|contains|cased"])
@pytest.mark.parametrize("wildcard", ["", "*"])
def test_unusual_letters_are_never_missed(pattern, modifier, wildcard):
    from vigil.detection.index import RuleIndex
    r = rule({"a": {f"x{modifier}": pattern + wildcard}, "condition": "a"})
    index = RuleIndex([r])
    for text in (pattern, pattern.lower(), pattern.upper(), pattern.swapcase(), f"a{pattern}b", f"a{pattern.upper()}b", pattern.casefold()):
        if r.predicate({"x": text}):
            assert index.candidates({"x": text}, _to_str) == [r], text


def brute_force(engine, event):
    """What the engine did before it had an index: try every rule."""
    return [r.id for r in engine.rules if r.predicate and r.match(event)]


def test_index_never_changes_the_result(engine):
    """Build events out of the rules' own values, so that many rules match, and
    compare the index with evaluating every rule."""
    rng = random.Random(7)
    usable = [r for r in engine.rules if r.predicate]
    matched = 0
    for target in rng.sample(usable, 500):
        event = {"log.product": target.logsource.get("product"), "log.category": target.logsource.get("category"),
                 "log.services": [target.logsource.get("service")], "message": "", "host.name": "HOST"}
        for name, selection in target.raw["detection"].items():
            if name == "condition" or name.startswith("filter"):
                continue
            for part in selection if isinstance(selection, list) else [selection]:
                if not isinstance(part, dict):
                    event["message"] += f" {part}"
                    continue
                for key, values in part.items():
                    field, mods = _parse_key(str(key))
                    values = [v for v in (values if isinstance(values, list) else [values]) if v is not None]
                    if not values:
                        continue
                    chosen = values if "all" in mods else [rng.choice(values)]
                    text = " ".join(_to_str(v).replace("\\\\", "\\").replace("*", "zz") for v in chosen)
                    text = text if rng.random() < 0.5 else text.upper()
                    event[field] = f"{event.get(field, '')}{text}"
        expected = brute_force(engine, event)
        got = [r.id for r in engine._index.candidates(event, _to_str) if r.match(event)]
        assert got == expected
        matched += bool(expected)
    assert matched > 250, "too few events matched anything for this test to mean much"


def test_index_covers_most_bundled_rules(engine):
    assert engine._index.indexed > 0.95 * len(engine.rules)
