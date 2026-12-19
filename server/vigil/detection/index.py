"""Rule index: finds the few rules that could match an event without running
all of them.

Most rules can only match if the event contains some fixed text. A rule that
looks for `CommandLine|contains: mimikatz` can be skipped when no field
contains "mimikatz". While a rule is compiled, `sigma.py` works out its *clauses*. Each
clause is a set of texts, called atoms, and if the rule matches then every
clause has at least one atom in the event.

All atoms go into one Aho-Corasick automaton, which finds every atom in an
event in a single pass, however many rules are loaded. Rules whose clauses are
all satisfied are then evaluated in full, so the index can never cause a false
match. Rules without clauses (pure regex, CIDR, `not` ...) are always
evaluated.
"""
from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Iterable

# Longer atoms are cut to their last characters. A shorter atom is still
# always present when the rule matches, and it keeps the automaton small.
MAX_ATOM = 16
# More clauses per rule rule out more events, with diminishing returns.
MAX_CLAUSES = 4

Clauses = tuple[frozenset[str], ...]

# With re.IGNORECASE these letters match ASCII ones, but str.lower() does not
# turn them into ASCII. Without this, writing "ſudo" could get past the index.
_FOLD = str.maketrans({"\u0130": "i", "\u0131": "i", "\u017f": "s", "\u212a": "k"})


def normalise(text: str) -> str:
    return text.lower() if text.isascii() else text.translate(_FOLD).lower()


# Characters that normalise() and str.lower() treat differently, and the capital
# sigma, whose lower case depends on the letters around it.
_UNSAFE = frozenset("\u0130\u0131\u017f\u0307\u03a3\u03c2\u03c3")


def make_atom(literal: str, wildcards: bool = False) -> str | None:
    """The indexed form of a literal, or None if it cannot be used.

    Patterns with wildcards are matched by regular expressions. Those ignore
    case differently from lower() for some letters, so from such patterns only
    ASCII and characters without case, such as emoji, are used.
    """
    if not literal or "\x00" in literal or not _UNSAFE.isdisjoint(literal):
        return None
    if wildcards and not all(c.isascii() or c.lower() == c.upper() == c.casefold() == c for c in literal):
        return None
    return literal.lower()[-MAX_ATOM:]


def _selectivity(clause: frozenset[str]) -> tuple[int, int]:
    """Higher for clauses that fewer events satisfy: long atoms, and few of them."""
    return min(min(map(len, clause)), 6), -len(clause)


def any_of(alternatives: Iterable[Clauses]) -> Clauses:
    """Clauses for `a or b`: one of the alternatives' clauses must hold, so
    join the best clause of each into one."""
    merged: set[str] = set()
    for clauses in alternatives:
        if not clauses:
            return ()
        merged |= clauses[0]
    return (frozenset(merged),) if merged else ()


def all_of(parts: Iterable[Clauses]) -> Clauses:
    """Clauses for `a and b`: everything that holds for either side holds. The
    most selective clauses come first."""
    clauses = dict.fromkeys(clause for part in parts for clause in part)
    return tuple(sorted(clauses, key=_selectivity, reverse=True)[:MAX_CLAUSES])


class AhoCorasick:
    """Finds which of many words occur in a text, in one pass over the text."""

    def __init__(self, words: Iterable[str]):
        self._next: list[dict[str, int]] = [{}]
        self._found: list[tuple[int, ...]] = [()]
        for number, word in enumerate(words):
            state = 0
            for char in word:
                if char not in self._next[state]:
                    self._next[state][char] = len(self._next)
                    self._next.append({})
                    self._found.append(())
                state = self._next[state][char]
            self._found[state] += (number,)
        self._link_failures()

    def _link_failures(self) -> None:
        """Point each state at the longest suffix that is also a prefix of a word."""
        self._fail = [0] * len(self._next)
        pending = deque(self._next[0].values())
        while pending:
            state = pending.popleft()
            for char, child in self._next[state].items():
                pending.append(child)
                fallback = self._fail[state]
                while fallback and char not in self._next[fallback]:
                    fallback = self._fail[fallback]
                self._fail[child] = self._next[fallback].get(char, 0)
                self._found[child] += self._found[self._fail[child]]

    def search(self, text: str) -> set[int]:
        """Numbers of the words present in text."""
        result: set[int] = set()
        next_states, fail, found = self._next, self._fail, self._found
        state = 0
        for char in text:
            target = next_states[state].get(char)
            while target is None and state:
                state = fail[state]
                target = next_states[state].get(char)
            state = target or 0
            if found[state]:
                result.update(found[state])
        return result


class RuleIndex:
    """Candidate lookup over rules that have a `logsource` and `clauses`."""

    def __init__(self, rules: list):
        self._rules = rules
        self._always = [p for p, rule in enumerate(rules) if not rule.clauses]
        self.indexed = len(rules) - len(self._always)

        numbers: dict[str, int] = {}
        for rule in rules:
            for clause in rule.clauses:
                for atom in clause:
                    numbers.setdefault(atom, len(numbers))
        # The first clause leads to the rule, and the others are then checked.
        self._by_atom: dict[int, list[int]] = defaultdict(list)
        self._others: list[tuple[frozenset[int], ...]] = []
        for position, rule in enumerate(rules):
            clauses = [frozenset(numbers[atom] for atom in clause) for clause in rule.clauses]
            self._others.append(tuple(clauses[1:]))
            for number in clauses[0] if clauses else ():
                self._by_atom[number].append(position)
        self._automaton = AhoCorasick(numbers)

    def candidates(self, event: dict, to_text) -> list:
        """Rules that could match event, in their original order."""
        present = self._automaton.search(_searchable(event, to_text))
        positions = set(self._always)
        for number in present:
            positions.update(self._by_atom.get(number, ()))
        rules, others = self._rules, self._others
        return [rules[p] for p in sorted(positions)
                if rules[p].matches_logsource(event) and not any(map(present.isdisjoint, others[p]))]


def _searchable(event: dict, to_text) -> str:
    """Every distinct value of the event, separated so atoms cannot span two."""
    values: dict[str, None] = {}
    for value in event.values():
        for item in value if isinstance(value, list) else (value,):
            if item is not None:
                values[to_text(item)] = None
    return normalise("\x00".join(values))
