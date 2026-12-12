"""Normal current mutation lock holders remain serialized without legacy emission."""

from __future__ import annotations

from pathlib import Path
from queue import Queue
from threading import Event, Lock, Thread

from agent_assure.reporting.mutation import _mutation_output_lock


def test_two_normal_current_mutation_lock_holders_serialize(tmp_path: Path) -> None:
    # Both contenders use the real lock, a new owned directory, and no
    # altered paths, timing hooks, producers, or fabricated artifacts.
    out = tmp_path / "ordinary-lock-holders"
    out.mkdir()
    first_entered = Event()
    second_attempting = Event()
    second_entered = Event()
    release_first = Event()
    trace_guard = Lock()
    trace: list[str] = []
    failures: Queue[BaseException] = Queue()
    timeout = 10.0

    def record(step: str) -> None:
        with trace_guard:
            trace.append(step)

    def first() -> None:
        try:
            with _mutation_output_lock(out):
                record("first-enter")
                first_entered.set()
                assert release_first.wait(timeout), "first holder was not released"
                record("first-leave")
        except BaseException as exc:
            failures.put(exc)

    def second() -> None:
        try:
            assert first_entered.wait(timeout), "first holder did not acquire the lock"
            record("second-attempt")
            second_attempting.set()
            with _mutation_output_lock(out):
                record("second-enter")
                second_entered.set()
                record("second-leave")
        except BaseException as exc:
            failures.put(exc)

    incumbent = Thread(target=first, daemon=True)
    contender = Thread(target=second, daemon=True)
    incumbent.start()
    contender.start()
    try:
        assert first_entered.wait(timeout)
        assert second_attempting.wait(timeout)
        # The incumbent is deliberately still in the ordinary critical
        # section. The contender's entry event cannot precede its release.
        assert not second_entered.wait(0.1)
    finally:
        release_first.set()
        incumbent.join(timeout)
        contender.join(timeout)
    assert not incumbent.is_alive()
    assert not contender.is_alive()
    if not failures.empty():
        raise failures.get_nowait()
    assert second_entered.is_set()
    assert trace == ["first-enter", "second-attempt", "first-leave", "second-enter", "second-leave"]
