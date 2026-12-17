from honeypot.beacon.ratelimit import WINDOW_SECONDS, SlidingWindowLimiter


class FakeClock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


def test_allows_up_to_limit_then_drops():
    clock = FakeClock()
    lim = SlidingWindowLimiter(3, clock=clock)
    assert [lim.allow("a") for _ in range(5)] == [True, True, True, False, False]
    assert lim.dropped == 2


def test_keys_are_independent():
    lim = SlidingWindowLimiter(1, clock=FakeClock())
    assert lim.allow("a")
    assert lim.allow("b")
    assert not lim.allow("a")


def test_window_slides():
    clock = FakeClock()
    lim = SlidingWindowLimiter(2, clock=clock)
    assert lim.allow("a")
    assert lim.allow("a")
    assert not lim.allow("a")
    clock.t += WINDOW_SECONDS + 0.001
    assert lim.allow("a")


def test_memory_is_bounded():
    lim = SlidingWindowLimiter(1, max_keys=100, clock=FakeClock())
    for i in range(1000):
        lim.allow(f"k{i}")
    assert len(lim._events) == 100
    assert lim.allow("k0")  # oldest key was evicted, so it starts fresh


def test_reset():
    lim = SlidingWindowLimiter(1, clock=FakeClock())
    lim.allow("a")
    lim.allow("a")
    lim.reset()
    assert lim.dropped == 0
    assert lim.allow("a")
