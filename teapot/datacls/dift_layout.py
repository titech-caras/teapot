from dataclasses import dataclass
from functools import cached_property
from typing import Tuple


AppRange = Tuple[int, int]
# Every layout bounds its tag memory at multiples of 256 MiB.
TAG_WINDOW_SHIFT = 28


@dataclass(frozen=True)
class DiftLayout:
    """A DIFT address-space layout: the runtime's, from its contract (teapot/runtime_contract.py)."""
    name: str
    arch: str
    xor_mask: int
    asan_shadow_offset: int
    app_ranges: Tuple[AppRange, ...]

    def __post_init__(self):
        if self.xor_mask <= 0:
            raise ValueError(f"DIFT layout {self.name} has an invalid XOR mask")
        previous_end = 0
        for start, end in sorted(self.app_ranges):
            if start < 0 or start >= end:
                raise ValueError(f"Invalid app range in DIFT layout {self.name}")
            if start < previous_end:
                raise ValueError(f"DIFT layout {self.name} app ranges overlap")
            previous_end = end

        for shadow_start, shadow_end in self._tag_ranges():
            for app_start, app_end in self.app_ranges:
                if shadow_start < app_end and app_start < shadow_end:
                    raise ValueError(f"DIFT layout {self.name} tag and app ranges overlap")
                asan_start = (app_start >> 3) + self.asan_shadow_offset
                asan_end = ((app_end - 1) >> 3) + self.asan_shadow_offset + 1
                if shadow_start < asan_end and asan_start < shadow_end:
                    raise ValueError(f"DIFT layout {self.name} tag and ASan ranges overlap")

    def _tag_ranges(self):
        granularity = self.xor_mask & -self.xor_mask
        for start, end in self.app_ranges:
            while start < end:
                chunk_end = min(end, (start // granularity + 1) * granularity)
                yield start ^ self.xor_mask, ((chunk_end - 1) ^ self.xor_mask) + 1
                start = chunk_end

    @cached_property
    def tag_windows(self) -> Tuple[AppRange, ...]:
        """The tag memory, with the unused gaps inside it, in units of 1 << TAG_WINDOW_SHIFT bytes."""
        windows = []
        in_window = False
        for start, end, is_tag in sorted([(*r, True) for r in self._tag_ranges()] +
                                         [(*r, False) for r in self.app_ranges]):
            if is_tag:
                windows.append((windows.pop()[0] if in_window else start, end))
            in_window = is_tag
        if any(bound % (1 << TAG_WINDOW_SHIFT) for window in windows for bound in window):
            raise ValueError(f"DIFT layout {self.name} tag memory is not aligned")
        return tuple((start >> TAG_WINDOW_SHIFT, end >> TAG_WINDOW_SHIFT) for start, end in windows)
