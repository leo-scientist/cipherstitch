"""What each value's steps cost the layers of a trellis code (docs/methods.md#trellis-coding):
the ternary first layer's costs and the sample its λ is solved on, the binary layer's
cheaper step and which way it goes. Moved verbatim out of trellis.py: the golden digests
depend on their float operations."""

import os
from collections.abc import Callable, Iterator

import numpy as np
import numpy.typing as npt

from cipherstitch.methods import stc, ternary

Values = npt.NDArray[np.integer]
Costs = stc.Costs
Ups = npt.NDArray[np.bool_]
Tilts = npt.NDArray[np.int8]
# The costs of the steps that flip and keep the second bit of some values, given what a step
# of each costs either way and their tilts.
PlaneCosts = Callable[[Values, Costs, Tilts], tuple[Costs, Costs]]

_CHUNK = 1 << 17
_LAMBDA_SAMPLE = 1 << 16  # units the first layer's λ is solved on: it only shapes its costs
_COST_CAP = 1e30  # stands in for an infinite cost where λ multiplies it
_EXPONENT_CAP = 128.0  # e^(−128) is 0 in float32


def cheaper_steps(values: Values, costs: Costs, tilts: Tilts, plane_costs: PlaneCosts) -> Tilts:
    """Overwrites ``costs`` with the cost of each value's cheaper step, either of which flips
    its parity, and gives which step that is: 1 the one that flips the second bit, −1 the one
    that keeps it, 0 for a tie. A step beyond the range costs infinity, so the other is the
    cheaper there."""
    cheaper = np.empty(values.size, dtype=np.int8)

    for part, flip, keep in plane_chunks(values, costs, tilts, plane_costs):
        cheaper[part] = np.less(flip, keep).view(np.int8) - np.greater(flip, keep).view(np.int8)
        costs[part] = np.minimum(flip, keep)

    return cheaper


def parity_ups(odd: npt.NDArray[np.bool_], cheaper: Tilts) -> Ups:
    """Which of the values a binary code steps go up: those whose cheaper step is up, and at
    random where both cost the same, as in LSB matching. A fixed choice would step every
    even value down and every odd one up under symmetric costs. The step that flips the
    second bit is up from an odd value."""
    flips = np.where(cheaper == 0, _coin_flips(cheaper.size), cheaper > 0)

    return np.equal(flips, odd)


def _coin_flips(count: int) -> npt.NDArray[np.bool_]:
    random = np.frombuffer(os.urandom(-(-count // 8)), dtype=np.uint8)

    return np.unpackbits(random, count=count).astype(bool)


def plane_chunks(
    values: Values, costs: Costs, tilts: Tilts, plane_costs: PlaneCosts
) -> Iterator[tuple[slice, Costs, Costs]]:
    """:data:`PlaneCosts` chunk by chunk: a tail's arrays are the largest the writer holds."""
    for start in range(0, values.size, _CHUNK):
        part = slice(start, start + _CHUNK)
        yield part, *plane_costs(values[part], costs[part], tilts[part])


def first_layer_costs(
    values: Values, costs: Costs, tilts: Tilts, plane_costs: PlaneCosts, bits: int
) -> Costs:
    """What flipping each value's second bit costs the first layer: its step's cost, and the
    value's share in the second layer, which could step it the other way (Filler, Judas and
    Fridrich 2011, the multi-layered construction): ``flip + ln(1 + e^(−λ keep)) / λ``."""
    sample = lambda_sample(values, costs, tilts, plane_costs)
    lam = ternary.ternary_lambda(sample, bits, values.size)
    cap = np.float32(_EXPONENT_CAP / lam)
    first = np.empty(values.size, dtype=np.float32)

    for part, flip, keep in plane_chunks(values, costs, tilts, plane_costs):
        share = np.minimum(keep, cap)
        share *= -lam
        np.exp(share, out=share)
        np.log1p(share, out=share)
        share /= lam
        first[part] = flip + share

    return first


def lambda_sample(
    values: Values, costs: Costs, tilts: Tilts, plane_costs: PlaneCosts
) -> npt.NDArray[np.float64]:
    """The flip and keep costs, one row each, of about :data:`_LAMBDA_SAMPLE` values."""
    every = max(values.size // _LAMBDA_SAMPLE, 1)
    flip, keep = plane_costs(values[::every], costs[::every], tilts[::every])

    return np.minimum(np.stack((flip, keep)).astype(np.float64), _COST_CAP)
