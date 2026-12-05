from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    id: str
    reason: str
    points: int
    category: str
    harm: str
