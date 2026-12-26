from dataclasses import dataclass, asdict
@dataclass
class Indicator:
    value: str
    indicator_type: str
    source_name: str
    source_url: str
    observed_at: str
    description: str = ""
    tags: str = ""
    related_cve: str = ""
    def to_dict(self):
        return asdict(self)
