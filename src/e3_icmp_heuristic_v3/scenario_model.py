"""Safe, explicitly labeled research scenarios and pure metric calculations.

Ground truth means an experimenter-defined label, NOT confirmed malware.
"""

from dataclasses import dataclass
from typing import Optional, Tuple

from graph_engine import LEGITIMATE_SERVICES, SUSPICIOUS_ATTEMPTS

Edge = Tuple[str, str]


@dataclass(frozen=True)
class Scenario:
    slug: str
    description: str
    label: str  # benign or simulated_lateral_activity
    probes: Tuple[Edge, ...]
    chain: Optional[Tuple[Edge, Edge]] = None

    @property
    def positive(self) -> bool:
        return self.label == "simulated_lateral_activity"


SCENARIOS = (
    Scenario(
        "normal_activity",
        "Known approved services only",
        "benign",
        LEGITIMATE_SERVICES,
    ),
    Scenario(
        "benign_diagnostics",
        "Authorized administrator's novel ICMP diagnostics (not malicious)",
        "benign",
        SUSPICIOUS_ATTEMPTS,
    ),
    Scenario(
        "lateral_chain",
        "Safe two-hop probe chain pc1->pc2->database with only one extra peer probe",
        "simulated_lateral_activity",
        (("pc1", "pc2"), ("pc2", "database"), ("pc1", "pc3")),
        (("pc1", "pc2"), ("pc2", "database")),
    ),
    Scenario(
        "critical_access",
        "Safe probes from pc1 toward a critical database and workstation peers",
        "simulated_lateral_activity",
        SUSPICIOUS_ATTEMPTS,
    ),
)


def confusion_counts(rows):
    """Compute confusion counts ONLY from adaptive-mode runs.

    Detection quality applies to this handcrafted set of scenarios, not ransomware
    attacks in the wild. Unknown/none/static detection is never scored as negative.
    """
    adaptive = [r for r in rows if r["mode"] == "adaptive"]
    tp = sum(int(r["detected"]) for r in adaptive if int(r["scenario_positive"]) == 1)
    fn = sum(1 - int(r["detected"]) for r in adaptive if int(r["scenario_positive"]) == 1)
    fp = sum(int(r["detected"]) for r in adaptive if int(r["scenario_positive"]) == 0)
    tn = sum(1 - int(r["detected"]) for r in adaptive if int(r["scenario_positive"]) == 0)

    def rate(numerator, denominator):
        return round(numerator / denominator, 6) if denominator else None

    return {
        "adaptive_runs": len(adaptive),
        "TP": tp, "FP": fp, "TN": tn, "FN": fn,
        "scenario_detection_rate_TPR": rate(tp, tp + fn),
        "scenario_false_positive_rate_FPR": rate(fp, fp + tn),
        "scenario_precision": rate(tp, tp + fp),
        "scenario_specificity_TNR": rate(tn, tn + fp),
    }
