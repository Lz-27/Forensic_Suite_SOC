"""F4-08: scoring explicable, determinista y acotado a 0..100."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from forensic_core.intel.scoring import (
    ComponentSpec,
    RiskScorer,
    ScoringConfig,
    SignalSpec,
    default_scoring_config,
    load_scoring_config,
)

pytestmark = pytest.mark.unit

FULL_SIGNALS = {
    "vt_positives": 8,
    "abuse_confidence": 80,
    "greynoise_classification": "malicious",
    "event_count": 25,
    "max_alert_severity": "high",
    "is_tor": True,
    "is_cloud": False,
    "asn_reputation": 0.5,
}


def test_default_config_is_packaged_and_valid() -> None:
    config = default_scoring_config()

    assert config.version == 1
    assert config.scale == 100.0
    assert [component.name for component in config.components] == [
        "reputation",
        "frequency",
        "severity",
        "context",
    ]


def test_full_signal_score_and_breakdown() -> None:
    assessment = RiskScorer().score(FULL_SIGNALS)

    assert assessment.score == 71
    assert assessment.confidence == 1.0
    assert assessment.missing == ()
    assert [component.name for component in assessment.components] == [
        "reputation",
        "frequency",
        "severity",
        "context",
    ]
    reputation = assessment.components[0]
    assert reputation.points == pytest.approx(33.6)
    assert reputation.inputs[0].normalized == pytest.approx(0.8)
    assert reputation.inputs[0].contribution == pytest.approx(0.36)


def test_missing_signals_reduce_score_and_confidence() -> None:
    assessment = RiskScorer().score({"vt_positives": 10})

    assert assessment.score == 18
    assert assessment.confidence == pytest.approx(0.18)
    assert "abuse_confidence" in assessment.missing
    assert "event_count" in assessment.missing


def test_score_is_deterministic() -> None:
    scorer = RiskScorer()

    first = scorer.score(FULL_SIGNALS)
    second = scorer.score(dict(FULL_SIGNALS))

    assert first.to_dict() == second.to_dict()
    assert first.to_json() == second.to_json()


def test_higher_reputation_never_lowers_score() -> None:
    scorer = RiskScorer()

    low = scorer.score({"vt_positives": 1, "abuse_confidence": 10})
    high = scorer.score({"vt_positives": 9, "abuse_confidence": 90})

    assert high.score >= low.score


def test_score_is_clamped_to_scale() -> None:
    config = ScoringConfig(
        version=1,
        components=(ComponentSpec(name="solo", weight=1.0, inputs=(SignalSpec(name="senal"),)),),
    )

    assessment = RiskScorer(config).score({"senal": 10_000})

    assert assessment.score == 100


def test_unknown_category_and_noise_values_do_not_crash() -> None:
    assessment = RiskScorer().score(
        {
            "greynoise_classification": "desconocido",
            "max_alert_severity": "HIGH",
            "vt_positives": "no-numerico",
        }
    )

    assert assessment.score >= 0
    assert assessment.components[0].inputs[0].normalized == 0.0
    assert assessment.components[2].inputs[0].normalized == pytest.approx(0.75)


def test_explain_contains_components_and_signals() -> None:
    text = RiskScorer().score(FULL_SIGNALS).explain()

    assert text.startswith("score=71")
    assert "reputation" in text
    assert "vt_positives=0.80" in text
    assert "sin datos" in RiskScorer().score({}).explain()


def test_breakdown_is_json_serializable() -> None:
    payload = json.loads(RiskScorer().score(FULL_SIGNALS).to_json())

    assert payload["score"] == 71
    assert payload["components"][0]["inputs"][0]["raw"] == 8


def test_custom_config_from_yaml(tmp_path: Path) -> None:
    path = tmp_path / "scoring.yaml"
    path.write_text(
        """
version: 2
scale: 50
components:
  - name: only
    weight: 1.0
    inputs:
      - name: signal
        weight: 1.0
        max: 10
""",
        encoding="utf-8",
    )

    config = load_scoring_config(path)
    assessment = RiskScorer(config).score({"signal": 5})

    assert config.version == 2
    assert assessment.score == 25
    assert assessment.confidence == 1.0


def test_invalid_configs_are_rejected() -> None:
    with pytest.raises(ValueError):
        SignalSpec(name="x", weight=0)
    with pytest.raises(ValueError):
        SignalSpec(name="x", values={"a": 2.0})
    with pytest.raises(ValueError):
        ComponentSpec(name="c", weight=1.0, inputs=())
    with pytest.raises(ValueError):
        ScoringConfig(version=0, components=())
    with pytest.raises(ValueError):
        ScoringConfig(
            version=1,
            components=(
                ComponentSpec(name="a", weight=1, inputs=(SignalSpec(name="s"),)),
                ComponentSpec(name="a", weight=1, inputs=(SignalSpec(name="t"),)),
            ),
        )


def test_invalid_yaml_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "scoring.yaml"
    path.write_text("version: 1\n", encoding="utf-8")

    with pytest.raises(ValueError):
        load_scoring_config(path)
