import json
from pathlib import Path

import pandas as pd
import pytest

from features.cicflow_adapter import MODEL_TO_CIC, adapt_cicflow_row
from features.one_way_features import (
    FEATURE_CONTRACT_PATH,
    ONE_WAY_FEATURE_SCHEMA_ID,
    ORIGINATOR_ONLY,
    RESPONDER_DEPENDENT_LEGACY_FEATURES,
    get_one_way_features,
    select_one_way_training_features,
    validate_one_way_feature_names,
)


ROOT = Path(__file__).resolve().parents[1]
MAPPING_PATH = (
    ROOT
    / "data"
    / "metadata"
    / "MASTER_Feature_Mapping_Deliverable_A.csv"
)
FLOW_THREATS = ("PortScan", "DDoS", "Data_Exfiltration")


def _normalize(value):
    return " ".join(str(value).strip().split()).casefold()


def test_feature_contract_json_is_well_formed_and_unique():
    contract = json.loads(FEATURE_CONTRACT_PATH.read_text(encoding="utf-8"))
    assert contract["schema_id"] == ONE_WAY_FEATURE_SCHEMA_ID
    assert contract["version"] == 1
    assert contract["observation_model"] == "strictly_unidirectional"
    assert len(ORIGINATOR_ONLY) == len(set(ORIGINATOR_ONLY))
    assert ORIGINATOR_ONLY


@pytest.mark.parametrize("threat", FLOW_THREATS)
def test_allowlist_matches_master_mapping_for_flow_threats(threat):
    mapping = pd.read_csv(MAPPING_PATH)
    rows = mapping.loc[mapping["Threat"] == threat]
    classifications = {
        _normalize(row["Feature"]): row["Classification"]
        for _, row in rows.iterrows()
    }

    missing = [
        feature
        for feature in ORIGINATOR_ONLY
        if _normalize(feature) not in classifications
    ]
    non_observable = [
        feature
        for feature in ORIGINATOR_ONLY
        if classifications.get(_normalize(feature)) != "Observable"
    ]

    assert not missing, f"{threat}: unmapped features: {missing}"
    assert not non_observable, (
        f"{threat}: feature contract includes non-observable features: "
        f"{non_observable}"
    )


def test_responder_dependent_legacy_fields_are_excluded():
    selected = set(ORIGINATOR_ONLY)
    assert not selected.intersection(RESPONDER_DEPENDENT_LEGACY_FEATURES)

    for feature in RESPONDER_DEPENDENT_LEGACY_FEATURES:
        with pytest.raises(ValueError, match="outside"):
            validate_one_way_feature_names([feature])


def test_get_one_way_features_preserves_contract_order_and_ignores_unsafe_fields():
    columns = [
        " Flow Duration",
        ORIGINATOR_ONLY[3],
        " SYN Flag Count",
        ORIGINATOR_ONLY[0],
    ]
    assert get_one_way_features(columns) == [
        ORIGINATOR_ONLY[0],
        ORIGINATOR_ONLY[3],
    ]


def test_adapter_does_not_map_responder_dependent_legacy_features():
    for feature in RESPONDER_DEPENDENT_LEGACY_FEATURES:
        assert feature not in MODEL_TO_CIC
        with pytest.raises(KeyError, match="No CICFlowMeter mapping"):
            adapt_cicflow_row({}, [feature])


def test_training_selector_uses_only_the_exact_v1_feature_contract():
    values = {name: [1.0] for name in ORIGINATOR_ONLY}
    values[" Flow Duration"] = [99.0]
    values[" SYN Flag Count"] = [2.0]
    values[" Label"] = ["BENIGN"]
    frame = pd.DataFrame(values)

    X, y = select_one_way_training_features(frame, " Label")

    assert list(X.columns) == ORIGINATOR_ONLY
    assert " Flow Duration" not in X.columns
    assert " SYN Flag Count" not in X.columns
    assert y.tolist() == ["BENIGN"]


def test_training_selector_fails_when_contract_feature_is_missing():
    values = {name: [1.0] for name in ORIGINATOR_ONLY if name != ORIGINATOR_ONLY[0]}
    values[" Label"] = ["BENIGN"]
    frame = pd.DataFrame(values)

    with pytest.raises(ValueError, match="missing features"):
        select_one_way_training_features(frame, " Label")


def test_adapter_model_keys_are_approved_one_way_features():
    assert set(MODEL_TO_CIC).issubset(set(ORIGINATOR_ONLY))


def test_every_one_way_contract_feature_has_a_cicflowmeter_mapping():
    assert set(MODEL_TO_CIC) == set(ORIGINATOR_ONLY)

    sample_row = {column: float(index) for index, column in enumerate(MODEL_TO_CIC.values())}
    adapted = adapt_cicflow_row(sample_row, ORIGINATOR_ONLY)

    assert list(adapted) == ORIGINATOR_ONLY
    assert adapted["Fwd Packet Length Std"] == sample_row["fwd_pkt_len_std"]
    assert adapted[" Fwd IAT Total"] == sample_row["fwd_iat_tot"]
    assert adapted["Fwd Header Length.1"] == sample_row["fwd_header_len"]
    assert adapted[" Fwd Avg Bytes/Bulk"] == sample_row["fwd_byts_b_avg"]
    assert adapted["Subflow Fwd Bytes"] == sample_row["subflow_fwd_byts"]
