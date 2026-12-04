from pathlib import Path

from data.build_dataset import build_datasets


def test_build_datasets_has_no_template_leakage(tmp_path: Path) -> None:
    train, golden = build_datasets(out_dir=tmp_path, samples_per_template=5, seed=7)

    assert len(train) == 60
    assert len(golden) == 30

    train_templates = {s.template_id for s in train}
    golden_templates = {s.template_id for s in golden}
    assert train_templates.isdisjoint(golden_templates)

    for sample in train + golden:
        assert "10." not in sample.sanitized_log
        assert "P@ss_" not in sample.sanitized_log
        assert "sk_prod_" not in sample.sanitized_log