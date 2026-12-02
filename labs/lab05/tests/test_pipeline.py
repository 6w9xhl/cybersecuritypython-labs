"""Тести лабораторної роботи 5 (варіант 1). Без звернень до мережі."""

import json
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from labs.lab05 import main as lab_main
from labs.lab05.analysis import (
    analyze,
    build_summary,
    clean_data,
    pearson_result,
)
from labs.lab05.parsing import PageStructureError, parse_page

DATA_DIR = Path(__file__).resolve().parents[1] / "data" / "variant_01"


def card(record_id="A-1", date="2026-10-19", group="group-1", x="1", y="10"):
    return (
        f'<article class="measurement" data-id="{record_id}">'
        "<h2>Спостереження <span>1</span></h2>"
        f'<time datetime="{date}">Дата: {date}</time>'
        f'<span class="group"> {group} </span>'
        f'<span class="x"> {x} </span>'
        f'<span class="y"> {y} </span>'
        "</article>"
    )


def page(*cards):
    body = "".join(cards)
    return (
        "<html><body>"
        '<aside><span class="y">999999</span>Це не запис.</aside>'
        f'<main id="measurements">{body}</main></body></html>'
    )


def raw_frame(*rows):
    """Первинна таблиця з кількох карток однієї сторінки."""
    return pd.DataFrame(parse_page(page(*rows), "page_1.html"))


@pytest.fixture(autouse=True)
def variant_one(monkeypatch):
    monkeypatch.setattr(lab_main, "VARIANT_NUMBER", 1)


# --- Розбір HTML -----------------------------------------------------------


def test_parse_page_reads_card_and_skips_outside_element():
    records = parse_page(page(card("A-1", x="12,5", y="7,00")), "page_1.html")
    assert records == [
        {
            "source_file": "page_1.html",
            "card_index": 1,
            "record_id": "A-1",
            "observed_at": "2026-10-19",
            "group": "group-1",
            "x": "12,5",
            "y": "7,00",
        }
    ]


def test_parse_page_missing_field_gives_empty_string():
    html = page('<article class="measurement" data-id="A-1"></article>')
    record = parse_page(html, "page_2.html")[0]
    assert record["x"] == record["y"] == record["group"] == ""
    assert record["observed_at"] == ""
    assert record["card_index"] == 1


@pytest.mark.parametrize(
    "html", ["<html></html>", '<main id="measurements"></main>']
)
def test_parse_page_structure_error(html):
    with pytest.raises(PageStructureError):
        parse_page(html, "page_1.html")


# --- Очищення --------------------------------------------------------------


def test_clean_decimal_comma_and_missing_y_kept():
    result = clean_data(
        raw_frame(
            card("A-1", x="1,5", y="10,25"),
            card("A-2", y="—"),
            card("A-3", y=""),
        )
    )
    assert result.quality["clean_count"] == 3
    assert result.quality["missing_y_count"] == 2
    assert result.clean.loc[0, "x"] == pytest.approx(1.5)
    assert result.clean.loc[0, "y"] == pytest.approx(10.25)
    assert result.clean["y"].isna().tolist() == [False, True, True]


def test_clean_zero_is_known_value_not_missing():
    result = clean_data(raw_frame(card("A-1", x="0", y="0")))
    assert result.clean.loc[0, "y"] == 0
    assert result.quality["missing_y_count"] == 0


def test_clean_rejects_bad_y_text_but_not_dash():
    result = clean_data(raw_frame(card("A-1", y="abc"), card("A-2", y="—")))
    assert result.rejected["record_id"].tolist() == ["A-1"]
    assert result.rejected.loc[0, "reason"] != ""
    assert result.clean["record_id"].tolist() == ["A-2"]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"record_id": "  "},
        {"date": "2026-02-30"},
        {"date": "2026-1-5"},
        {"group": "group-5"},
        {"x": ""},
        {"x": "-1"},
        {"x": "NaN"},
        {"x": "inf"},
        {"y": "-0,5"},
        {"y": "1e3"},
    ],
)
def test_clean_rejects_invalid_rows(kwargs):
    result = clean_data(raw_frame(card(**kwargs)))
    assert result.quality["rejected_count"] == 1
    assert result.quality["clean_count"] == 0
    assert result.rejected.loc[0, "reason"] != ""


def test_duplicate_keeps_first_valid_and_counts_separately():
    result = clean_data(
        raw_frame(
            card("A-1", y="10"),
            card("A-1", y="99"),
            card("A-2", y="abc"),
        )
    )
    assert result.quality == {
        "raw_count": 3,
        "rejected_count": 1,
        "duplicate_count": 1,
        "clean_count": 1,
        "missing_y_count": 0,
    }
    assert result.clean.loc[0, "y"] == 10
    assert result.clean.loc[0, "card_index"] == 1


def test_invalid_first_occurrence_does_not_hide_valid_duplicate():
    result = clean_data(raw_frame(card("A-1", y="abc"), card("A-1", y="5")))
    assert result.quality["rejected_count"] == 1
    assert result.quality["duplicate_count"] == 0
    assert result.clean.loc[0, "y"] == 5


# --- Контрольний приклад з розділу 6.2 ------------------------------------


def test_control_example_matches_methodical_sample():
    raw = raw_frame(
        card("A-1", x="1", y="10"),
        card("A-2", x="2", y="—"),
        card("A-3", x="3", y="30"),
    )
    cleaned = clean_data(raw)
    analysis = analyze(cleaned.clean, 30)

    summary = analysis.group_summary
    assert len(summary) == 1
    row = summary.iloc[0]
    assert row["group"] == "group-1"
    assert (row["rows"], row["known_y"], row["missing_y"]) == (3, 2, 1)
    assert row["mean_y"] == pytest.approx(20)
    assert row["median_y"] == pytest.approx(20)
    assert row["above_count"] == 1  # y == T входить до відбору

    assert build_summary(1, 30, cleaned.quality, analysis) == {
        "variant": 1,
        "threshold": 30,
        "quality": {
            "raw_count": 3,
            "rejected_count": 0,
            "duplicate_count": 0,
            "clean_count": 3,
            "missing_y_count": 1,
        },
        "numpy_summary": {"mean_y": 20.0, "std_y": 10.0},
        "correlation": {
            "overall": {"pairs": 2, "r": None, "status": "insufficient_data"},
            "by_group": {
                "group-1": {"pairs": 2, "r": None, "status": "insufficient_data"}
            },
        },
    }


def test_group_without_known_y_has_empty_stats_and_zero_above():
    cleaned = clean_data(raw_frame(card("A-1", y="—"), card("A-2", y="—")))
    row = analyze(cleaned.clean, 30).group_summary.iloc[0]
    assert pd.isna(row["mean_y"]) and pd.isna(row["median_y"])
    assert row["above_count"] == 0
    assert row["known_y"] == 0 and row["missing_y"] == 2


# --- Кореляція -------------------------------------------------------------


def test_pearson_negative_one():
    result = pearson_result([1, 2, 3], [3, 2, 1])
    assert result["status"] == "ok"
    assert result["pairs"] == 3
    assert result["r"] == pytest.approx(-1)


def test_pearson_uses_complete_pairs_only():
    result = pearson_result([1, 2, 3, 4], [2, np.nan, 6, 8])
    assert result["pairs"] == 3
    assert result["r"] == pytest.approx(1)


def test_pearson_constant_and_insufficient():
    assert pearson_result([5, 5, 5], [1, 2, 3]) == {
        "pairs": 3,
        "r": None,
        "status": "constant_input",
    }
    assert pearson_result([1, 2, 3], [4, 4, 4])["status"] == "constant_input"
    assert pearson_result([1, 2], [3, 4])["status"] == "insufficient_data"
    # кількість пар перевіряється раніше за сталість
    assert pearson_result([5, 5], [1, 2])["status"] == "insufficient_data"


# --- Повний запуск ---------------------------------------------------------


def test_full_run_on_variant_data(tmp_path):
    out = tmp_path / "run"
    code = lab_main.main(["--input-dir", str(DATA_DIR), "--output-dir", str(out)])
    assert code == 0
    for name in lab_main.OUTPUT_FILES:
        assert (out / name).is_file()

    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert summary["variant"] == 1
    assert summary["threshold"] == 1000
    assert summary["quality"] == {
        "raw_count": 40,
        "rejected_count": 4,
        "duplicate_count": 2,
        "clean_count": 34,
        "missing_y_count": 2,
    }
    assert summary["correlation"]["overall"]["pairs"] == 32
    group4 = summary["correlation"]["by_group"]["group-4"]
    assert group4 == {"pairs": 8, "r": None, "status": "constant_input"}

    groups = pd.read_csv(out / "group_summary.csv")
    assert groups["group"].tolist() == ["group-1", "group-2", "group-3", "group-4"]
    assert groups["rows"].tolist() == [9, 9, 8, 8]
    assert groups["known_y"].tolist() == [8, 8, 8, 8]
    assert groups["above_count"].tolist() == [3, 3, 3, 4]

    rejected = pd.read_csv(out / "rejected.csv")
    assert len(rejected) == 4
    assert rejected["reason"].notna().all()
    clean = pd.read_csv(out / "clean.csv")
    assert len(clean) == 34
    assert clean["y"].isna().sum() == 2
    assert clean["observed_at"].str.fullmatch(r"\d{4}-\d{2}-\d{2}").all()


def write_pages(directory, first, second=None):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "page_1.html").write_text(first, encoding="utf-8")
    (directory / "page_2.html").write_text(second or page(card("Z-9")), "utf-8")
    return directory


def test_run_refuses_non_empty_output_dir(tmp_path, capsys):
    out = tmp_path / "out"
    out.mkdir()
    (out / "old.txt").write_text("keep", encoding="utf-8")
    code = lab_main.main(["--input-dir", str(DATA_DIR), "--output-dir", str(out)])
    assert code != 0
    assert "не порожній" in capsys.readouterr().err
    assert [p.name for p in out.iterdir()] == ["old.txt"]


def test_run_missing_file(tmp_path, capsys):
    code = lab_main.main(
        ["--input-dir", str(tmp_path / "none"), "--output-dir", str(tmp_path / "o")]
    )
    assert code != 0
    assert "page_1.html" in capsys.readouterr().err
    assert not (tmp_path / "o").exists()


def test_run_invalid_utf8(tmp_path, capsys):
    src = write_pages(tmp_path / "in", page(card()))
    (src / "page_2.html").write_bytes(b"\xff\xfe\x00bad\x80")
    code = lab_main.main(["--input-dir", str(src), "--output-dir", str(tmp_path / "o")])
    assert code != 0
    assert "UTF-8" in capsys.readouterr().err


def test_run_bad_structure(tmp_path, capsys):
    src = write_pages(tmp_path / "in", "<html><body>нічого</body></html>")
    code = lab_main.main(["--input-dir", str(src), "--output-dir", str(tmp_path / "o")])
    assert code != 0
    assert "структура" in capsys.readouterr().err
    assert not (tmp_path / "o").exists()


def test_run_no_valid_rows(tmp_path, capsys):
    src = write_pages(
        tmp_path / "in",
        page(card("A-1", y="abc")),
        page(card("A-2", group="group-9")),
    )
    out = tmp_path / "o"
    code = lab_main.main(["--input-dir", str(src), "--output-dir", str(out)])
    assert code != 0
    assert "придатних" in capsys.readouterr().err
    assert not out.exists()


def test_run_all_y_missing_gives_nulls(tmp_path):
    src = write_pages(
        tmp_path / "in",
        page(card("A-1", y="—"), card("A-2", x="2", y="")),
        page(card("A-3", x="3", y="—")),
    )
    out = tmp_path / "o"
    assert lab_main.main(["--input-dir", str(src), "--output-dir", str(out)]) == 0
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert summary["numpy_summary"] == {"mean_y": None, "std_y": None}
    assert summary["correlation"]["overall"]["status"] == "insufficient_data"
    assert summary["correlation"]["overall"]["pairs"] == 0
    groups = pd.read_csv(out / "group_summary.csv")
    assert groups["above_count"].tolist() == [0]
    assert groups["mean_y"].isna().all()


def test_run_unsupported_variant(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(lab_main, "VARIANT_NUMBER", 99)
    code = lab_main.main(
        ["--input-dir", str(DATA_DIR), "--output-dir", str(tmp_path / "o")]
    )
    assert code != 0
    assert "99" in capsys.readouterr().err
