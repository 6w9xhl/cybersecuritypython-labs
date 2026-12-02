"""Очищення даних, групові зведення та числові обчислення."""

import math
import re
from dataclasses import dataclass
from datetime import date

import numpy as np
import pandas as pd
from scipy import stats

from labs.lab05.parsing import RAW_COLUMNS

VALID_GROUPS = {"group-1", "group-2", "group-3", "group-4"}
MISSING_MARKERS = {"", "—"}
MIN_PAIRS = 3

_DATE_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_NUMBER_RE = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)")
_NON_FINITE = {"nan", "inf", "+inf", "-inf", "infinity", "+infinity", "-infinity"}


class CalculationError(RuntimeError):
    """Помилка обчислення: NaN або нескінченність там, де їх бути не може."""


@dataclass
class CleanResult:
    clean: pd.DataFrame
    rejected: pd.DataFrame
    quality: dict


@dataclass
class AnalysisResult:
    group_summary: pd.DataFrame
    numpy_summary: dict
    correlation: dict


def _parse_number(text, label, allow_missing):
    """Повертає (значення, помилка). Одне з двох завжди None.

    Пропуск дозволеного поля повертається як (NaN, None).
    """
    text = str(text).strip()
    if allow_missing and text in MISSING_MARKERS:
        return float("nan"), None
    normalized = text.replace(",", ".")
    if normalized.lower() in _NON_FINITE:
        return None, f"{label}: нескінченність або NaN ({text!r})"
    if not _NUMBER_RE.fullmatch(normalized):
        return None, f"{label}: неправильний числовий текст ({text!r})"
    value = float(normalized)
    if not math.isfinite(value):
        return None, f"{label}: значення не є скінченним числом ({text!r})"
    if value < 0:
        return None, f"{label}: від'ємне число ({text!r})"
    return value, None


def _parse_date(text):
    """Повертає (дата, помилка) для рядка точно у форматі YYYY-MM-DD."""
    text = str(text).strip()
    if not _DATE_RE.fullmatch(text):
        return None, f"observed_at: дата не у форматі YYYY-MM-DD ({text!r})"
    try:
        return pd.Timestamp(date.fromisoformat(text)), None
    except ValueError:
        return None, f"observed_at: неіснуюча календарна дата ({text!r})"


def _split(results):
    """Розділяє Series кортежів (значення, помилка) на два списки."""
    values = [item[0] for item in results]
    errors = ["" if item[1] is None else item[1] for item in results]
    return values, errors


def clean_data(raw):
    """Застосовує правила очищення з розділу 3.3 до первинної таблиці."""
    df = raw.reindex(columns=RAW_COLUMNS).fillna("").copy()
    for column in ("record_id", "observed_at", "group", "x", "y"):
        df[column] = df[column].astype(str).str.strip()

    # Кожна перевірка дає Series: порожній рядок - поле придатне.
    id_errors = pd.Series(
        np.where(df["record_id"] == "", "record_id: порожній ідентифікатор", ""),
        index=df.index,
        dtype=object,
    )
    dates, date_errors = _split([_parse_date(t) for t in df["observed_at"]])
    group_errors = pd.Series(
        np.where(
            df["group"].isin(VALID_GROUPS),
            "",
            "group: недопустиме значення " + df["group"].map(repr),
        ),
        index=df.index,
        dtype=object,
    )
    xs, x_errors = _split([_parse_number(t, "x", False) for t in df["x"]])
    ys, y_errors = _split([_parse_number(t, "y", True) for t in df["y"]])

    checks = [
        id_errors,
        pd.Series(date_errors, index=df.index, dtype=object),
        group_errors,
        pd.Series(x_errors, index=df.index, dtype=object),
        pd.Series(y_errors, index=df.index, dtype=object),
    ]
    reason = pd.Series("", index=df.index, dtype=object)
    for check in checks:  # залишаємо першу знайдену причину
        reason = reason.where(reason != "", check)
    valid = reason == ""

    df["reason"] = reason
    rejected = df.loc[~valid, RAW_COLUMNS + ["reason"]].reset_index(drop=True)

    typed = df.copy()
    typed["observed_at"] = pd.Series(dates, index=df.index)
    typed["x"] = pd.Series(xs, index=df.index, dtype="float64")
    typed["y"] = pd.Series(ys, index=df.index, dtype="float64")
    valid_rows = typed.loc[valid, RAW_COLUMNS]
    # Дублікати лише серед придатних рядків; походження до ключа не входить.
    clean = valid_rows.drop_duplicates(subset="record_id", keep="first")
    clean = clean.reset_index(drop=True)
    clean["observed_at"] = pd.to_datetime(clean["observed_at"])

    quality = {
        "raw_count": int(len(df)),
        "rejected_count": int(len(rejected)),
        "duplicate_count": int(len(valid_rows) - len(clean)),
        "clean_count": int(len(clean)),
        "missing_y_count": int(clean["y"].isna().sum()),
    }
    if quality["raw_count"] != (
        quality["rejected_count"]
        + quality["duplicate_count"]
        + quality["clean_count"]
    ):
        raise CalculationError("Порушено рівність raw = rejected + duplicate + clean")
    return CleanResult(clean=clean, rejected=rejected, quality=quality)


def summarize_groups(clean, threshold):
    """Зведення за групами. Невідомі y не потрапляють до above_count."""
    columns = [
        "group",
        "rows",
        "known_y",
        "missing_y",
        "mean_y",
        "median_y",
        "above_count",
    ]
    if clean.empty:
        return pd.DataFrame(columns=columns)

    grouped = clean.groupby("group")["y"]
    summary = grouped.agg(
        rows="size", known_y="count", mean_y="mean", median_y="median"
    )
    # NaN >= T дає False, тому пропуски не рахуються.
    summary["above_count"] = (
        (clean["y"] >= threshold).groupby(clean["group"]).sum().astype(int)
    )
    summary["missing_y"] = summary["rows"] - summary["known_y"]
    summary = summary.reset_index().sort_values("group")
    return summary[columns].reset_index(drop=True)


def compute_numpy_summary(clean):
    """Середнє та стандартне відхилення (ddof=0) усіх відомих y."""
    values = clean["y"].dropna().to_numpy(dtype=float)
    if values.size == 0:
        return {"mean_y": None, "std_y": None}
    with np.errstate(over="ignore", invalid="ignore"):
        mean = float(np.mean(values))
        std = float(np.std(values, ddof=0))
    if not (math.isfinite(mean) and math.isfinite(std)):
        raise CalculationError("Середнє або стандартне відхилення не є скінченним")
    return {"mean_y": mean, "std_y": std}


def pearson_result(x, y):
    """Кореляція Пірсона за повними парами зі статусом результату."""
    x = pd.Series(x, dtype="float64").reset_index(drop=True)
    y = pd.Series(y, dtype="float64").reset_index(drop=True)
    mask = x.notna() & y.notna()  # одна маска для обох стовпців
    x_pairs = x[mask].to_numpy()
    y_pairs = y[mask].to_numpy()
    pairs = int(mask.sum())

    if pairs < MIN_PAIRS:
        return {"pairs": pairs, "r": None, "status": "insufficient_data"}
    if np.all(x_pairs == x_pairs[0]) or np.all(y_pairs == y_pairs[0]):
        return {"pairs": pairs, "r": None, "status": "constant_input"}

    r = float(stats.pearsonr(x_pairs, y_pairs).statistic)
    if not math.isfinite(r):
        raise CalculationError("pearsonr повернув невизначений коефіцієнт")
    return {"pairs": pairs, "r": r, "status": "ok"}


def analyze(clean, threshold):
    """Повний аналіз чистої таблиці для заданого порога."""
    by_group = {
        name: pearson_result(part["x"], part["y"])
        for name, part in clean.groupby("group", sort=True)
    }
    return AnalysisResult(
        group_summary=summarize_groups(clean, threshold),
        numpy_summary=compute_numpy_summary(clean),
        correlation={
            "overall": pearson_result(clean["x"], clean["y"]),
            "by_group": by_group,
        },
    )


def build_summary(variant, threshold, quality, analysis):
    """Структура summary.json (див. розділ 6.2 методички)."""
    return {
        "variant": variant,
        "threshold": threshold,
        "quality": quality,
        "numpy_summary": analysis.numpy_summary,
        "correlation": analysis.correlation,
    }
