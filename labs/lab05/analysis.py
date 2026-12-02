"""
цей файл відповідає за очищення та статистичний аналіз даних про товари.

у цьому файлі реалізовано:
- перевірку правильності ідентифікаторів, дат, груп та числових значень
- обробку пропущених значень ціни
- відхилення некоректних записів із зазначенням причини
- видалення дублікатів та підрахунок показників якості даних
- групування товарів за допомогою pandas
- підрахунок товарів із ціною від 1000 грн включно
- обчислення середнього та стандартного відхилення через NumPy
- обчислення кореляції Пірсона за допомогою SciPy
- формування структури результатів для summary.json

тут виконано завдання 2, 3 та програмну частину завдання 4.
"""

import math
import re
from dataclasses import dataclass
from datetime import date

import numpy as np
import pandas as pd
from scipy import stats

from labs.lab05.parsing import RAW_COLUMNS

# допустимі групи товарів
VALID_GROUPS = {"group-1", "group-2", "group-3", "group-4"}

# позначення пропущених значень ціни
MISSING_MARKERS = {"", "—"}

# мінімальна кількість повних пар для обчислення кореляції
MIN_PAIRS = 3

# регулярні вирази для перевірки формату дати та чисел
_DATE_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_NUMBER_RE = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)")

# недопустимі числові значення
_NON_FINITE = {"nan", "inf", "+inf", "-inf", "infinity", "+infinity", "-infinity"}


class CalculationError(RuntimeError):
    """власний виняток для помилок під час обчислень"""


# клас для збереження чистих і відхилених записів та показників якості
@dataclass
class CleanResult:
    clean: pd.DataFrame
    rejected: pd.DataFrame
    quality: dict


# клас для збереження результатів статистичного аналізу
@dataclass
class AnalysisResult:
    group_summary: pd.DataFrame
    numpy_summary: dict
    correlation: dict


def _parse_number(text, label, allow_missing):
    """перевірка числового значення та повернення числа або причини помилки"""

    # видалення зайвих пробілів
    text = str(text).strip()

    # пропуск ціни є допустимим, тому він зберігається як NaN, а не як нуль
    if allow_missing and text in MISSING_MARKERS:
        return float("nan"), None

    # заміна десяткової коми на крапку
    normalized = text.replace(",", ".")

    # перевірка на нескінченність та NaN
    if normalized.lower() in _NON_FINITE:
        return None, f"{label}: нескінченність або NaN ({text!r})"

    # перевірка правильності числового тексту
    if not _NUMBER_RE.fullmatch(normalized):
        return None, f"{label}: неправильний числовий текст ({text!r})"

    # перетворення рядка на дробове число
    value = float(normalized)

    # додаткова перевірка скінченності числа
    if not math.isfinite(value):
        return None, f"{label}: значення не є скінченним числом ({text!r})"

    # від'ємна маса або ціна є помилкою, а нуль є допустимим значенням
    if value < 0:
        return None, f"{label}: від'ємне число ({text!r})"

    return value, None


def _parse_date(text):
    """перевірка формату та правильності календарної дати"""

    text = str(text).strip()

    # перевірка відповідності формату YYYY-MM-DD
    if not _DATE_RE.fullmatch(text):
        return None, f"observed_at: дата не у форматі YYYY-MM-DD ({text!r})"

    # перевірка існування дати, наприклад 30 лютого є некоректною датою
    try:
        return pd.Timestamp(date.fromisoformat(text)), None
    except ValueError:
        return None, f"observed_at: неіснуюча календарна дата ({text!r})"


def _split(results):
    """розділення отриманих значень та причин помилок на окремі списки"""

    values = [item[0] for item in results]
    errors = ["" if item[1] is None else item[1] for item in results]
    return values, errors


def clean_data(raw):
    """очищення первинної таблиці за правилами розділу 3.3 методички"""

    # створення копії таблиці та заповнення відсутніх первинних полів порожніми рядками
    df = raw.reindex(columns=RAW_COLUMNS).fillna("").copy()

    # видалення зайвих пробілів у текстових полях
    for column in ("record_id", "observed_at", "group", "x", "y"):
        df[column] = df[column].astype(str).str.strip()

    # перевірка на наявність ідентифікатора товару
    id_errors = pd.Series(
        np.where(df["record_id"] == "", "record_id: порожній ідентифікатор", ""),
        index=df.index,
        dtype=object,
    )

    # перевірка дат усіх записів
    dates, date_errors = _split([_parse_date(t) for t in df["observed_at"]])

    # перевірка належності товару до однієї з чотирьох допустимих груп
    group_errors = pd.Series(
        np.where(
            df["group"].isin(VALID_GROUPS),
            "",
            "group: недопустиме значення " + df["group"].map(repr),
        ),
        index=df.index,
        dtype=object,
    )

    # для маси x пропуски заборонені, тому передано False
    xs, x_errors = _split([_parse_number(t, "x", False) for t in df["x"]])

    # для ціни y пропуски дозволені, тому передано True
    ys, y_errors = _split([_parse_number(t, "y", True) for t in df["y"]])

    # результати перевірок у послідовності, зазначеній у методичці
    checks = [
        id_errors,
        pd.Series(date_errors, index=df.index, dtype=object),
        group_errors,
        pd.Series(x_errors, index=df.index, dtype=object),
        pd.Series(y_errors, index=df.index, dtype=object),
    ]

    # збереження першої знайденої причини, якщо запис має декілька помилок
    reason = pd.Series("", index=df.index, dtype=object)
    for check in checks:
        reason = reason.where(reason != "", check)

    # запис вважається придатним, якщо причина відхилення відсутня
    valid = reason == ""

    # формування таблиці відхилених записів зі стовпцем reason
    df["reason"] = reason
    rejected = df.loc[~valid, RAW_COLUMNS + ["reason"]].reset_index(drop=True)

    # перетворення маси та ціни на числовий тип, а observed_at на дату
    typed = df.copy()
    typed["observed_at"] = pd.Series(dates, index=df.index)
    typed["x"] = pd.Series(xs, index=df.index, dtype="float64")
    typed["y"] = pd.Series(ys, index=df.index, dtype="float64")

    # відбір лише придатних записів
    valid_rows = typed.loc[valid, RAW_COLUMNS]

    # видалення дублікатів за record_id після перевірки придатності записів
    # keep="first" забезпечує збереження першої придатної появи товару
    clean = valid_rows.drop_duplicates(subset="record_id", keep="first")
    clean = clean.reset_index(drop=True)
    clean["observed_at"] = pd.to_datetime(clean["observed_at"])

    # підрахунок показників якості даних
    quality = {
        "raw_count": int(len(df)),  # кількість первинних записів
        "rejected_count": int(len(rejected)),  # кількість відхилених записів
        "duplicate_count": int(len(valid_rows) - len(clean)),  # кількість дублікатів
        "clean_count": int(len(clean)),  # кількість чистих записів
        "missing_y_count": int(clean["y"].isna().sum()),  # кількість пропущених цін
    }

    # перевірка обов'язкової контрольної рівності з методички
    # у моєму варіанті 40 = 4 + 2 + 34
    if quality["raw_count"] != (
        quality["rejected_count"] + quality["duplicate_count"] + quality["clean_count"]
    ):
        raise CalculationError("Порушено рівність raw = rejected + duplicate + clean")

    return CleanResult(clean=clean, rejected=rejected, quality=quality)


def summarize_groups(clean, threshold):
    """формування групового зведення за допомогою pandas"""

    # необхідні стовпці для group_summary.csv
    columns = [
        "group",
        "rows",
        "known_y",
        "missing_y",
        "mean_y",
        "median_y",
        "above_count",
    ]

    # у випадку порожньої таблиці повертаються лише назви стовпців
    if clean.empty:
        return pd.DataFrame(columns=columns)

    # групування товарів за допомогою groupby
    grouped = clean.groupby("group")["y"]

    # використання agg для підрахунку записів, відомих цін, середнього та медіани
    summary = grouped.agg(rows="size", known_y="count", mean_y="mean", median_y="median")

    # підрахунок товарів, ціна яких більша або дорівнює заданому порогу
    # для мого варіанта поріг становить 1000 грн
    # пропущені ціни не враховуються
    summary["above_count"] = (clean["y"] >= threshold).groupby(clean["group"]).sum().astype(int)

    # кількість пропущених цін як різниця між усіма та відомими значеннями
    summary["missing_y"] = summary["rows"] - summary["known_y"]

    # сортування груп за зростанням
    summary = summary.reset_index().sort_values("group")

    return summary[columns].reset_index(drop=True)


def compute_numpy_summary(clean):
    """обчислення загального середнього та стандартного відхилення за допомогою NumPy"""

    # видалення пропущених цін та перетворення відомих значень на масив NumPy
    values = clean["y"].dropna().to_numpy(dtype=float)

    # якщо всі ціни пропущені, середнє та стандартне відхилення не визначені
    if values.size == 0:
        return {"mean_y": None, "std_y": None}

    # обчислення середнього арифметичного через np.mean
    # обчислення стандартного відхилення через np.std з ddof=0
    # ddof=0 потрібен для розрахунку розкиду всього наявного набору
    with np.errstate(over="ignore", invalid="ignore"):
        mean = float(np.mean(values))
        std = float(np.std(values, ddof=0))

    # перевірка результатів обчислень на NaN та нескінченність
    if not (math.isfinite(mean) and math.isfinite(std)):
        raise CalculationError("Середнє або стандартне відхилення не є скінченним")

    return {"mean_y": mean, "std_y": std}


def pearson_result(x, y):
    """обчислення коефіцієнта кореляції Пірсона між масою та ціною товарів"""

    # підготовка числових стовпців до обчислення кореляції
    x = pd.Series(x, dtype="float64").reset_index(drop=True)
    y = pd.Series(y, dtype="float64").reset_index(drop=True)

    # використання спільної маски для збереження відповідності між x та y
    # відбір записів, у яких відомі одночасно маса та ціна
    mask = x.notna() & y.notna()
    x_pairs = x[mask].to_numpy()
    y_pairs = y[mask].to_numpy()

    # кількість повних пар
    pairs = int(mask.sum())

    # за методичкою для кореляції необхідно мінімум три повні пари
    # якщо пар менше трьох, коефіцієнт не обчислюється
    if pairs < MIN_PAIRS:
        return {"pairs": pairs, "r": None, "status": "insufficient_data"}

    # перевірка на сталість значень маси або ціни
    # у моєму варіанті четверта група має однакові значення маси
    # через це коефіцієнт кореляції для цієї групи не визначений
    if np.all(x_pairs == x_pairs[0]) or np.all(y_pairs == y_pairs[0]):
        return {"pairs": pairs, "r": None, "status": "constant_input"}

    # обчислення кореляції Пірсона за допомогою бібліотеки SciPy
    # statistic містить сам коефіцієнт кореляції без p-значення
    r = float(stats.pearsonr(x_pairs, y_pairs).statistic)

    # перевірка скінченності отриманого коефіцієнта
    if not math.isfinite(r):
        raise CalculationError("pearsonr повернув невизначений коефіцієнт")

    # успішне обчислення кореляції
    return {"pairs": pairs, "r": r, "status": "ok"}


def analyze(clean, threshold):
    """загальний статистичний аналіз очищених даних"""

    # обчислення кореляції окремо для кожної групи товарів
    by_group = {
        name: pearson_result(part["x"], part["y"])
        for name, part in clean.groupby("group", sort=True)
    }

    # об'єднання групового зведення, результатів NumPy та кореляції
    return AnalysisResult(
        group_summary=summarize_groups(clean, threshold),
        numpy_summary=compute_numpy_summary(clean),
        correlation={
            "overall": pearson_result(clean["x"], clean["y"]),
            "by_group": by_group,
        },
    )


def build_summary(variant, threshold, quality, analysis):
    """формування структури summary.json за зразком із методички"""

    return {
        "variant": variant,
        "threshold": threshold,
        "quality": quality,
        "numpy_summary": analysis.numpy_summary,
        "correlation": analysis.correlation,
    }
