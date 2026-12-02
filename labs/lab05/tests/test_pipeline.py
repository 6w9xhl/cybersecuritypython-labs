"""
цей файл відповідає за перевірку правильності роботи програми
за допомогою бібліотеки pytest.

тут є тести для парсингу HTML, очищення даних, обробки пропусків,
видалення дублікатів, статистичних обчислень та кореляції Пірсона.
також є перевірка повного запуску програми, створення вихідних
файлів, обробки помилок та захисту від перезапису результатів.

тести працюють локально без звернення до інтернету.
у цьому файлі виконано вимоги розділу 6.3 методички.
"""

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

# шлях до HTML-файлів мого варіанта
DATA_DIR = Path(__file__).resolve().parents[1] / "data" / "variant_01"


def card(record_id="A-1", date="2026-10-19", group="group-1", x="1", y="10"):
    """створення тестової картки товару"""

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
    """створення тестової HTML-сторінки з картками товарів"""

    body = "".join(cards)

    # значення 999999 спеціально знаходиться за межами контейнера
    # воно не повинно потрапити до результатів парсингу
    return (
        "<html><body>"
        '<aside><span class="y">999999</span>Це не запис.</aside>'
        f'<main id="measurements">{body}</main></body></html>'
    )


def raw_frame(*rows):
    """створення первинної таблиці з тестових карток"""

    return pd.DataFrame(parse_page(page(*rows), "page_1.html"))


# автоматичне встановлення першого варіанта для всіх тестів
# monkeypatch тимчасово змінює значення змінної під час тестування
@pytest.fixture(autouse=True)
def variant_one(monkeypatch):
    monkeypatch.setattr(lab_main, "VARIANT_NUMBER", 1)


# тести парсингу HTML


def test_parse_page_reads_card_and_skips_outside_element():
    """перевірка отримання даних картки та ігнорування сторонніх елементів"""

    records = parse_page(page(card("A-1", x="12,5", y="7,00")), "page_1.html")

    # перевірка всіх семи полів первинного запису
    # маса та ціна повинні залишатися текстом із десятковою комою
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
    """перевірка картки, у якій відсутні деякі поля"""

    html = page('<article class="measurement" data-id="A-1"></article>')
    record = parse_page(html, "page_2.html")[0]

    # відсутні поля повинні містити порожні рядки
    assert record["x"] == record["y"] == record["group"] == ""
    assert record["observed_at"] == ""
    assert record["card_index"] == 1


# один тест для двох випадків: відсутній контейнер або відсутні картки
@pytest.mark.parametrize("html", ["<html></html>", '<main id="measurements"></main>'])
def test_parse_page_structure_error(html):
    """перевірка помилки при неправильній структурі HTML"""

    # pytest.raises перевіряє, чи виник потрібний виняток
    with pytest.raises(PageStructureError):
        parse_page(html, "page_1.html")


# тести очищення даних


def test_clean_decimal_comma_and_missing_y_kept():
    """перевірка десяткової коми та пропущених цін"""

    result = clean_data(
        raw_frame(
            card("A-1", x="1,5", y="10,25"),
            card("A-2", y="—"),
            card("A-3", y=""),
        )
    )

    # усі три записи повинні залишитися після очищення
    assert result.quality["clean_count"] == 3

    # два записи мають пропущену ціну
    assert result.quality["missing_y_count"] == 2

    # перевірка перетворення тексту з комою на число
    # pytest.approx потрібен для порівняння дробових чисел
    assert result.clean.loc[0, "x"] == pytest.approx(1.5)
    assert result.clean.loc[0, "y"] == pytest.approx(10.25)

    # перевірка того, що пропущені ціни залишилися пропусками
    assert result.clean["y"].isna().tolist() == [False, True, True]


def test_clean_zero_is_known_value_not_missing():
    """перевірка нуля як допустимого числового значення"""

    result = clean_data(raw_frame(card("A-1", x="0", y="0")))

    # нуль не повинен вважатися пропущеним значенням
    assert result.clean.loc[0, "y"] == 0
    assert result.quality["missing_y_count"] == 0


def test_clean_rejects_bad_y_text_but_not_dash():
    """перевірка різниці між помилковою та пропущеною ціною"""

    result = clean_data(raw_frame(card("A-1", y="abc"), card("A-2", y="—")))

    # запис із текстом abc повинен бути відхилений
    assert result.rejected["record_id"].tolist() == ["A-1"]

    # причина відхилення не повинна бути порожньою
    assert result.rejected.loc[0, "reason"] != ""

    # запис із пропущеною ціною повинен залишитися
    assert result.clean["record_id"].tolist() == ["A-2"]


# різні неправильні значення для перевірки очищення
# parametrize дозволяє запустити один тест із різними даними
@pytest.mark.parametrize(
    "kwargs",
    [
        {"record_id": "  "},  # порожній ідентифікатор
        {"date": "2026-02-30"},  # неіснуюча дата
        {"date": "2026-1-5"},  # неправильний формат дати
        {"group": "group-5"},  # недопустима група
        {"x": ""},  # відсутня маса
        {"x": "-1"},  # від'ємна маса
        {"x": "NaN"},  # недопустиме числове значення
        {"x": "inf"},  # нескінченність
        {"y": "-0,5"},  # від'ємна ціна
        {"y": "1e3"},  # недопустимий для цього парсера формат числа
    ],
)
def test_clean_rejects_invalid_rows(kwargs):
    """перевірка відхилення неправильних записів"""

    result = clean_data(raw_frame(card(**kwargs)))

    # кожен неправильний запис повинен бути відхилений
    assert result.quality["rejected_count"] == 1
    assert result.quality["clean_count"] == 0
    assert result.rejected.loc[0, "reason"] != ""


def test_duplicate_keeps_first_valid_and_counts_separately():
    """перевірка видалення дублікатів та збереження першого запису"""

    result = clean_data(
        raw_frame(
            card("A-1", y="10"),
            card("A-1", y="99"),
            card("A-2", y="abc"),
        )
    )

    # перевірка правильності підрахунку всіх записів
    assert result.quality == {
        "raw_count": 3,
        "rejected_count": 1,
        "duplicate_count": 1,
        "clean_count": 1,
        "missing_y_count": 0,
    }

    # після видалення дубліката повинна залишитися перша ціна 10
    assert result.clean.loc[0, "y"] == 10
    assert result.clean.loc[0, "card_index"] == 1


def test_invalid_first_occurrence_does_not_hide_valid_duplicate():
    """перевірка випадку, коли перший запис неправильний, а другий правильний"""

    result = clean_data(raw_frame(card("A-1", y="abc"), card("A-1", y="5")))

    # неправильний запис відхиляється ще до видалення дублікатів
    assert result.quality["rejected_count"] == 1
    assert result.quality["duplicate_count"] == 0

    # правильний запис із ціною 5 повинен залишитися
    assert result.clean.loc[0, "y"] == 5


# перевірка контрольного прикладу з розділу 6.2 методички


def test_control_example_matches_methodical_sample():
    """перевірка статистичних обчислень на прикладі з методички"""

    # три товари, один із яких має пропущену ціну
    raw = raw_frame(
        card("A-1", x="1", y="10"),
        card("A-2", x="2", y="—"),
        card("A-3", x="3", y="30"),
    )

    cleaned = clean_data(raw)

    # для контрольного прикладу поріг становить 30 грн
    analysis = analyze(cleaned.clean, 30)

    summary = analysis.group_summary

    # у прикладі присутня лише одна група
    assert len(summary) == 1
    row = summary.iloc[0]
    assert row["group"] == "group-1"

    # три записи, дві відомі ціни та один пропуск
    assert (row["rows"], row["known_y"], row["missing_y"]) == (3, 2, 1)

    # середнє та медіана повинні дорівнювати 20
    assert row["mean_y"] == pytest.approx(20)
    assert row["median_y"] == pytest.approx(20)

    # ціна, яка дорівнює порогу, також потрапляє до відбору
    assert row["above_count"] == 1

    # перевірка відповідності структури JSON прикладу з методички
    # середнє має бути 20, стандартне відхилення 10
    # двох повних пар недостатньо для обчислення кореляції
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
            "by_group": {"group-1": {"pairs": 2, "r": None, "status": "insufficient_data"}},
        },
    }


def test_group_without_known_y_has_empty_stats_and_zero_above():
    """перевірка групи, у якій всі ціни пропущені"""

    cleaned = clean_data(raw_frame(card("A-1", y="—"), card("A-2", y="—")))
    row = analyze(cleaned.clean, 30).group_summary.iloc[0]

    # середнє та медіана не повинні дорівнювати нулю
    # за відсутності відомих цін вони залишаються невизначеними
    assert pd.isna(row["mean_y"]) and pd.isna(row["median_y"])

    # жоден товар не досягає порога
    assert row["above_count"] == 0

    # відомих цін немає, кількість пропусків дорівнює двом
    assert row["known_y"] == 0 and row["missing_y"] == 2


# тести кореляції Пірсона


def test_pearson_negative_one():
    """перевірка кореляції на прикладі з методички"""

    # зі збільшенням x значення y зменшується
    result = pearson_result([1, 2, 3], [3, 2, 1])

    # три повні пари та правильний статус обчислення
    assert result["status"] == "ok"
    assert result["pairs"] == 3

    # очікуваний коефіцієнт кореляції дорівнює -1
    assert result["r"] == pytest.approx(-1)


def test_pearson_uses_complete_pairs_only():
    """перевірка використання лише повних пар для кореляції"""

    result = pearson_result([1, 2, 3, 4], [2, np.nan, 6, 8])

    # пара з пропущеним y не повинна враховуватися
    assert result["pairs"] == 3

    # для решти трьох пар кореляція повинна дорівнювати 1
    assert result["r"] == pytest.approx(1)


def test_pearson_constant_and_insufficient():
    """перевірка випадків, коли кореляцію неможливо обчислити"""

    # всі значення x однакові, тому кореляція не визначена
    assert pearson_result([5, 5, 5], [1, 2, 3]) == {
        "pairs": 3,
        "r": None,
        "status": "constant_input",
    }

    # перевірка випадку, коли всі значення y однакові
    assert pearson_result([1, 2, 3], [4, 4, 4])["status"] == "constant_input"

    # двох повних пар недостатньо для кореляції
    assert pearson_result([1, 2], [3, 4])["status"] == "insufficient_data"

    # кількість пар повинна перевірятися раніше за сталість значень
    assert pearson_result([5, 5], [1, 2])["status"] == "insufficient_data"


# тести повного запуску програми


def test_full_run_on_variant_data(tmp_path):
    """перевірка роботи всієї програми на даних мого варіанта"""

    # tmp_path створює тимчасову папку для тестування
    # справжні результати лабораторної при цьому не змінюються
    out = tmp_path / "run"

    # запуск програми з HTML-файлами першого варіанта
    code = lab_main.main(["--input-dir", str(DATA_DIR), "--output-dir", str(out)])

    # код 0 означає успішне завершення
    assert code == 0

    # перевірка створення всіх чотирьох файлів
    for name in lab_main.OUTPUT_FILES:
        assert (out / name).is_file()

    # читання загальних результатів із summary.json
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))

    # перевірка номера варіанта та порога ціни
    assert summary["variant"] == 1
    assert summary["threshold"] == 1000

    # перевірка контрольних кількостей із методички
    assert summary["quality"] == {
        "raw_count": 40,
        "rejected_count": 4,
        "duplicate_count": 2,
        "clean_count": 34,
        "missing_y_count": 2,
    }

    # загальна кількість повних пар повинна дорівнювати 32
    assert summary["correlation"]["overall"]["pairs"] == 32

    # у четвертій групі всі значення маси однакові
    # тому кореляція повинна мати статус constant_input
    group4 = summary["correlation"]["by_group"]["group-4"]
    assert group4 == {"pairs": 8, "r": None, "status": "constant_input"}

    # перевірка результатів у group_summary.csv
    groups = pd.read_csv(out / "group_summary.csv")
    assert groups["group"].tolist() == ["group-1", "group-2", "group-3", "group-4"]
    assert groups["rows"].tolist() == [9, 9, 8, 8]
    assert groups["known_y"].tolist() == [8, 8, 8, 8]

    # кількість товарів із ціною від 1000 грн у кожній групі
    assert groups["above_count"].tolist() == [3, 3, 3, 4]

    # перевірка файла з відхиленими записами
    rejected = pd.read_csv(out / "rejected.csv")
    assert len(rejected) == 4

    # кожен відхилений запис повинен мати причину
    assert rejected["reason"].notna().all()

    # перевірка файла з очищеними даними
    clean = pd.read_csv(out / "clean.csv")
    assert len(clean) == 34
    assert clean["y"].isna().sum() == 2

    # перевірка формату дат у CSV
    assert clean["observed_at"].str.fullmatch(r"\d{4}-\d{2}-\d{2}").all()


def write_pages(directory, first, second=None):
    """створення тимчасових HTML-файлів для тестування"""

    directory.mkdir(parents=True, exist_ok=True)
    (directory / "page_1.html").write_text(first, encoding="utf-8")
    (directory / "page_2.html").write_text(second or page(card("Z-9")), "utf-8")
    return directory


def test_run_refuses_non_empty_output_dir(tmp_path, capsys):
    """перевірка захисту попередніх результатів від перезапису"""

    # створення папки, у якій вже є файл
    out = tmp_path / "out"
    out.mkdir()
    (out / "old.txt").write_text("keep", encoding="utf-8")

    # спроба запуску програми з непорожньою папкою
    code = lab_main.main(["--input-dir", str(DATA_DIR), "--output-dir", str(out)])

    # програма повинна завершитися з помилкою
    assert code != 0

    # capsys дозволяє перевірити текст помилки в терміналі
    assert "не порожній" in capsys.readouterr().err

    # у папці повинен залишитися лише початковий файл
    assert [p.name for p in out.iterdir()] == ["old.txt"]


def test_run_missing_file(tmp_path, capsys):
    """перевірка запуску без вхідних HTML-файлів"""

    code = lab_main.main(
        ["--input-dir", str(tmp_path / "none"), "--output-dir", str(tmp_path / "o")]
    )

    # програма повинна повідомити про відсутній файл
    assert code != 0
    assert "page_1.html" in capsys.readouterr().err

    # папка з результатами не повинна створюватися
    assert not (tmp_path / "o").exists()


def test_run_invalid_utf8(tmp_path, capsys):
    """перевірка обробки неправильного кодування HTML-файла"""

    src = write_pages(tmp_path / "in", page(card()))

    # запис некоректних для UTF-8 байтів у другу сторінку
    (src / "page_2.html").write_bytes(b"\xff\xfe\x00bad\x80")

    code = lab_main.main(["--input-dir", str(src), "--output-dir", str(tmp_path / "o")])

    # очікується помилка кодування
    assert code != 0
    assert "UTF-8" in capsys.readouterr().err


def test_run_bad_structure(tmp_path, capsys):
    """перевірка запуску з неправильною структурою HTML"""

    # сторінка без потрібного контейнера та карток
    src = write_pages(tmp_path / "in", "<html><body>нічого</body></html>")
    code = lab_main.main(["--input-dir", str(src), "--output-dir", str(tmp_path / "o")])

    # програма повинна повідомити про неправильну структуру
    assert code != 0
    assert "структура" in capsys.readouterr().err

    # результати не повинні створюватися
    assert not (tmp_path / "o").exists()


def test_run_no_valid_rows(tmp_path, capsys):
    """перевірка випадку, коли всі записи неправильні"""

    # перша картка має неправильну ціну, друга має неправильну групу
    src = write_pages(
        tmp_path / "in",
        page(card("A-1", y="abc")),
        page(card("A-2", group="group-9")),
    )

    out = tmp_path / "o"
    code = lab_main.main(["--input-dir", str(src), "--output-dir", str(out)])

    # після очищення немає жодного придатного запису
    assert code != 0
    assert "придатних" in capsys.readouterr().err

    # папка з результатами не повинна створюватися
    assert not out.exists()


def test_run_all_y_missing_gives_nulls(tmp_path):
    """перевірка запуску програми, коли всі ціни пропущені"""

    src = write_pages(
        tmp_path / "in",
        page(card("A-1", y="—"), card("A-2", x="2", y="")),
        page(card("A-3", x="3", y="—")),
    )

    out = tmp_path / "o"

    # пропущені ціни дозволені, тому запуск повинен бути успішним
    assert lab_main.main(["--input-dir", str(src), "--output-dir", str(out)]) == 0

    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))

    # середнє та стандартне відхилення не визначені
    assert summary["numpy_summary"] == {"mean_y": None, "std_y": None}

    # повних пар немає, тому кореляція не обчислюється
    assert summary["correlation"]["overall"]["status"] == "insufficient_data"
    assert summary["correlation"]["overall"]["pairs"] == 0

    # жодна ціна не досягає порога, середнє залишається порожнім
    groups = pd.read_csv(out / "group_summary.csv")
    assert groups["above_count"].tolist() == [0]
    assert groups["mean_y"].isna().all()


def test_run_unsupported_variant(tmp_path, monkeypatch, capsys):
    """перевірка запуску з варіантом, для якого немає налаштувань"""

    # тимчасова заміна номера мого варіанта на 99
    monkeypatch.setattr(lab_main, "VARIANT_NUMBER", 99)

    code = lab_main.main(["--input-dir", str(DATA_DIR), "--output-dir", str(tmp_path / "o")])

    # програма повинна повідомити про відсутність такого варіанта
    assert code != 0
    assert "99" in capsys.readouterr().err
