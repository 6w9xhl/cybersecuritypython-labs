"""Розбір HTML-сторінок варіанта: сторінка -> первинні записи."""

from bs4 import BeautifulSoup

CARD_SELECTOR = "main#measurements article.measurement"

RAW_COLUMNS = [
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
]


class PageStructureError(ValueError):
    """Сторінка не має очікуваного контейнера або карток."""


def _field_text(card, selector):
    """Текст першого елемента за селектором або порожній рядок."""
    element = card.select_one(selector)
    if element is None:
        return ""
    return element.get_text(" ", strip=True)


def parse_page(html, source_file):
    """Перетворює текст HTML на список первинних записів.

    Функція не читає файли та не аналізує числа: x та y лишаються рядками.
    Якщо поля немає, у запис потрапляє порожній рядок.
    """
    soup = BeautifulSoup(html, "html.parser")
    if soup.select_one("main#measurements") is None:
        raise PageStructureError(
            f"{source_file}: не знайдено контейнер main#measurements"
        )
    cards = soup.select(CARD_SELECTOR)
    if not cards:
        raise PageStructureError(
            f"{source_file}: у контейнері немає карток article.measurement"
        )

    records = []
    for index, card in enumerate(cards, start=1):
        time_tag = card.select_one("time")
        observed_at = ""
        if time_tag is not None:
            observed_at = str(time_tag.get("datetime", "")).strip()
        records.append(
            {
                "source_file": source_file,
                "card_index": index,
                "record_id": str(card.get("data-id", "")).strip(),
                "observed_at": observed_at,
                "group": _field_text(card, ".group"),
                "x": _field_text(card, ".x"),
                "y": _field_text(card, ".y"),
            }
        )
    return records
