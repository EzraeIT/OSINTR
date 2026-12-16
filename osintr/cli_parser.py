"""Parser CLI con errori brevi in italiano e validatori numerici."""

from __future__ import annotations

import argparse
import difflib
import math
import re


class ItalianArgumentParser(argparse.ArgumentParser):
    """Argparse senza usage chilometrico a ogni errore (schermo iPhone)."""

    def format_help(self) -> str:
        text = super().format_help()
        text = text.replace("usage:", "Uso:", 1)
        text = text.replace("\npositional arguments:\n", "\nArgomenti:\n")
        text = text.replace("\noptions:\n", "\nOpzioni:\n")
        text = text.replace(
            "show this help message and exit",
            "mostra questo aiuto ed esce",
        )
        return text

    def error(self, message: str) -> None:  # type: ignore[override]
        translated = self._translate(message)
        self.exit(2, f"[ERRORE] {translated}\nAiuto: osintr --help\n")

    def _translate(self, message: str) -> str:
        unknown = re.search(r"unrecognized arguments: (.+)", message)
        if unknown:
            tokens = unknown.group(1).split()
            flags = [
                opt
                for action in self._actions
                for opt in action.option_strings
                if opt.startswith("--")
            ]
            parts = []
            for token in tokens:
                base = token.split("=", 1)[0]
                close = difflib.get_close_matches(base, flags, n=1, cutoff=0.72)
                parts.append(
                    f"opzione sconosciuta {token}"
                    + (f"; forse intendevi {close[0]}" if close else "")
                )
            return "; ".join(parts) + "."
        invalid = re.search(
            r"argument ([^:]+): invalid (?:int|float) value: '([^']*)'", message
        )
        if invalid:
            return (
                f"valore non numerico per {invalid.group(1)}: "
                f"{invalid.group(2)!r}. Usa un numero, es. {invalid.group(1)} 2."
            )
        choice = re.search(r"argument ([^:]+): invalid choice: '([^']*)' \(choose from (.+)\)", message)
        if choice:
            return (
                f"valore non valido per {choice.group(1)}: {choice.group(2)!r}. "
                f"Valori ammessi: {choice.group(3)}."
            )
        custom = re.match(r"argument ([^:]+): (.+)", message)
        if custom:
            return f"{custom.group(2)}."
        required = re.search(r"the following arguments are required: (.+)", message)
        if required:
            return f"mancano argomenti obbligatori: {required.group(1)}."
        expected = re.search(r"argument ([^:]+): expected one argument", message)
        if expected:
            return f"manca il valore dopo {expected.group(1)}."
        return message


def int_range(minimum: int, maximum: int | None = None, label: str = "valore"):
    def parse(value: str) -> int:
        try:
            number = int(value, 10)
        except ValueError:
            raise argparse.ArgumentTypeError(
                f"{label} deve essere un numero intero"
            ) from None
        if number < minimum or (maximum is not None and number > maximum):
            bounds = (
                f"tra {minimum} e {maximum}"
                if maximum is not None
                else f"almeno {minimum}"
            )
            raise argparse.ArgumentTypeError(f"{label} deve essere {bounds}")
        return number

    return parse


def float_range(
    minimum: float,
    *,
    exclusive_minimum: bool = False,
    label: str = "valore",
):
    def parse(value: str) -> float:
        try:
            number = float(value.replace(",", "."))
        except ValueError:
            raise argparse.ArgumentTypeError(
                f"{label} deve essere un numero"
            ) from None
        if not math.isfinite(number):
            raise argparse.ArgumentTypeError(f"{label} deve essere finito")
        if number < minimum or (exclusive_minimum and number == minimum):
            relation = "maggiore di" if exclusive_minimum else "almeno"
            raise argparse.ArgumentTypeError(
                f"{label} deve essere {relation} {minimum:g}"
            )
        return number

    return parse
