import argparse
import asyncio
import hashlib
import json
from collections import Counter
from dataclasses import asdict
from pathlib import Path

import httpx

from kuberisk.application.evaluate import evaluate, metrics
from kuberisk.application.ports import Analyzer
from kuberisk.domain.models import Case
from kuberisk.infrastructure.dataset import generate
from kuberisk.infrastructure.llm import LLMConfig, OpenAIAnalyzer


def write(
    path: Path,
    content: str,
) -> None:
    """Записывает результат в UTF-8.

    Args:
        path: Путь к выходному файлу.
        content: Содержимое файла.
    """
    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    path.write_text(
        content,
        encoding="utf-8",
    )


async def replay(
    dataset: Path,
    output: Path,
    analyzer: Analyzer | None,
) -> None:
    """Последовательно воспроизводит набор экспериментов.

    Args:
        dataset: Путь к исходному набору данных.
        output: Путь для сохранения результатов.
        analyzer: Необязательный интеллектуальный анализатор.

    Raises:
        ValueError: Некорректный набор данных или выходной путь.
    """
    if dataset.resolve() in {
        output.resolve(),
        output.with_suffix(".summary.json").resolve(),
    }:
        raise ValueError("Нельзя перезаписывать входной набор")

    raw = await asyncio.to_thread(
        dataset.read_bytes,
    )

    cases = [Case.model_validate_json(line) for line in raw.splitlines() if line.strip()]

    if not cases or len({case.id for case in cases}) != len(cases):
        raise ValueError("Пустой набор или повторяющиеся ID экспериментов")

    results = []

    for index, case in enumerate(cases, 1):
        result = await evaluate(
            case,
            analyzer,
        )

        results.append(result)

        print(
            f"{index}/{len(cases)}: {result.llm_status}",
            flush=True,
        )

    predictions = {
        "A": [(r.truth, r.naive) for r in results],
        "B": [(r.truth, r.baseline.attack) for r in results],
        "B_context": [(r.truth, r.contextual.attack) for r in results],
    }

    if analyzer is not None:
        predictions["C"] = [
            (r.truth, r.intelligent.attack) for r in results if r.intelligent is not None
        ]

    summary = {
        "dataset_sha256": (hashlib.sha256(raw).hexdigest()),
        "cases": len(cases),
        "llm_status": dict(Counter(r.llm_status for r in results)),
        "metrics": {key: metrics(pairs) for key, pairs in predictions.items()},
    }

    await asyncio.to_thread(
        write,
        output,
        "".join(
            json.dumps(
                asdict(r),
                ensure_ascii=False,
            )
            + "\n"
            for r in results
        ),
    )

    await asyncio.to_thread(
        write,
        output.with_suffix(".summary.json"),
        json.dumps(
            summary,
            indent=2,
            ensure_ascii=False,
        ),
    )

    print(
        json.dumps(
            summary,
            indent=2,
            ensure_ascii=False,
        )
    )


async def run(
    args: argparse.Namespace,
) -> None:
    """Собирает зависимости приложения в точке входа.

    Args:
        args: Параметры командной строки.
    """
    if args.command == "generate":
        await asyncio.to_thread(
            write,
            args.output,
            "".join(case.model_dump_json() + "\n" for case in generate(args.seed)),
        )

        return

    if not args.llm:
        await replay(
            args.dataset,
            args.output,
            None,
        )

        return

    config = LLMConfig.from_env()

    async with httpx.AsyncClient(
        timeout=config.timeout,
        trust_env=False,
    ) as client:
        await replay(
            args.dataset,
            args.output,
            OpenAIAnalyzer(
                client,
                config,
            ),
        )


def main() -> None:
    """Разбирает параметры командной строки и запускает приложение."""
    parser = argparse.ArgumentParser(
        prog="kuberisk",
    )

    commands = parser.add_subparsers(
        dest="command",
        required=True,
    )

    generation = commands.add_parser(
        "generate",
    )

    generation.add_argument(
        "--seed",
        type=int,
        default=42,
    )

    generation.add_argument(
        "--output",
        type=Path,
        default=Path("experiments/generated/smoke.jsonl"),
    )

    execution = commands.add_parser(
        "replay",
    )

    execution.add_argument(
        "dataset",
        type=Path,
    )

    execution.add_argument(
        "--output",
        type=Path,
        required=True,
    )

    execution.add_argument(
        "--llm",
        action="store_true",
    )

    asyncio.run(run(parser.parse_args()))
