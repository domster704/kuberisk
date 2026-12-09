import argparse
import asyncio
import hashlib
import json
from collections import Counter
from dataclasses import asdict
from math import ceil
from pathlib import Path
from statistics import median

import httpx

from kuberisk.application.context_analysis import (
    ContextResult,
    ScopeAnalyzer,
    evaluate_context,
    summarize,
)
from kuberisk.infrastructure.context_dataset import generate_context
from kuberisk.infrastructure.deterministic_analyzer import (
    DeterministicScopeAnalyzer,
)
from kuberisk.infrastructure.llm import LLMConfig
from kuberisk.infrastructure.semantic_analyzer import (
    SEMANTIC_PROMPT,
    SemanticScopeAnalyzer,
)


def append_result(
    output: Path,
    result: ContextResult,
) -> None:
    """Сохраняет завершённый сценарий отдельной строкой JSONL.

    Args:
        output: Путь к файлу результатов.
        result: Результат экспериментального сценария.
    """
    with output.open("a", encoding="utf-8") as file:
        file.write(
            json.dumps(
                asdict(result),
                ensure_ascii=False,
            )
            + "\n"
        )


async def replay(
    args: argparse.Namespace,
    llm: ScopeAnalyzer | None,
    config: LLMConfig | None,
) -> None:
    """Воспроизводит набор и сохраняет результаты сравнения.

    Args:
        args: Параметры командной строки.
        llm: Необязательный семантический анализатор.
        config: Конфигурация LLM без сохранения секретов.
    """
    cases = generate_context(
        args.split,
        args.variants,
        args.seed,
    )

    raw = "".join(case.model_dump_json() + "\n" for case in cases)

    output: Path = args.output

    await asyncio.to_thread(
        output.parent.mkdir,
        parents=True,
        exist_ok=True,
    )

    # Сохраняем исходную выборку для воспроизводимости.
    await asyncio.to_thread(
        output.with_suffix(".dataset.jsonl").write_text,
        raw,
        encoding="utf-8",
    )

    # Каждый запуск создаёт новый набор результатов.
    await asyncio.to_thread(
        output.write_text,
        "",
        encoding="utf-8",
    )

    baseline = DeterministicScopeAnalyzer()

    results: list[ContextResult] = []

    for index, case in enumerate(cases, 1):
        result = await evaluate_context(
            case,
            baseline,
            llm,
        )

        results.append(result)

        await asyncio.to_thread(
            append_result,
            output,
            result,
        )

        statuses = [str(report["status"]) for report in result.reports]

        print(
            f"{index}/{len(cases)}: {','.join(statuses) or 'no_applicable_document'}",
            flush=True,
        )

    summary = {
        "version": "0.3.0",
        "split": args.split,
        "variants": args.variants,
        "seed": args.seed,
        "cases": len(cases),
        "families": len({case.family for case in cases}),
        "binary_cases": sum(result.truth is not None for result in results),
        "dataset_sha256": hashlib.sha256(raw.encode()).hexdigest(),
        "prompt_sha256": hashlib.sha256(SEMANTIC_PROMPT.encode()).hexdigest(),
        "llm_config": None
        if config is None
        else {
            "model": config.model,
            "temperature": config.temperature,
            "top_p": config.top_p,
            "reasoning_effort": config.reasoning_effort,
            "response_format": config.response_format,
            "timeout": config.timeout,
        },
        "cases_without_applicable_documents": sum(not result.reports for result in results),
        "llm_status": dict(
            Counter(str(report["status"]) for result in results for report in result.reports)
        ),
        **summarize(results),
    }

    durations = [
        result.llm_ms for result in results if result.llm_ms is not None and result.reports
    ]

    if durations:
        ordered = sorted(durations)

        summary["llm_case_latency_ms"] = {
            "mean": sum(durations) / len(durations),
            "p50": median(durations),
            "p95": ordered[ceil(len(ordered) * 0.95) - 1],
            "p99": ordered[ceil(len(ordered) * 0.99) - 1],
            "max": max(durations),
        }

    report = json.dumps(
        summary,
        ensure_ascii=False,
        indent=2,
    )

    await asyncio.to_thread(
        output.with_suffix(".summary.json").write_text,
        report,
        encoding="utf-8",
    )

    print(report)


async def run(
    args: argparse.Namespace,
) -> None:
    """Создаёт зависимости в точке входа.

    Args:
        args: Параметры командной строки.
    """
    if not args.llm:
        await replay(args, None, None)
        return

    config = LLMConfig.from_env()

    async with httpx.AsyncClient(
        timeout=config.timeout,
        trust_env=False,
    ) as client:
        await replay(
            args,
            SemanticScopeAnalyzer(
                client,
                config,
            ),
            config,
        )


def main() -> None:
    """Запускает CLI семантического эксперимента."""
    parser = argparse.ArgumentParser(
        prog="kuberisk-context",
    )

    parser.add_argument(
        "--split",
        choices=("dev", "test"),
        default="dev",
    )

    parser.add_argument(
        "--variants",
        type=int,
        default=5,
    )

    parser.add_argument(
        "--seed",
        type=int,
        default=42,
    )

    parser.add_argument(
        "--llm",
        action="store_true",
    )

    parser.add_argument(
        "--output",
        type=Path,
        required=True,
    )

    asyncio.run(run(parser.parse_args()))


if __name__ == "__main__":
    main()
