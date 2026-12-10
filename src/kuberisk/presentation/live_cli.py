import argparse
import asyncio
import json
from collections import Counter
from dataclasses import asdict
from pathlib import Path

import httpx

from kuberisk.application.context_analysis import (
    ContextResult,
    ScopeAnalyzer,
    summarize,
)
from kuberisk.application.live_experiment import (
    SCENARIOS,
    Capture,
    build_profile,
    collect_events,
    evaluate_live,
)
from kuberisk.domain.rules import strongest_window
from kuberisk.infrastructure.collectors.audit import AuditCollector
from kuberisk.infrastructure.collectors.hubble import HubbleCollector
from kuberisk.infrastructure.collectors.tetragon import TetragonCollector
from kuberisk.infrastructure.deterministic_analyzer import (
    DeterministicScopeAnalyzer,
)
from kuberisk.infrastructure.llm import LLMConfig
from kuberisk.infrastructure.semantic_analyzer import (
    SemanticScopeAnalyzer,
)


async def replay(
    directory: Path,
    output: Path,
    llm: ScopeAnalyzer | None,
) -> None:
    """Воспроизводит эксперименты на реальной телеметрии.

    Args:
        directory: Корневая директория захваченных событий.
        output: Путь итогового файла результатов.
        llm: Необязательный семантический анализатор.
    """
    output.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    normalized_dir = output.with_suffix(".normalized")

    normalized_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    collectors = (
        TetragonCollector(),
        HubbleCollector(),
        AuditCollector(),
    )

    baseline = DeterministicScopeAnalyzer()

    results: list[ContextResult] = []

    for name in SCENARIOS:
        case_dir = directory / name

        capture = Capture.model_validate_json(
            await asyncio.to_thread(
                (case_dir / "metadata.json").read_text,
                encoding="utf-8",
            )
        )

        if capture.scenario != name or capture.namespace != "security-lab":
            raise ValueError("Некорректные метаданные эксперимента")

        events = await collect_events(
            case_dir,
            capture,
            collectors,
        )

        normalized = "".join(event.model_dump_json() + "\n" for event in events)

        await asyncio.to_thread(
            (normalized_dir / f"{name}.jsonl").write_text,
            normalized,
            encoding="utf-8",
        )

        window = strongest_window(
            events,
            build_profile(capture),
        )

        print(
            json.dumps(
                {
                    "scenario": name,
                    "pod_uid": capture.pod_uid,
                    "events": dict(Counter(event.kind for event in events)),
                    "features": sorted(window.hits),
                    "score": window.score,
                    "candidate": window.candidate,
                },
                ensure_ascii=False,
                indent=2,
            ),
            flush=True,
        )

        result = await evaluate_live(
            capture,
            events,
            baseline,
            llm,
        )

        results.append(result)

        print(
            json.dumps(
                {
                    "classification": result.attacks,
                    "risks": result.risks,
                    "recommendations": result.recommendations,
                    "llm_ms": result.llm_ms,
                    "llm_status": [report["status"] for report in result.reports],
                },
                ensure_ascii=False,
                indent=2,
            ),
            flush=True,
        )

    await asyncio.to_thread(
        output.write_text,
        "".join(
            json.dumps(
                asdict(result),
                ensure_ascii=False,
            )
            + "\n"
            for result in results
        ),
        encoding="utf-8",
    )

    summary = {
        "version": "0.4.0",
        "dataset_type": "real-kubernetes-telemetry",
        "cases": len(results),
        "binary_cases": sum(result.truth is not None for result in results),
        "llm_status": dict(
            Counter(str(report["status"]) for result in results for report in result.reports)
        ),
        **summarize(results),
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


async def run(args: argparse.Namespace) -> None:
    """Создаёт зависимости приложения и запускает эксперимент."""
    if not args.llm:
        await replay(
            args.captures,
            args.output,
            None,
        )
        return

    config = LLMConfig.from_env()

    async with httpx.AsyncClient(
        timeout=config.timeout,
        trust_env=False,
    ) as client:
        analyzer = SemanticScopeAnalyzer(
            client,
            config,
        )

        await replay(
            args.captures,
            args.output,
            analyzer,
        )


def main() -> None:
    """Обрабатывает аргументы командной строки."""
    parser = argparse.ArgumentParser(prog="kuberisk-live")

    parser.add_argument(
        "--captures",
        type=Path,
        required=True,
    )

    parser.add_argument(
        "--output",
        type=Path,
        required=True,
    )

    parser.add_argument(
        "--llm",
        action="store_true",
    )

    asyncio.run(run(parser.parse_args()))


if __name__ == "__main__":
    main()
