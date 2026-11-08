# 세 에이전트 (Identifier, Hacker, Reviewer)의 worker들을 이벤트 루프 하나에서 처음부터 끝까지 동시에 돌림
# worker = 자기 큐에서 꺼내 run_unit 을 반복하는 asyncio task. 에이전트별 worker 수가 그 에이전트의 최대 동시 실행 수
# 큐가 비면 POLL_SEC 마다 다시 확인
import asyncio

from agents.base_image import BaseImageManager
from agents.hacker.hacker_agent import HackerAgent
from agents.identifier.identifier_agent import IdentifierAgent
from agents.reviewer.reviewer_agent import ReviewerAgent
from agents.sandbox import Sandbox
from states.db.db import LiteConnector
from states.llm.client import ProviderError, UnitResult
from states.queue import QueueManager

POLL_SEC = 1    # 큐가 빈 worker 가 다시 확인하기까지 쉬는 시간. 대화 도중 툴이 넣은 항목도 이 안에 받아 감


class AgentOrchestrator:
    # 에이전트별 worker 수. 자주 조정할 값이라 여기 한 곳에만 둠
    WORKERS = {"recon": 256, "auditor": 256, "identifier": 256, "hacker": 128, "reviewer": 64,
               "reporter": 256}   # recon, auditor 는 Lv1, reporter 는 Lv2 뒤 (cli 가 각 run_async 로). 셋 다 이 루프 밖
    AGENTS = {"identifier": IdentifierAgent, "hacker": HackerAgent, "reviewer": ReviewerAgent}
    QUEUE_OF = {"identifier": "identifier", "hacker": "hacker", "reviewer": "review"}

    def __init__(self, *a, **kw) -> None:
        raise RuntimeError("AgentOrchestrator is a non-instance class")

    # 종료 기준: 세 큐 모두 pending, running 이 없을 때. 새 항목은 running 인 대화만 만들 수 있으므로
    # 세 큐 모두 없으면 True
    @staticmethod
    def has_active_items() -> bool:
        return bool(LiteConnector.scalar("SELECT COUNT(*) FROM queue WHERE status IN ('pending', 'running') "
                                         "AND name IN ('identifier', 'hacker', 'review')"))   # report 큐는 Lv2 뒤

    # running이나 pending이 하나라도 있으면 True.
    @staticmethod
    def has_active(ids: list[int]) -> bool:
        if not ids:
            return False
        marks = ",".join("?" * len(ids))
        return bool(LiteConnector.scalar(
            f"SELECT COUNT(*) FROM queue WHERE id IN ({marks}) AND status IN ('pending', 'running')", ids))

    # 초기 단계: Hacker, Reviewer worker 는 시작 시점에 identifier 큐에 있던 항목이 모두 done / failed 가 될 때까지 기다림
    # FATAL_STATUS로 worker 하나가 raise 하면 TaskGroup이 나머지를 취소. 진행 중이던 항목은 running 으로 남김
    @classmethod
    async def run_async(cls) -> dict[str, list[UnitResult]]:
        initial = [r["id"] for r in LiteConnector.query(
            "SELECT id FROM queue WHERE name = 'identifier' AND status IN ('pending', 'running')")]
        results: dict[str, list[UnitResult]] = {name: [] for name in cls.AGENTS}

        async def work(name: str) -> None:
            # 초기 단계. loop 없이 identifier 완료
            if name != "identifier":
                while cls.has_active(initial):
                    await asyncio.sleep(POLL_SEC)
            # 본 루프
            while True:
                row = QueueManager.pop(cls.QUEUE_OF[name])
                if row is not None:
                    results[name].append(await cls.AGENTS[name].run_unit(row))
                elif not cls.has_active_items():
                    return
                else:
                    await asyncio.sleep(POLL_SEC)

        await BaseImageManager.resume_builds()   # 끝나지 않은 base 빌드 (resume), docker 에서 지워진 base
        try:
            async with asyncio.TaskGroup() as tg:
                for name in cls.AGENTS:
                    for _ in range(cls.WORKERS[name]):
                        tg.create_task(work(name))
        except* ProviderError as eg:
            raise eg.exceptions[0] from None
        finally:
            await BaseImageManager.cancel_builds()
            BaseImageManager.write_usage()
            await Sandbox.remove_images()
        return results
