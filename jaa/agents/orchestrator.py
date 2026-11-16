# 네 에이전트 (Identifier, Detective, Hacker, Reviewer)의 worker들을 이벤트 루프 하나에서 처음부터 끝까지 동시에 돌림
# worker = 자기 큐에서 꺼내 run_unit 을 반복하는 asyncio task. 에이전트별 worker 수가 그 에이전트의 최대 동시 실행 수
# 큐가 비면 POLL_SEC 마다 다시 확인
import asyncio

from jaa.agents.base_image import BaseImageManager
from jaa.agents.detective.chain_tools import plan_chain_pass
from jaa.agents.detective.detective_agent import DetectiveAgent
from jaa.agents.hacker.hacker_agent import HackerAgent
from jaa.agents.identifier.identifier_agent import IdentifierAgent
from jaa.agents.reviewer.reviewer_agent import ReviewerAgent
from jaa.agents.sandbox import Sandbox
from jaa.states.db.db import LiteConnector
from jaa.states.llm.client import ProviderError, UnitResult
from jaa.states.queue import QueueManager

POLL_SEC = 1    # 큐가 빈 worker 가 다시 확인하기까지 쉬는 시간. 대화 도중 툴이 넣은 항목도 이 안에 받아 감


class AgentOrchestrator:
    # detective: strong 모델의 긴 대화라 rate limit 을 고려해 적게
    WORKERS = {"recon": 256, "auditor": 32, "identifier": 256, "detective": 16, "hacker": 128, "reviewer": 64,
               "reporter": 256}
    AGENTS = {"identifier": IdentifierAgent, "detective": DetectiveAgent, "hacker": HackerAgent,
              "reviewer": ReviewerAgent}
    QUEUE_OF = {"identifier": "identifier", "detective": "detective", "hacker": "hacker", "reviewer": "review"}
    # base image 가 하나라도 빌드를 마칠 때까지 일하는 hacker worker 수. 대상을 띄우는 법을 모든 hacker 가
    # 각자 처음부터 찾는 것 (unleash: 128 개가 100 턴을 코드 읽기에 소진) 을 막는다
    WARMUP_HACKERS = 16

    def __init__(self, *a, **kw) -> None:
        raise RuntimeError("AgentOrchestrator is a non-instance class")

    # 종료 기준: 네 큐 모두 pending, running 이 없을 때. 새 항목은 running 인 대화만 만들 수 있으므로
    # 네 큐 모두 없으면 True
    # queues: 볼 큐 이름 (--skip-<agent> 로 끈 에이전트의 큐는 빼서 남은 항목을 기다리지 않는다)
    @staticmethod
    def has_active_items(queues: tuple[str, ...] = ("identifier", "detective", "hacker", "review")) -> bool:
        marks = ",".join("?" * len(queues))
        return bool(LiteConnector.scalar("SELECT COUNT(*) FROM queue WHERE status IN ('pending', 'running') "
                                         f"AND name IN ({marks})", queues))   # report 큐는 Lv2 뒤

    # running이나 pending이 하나라도 있으면 True.
    @staticmethod
    def has_active(ids: list[int]) -> bool:
        if not ids:
            return False
        marks = ",".join("?" * len(ids))
        return bool(LiteConnector.scalar(
            f"SELECT COUNT(*) FROM queue WHERE id IN ({marks}) AND status IN ('pending', 'running')", ids))

    # 정지 상태 (네 큐 모두 비었음) 가 되면 체인 단계의 다음 회차를 적재하고 계속, 다음 회차가 없으면 종료 (chain_tools.plan_chain_pass)
    # 여러 worker 가 동시에 정지 상태를 볼 수 있어 잠금 안에서 한 번만 적재한다. 종료하는 worker 도 모두 잠금을 거친다
    # 초기 단계: Hacker, Reviewer worker 는 시작 시점에 identifier 큐에 있던 항목이 모두 done / failed 가 될 때까지 기다림
    # 그 뒤에도 base image 가 빌드를 마치기 전 (BaseImageManager.is_warming_up) 에는 hacker worker 중 WARMUP_HACKERS 개만 꺼낸다
    # Detective 는 기다리지 않고 바로 시작 (가설은 등록하는 대로 hacker 큐에 들어가 hacker 시작을 기다린다)
    # FATAL_STATUS로 worker 하나가 raise 하면 TaskGroup이 나머지를 취소. 진행 중이던 항목은 running 으로 남김
    # agents: 돌릴 에이전트 (--skip-<agent> 로 끈 것은 빠짐). 끈 에이전트의 큐 항목은 pending 으로 남아 --resume 으로 이어간다
    # chain=False (--skip-chain): 정지 상태에서 체인 회차를 적재하지 않고 끝낸다
    @classmethod
    async def run_async(cls, agents: tuple[str, ...] | None = None, chain: bool = True) -> dict[str, list[UnitResult]]:
        names = tuple(cls.AGENTS) if agents is None else agents
        queues = tuple(cls.QUEUE_OF[n] for n in names)
        # identifier 를 끄면 그 큐가 줄지 않으므로 기다리지 않는다
        initial = [r["id"] for r in LiteConnector.query(
            "SELECT id FROM queue WHERE name = 'identifier' AND status IN ('pending', 'running')")] if "identifier" in names else []
        results: dict[str, list[UnitResult]] = {name: [] for name in names}
        chain_lock = asyncio.Lock()

        async def work(name: str, index: int) -> None:
            # 초기 단계. loop 없이 identifier 완료
            if name not in ("identifier", "detective"):
                while cls.has_active(initial):
                    await asyncio.sleep(POLL_SEC)
            # 본 루프
            while True:
                if name == "hacker" and index >= cls.WARMUP_HACKERS and BaseImageManager.is_warming_up():
                    row = None
                else:
                    row = QueueManager.pop(cls.QUEUE_OF[name])
                if row is not None:
                    results[name].append(await cls.AGENTS[name].run_unit(row))
                elif not cls.has_active_items(queues):
                    async with chain_lock:
                        if not cls.has_active_items(queues) and not (chain and plan_chain_pass()):
                            return
                else:
                    await asyncio.sleep(POLL_SEC)

        await BaseImageManager.resume_builds()   # 끝나지 않은 base 빌드 (resume), docker 에서 지워진 base
        try:
            async with asyncio.TaskGroup() as tg:
                for name in names:
                    for i in range(cls.WORKERS[name]):
                        tg.create_task(work(name, i))
        except* ProviderError as eg:
            raise eg.exceptions[0] from None
        finally:
            await BaseImageManager.cancel_builds()
            BaseImageManager.write_usage()
            await Sandbox.remove_images()
        return results
