# raw 데이터 적재 전역 클래스. 초기화는 StaticInitializer 에서만
# put 1회 = json 파일 1개. run 당 수백 회 put 이 일어나는 배포 단계에서는 형식 재검토 필요
import json
from pathlib import Path
from typing import Optional

from jaa.states.misc.error import DetailedError


class LogStoreNotInitializedError(DetailedError):
    default_message = "LogStore is not initialized"


class LogStore:
    root: Optional[Path] = None
    seq: int = 0

    def __init__(self, *a, **kw) -> None:
        raise RuntimeError("LogStore is a non-instance class")

    @classmethod
    def init(cls, root: Path) -> type["LogStore"]:
        root = Path(root).resolve()
        root.mkdir(parents=True, exist_ok=True)
        cls.root = root
        cls.seq = 0
        return cls

    @classmethod
    def _require(cls) -> Path:
        if cls.root is None:
            raise LogStoreNotInitializedError()
        return cls.root

    # 반환: root 기준 상대 경로 (get() 에 그대로 사용)
    # 직렬화 안 되는 값도 str 로 바꿔 기록. raw 로그는 빠짐없이 남아야 한다
    @classmethod
    def put(cls, obj: dict, kind: str = "raw") -> str:
        root = cls._require()
        cls.seq += 1
        name = f"{cls.seq:06d}_{kind}.json"
        # "x": 기존 파일 덮어쓰기 금지
        with (root / name).open("x", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=2, default=str)
        return name

    @classmethod
    def get(cls, ref: str) -> dict:
        root = cls._require()
        p = (root / ref).resolve()
        if not p.is_relative_to(root):
            raise ValueError(f"ref outside log root: {ref}")
        return json.loads(p.read_text(encoding="utf-8"))
