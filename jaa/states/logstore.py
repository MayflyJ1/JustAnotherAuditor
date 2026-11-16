# raw 데이터 적재 전역 클래스. 초기화는 StaticInitializer 에서만
# kind 마다 <kind>.jsonl 파일 하나에 put 1회 = 한 줄. 줄마다 seq (실행 안 전체 순번) 를 넣어 kind 사이 순서를 기록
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

    # raw log 남기는 함수
    # 반환: ref "<kind>.jsonl#<seq>" (get() 에 그대로 사용)
    @classmethod
    def put(cls, obj: dict, kind: str = "raw") -> str:
        root = cls._require()
        cls.seq += 1
        line = json.dumps({"seq": cls.seq, **obj}, ensure_ascii=False, default=str)
        with (root / f"{kind}.jsonl").open("a", encoding="utf-8") as f:
            f.write(line + "\n")
        return f"{kind}.jsonl#{cls.seq}"

    # kind 의 레코드 전부, seq 순. 파일이 없으면 []
    @classmethod
    def read(cls, kind: str) -> list[dict]:
        p = cls._require() / f"{kind}.jsonl"
        if not p.is_file():
            return []
        with p.open(encoding="utf-8") as f:
            return [json.loads(line) for line in f if line.strip()]

    @classmethod
    def get(cls, ref: str) -> dict:
        name, sep, seq = ref.partition("#")
        if not sep or not name.endswith(".jsonl") or "/" in name or "\\" in name:
            raise ValueError(f"bad log ref: {ref}")
        for rec in cls.read(name.removesuffix(".jsonl")):
            if str(rec["seq"]) == seq:
                return rec
        raise KeyError(f"log ref not found: {ref}")
