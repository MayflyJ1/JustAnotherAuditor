from typing import ClassVar


class DetailedError(RuntimeError):
    default_message: ClassVar[str] = "알 수 없는 오류"
    separator: ClassVar[str] = ", "

    def __init__(self, *details: object, message: str | None = None):
        base = message if message is not None else self.default_message
        self.details: tuple[object, ...] = details

        if details:
            joined = self.separator.join(str(d) for d in details)
            super().__init__(f"{base}: {joined}")
        else:
            super().__init__(base)

    @property
    def detail(self) -> object | None:
        # detail 하나인 경우 접근자
        return self.details[0] if self.details else None
