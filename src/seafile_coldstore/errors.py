"""Only fixed, credential-free error codes cross a tool boundary."""


class SafeError(Exception):
    def __init__(self, code: str):
        if (
            not isinstance(code, str)
            or not code.replace("_", "").isalnum()
            or len(code) > 80
        ):
            code = "OPERATION_FAILED"
        self.code = code
        super().__init__(code)
