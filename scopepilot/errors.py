class ScopePilotError(Exception):
    pass


class NotFound(ScopePilotError):
    pass


class Conflict(ScopePilotError):
    pass


class FenceError(ScopePilotError):
    pass


class SelectorError(ScopePilotError):
    pass
