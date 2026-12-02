"""CLI test harness with explicitly supplied fake collect observations."""
import runpy

from scopepilot.runners import FakeRunner

_collect = FakeRunner.collect


def collect_with_evidence(self, handle):
    result = _collect(self, handle)
    result.update(self._load()["handles"].get(handle, {}).get("collect_evidence", {}))
    return result


FakeRunner.collect = collect_with_evidence
runpy.run_module("scopepilot", run_name="__main__", alter_sys=True)
