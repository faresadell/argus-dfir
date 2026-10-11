"""Analysis framework: file identification, controlled tool execution, adapters, registry."""
from .adapter import ObservationData, ParsedOutput, ToolAdapter, ToolInfo  # noqa: F401
from .filetype import FileType, identify  # noqa: F401
from .registry import AdapterRegistry, PLANNED, default_registry  # noqa: F401
from .runner import Limits, RunResult, network_isolation_available, run_isolated  # noqa: F401
