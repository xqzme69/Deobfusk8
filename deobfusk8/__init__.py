import sys as _sys

from .extract import (
    aes,
    analyzer,
    hash,
    interpreter,
    k8_syscall,
    key,
    keyed,
    resolve8,
    result,
    strings,
)
from .extract.k8_syscall import (
    InlineDecryptDiscovery,
    K8SyscallAnalyzer,
    RuntimeKeyBackwardSlicer,
)
from .extract.resolve8 import APIHashHit, Resolve8HashResolver
from .extract.strings import analyze_binary, is_runtime_literal, write_json, write_txt
from .vm import (
    bytecode,
    decoy,
    exceptions,
    flow,
    handlers,
    icff,
    state,
    wrappers,
)
from .vm import words as vm_words

__version__ = "1.1.0"
__all__ = [
    "__version__",
    "analyze_binary",
    "write_txt",
    "write_json",
    "is_runtime_literal",
    "Resolve8HashResolver",
    "APIHashHit",
    "K8SyscallAnalyzer",
    "InlineDecryptDiscovery",
    "RuntimeKeyBackwardSlicer",
]

# old import paths
for _module in (
    aes, analyzer, hash, interpreter, k8_syscall, key, keyed, resolve8, result, strings,
    bytecode, decoy, exceptions, flow, handlers, icff, state, wrappers,
):
    _name = _module.__name__.rpartition(".")[2]
    _sys.modules[f"{__name__}.{_name}"] = _module
_sys.modules[f"{__name__}.vm_words"] = vm_words
