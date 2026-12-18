#!/usr/bin/env python3
"""
EVM Disassembler Pro v9.3
=========================

A hardened, dependency‑free EVM bytecode disassembler and static analyzer.

Features
--------
- Pure‑Python decoder for all official EVM opcodes (incl. PUSH0, MCOPY, TLOAD, TSTORE)
- Solidity‑style CBOR metadata stripping with heuristic validation
- PUSH‑aware sizing with truncated push detection
- JUMPDEST discovery and conservative CFG edge extraction
- Function selector extraction (with dispatcher‑context validation)
- Creation vs. runtime code detection
- Opcode category summaries, entropy, gas approximation, and JSON export
- Filtering by PC range, category, or raw hex pattern
- Optional warnings for unresolved jumps, invalid opcodes, truncated pushes, etc.

Usage
-----
  evm_disassembler_pro.py --bytecode 0x60806040 --summary
  evm_disassembler_pro.py --file contract.hex --json --cfg
  cat contract.hex | evm_disassembler_pro.py --stdin --summary --detect-creation
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import math
import os
import re
import sys
import tempfile
from bisect import bisect_left, bisect_right
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

# -----------------------------------------------------------------------------
# Constants & configuration
# -----------------------------------------------------------------------------

VERSION = "9.3"
MAX_BYTECODE_SIZE = 50_000_000
PANIC_SELECTOR = "4e487b71"
HEX_RE = re.compile(r"^[0-9a-f]+$", re.IGNORECASE)
COMMENT_RE = re.compile(r"(//.*?$|#.*?$)", re.MULTILINE)

# ANSI colours (used only when output is a TTY)
RESET = "\033[0m"
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
CYAN = "\033[96m"

# -----------------------------------------------------------------------------
# Logging setup
# -----------------------------------------------------------------------------

LOG = logging.getLogger("evm-disasm")


def setup_logging(debug: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if debug else logging.INFO,
        format="%(asctime)s | %(levelname)-8s | %(message)s",
        datefmt="%H:%M:%S",
    )


# -----------------------------------------------------------------------------
# Opcode tables
# -----------------------------------------------------------------------------

# Official opcodes (including those added in Shanghai/Cancun)
OPCODES: Dict[int, str] = {
    0x00: "STOP",
    0x01: "ADD",
    0x02: "MUL",
    0x03: "SUB",
    0x04: "DIV",
    0x05: "SDIV",
    0x06: "MOD",
    0x07: "SMOD",
    0x08: "ADDMOD",
    0x09: "MULMOD",
    0x0A: "EXP",
    0x0B: "SIGNEXTEND",
    0x10: "LT",
    0x11: "GT",
    0x12: "SLT",
    0x13: "SGT",
    0x14: "EQ",
    0x15: "ISZERO",
    0x16: "AND",
    0x17: "OR",
    0x18: "XOR",
    0x19: "NOT",
    0x1A: "BYTE",
    0x1B: "SHL",
    0x1C: "SHR",
    0x1D: "SAR",
    0x1E: "CLZ",
    0x20: "SHA3",
    0x30: "ADDRESS",
    0x31: "BALANCE",
    0x32: "ORIGIN",
    0x33: "CALLER",
    0x34: "CALLVALUE",
    0x35: "CALLDATALOAD",
    0x36: "CALLDATASIZE",
    0x37: "CALLDATACOPY",
    0x38: "CODESIZE",
    0x39: "CODECOPY",
    0x3A: "GASPRICE",
    0x3B: "EXTCODESIZE",
    0x3C: "EXTCODECOPY",
    0x3D: "RETURNDATASIZE",
    0x3E: "RETURNDATACOPY",
    0x3F: "EXTCODEHASH",
    0x40: "BLOCKHASH",
    0x41: "COINBASE",
    0x42: "TIMESTAMP",
    0x43: "NUMBER",
    0x44: "PREVRANDAO",
    0x45: "GASLIMIT",
    0x46: "CHAINID",
    0x47: "SELFBALANCE",
    0x48: "BASEFEE",
    0x49: "BLOBHASH",
    0x4A: "BLOBBASEFEE",
    0x50: "POP",
    0x51: "MLOAD",
    0x52: "MSTORE",
    0x53: "MSTORE8",
    0x54: "SLOAD",
    0x55: "SSTORE",
    0x56: "JUMP",
    0x57: "JUMPI",
    0x58: "PC",
    0x59: "MSIZE",
    0x5A: "GAS",
    0x5B: "JUMPDEST",
    0x5C: "TLOAD",
    0x5D: "TSTORE",
    0x5E: "MCOPY",
    0x5F: "PUSH0",
    0xA0: "LOG0",
    0xA1: "LOG1",
    0xA2: "LOG2",
    0xA3: "LOG3",
    0xA4: "LOG4",
    0xF0: "CREATE",
    0xF1: "CALL",
    0xF2: "CALLCODE",
    0xF3: "RETURN",
    0xF4: "DELEGATECALL",
    0xF5: "CREATE2",
    0xFA: "STATICCALL",
    0xFD: "REVERT",
    0xFE: "INVALID",
    0xFF: "SELFDESTRUCT",
}
# PUSH1..PUSH32
for code in range(0x60, 0x80):
    OPCODES[code] = f"PUSH{code - 0x5F}"
# DUP1..DUP16
for code in range(0x80, 0x90):
    OPCODES[code] = f"DUP{code - 0x7F}"
# SWAP1..SWAP16
for code in range(0x90, 0xA0):
    OPCODES[code] = f"SWAP{code - 0x8F}"

# Static gas costs (approximate, excluding memory expansion, cold/warm access)
GAS_FALLBACK: Dict[str, int] = {
    "STOP": 0,
    "ADD": 3,
    "MUL": 5,
    "SUB": 3,
    "DIV": 5,
    "SDIV": 5,
    "MOD": 5,
    "SMOD": 5,
    "ADDMOD": 8,
    "MULMOD": 8,
    "EXP": 10,
    "SIGNEXTEND": 5,
    "LT": 3,
    "GT": 3,
    "SLT": 3,
    "SGT": 3,
    "EQ": 3,
    "ISZERO": 3,
    "AND": 3,
    "OR": 3,
    "XOR": 3,
    "NOT": 3,
    "BYTE": 3,
    "SHL": 3,
    "SHR": 3,
    "SAR": 3,
    "CLZ": 5,
    "SHA3": 30,
    "ADDRESS": 2,
    "BALANCE": 100,  # cold access in practice, but static
    "ORIGIN": 2,
    "CALLER": 2,
    "CALLVALUE": 2,
    "CALLDATALOAD": 3,
    "CALLDATASIZE": 2,
    "CALLDATACOPY": 3,
    "CODESIZE": 2,
    "CODECOPY": 3,
    "GASPRICE": 2,
    "EXTCODESIZE": 100,
    "EXTCODECOPY": 100,
    "RETURNDATASIZE": 2,
    "RETURNDATACOPY": 3,
    "EXTCODEHASH": 100,
    "BLOCKHASH": 20,
    "COINBASE": 2,
    "TIMESTAMP": 2,
    "NUMBER": 2,
    "PREVRANDAO": 2,
    "GASLIMIT": 2,
    "CHAINID": 2,
    "SELFBALANCE": 5,
    "BASEFEE": 2,
    "BLOBHASH": 3,
    "BLOBBASEFEE": 2,
    "POP": 2,
    "MLOAD": 3,
    "MSTORE": 3,
    "MSTORE8": 3,
    "SLOAD": 100,
    "SSTORE": 100,
    "JUMP": 8,
    "JUMPI": 10,
    "PC": 2,
    "MSIZE": 2,
    "GAS": 2,
    "JUMPDEST": 1,
    "TLOAD": 100,
    "TSTORE": 100,
    "MCOPY": 3,  # base cost, additional per word
    "PUSH0": 2,
    "CREATE": 32000,
    "CALL": 100,  # warm-account baseline; cold access/value cost excluded
    "CALLCODE": 100,
    "RETURN": 0,
    "DELEGATECALL": 100,
    "CREATE2": 32000,
    "STATICCALL": 100,
    "REVERT": 0,
    "INVALID": 0,
    "SELFDESTRUCT": 5000,
}
for n in range(1, 33):
    GAS_FALLBACK[f"PUSH{n}"] = 3
for n in range(1, 17):
    GAS_FALLBACK[f"DUP{n}"] = 3
    GAS_FALLBACK[f"SWAP{n}"] = 3
for n in range(5):
    GAS_FALLBACK[f"LOG{n}"] = 375 * (n + 1)  # base + topic costs; data excluded

# Opcode categories
ARITHMETIC_OPS = {
    "ADD",
    "MUL",
    "SUB",
    "DIV",
    "SDIV",
    "MOD",
    "SMOD",
    "ADDMOD",
    "MULMOD",
    "EXP",
    "SIGNEXTEND",
}
LOGIC_OPS = {
    "LT",
    "GT",
    "SLT",
    "SGT",
    "EQ",
    "ISZERO",
    "AND",
    "OR",
    "XOR",
    "NOT",
    "BYTE",
    "SHL",
    "SHR",
    "SAR",
    "CLZ",
}
TERMINAL_OPS = frozenset({"STOP", "RETURN", "REVERT", "INVALID", "SELFDESTRUCT"})
JUMP_OPS = frozenset({"JUMP", "JUMPI"})

CONTROL_FLOW_OPS = {
    "JUMP",
    "JUMPI",
    "JUMPDEST",
    "STOP",
    "RETURN",
    "REVERT",
    "INVALID",
    "SELFDESTRUCT",
}
MEMORY_OPS = {
    "MLOAD",
    "MSTORE",
    "MSTORE8",
    "SLOAD",
    "SSTORE",
    "MSIZE",
    "MCOPY",
    "TLOAD",
    "TSTORE",
}
CALL_OPS = {"CALL", "CALLCODE", "DELEGATECALL", "STATICCALL", "CREATE", "CREATE2"}
ENV_OPS = {
    "ADDRESS",
    "BALANCE",
    "ORIGIN",
    "CALLER",
    "CALLVALUE",
    "CALLDATALOAD",
    "CALLDATASIZE",
    "CALLDATACOPY",
    "CODESIZE",
    "CODECOPY",
    "GASPRICE",
    "EXTCODESIZE",
    "EXTCODECOPY",
    "RETURNDATASIZE",
    "RETURNDATACOPY",
    "EXTCODEHASH",
    "BLOCKHASH",
    "COINBASE",
    "TIMESTAMP",
    "NUMBER",
    "PREVRANDAO",
    "GASLIMIT",
    "CHAINID",
    "SELFBALANCE",
    "BASEFEE",
    "BLOBHASH",
    "BLOBBASEFEE",
    "GAS",
    "PC",
}

CATEGORY_MAP = {
    **{op: "arithmetic" for op in ARITHMETIC_OPS},
    **{op: "logic" for op in LOGIC_OPS},
    **{op: "control_flow" for op in CONTROL_FLOW_OPS},
    **{op: "memory_storage" for op in MEMORY_OPS},
    **{op: "call_create" for op in CALL_OPS},
    **{op: "environment" for op in ENV_OPS},
    "POP": "stack",
    "SHA3": "stack",
}
# For PUSH/DUP/SWAP/LOG/UNKNOWN we assign dynamically

# -----------------------------------------------------------------------------
# Data models
# -----------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Instruction:
    pc: int
    opcode: str
    operand: Optional[str]
    size: int
    raw: str
    gas: int
    category: str
    is_invalid: bool
    is_unknown: bool
    is_jumpdest: bool
    is_push_truncated: bool
    # Historical JSON field name: this is the PUSH literal, not a proven jump.
    jump_target: Optional[int]


@dataclass(frozen=True, slots=True)
class MetadataInfo:
    original_size: int
    stripped_size: int
    stripped: bool
    offset: Optional[int]
    length: Optional[int]


@dataclass(frozen=True, slots=True)
class AnalysisSummary:
    bytecode_size: int
    instruction_count: int
    unique_opcodes: int
    jumpdest_count: int
    invalid_count: int
    unknown_count: int
    truncated_push_count: int
    function_selectors: List[str]
    selector_count: int
    has_panic_selector: bool
    entropy: float
    avg_gas: float
    runtime_likely: bool
    creation_likely: bool
    code_kind: str
    runtime_score: int
    creation_score: int
    estimated_static_gas: int
    warning_count: int
    sha256: str
    category_counts: Dict[str, int]


@dataclass(frozen=True, slots=True)
class ControlFlowEdge:
    source: int
    target: Optional[int]
    kind: str
    resolved: bool


@dataclass(frozen=True, slots=True)
class AnalysisWarning:
    pc: Optional[int]
    code: str
    message: str


# -----------------------------------------------------------------------------
# Utility functions
# -----------------------------------------------------------------------------


def colorize(text: str, color: str, *, enabled: bool) -> str:
    if not enabled:
        return text
    return f"{color}{text}{RESET}"


def clean_raw_input(raw: str) -> str:
    raw = COMMENT_RE.sub("", raw.removeprefix("\ufeff"))
    raw = re.sub(r"\s+", "", raw)
    return raw.lower()


def strip_0x(value: str) -> str:
    return value[2:] if value[:2].lower() == "0x" else value


def validate_hex(body: str) -> None:
    if not body:
        raise ValueError("Empty bytecode")
    if len(body) > MAX_BYTECODE_SIZE * 2:
        raise ValueError(f"Bytecode exceeds maximum size: {MAX_BYTECODE_SIZE} bytes")
    if len(body) % 2:
        raise ValueError("Hex string length must be even")
    if not HEX_RE.fullmatch(body):
        raise ValueError("Invalid hex characters detected")


# -----------------------------------------------------------------------------
# Metadata stripping
# -----------------------------------------------------------------------------

# The Solidity/Vyper CBOR suffix is a map, not just a byte beginning with 0xaN.
# Require a well-formed map containing a known metadata key before stripping it.
_METADATA_VALUE_TYPES = {
    "solc": (2, 3), "ipfs": (2,), "bzzr0": (2,), "bzzr1": (2,),
    "experimental": (7,), "vyper": (2, 3, 4), "metadata": (2, 3, 4, 5),
}


def _read_cbor_item(data: bytes, pos: int, depth: int = 0) -> Tuple[int, Optional[str]]:
    """Skip one CBOR item, returning (end offset, text value if a text string).

    Bounds and depth checks prevent malformed metadata from causing excessive
    recursion or unbounded iteration. No external CBOR dependency is needed.
    """
    if depth >= 32 or pos >= len(data):
        raise ValueError("Truncated or excessively nested CBOR data")

    initial = data[pos]
    pos += 1
    major, info = initial >> 5, initial & 31
    if info < 24:
        length = info
    elif info in (24, 25, 26, 27):
        count = 1 << (info - 24)  # 1, 2, 4, or 8 bytes
        if pos + count > len(data):
            raise ValueError("Truncated CBOR length")
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    elif info == 31 and major in (2, 3, 4, 5):
        length = None
    else:
        raise ValueError("Unsupported or invalid CBOR item")

    if major in (0, 1, 7):
        if major == 7 and info == 24 and length < 32:
            raise ValueError("Invalid CBOR simple value")
        return pos, None

    if major in (2, 3):
        if length is None:
            parts = []
            while pos < len(data) and data[pos] != 0xff:
                # An indefinite-length string consists of definite chunks.
                chunk_type = data[pos] >> 5
                if chunk_type != major or (data[pos] & 31) == 31:
                    raise ValueError("Invalid CBOR string chunk")
                end, text = _read_cbor_item(data, pos, depth + 1)
                if major == 3:
                    parts.append(text)
                pos = end
            if pos >= len(data):
                raise ValueError("Unterminated CBOR string")
            return pos + 1, "".join(parts) if major == 3 else None
        if length > len(data) - pos:
            raise ValueError("Truncated CBOR string")
        end = pos + length
        if major == 3:
            return end, data[pos:end].decode("utf-8")
        return end, None

    if major == 6:
        end, _ = _read_cbor_item(data, pos, depth + 1)
        return end, None  # A tagged item is not itself a text key.

    # Arrays and maps; indefinite collections terminate with a break (0xff).
    if length is not None and length > (len(data) - pos) // (2 if major == 5 else 1):
        raise ValueError("Impossible CBOR collection size")
    count = 0
    while True:
        if length is None:
            if pos >= len(data):
                raise ValueError("Unterminated CBOR collection")
            if data[pos] == 0xff:
                return pos + 1, None
        elif count >= length:
            return pos, None
        pos, _ = _read_cbor_item(data, pos, depth + 1)
        if major == 5:
            pos, _ = _read_cbor_item(data, pos, depth + 1)
        count += 1


def _looks_like_compiler_metadata(data: bytes) -> bool:
    """Validate the trailing CBOR map and identify a compiler metadata key."""
    if not data or data[0] >> 5 != 5:
        return False
    try:
        first = data[0] & 31
        if first < 24:
            pairs, pos = first, 1
        elif first in (24, 25, 26, 27):
            width = 1 << (first - 24)
            if len(data) < 1 + width:
                return False
            pairs = int.from_bytes(data[1:1 + width], "big")
            pos = 1 + width
        elif first == 31:
            pairs, pos = None, 1
        else:
            return False

        if pairs is not None and pairs > (len(data) - pos) // 2:
            return False
        found_key = False
        count = 0
        while True:
            if pairs is None:
                if pos >= len(data):
                    return False
                if data[pos] == 0xff:
                    return found_key and pos + 1 == len(data)
            elif count >= pairs:
                return found_key and pos == len(data)
            pos, key = _read_cbor_item(data, pos)
            if pos >= len(data):
                return False
            value_major = data[pos] >> 5
            pos, _ = _read_cbor_item(data, pos)
            # Known compiler fields have recognizable CBOR value types.
            # Keep generic metadata fields permissive for compiler variations.
            if value_major in _METADATA_VALUE_TYPES.get(key, ()):
                found_key = True
            count += 1
    except (ValueError, UnicodeError, RecursionError):
        return False


def strip_metadata_cbor(bytecode: bytes) -> Tuple[bytes, MetadataInfo]:
    """Strip a valid Solidity/Vyper-style trailing CBOR metadata suffix."""
    original_size = len(bytecode)
    no_strip = MetadataInfo(original_size, original_size, False, None, None)

    if original_size < 4:
        return bytecode, no_strip

    meta_len = int.from_bytes(bytecode[-2:], "big")
    if not 0 < meta_len <= original_size - 2:
        return bytecode, no_strip

    start = original_size - meta_len - 2
    if start == 0 or not _looks_like_compiler_metadata(bytecode[start:-2]):
        return bytecode, no_strip

    # A CBOR-looking byte sequence inside a PUSH operand is executable data,
    # not a separate metadata suffix. Scan boundaries without allocating instructions.
    pc = 0
    while pc < start:
        op = bytecode[pc]
        pc += 1 + (op - 0x5F if 0x60 <= op <= 0x7F else 0)
    if pc != start:
        return bytecode, no_strip

    stripped = bytecode[:start]
    LOG.debug("Detected CBOR metadata at offset=%d length=%d", start, meta_len)
    return stripped, MetadataInfo(original_size, start, True, start, meta_len)


def normalize_bytecode(raw: str, *, remove_metadata: bool) -> Tuple[bytes, MetadataInfo]:
    cleaned = strip_0x(clean_raw_input(raw))
    validate_hex(cleaned)
    data = bytes.fromhex(cleaned)

    if remove_metadata:
        return strip_metadata_cbor(data)

    size = len(data)
    return data, MetadataInfo(size, size, False, None, None)


# -----------------------------------------------------------------------------
# Input loading
# -----------------------------------------------------------------------------

def load_from_file(path: Path, *, remove_metadata: bool) -> Tuple[bytes, MetadataInfo]:
    try:
        raw = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError) as exc:
        raise OSError(f"Failed reading file {path}: {exc}") from exc
    return normalize_bytecode(raw, remove_metadata=remove_metadata)


def load_from_stdin(*, remove_metadata: bool) -> Tuple[bytes, MetadataInfo]:
    raw = sys.stdin.read()
    if not raw.strip():
        raise ValueError("Empty stdin input")
    return normalize_bytecode(raw, remove_metadata=remove_metadata)


# -----------------------------------------------------------------------------
# Core disassembler
# -----------------------------------------------------------------------------

def opcode_category(opcode: str) -> str:
    if opcode in CATEGORY_MAP:
        return CATEGORY_MAP[opcode]
    if opcode.startswith("PUSH"):
        return "push"
    if opcode.startswith("DUP"):
        return "dup"
    if opcode.startswith("SWAP"):
        return "swap"
    if opcode.startswith("LOG"):
        return "log"
    if opcode.startswith("UNKNOWN_"):
        return "unknown"
    return "other"


def decode_opcode(byte_value: int) -> Tuple[str, bool]:
    opcode = OPCODES.get(byte_value)
    if opcode is None:
        return f"UNKNOWN_0x{byte_value:02x}", True
    return opcode, False


def push_length(opcode: str) -> int:
    if opcode == "PUSH0":
        return 0
    if opcode.startswith("PUSH") and opcode[4:].isdigit():
        return int(opcode[4:])
    return 0


# Cache invariant properties for the 256 possible byte values.
_OPCODE_INFO = tuple(
    (name, unknown, GAS_FALLBACK.get(name, -1), opcode_category(name))
    for name, unknown in (decode_opcode(value) for value in range(256))
)
_SINGLE_BYTE_HEX = tuple(f"{value:02x}" for value in range(256))


def disassemble_stream(bytecode: bytes) -> Iterator[Instruction]:
    """
    Lazy instruction generator. Each instruction is yielded as it is decoded.
    """
    pc = 0
    length = len(bytecode)

    while pc < length:
        byte_value = bytecode[pc]
        opcode, is_unknown, gas, category = _OPCODE_INFO[byte_value]
        operand_len = byte_value - 0x5F if 0x60 <= byte_value <= 0x7F else 0
        available_operand_len = min(operand_len, length - pc - 1)
        operand_bytes = bytecode[pc + 1 : pc + 1 + available_operand_len]
        size = 1 + available_operand_len
        is_push_truncated = available_operand_len < operand_len
        operand_hex = f"0x{operand_bytes.hex()}" if operand_len else None
        raw = _SINGLE_BYTE_HEX[byte_value] if size == 1 else bytecode[pc : pc + size].hex()
        if byte_value == 0x5F:  # PUSH0 places a literal zero on the stack.
            target = 0
        elif operand_len and not is_push_truncated:
            target = int.from_bytes(operand_bytes, "big")
        else:
            target = None

        yield Instruction(
            pc=pc,
            opcode=opcode,
            operand=operand_hex,
            size=size,
            raw=raw,
            gas=gas,
            category=category,
            is_invalid=(byte_value == 0xFE),
            is_unknown=is_unknown,
            is_jumpdest=(opcode == "JUMPDEST"),
            is_push_truncated=is_push_truncated,
            jump_target=target,
        )

        pc += size


class Disassembler:
    """High‑level disassembler with PC filtering and caching."""

    def __init__(self, bytecode: bytes):
        self.bytecode = bytecode
        self._instructions: Optional[List[Instruction]] = None

    def disassemble(
        self, pc_start: Optional[int] = None, pc_end: Optional[int] = None
    ) -> List[Instruction]:
        """
        Return all instructions, optionally filtered by PC range.
        Decoding is cached; filtered calls reuse the decoded instructions.
        """
        if pc_start is not None and pc_start < 0:
            raise ValueError("--pc-start must be >= 0")
        if pc_end is not None and pc_end < 0:
            raise ValueError("--pc-end must be >= 0")
        if pc_start is not None and pc_end is not None and pc_start > pc_end:
            raise ValueError("--pc-start must be <= --pc-end")

        if self._instructions is None:
            self._instructions = list(disassemble_stream(self.bytecode))
        if pc_start is None and pc_end is None:
            return self._instructions

        # Instructions are ordered by PC; avoid scanning the whole cache.
        start = 0 if pc_start is None else bisect_left(
            self._instructions, pc_start, key=lambda ins: ins.pc
        )
        end = len(self._instructions) if pc_end is None else bisect_right(
            self._instructions, pc_end, key=lambda ins: ins.pc
        )
        return self._instructions[start:end]


# -----------------------------------------------------------------------------
# Static analysis
# -----------------------------------------------------------------------------

def extract_function_selectors(instructions: Sequence[Instruction]) -> List[str]:
    """Extract likely ABI selectors from a Solidity/Vyper-style dispatcher.

    The old implementation accepted any PUSH4 that merely had EQ and JUMPI
    somewhere in a six-instruction window. That was useful for recall but
    produced false positives in constants and error-handling code. Here we
    require a tighter comparator pattern and evidence of calldata dispatch.
    """
    if not instructions:
        return []

    # Require calldata evidence *before* a comparison, and a real JUMPDEST.
    # This still is heuristic: it does not prove that the compared stack value
    # is the ABI selector or that the dispatcher is reachable.
    image = _runtime_image_bounds(instructions)
    pc_base = image[0] if image is not None else 0
    start_idx = 0 if image is None else bisect_left(
        instructions, pc_base, key=lambda ins: ins.pc
    )
    n = len(instructions) if image is None else bisect_left(
        instructions, image[1], key=lambda ins: ins.pc
    )
    first_load = next((idx for idx in range(start_idx, min(start_idx + 160, n))
                       if instructions[idx].opcode == "CALLDATALOAD"), None)
    if first_load is None:
        return []

    jumpdests = {
        instructions[j].pc for j in range(start_idx, n)
        if instructions[j].is_jumpdest
    }
    selectors: Set[str] = set()
    for idx in range(first_load + 1, n):
        ins = instructions[idx]
        if ins.opcode != "PUSH4" or not ins.operand or ins.is_push_truncated:
            continue
        # Common compiler output: PUSH4 selector [SWAP1] EQ PUSHn dest JUMPI.
        # Do not accept unrelated stack/arithmetic operations in the gap.
        eq_idx = idx + 1
        if eq_idx < n and instructions[eq_idx].opcode == "SWAP1":
            eq_idx += 1
        if eq_idx + 2 >= n or instructions[eq_idx].opcode != "EQ":
            continue
        if instructions[eq_idx + 2].opcode != "JUMPI":
            continue
        if any(
            instructions[j].pc + instructions[j].size != instructions[j + 1].pc
            for j in range(idx, eq_idx + 2)
        ):
            continue
        target = _immediate_jump_target(instructions, eq_idx + 2)
        if target is None or target + pc_base not in jumpdests:
            continue
        selector = ins.operand[2:]
        # Zero, all-ones and panic's selector are valid four-byte values too.
        # A mask/error literal alone cannot satisfy the comparison pattern.
        selectors.add(selector)
    return sorted(selectors)


def _runtime_image_bounds(
    instructions: Sequence[Instruction],
) -> Optional[Tuple[int, int]]:
    """Locate a common literal CODECOPY/RETURN deployment epilogue.

    Return the embedded runtime's half-open range in file PCs. Its declared
    length may include a removed CBOR suffix (at most 65535 + 2 bytes).
    This is still a heuristic, not execution of the constructor.
    """
    if not instructions:
        return None
    code_end = instructions[-1].pc + instructions[-1].size
    for idx, ins in enumerate(instructions):
        if ins.opcode != "CODECOPY" or idx < 3 or idx + 2 >= len(instructions):
            continue
        offset, dest = instructions[idx - 2:idx]
        if offset.jump_target is None or dest.jump_target != 0:
            continue
        # PUSH size DUP1 PUSH offset PUSH0 CODECOPY PUSH0 RETURN
        if instructions[idx - 3].opcode == "DUP1" and idx >= 4:
            first_idx = idx - 4
            size = instructions[first_idx].jump_target
            ret_idx = idx + 2
            if instructions[idx + 1].jump_target != 0:
                continue
        # PUSH size PUSH offset PUSH0 CODECOPY PUSH size PUSH0 RETURN
        else:
            first_idx = idx - 3
            size = instructions[first_idx].jump_target
            ret_idx = idx + 3
            if ret_idx >= len(instructions):
                continue
            if (instructions[idx + 1].jump_target != size
                    or instructions[idx + 2].jump_target != 0):
                continue
        ret = instructions[ret_idx]
        if not size or ret.opcode != "RETURN":
            continue
        # Filtered instruction sequences may contain gaps.
        if any(
            instructions[j].pc + instructions[j].size != instructions[j + 1].pc
            for j in range(first_idx, ret_idx)
        ):
            continue
        start = ret.pc + ret.size
        image_start = offset.jump_target
        if image_start == start + 1:
            if (ret_idx + 1 >= len(instructions)
                    or instructions[ret_idx + 1].pc != start
                    or not instructions[ret_idx + 1].is_invalid):
                continue
        elif image_start != start:
            continue
        declared_end = image_start + size
        if image_start < code_end and declared_end <= code_end + 65537:
            return image_start, min(declared_end, code_end)
    return None


def _runtime_image_start(instructions: Sequence[Instruction]) -> Optional[int]:
    bounds = _runtime_image_bounds(instructions)
    return bounds[0] if bounds is not None else None


def classify_code(
    instructions: Sequence[Instruction], selectors: Optional[Sequence[str]] = None
) -> Tuple[str, int, int]:
    """Return (kind, runtime_score, creation_score) using independent signals.

    `RETURN` alone is deliberately *not* treated as a runtime signal: initcode
    normally ends by RETURNing the deployed runtime bytecode. This fixes the
    circular heuristic in v7 where creation detection was often suppressed by
    runtime detection itself.
    """
    if not instructions:
        return "unknown", 0, 0

    ops = {ins.opcode for ins in instructions}
    head = instructions[: min(180, len(instructions))]
    head_ops = {ins.opcode for ins in head}
    runtime_score = 0
    creation_score = 0

    # Strong runtime/ABI-dispatch evidence.
    if "CALLDATALOAD" in head_ops:
        runtime_score += 4
    if "CALLDATASIZE" in head_ops:
        runtime_score += 2
    if "CALLVALUE" in head_ops:
        runtime_score += 1
    if "JUMPI" in head_ops and "CALLDATALOAD" in head_ops:
        runtime_score += 2
    if selectors is None:
        selectors = extract_function_selectors(instructions)
    if selectors:
        runtime_score += 3
    if ops & {"SLOAD", "SSTORE", "LOG0", "LOG1", "LOG2", "LOG3", "LOG4", "DELEGATECALL", "STATICCALL"}:
        runtime_score += 1

    # EIP-1167 minimal proxies do not use CALLDATALOAD, but their standard
    # runtime starts with calldata forwarding and delegates the call.
    if (
        len(instructions) >= 10
        and [i.opcode for i in instructions[:10]] == [
            "CALLDATASIZE",
            "RETURNDATASIZE",
            "RETURNDATASIZE",
            "CALLDATACOPY",
            "RETURNDATASIZE",
            "RETURNDATASIZE",
            "RETURNDATASIZE",
            "CALLDATASIZE",
            "RETURNDATASIZE",
            "PUSH20",
        ]
        and "DELEGATECALL" in ops
    ):
        runtime_score += 6

    # Initcode commonly copies an embedded runtime image and RETURNs it.
    if "CODECOPY" in ops:
        creation_score += 4
    if "CODECOPY" in ops and "RETURN" in ops:
        creation_score += 3
    # Embedded runtime opcodes must not outweigh a recognizable deploy epilogue.
    if _runtime_image_start(instructions) is not None:
        creation_score += 8
    if len(instructions) >= 3:
        prologue = [i.opcode for i in instructions[:3]]
        if prologue == ["PUSH1", "PUSH1", "MSTORE"]:
            # Shared by much Solidity code, so only weak evidence.
            creation_score += 1
    if "CALLDATALOAD" not in head_ops and "CODECOPY" in ops:
        creation_score += 2

    if max(runtime_score, creation_score) < 2:
        kind = "unknown"
    elif runtime_score >= creation_score + 2:
        kind = "runtime"
    elif creation_score >= runtime_score + 2:
        kind = "creation"
    else:
        kind = "ambiguous"
    return kind, runtime_score, creation_score


def detect_runtime_code(instructions: Sequence[Instruction]) -> bool:
    kind, runtime_score, creation_score = classify_code(instructions)
    return kind == "runtime" or (kind == "ambiguous" and runtime_score > creation_score)


def detect_creation_code(instructions: Sequence[Instruction]) -> bool:
    kind, runtime_score, creation_score = classify_code(instructions)
    return kind == "creation" or (kind == "ambiguous" and creation_score > runtime_score)


def calculate_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counter = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counter.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def discover_jumpdests(instructions: Sequence[Instruction]) -> Set[int]:
    return {ins.pc for ins in instructions if ins.is_jumpdest}


def _immediate_jump_target(instructions: Sequence[Instruction], idx: int) -> Optional[int]:
    """Resolve a directly preceding PUSH0..PUSH32 jump destination.

    Other stack-derived jumps remain unresolved instead of being guessed.
    """
    if idx <= 0:
        return None
    prev = instructions[idx - 1]
    if prev.pc + prev.size != instructions[idx].pc or not prev.opcode.startswith("PUSH"):
        return None
    if prev.is_push_truncated:
        return None
    return prev.jump_target


def _iter_cfg_edges(
    instructions: Sequence[Instruction], *, warnings_only: bool = False
) -> Iterator[ControlFlowEdge]:
    """Yield conservative instruction-level edges in file PC coordinates.

    When a deployment epilogue identifies an embedded runtime, its JUMP
    operands are runtime-relative, not relative to the creation bytecode.
    """
    jumpdests = discover_jumpdests(instructions)
    image = _runtime_image_bounds(instructions)
    n = len(instructions)
    for idx, ins in enumerate(instructions):
        nxt = instructions[idx + 1].pc if idx + 1 < n else None
        if nxt != ins.pc + ins.size:
            nxt = None  # A filtered instruction sequence may contain gaps.
        in_runtime = image is not None and image[0] <= ins.pc < image[1]
        if image is not None and nxt is not None:
            if (image[0] <= nxt < image[1]) != in_runtime:
                nxt = None  # Separate creation and deployment address spaces.
        # For warnings, ordinary fallthroughs matter only at JUMPDESTs.
        include_fallthrough = nxt is not None and (not warnings_only or nxt in jumpdests)
        if ins.opcode in JUMP_OPS:
            target = _immediate_jump_target(instructions, idx)
            kind = "jump_true" if ins.opcode == "JUMPI" else "jump"
            if in_runtime and target is not None:
                target += image[0]
                resolved = image[0] <= target < image[1] and target in jumpdests
            else:
                resolved = target in jumpdests
            yield ControlFlowEdge(ins.pc, target, kind, resolved)
            if ins.opcode == "JUMPI" and include_fallthrough:
                yield ControlFlowEdge(ins.pc, nxt, "fallthrough", True)
        elif ins.opcode not in TERMINAL_OPS and not ins.is_unknown and include_fallthrough:
            yield ControlFlowEdge(ins.pc, nxt, "fallthrough", True)


def build_cfg_edges(instructions: Sequence[Instruction]) -> List[ControlFlowEdge]:
    """Build a conservative instruction-level CFG for legacy EVM bytecode."""
    return list(_iter_cfg_edges(instructions))


def collect_warnings(
    instructions: Sequence[Instruction], edges: Iterable[ControlFlowEdge]
) -> List[AnalysisWarning]:
    warnings: List[AnalysisWarning] = []
    for ins in instructions:
        if ins.is_unknown:
            warnings.append(AnalysisWarning(ins.pc, "UNKNOWN_OPCODE", ins.opcode))
        if ins.is_invalid:
            warnings.append(AnalysisWarning(ins.pc, "INVALID_OPCODE", "Explicit INVALID opcode"))
        if ins.is_push_truncated:
            warnings.append(
                AnalysisWarning(ins.pc, "TRUNCATED_PUSH", f"{ins.opcode} has incomplete operand")
            )

    dynamic_jump_exists = False
    jumpdests = discover_jumpdests(instructions)
    targeted = set()
    for edge in edges:
        if edge.resolved and edge.target in jumpdests:
            targeted.add(edge.target)
        if edge.kind.startswith("jump") and not edge.resolved:
            dynamic_jump_exists |= edge.target is None
            msg = "Dynamic jump target" if edge.target is None else f"Target {edge.target} is not a JUMPDEST"
            warnings.append(AnalysisWarning(edge.source, "UNRESOLVED_JUMP", msg))

    # Do not label untargeted JUMPDESTs unreachable while dynamic jumps exist:
    # a dynamic edge may legitimately point to any of them.
    if not dynamic_jump_exists:
        entry_pc = instructions[0].pc if instructions else None
        runtime_entry = _runtime_image_start(instructions)
        for ins in instructions:
            if (ins.is_jumpdest and ins.pc not in (entry_pc, runtime_entry)
                    and ins.pc not in targeted):
                warnings.append(
                    AnalysisWarning(ins.pc, "UNTARGETED_JUMPDEST", "No statically resolved incoming control-flow edge")
                )
    return warnings


class Analyzer:
    """Encapsulates analysis over a disassembled instruction list."""

    def __init__(self, instructions: Sequence[Instruction], bytecode: bytes):
        self.instructions = instructions
        self.bytecode = bytecode
        self._edges: Optional[List[ControlFlowEdge]] = None
        self._warnings: Optional[List[AnalysisWarning]] = None
        self._summary: Optional[AnalysisSummary] = None

    @property
    def edges(self) -> List[ControlFlowEdge]:
        if self._edges is None:
            self._edges = build_cfg_edges(self.instructions)
        return self._edges

    @property
    def warnings(self) -> List[AnalysisWarning]:
        if self._warnings is None:
            # Summary/warnings need not materialize every fallthrough edge.
            edges = self._edges if self._edges is not None else _iter_cfg_edges(self.instructions, warnings_only=True)
            self._warnings = collect_warnings(self.instructions, edges)
        return self._warnings

    def summary(self) -> AnalysisSummary:
        if self._summary is not None:
            return self._summary

        gas_total = gas_count = 0
        jumpdest_count = invalid_count = unknown_count = truncated_count = 0
        opcodes: Set[str] = set()
        categories: Counter[str] = Counter()
        has_panic = False
        for ins in self.instructions:
            if ins.gas >= 0:
                gas_total += ins.gas
                gas_count += 1
            jumpdest_count += ins.is_jumpdest
            invalid_count += ins.is_invalid
            unknown_count += ins.is_unknown
            truncated_count += ins.is_push_truncated
            opcodes.add(ins.opcode)
            categories[ins.category] += 1
            if ins.opcode == "PUSH4" and ins.operand == f"0x{PANIC_SELECTOR}":
                has_panic = True
        selectors = extract_function_selectors(self.instructions)
        code_kind, runtime_score, creation_score = classify_code(self.instructions, selectors)
        runtime = code_kind == "runtime" or (code_kind == "ambiguous" and runtime_score > creation_score)
        creation = code_kind == "creation" or (code_kind == "ambiguous" and creation_score > runtime_score)

        self._summary = AnalysisSummary(
            bytecode_size=len(self.bytecode),
            instruction_count=len(self.instructions),
            unique_opcodes=len(opcodes),
            jumpdest_count=jumpdest_count,
            invalid_count=invalid_count,
            unknown_count=unknown_count,
            truncated_push_count=truncated_count,
            function_selectors=selectors,
            selector_count=len(selectors),
            has_panic_selector=has_panic,
            entropy=calculate_entropy(self.bytecode),
            avg_gas=round(gas_total / gas_count, 2) if gas_count else 0.0,
            runtime_likely=runtime,
            creation_likely=creation,
            code_kind=code_kind,
            runtime_score=runtime_score,
            creation_score=creation_score,
            estimated_static_gas=gas_total,
            warning_count=len(self.warnings),
            sha256=hashlib.sha256(self.bytecode).hexdigest(),
            category_counts=dict(sorted(categories.items())),
        )
        return self._summary

    def opcode_counter(self) -> Counter:
        return Counter(i.opcode for i in self.instructions)


# -----------------------------------------------------------------------------
# Output formatting
# -----------------------------------------------------------------------------

class Formatter:
    """Handle text/JSON output with various options."""

    def __init__(
        self,
        instructions: Sequence[Instruction],
        bytecode: bytes,
        metadata: MetadataInfo,
        analyzer: Analyzer,
        *,
        color: bool = False,
        compact: bool = False,
    ):
        self.instructions = instructions
        self.bytecode = bytecode
        self.metadata = metadata
        self.analyzer = analyzer
        self.color = color
        self.compact = compact

    def format_instruction(self, ins: Instruction) -> str:
        opcode_color = None
        if ins.is_invalid or ins.is_unknown or ins.is_push_truncated:
            opcode_color = RED
        elif ins.is_jumpdest:
            opcode_color = GREEN
        elif ins.category == "control_flow":
            opcode_color = YELLOW
        elif ins.category == "call_create":
            opcode_color = BLUE

        extra = []
        if ins.jump_target is not None:
            extra.append(f"value={ins.jump_target}")
        if ins.is_invalid:
            extra.append("INVALID")
        if ins.is_unknown:
            extra.append("UNKNOWN")
        if ins.is_push_truncated:
            extra.append("TRUNCATED_PUSH")

        extra_str = " | " + " ".join(extra) if extra else ""

        if self.compact:
            operand = ins.operand or ""
            opcode = (
                colorize(ins.opcode, opcode_color, enabled=self.color)
                if opcode_color else ins.opcode
            )
            return f"{ins.pc:04x}: {opcode} {operand} (gas={ins.gas}){extra_str}"
        else:
            # Pad before inserting ANSI escapes so TTY columns remain aligned.
            padded_opcode = f"{ins.opcode:<18}"
            opcode = (
                colorize(padded_opcode, opcode_color, enabled=self.color)
                if opcode_color else padded_opcode
            )
            return (
                f"{ins.pc:06d}: "
                f"{opcode} "
                f"{(ins.operand or ''):<70} "
                f"size={ins.size:<2} "
                f"gas={ins.gas:<5} "
                f"raw={ins.raw}"
                f"{extra_str}"
            )

    def _visible_instructions(
        self, filter_category: Optional[str], search_hex: Optional[str]
    ) -> Iterator[Instruction]:
        for ins in self.instructions:
            if filter_category is not None and ins.category != filter_category:
                continue
            if search_hex is not None and search_hex not in ins.raw:
                continue
            yield ins

    def iter_text_lines(
        self,
        show_summary: bool,
        show_cfg: bool,
        show_warnings: bool,
        show_instructions: bool = True,
        filter_category: Optional[str] = None,
        search_hex: Optional[str] = None,
    ) -> Iterator[str]:
        """Render instruction listings lazily, without retaining their text."""
        if show_instructions:
            for ins in self._visible_instructions(filter_category, search_hex):
                yield self.format_instruction(ins)

        if self.metadata.stripped:
            yield ""
            yield (
                f"Metadata stripped: offset={self.metadata.offset} length={self.metadata.length} "
                f"original={self.metadata.original_size}B stripped={self.metadata.stripped_size}B"
            )

        if show_cfg:
            yield from self._cfg_text()
        if show_summary:
            yield from self._summary_text()
            yield from self._opcode_summary_text()
        if show_warnings:
            yield from self._warnings_text()

    def text_output(
        self,
        show_summary: bool,
        show_cfg: bool,
        show_warnings: bool,
        show_instructions: bool = True,
        filter_category: Optional[str] = None,
        search_hex: Optional[str] = None,
    ) -> str:
        """Return full text for callers who need an in-memory string."""
        return "\n".join(self.iter_text_lines(
            show_summary, show_cfg, show_warnings, show_instructions,
            filter_category, search_hex,
        ))

    def _cfg_text(self) -> List[str]:
        lines = ["", "Control Flow Edges:"]
        edges = self.analyzer.edges
        if not edges:
            lines.append("  (none)")
        else:
            for edge in edges:
                target = "dynamic" if edge.target is None else str(edge.target)
                status = "" if edge.resolved else " [unresolved]"
                lines.append(f"  {edge.source:06d} -> {target:<8} {edge.kind}{status}")
        return lines

    def _summary_text(self) -> List[str]:
        s = self.analyzer.summary()
        lines = ["", colorize("Analysis Summary:", CYAN, enabled=self.color)]
        lines.extend(
            [
                f"  Bytecode Size:       {s.bytecode_size} bytes",
                f"  Instructions:        {s.instruction_count}",
                f"  Unique Opcodes:      {s.unique_opcodes}",
                f"  JUMPDESTs:           {s.jumpdest_count}",
                f"  INVALIDs:            {s.invalid_count}",
                f"  Unknown Opcodes:     {s.unknown_count}",
                f"  Truncated PUSH:      {s.truncated_push_count}",
                f"  Entropy:             {s.entropy}",
                f"  Avg Gas Approx:      {s.avg_gas}",
                f"  Static Gas Sum*:     {s.estimated_static_gas}",
                f"  Runtime Likely:      {s.runtime_likely}",
                f"  Creation Likely:     {s.creation_likely}",
                f"  Code Classification: {s.code_kind} (runtime={s.runtime_score}, creation={s.creation_score})",
                f"  Panic Selector Seen: {s.has_panic_selector}",
                f"  Selector Count:      {s.selector_count}",
                f"  Analysis Warnings:   {s.warning_count}",
                f"  SHA-256:             {s.sha256}",
                f"  Categories:          {', '.join(f'{k}={v}' for k, v in s.category_counts.items())}",
            ]
        )
        if s.function_selectors:
            lines.append(f"  Function Selectors:  {', '.join(s.function_selectors[:30])}")
            if len(s.function_selectors) > 30:
                lines.append(f"                       ... +{len(s.function_selectors) - 30} more")
        lines.append("  * Excludes dynamic gas, memory expansion, cold/warm access and refunds.")
        return lines

    def _opcode_summary_text(self) -> List[str]:
        counter = self.analyzer.opcode_counter()
        lines = ["", colorize("Opcode Summary:", CYAN, enabled=self.color)]
        for op, count in sorted(counter.items(), key=lambda x: (-x[1], x[0])):
            lines.append(f"  {op:<18} {count}")
        return lines

    def _warnings_text(self) -> List[str]:
        warnings = self.analyzer.warnings
        if not warnings:
            return []
        lines = ["", "Warnings:"]
        for w in warnings:
            location = "global" if w.pc is None else f"pc={w.pc}"
            lines.append(f"  [{w.code}] {location}: {w.message}")
        return lines

    def iter_json_chunks(
        self,
        include_cfg: bool = False,
        include_instructions: bool = True,
        filter_category: Optional[str] = None,
        search_hex: Optional[str] = None,
    ) -> Iterator[str]:
        """Stream the existing pretty-printed JSON schema one record at a time."""
        # Keep scalars and arrays separate so large instruction/CFG lists never
        # need a second, dictionary-based representation in memory.
        payload: Dict[str, Any] = {
            "version": VERSION,
            "metadata": asdict(self.metadata),
            "summary": asdict(self.analyzer.summary()),
        }
        arrays: Dict[str, Iterable[Any]] = {
            "warnings": self.analyzer.warnings,
            "instructions": (
                self._visible_instructions(filter_category, search_hex)
                if include_instructions else ()
            ),
        }
        if include_cfg:
            arrays["cfg_edges"] = self.analyzer.edges

        def encode(value: Any) -> str:
            return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False)

        yield "{"
        for index, key in enumerate(sorted(payload.keys() | arrays.keys())):
            yield ("," if index else "") + "\n  " + encode(key) + ": "
            if key in arrays:
                yield "["
                any_items = False
                for item in arrays[key]:
                    yield ("," if any_items else "") + "\n    "
                    yield encode(asdict(item)).replace("\n", "\n    ")
                    any_items = True
                yield "\n  ]" if any_items else "]"
            else:
                yield encode(payload[key]).replace("\n", "\n  ")
        yield "\n}"

    def json_output(
        self,
        include_cfg: bool = False,
        include_instructions: bool = True,
        filter_category: Optional[str] = None,
        search_hex: Optional[str] = None,
    ) -> str:
        """Return full JSON for callers who need an in-memory string."""
        return "".join(self.iter_json_chunks(
            include_cfg, include_instructions, filter_category, search_hex,
        ))


# -----------------------------------------------------------------------------
# Safe output writing
# -----------------------------------------------------------------------------

def atomic_write_text(path: Path, text: str) -> None:
    """Atomically replace *path* with UTF-8 text."""
    atomic_write_chunks(path, (text,))


def atomic_write_chunks(path: Path, chunks: Iterable[str]) -> None:
    """Atomically replace *path* with streamed UTF-8 text when possible.

    The temporary file is created in the destination directory so os.replace()
    remains atomic on normal local filesystems. Permissions of an existing
    destination are preserved on a best-effort basis.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    old_mode = None
    try:
        old_mode = path.stat().st_mode & 0o777
    except FileNotFoundError:
        pass

    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.writelines(chunks)
            fh.flush()
            os.fsync(fh.fileno())
        if old_mode is not None:
            try:
                os.chmod(tmp, old_mode)
            except OSError:
                LOG.debug("Could not preserve permissions for %s", path, exc_info=True)
        os.replace(tmp, path)
    except BaseException:
        # Also remove the temporary file on Ctrl-C/SystemExit.
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


# -----------------------------------------------------------------------------
# CLI and main
# -----------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=f"EVM Disassembler Pro v{VERSION}",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--bytecode", help="Raw hex bytecode (with or without 0x prefix)")
    src.add_argument("--file", type=Path, help="Read bytecode from file (hex, with comments allowed)")
    src.add_argument("--stdin", action="store_true", help="Read bytecode from stdin")

    parser.add_argument("--output", type=Path, help="Output file")
    parser.add_argument("--json", action="store_true", help="Output in JSON format")
    parser.add_argument("--summary", action="store_true", help="Show analysis summary (enables opcode stats)")
    parser.add_argument("--summary-only", action="store_true", help="Show summary/opcode stats without instruction listing")
    parser.add_argument("--cfg", action="store_true", help="Emit conservative CFG edges (text and JSON)")
    parser.add_argument("--warnings", action="store_true", help="Show analysis warnings")
    parser.add_argument("--pc-start", type=int, help="Start PC filter, inclusive")
    parser.add_argument("--pc-end", type=int, help="End PC filter, inclusive")
    parser.add_argument("--no-metadata", action="store_true", help="Do NOT strip Solidity CBOR metadata")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    parser.add_argument("--compact", action="store_true", help="Compact instruction output")
    parser.add_argument(
        "--category",
        choices=[
            "arithmetic",
            "logic",
            "control_flow",
            "memory_storage",
            "call_create",
            "environment",
            "stack",
            "push",
            "dup",
            "swap",
            "log",
            "unknown",
            "other",
        ],
        help="Filter instructions by category",
    )
    parser.add_argument("--search", help="Show only instructions whose raw hex contains this substring")
    parser.add_argument("--detect-creation", action="store_true", help="Print creation/runtime detection")
    parser.add_argument("--debug", action="store_true", help="Enable debug logging")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    setup_logging(args.debug)

    try:
        if args.summary_only and (args.category is not None or args.search is not None):
            raise ValueError("--summary-only cannot be combined with --category/--search")
        if args.pc_start is not None and args.pc_start < 0:
            raise ValueError("--pc-start must be >= 0")
        if args.pc_end is not None and args.pc_end < 0:
            raise ValueError("--pc-end must be >= 0")
        if args.pc_start is not None and args.pc_end is not None and args.pc_start > args.pc_end:
            raise ValueError("--pc-start must be <= --pc-end")
        if args.search is not None:
            search = strip_0x(re.sub(r"\s+", "", args.search)).lower()
            if not search or not HEX_RE.fullmatch(search):
                raise ValueError("--search must be a hexadecimal substring")
            args.search = search

        # 1. Load bytecode
        if args.bytecode is not None:
            bytecode, metadata = normalize_bytecode(args.bytecode, remove_metadata=not args.no_metadata)
        elif args.file:
            bytecode, metadata = load_from_file(args.file, remove_metadata=not args.no_metadata)
        else:
            bytecode, metadata = load_from_stdin(remove_metadata=not args.no_metadata)

        LOG.info("Loaded %d bytes", len(bytecode))
        if metadata.stripped:
            LOG.info("Stripped CBOR metadata: %d -> %d bytes", metadata.original_size, metadata.stripped_size)

        # 2. Disassemble once. Analysis always runs on the complete decoded
        #    bytecode; PC filters affect presentation only. This avoids bogus
        #    selector/CFG/classification results for sliced output ranges.
        disassembler = Disassembler(bytecode)
        full_instructions = disassembler.disassemble()
        if not full_instructions:
            LOG.error("No instructions decoded")
            return EXIT_DISASSEMBLY_ERROR

        try:
            instructions = disassembler.disassemble(pc_start=args.pc_start, pc_end=args.pc_end)
        except ValueError as e:
            LOG.error("Invalid PC filter: %s", e)
            return EXIT_INVALID_BYTECODE

        if not instructions:
            LOG.error("No instructions in the selected PC range")
            return EXIT_DISASSEMBLY_ERROR

        # 3. Analyze full code, display the selected range.
        analyzer = Analyzer(full_instructions, bytecode)

        # 4. Handle special --detect-creation
        if args.detect_creation:
            # Classification-only output does not need hashing, entropy or CFG warnings.
            kind, runtime_score, creation_score = classify_code(full_instructions)
            if args.json:
                text = json.dumps({
                    "code_kind": kind,
                    "runtime_score": runtime_score,
                    "creation_score": creation_score,
                    "runtime_likely": kind == "runtime" or (kind == "ambiguous" and runtime_score > creation_score),
                    "creation_likely": kind == "creation" or (kind == "ambiguous" and creation_score > runtime_score),
                }, indent=2, sort_keys=True)
            else:
                text = (
                    f"Code classification: {kind} "
                    f"(runtime_score={runtime_score}, creation_score={creation_score})"
                )
            if args.output is not None:
                try:
                    atomic_write_text(args.output, text + "\n")
                except OSError as exc:
                    LOG.error("Failed writing %s: %s", args.output, exc)
                    return EXIT_WRITE_ERROR
            else:
                print(text, flush=True)
            return EXIT_SUCCESS

        # 5. Format output
        color = sys.stdout.isatty() and not args.no_color and not args.json and args.output is None
        formatter = Formatter(
            instructions,
            bytecode,
            metadata,
            analyzer,
            color=color,
            compact=args.compact,
        )

        if args.json:
            def output_chunks() -> Iterator[str]:
                yield from formatter.iter_json_chunks(
                    include_cfg=args.cfg,
                    include_instructions=not args.summary_only,
                    filter_category=args.category,
                    search_hex=args.search,
                )
                yield "\n"
        else:
            def output_chunks() -> Iterator[str]:
                any_lines = False
                for line in formatter.iter_text_lines(
                    show_summary=args.summary or args.summary_only,
                    show_cfg=args.cfg,
                    show_instructions=not args.summary_only,
                    show_warnings=args.warnings,
                    filter_category=args.category,
                    search_hex=args.search,
                ):
                    yield line + "\n"
                    any_lines = True
                if not any_lines and args.output is None:
                    # Preserve print("") behavior for an empty stdout listing.
                    yield "\n"

        if args.output is not None:
            try:
                atomic_write_chunks(args.output, output_chunks())
            except OSError as exc:
                LOG.error("Failed writing %s: %s", args.output, exc)
                return EXIT_WRITE_ERROR
            LOG.info("Saved output to %s", args.output)
        else:
            sys.stdout.writelines(output_chunks())
            sys.stdout.flush()

        return EXIT_SUCCESS

    except ValueError as e:
        LOG.error("Invalid bytecode: %s", e)
        return EXIT_INVALID_BYTECODE
    except BrokenPipeError:
        # Prevent another BrokenPipeError during Python's final stdout flush.
        try:
            with open(os.devnull, "w") as sink:
                os.dup2(sink.fileno(), sys.stdout.fileno())
        except (OSError, ValueError, AttributeError):
            pass
        return EXIT_SUCCESS
    except OSError as exc:
        LOG.error("%s", exc)
        return EXIT_READ_ERROR
    except RuntimeError as exc:
        LOG.error("%s", exc)
        return EXIT_DISASSEMBLY_ERROR
    except KeyboardInterrupt:
        print("\nInterrupted", file=sys.stderr)
        return 130
    except Exception:
        LOG.exception("Fatal error")
        return EXIT_WRITE_ERROR


# -----------------------------------------------------------------------------
# Exit codes
# -----------------------------------------------------------------------------

EXIT_SUCCESS = 0
EXIT_INVALID_BYTECODE = 2
EXIT_READ_ERROR = 3
EXIT_DISASSEMBLY_ERROR = 4
EXIT_WRITE_ERROR = 5

if __name__ == "__main__":
    sys.exit(main())
