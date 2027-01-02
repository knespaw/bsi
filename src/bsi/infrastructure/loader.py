"""Read bounded, unambiguous JSON, TOML and YAML documents."""

import json
import logging
import math
import tomllib
from collections.abc import Iterable, Iterator
from pathlib import Path

import yaml

from bsi.infrastructure.events import event

FORMATS: tuple[str, ...] = (".json", ".toml", ".yaml", ".yml")
MAX_BYTES: int = 1_048_576
MAX_DEPTH: int = 32
MAX_ITEMS: int = 1024


class InputError(ValueError):
    """A diagnostic safe for display to the operator."""


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = dict(pairs)
    if len(result) != len(pairs):
        raise InputError("Duplicate mapping key.")
    return result


def _yaml(text: str) -> object:
    depth: int = 0
    for token in yaml.parse(text, Loader=yaml.SafeLoader):
        if isinstance(token, yaml.NodeEvent) and token.anchor:
            raise InputError("YAML anchors and aliases are disabled.")
        if getattr(token, "tag", None) is not None:
            raise InputError("Explicit YAML tags are disabled.")
        if isinstance(token, (yaml.MappingStartEvent, yaml.SequenceStartEvent)):
            depth += 1
            if depth > MAX_DEPTH:
                raise InputError("YAML nesting limit exceeded.")
        elif isinstance(token, (yaml.MappingEndEvent, yaml.SequenceEndEvent)):
            depth -= 1
    loader: yaml.SafeLoader = yaml.SafeLoader(text)
    try:

        def convert(node: yaml.Node) -> object:
            if isinstance(node, yaml.ScalarNode):
                return loader.construct_object(node)
            if isinstance(node, yaml.SequenceNode):
                return [convert(child) for child in node.value]
            if isinstance(node, yaml.MappingNode):
                pairs: list[tuple[str, object]] = []
                for key, value in node.value:
                    name: object = convert(key)
                    if not isinstance(name, str):
                        raise InputError("Expected a text key in YAML.")
                    pairs.append((name, convert(value)))
                return _unique(pairs)
            raise InputError("Unsupported YAML collection tag.")

        root: yaml.Node | None = loader.get_single_node()
        return convert(root) if root else None
    finally:
        loader.dispose()


def _check(value: object, depth: int = 0) -> None:
    if isinstance(value, (list, dict)):
        if depth >= MAX_DEPTH or len(value) > MAX_ITEMS:
            raise InputError("Document exceeds nesting or collection limits.")
        for item in value.values() if isinstance(value, dict) else value:
            _check(item, depth + 1)
    elif isinstance(value, float) and not math.isfinite(value):
        raise InputError("Non-finite numbers are forbidden.")
    elif not isinstance(value, (str, int, float, type(None))):
        raise InputError("Use JSON-compatible values. Quote dates and versions.")


class DocumentLoader:
    """Normalize supported file formats to JSON for strict Pydantic parsing."""

    def read(self, path: Path) -> bytes:
        """Read one regular file without following document references."""
        suffix: str = path.suffix.lower()
        if suffix not in FORMATS:
            raise InputError("Expected a .json, .toml, .yaml or .yml file.")
        event(
            logging.DEBUG, "Reading document", component=type(self), encoding=suffix[1:]
        )
        try:
            if not path.is_file():
                raise InputError("Expected an accessible regular file.")
            with path.open("rb") as stream:
                raw: bytes = stream.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise InputError("Document exceeds 1 MiB.")
            text: str = raw.decode("utf-8")
            data: object
            if suffix == ".json":
                data = json.loads(text, object_pairs_hook=_unique)
            elif suffix == ".toml":
                data = tomllib.loads(text)
            else:
                data = _yaml(text)
            if not isinstance(data, dict):
                raise InputError("Expected a top-level mapping.")
            _check(data)
            return json.dumps(data, ensure_ascii=False).encode("utf-8")
        except InputError:
            raise
        except OSError:
            raise InputError("Cannot read the input file.") from None
        except (ValueError, yaml.YAMLError, RecursionError, OverflowError):  # fmt: skip
            raise InputError(f"Invalid UTF-8 {suffix[1:].upper()} document.") from None


def policy_files(sources: Iterable[Path]) -> Iterator[Path]:
    """Expand each directory in filename order without descending into subfolders."""
    for source in sources:
        if not source.is_dir():
            yield source
            continue
        try:
            files: list[Path] = sorted(
                path
                for path in source.iterdir()
                if path.suffix.lower() in FORMATS and not path.is_dir()
            )
        except OSError:
            raise InputError("Cannot list the policy directory.") from None
        if not files:
            raise InputError("Policy directory contains no JSON, TOML or YAML files.")
        event(logging.DEBUG, "Policy directory expanded", count=len(files))
        yield from files
