"""Command-line entry point for the offline auditor."""

import argparse
import logging
import sys
from importlib.metadata import version
from pathlib import Path
from typing import NoReturn

from bsi.application.audit import AuditReport, AuditService
from bsi.domain.models import AgentConfiguration
from bsi.domain.policy import SecurityPolicy
from bsi.infrastructure.events import configure_logging, event
from bsi.infrastructure.loader import InputError


class Parser(argparse.ArgumentParser):
    """Avoid echoing arbitrary arguments into error logs."""

    def error(self, message: str) -> NoReturn:
        raise InputError("Invalid command or arguments. Run bsi --help for usage.")


def options(parser: argparse.ArgumentParser) -> None:
    """Allow common flags on either side of the command."""
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "-v",
        "--verbose",
        action="count",
        default=argparse.SUPPRESS,
        help="Show info events. Repeat for debug events.",
    )
    group.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Log errors only.",
    )
    group.add_argument(
        "--log-level",
        type=str.upper,
        default=argparse.SUPPRESS,
        choices=("DEBUG", "INFO", "WARNING", "ERROR"),
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default=argparse.SUPPRESS,
        help="Result format (default text).",
    )


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    """Build the CLI from the same package version as the project."""
    parser: Parser = Parser(prog="bsi", description=__doc__, allow_abbrev=False)
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {version('bsi')}"
    )
    options(parser)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, description in (
        ("validate", "Check a document against its schema."),
        ("audit", "Evaluate an agent against a policy."),
    ):
        sub = commands.add_parser(name, help=description, allow_abbrev=False)
        options(sub)
        sub.add_argument("file", type=Path, help="JSON, TOML or YAML document.")
        if name == "validate":
            sub.add_argument("--kind", choices=("agent", "policy"), default="agent")
        else:
            sub.add_argument("--policy", type=Path, required=True)
    args: argparse.Namespace = parser.parse_args(argv)
    if sum(hasattr(args, k) for k in ("verbose", "quiet", "log_level")) > 1:
        raise InputError("Select one verbosity option.")
    return args


def main(argv: list[str] | None = None) -> int:
    """Run a single command and return its documented process status."""
    configure_logging(logging.WARNING)
    try:
        args: argparse.Namespace = parse_args(argv)
        level: int = (logging.WARNING, logging.INFO, logging.DEBUG)[
            min(getattr(args, "verbose", 0), 2)
        ]
        if hasattr(args, "log_level"):
            level = logging.getLevelNamesMapping()[args.log_level]
        configure_logging(logging.ERROR if hasattr(args, "quiet") else level)
        event(logging.INFO, "Command started", command=args.command)
        service: AuditService = AuditService()
        output: str = getattr(args, "format", "text")
        if args.command == "validate":
            if args.kind == "policy":
                service.validate(args.file, SecurityPolicy)
            else:
                service.validate(args.file, AgentConfiguration)
            print('{"valid":true}' if output == "json" else "VALID")
            return 0
        report: AuditReport = service.audit(args.file, args.policy)
        print(report.render(output))
        return report.exit_code
    except InputError as exc:
        event(logging.ERROR, str(exc), reason="INVALID_INPUT")
        return 2


if __name__ == "__main__":
    sys.exit(main())
