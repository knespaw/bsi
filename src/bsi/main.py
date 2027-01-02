"""Command-line entry point for the offline auditor."""

import argparse
import logging
import sys
from importlib.metadata import version
from pathlib import Path
from typing import NoReturn

from bsi.application.audit import AuditReport, AuditService
from bsi.domain.models import AgentConfiguration
from bsi.infrastructure.events import configure_logging, event
from bsi.infrastructure.loader import InputError
from bsi.infrastructure.output import OutputError, save_report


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
        if name == "validate":
            sub.add_argument(
                "files", type=Path, nargs="+", help="Agent file or policy sources."
            )
            sub.add_argument("--kind", choices=("agent", "policy"), default="agent")
        else:
            agent = sub.add_mutually_exclusive_group()
            agent.add_argument(
                "file",
                type=Path,
                nargs="?",
                metavar="AGENT",
                help="Agent document before --policy.",
            )
            agent.add_argument(
                "--agent",
                type=Path,
                action="append",
                metavar="AGENT",
                help="Explicit agent document, including after --policy.",
            )
            sub.add_argument(
                "--policy",
                type=Path,
                required=True,
                action="extend",
                nargs="+",
                help="Policy files or directories. Repeatable.",
            )
            sub.add_argument(
                "-o",
                "--output",
                type=Path,
                help="Save JSON to a new file in an existing directory.",
            )
    args: argparse.Namespace = parser.parse_args(argv)
    if sum(hasattr(args, k) for k in ("verbose", "quiet", "log_level")) > 1:
        raise InputError("Select one verbosity option.")
    if args.command == "audit" and args.file is None:
        if not args.agent or len(args.agent) != 1:
            raise InputError(
                "Provide exactly one agent file before --policy or use --agent FILE."
            )
        args.file = args.agent[0]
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
                service.load_policy(args.files)
            else:
                if len(args.files) != 1:
                    raise InputError("Expected exactly one agent document.")
                service.validate(args.files[0], AgentConfiguration)
            print('{"valid":true}' if output == "json" else "VALID")
            return 0
        report: AuditReport = service.audit(args.file, args.policy)
        rendered: str = report.render(output)
        if args.output is not None:
            save_report(
                args.output, rendered if output == "json" else report.render("json")
            )
        print(rendered)
        return report.exit_code
    except OutputError as exc:
        event(logging.ERROR, str(exc), reason="OUTPUT_ERROR")
        return 2
    except InputError as exc:
        event(logging.ERROR, str(exc), reason="INVALID_INPUT")
        return 2


if __name__ == "__main__":
    sys.exit(main())
