import json
import os
import re
import sys
from contextlib import ExitStack, nullcontext
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import click

from subio_v2.core.errors import (
    ConfigError,
    ConfigParseError,
    WorkflowError,
)
from subio_v2.infrastructure import age
from subio_v2.infrastructure.files import (
    atomic_write_bytes,
    filename_aliases,
)
from subio_v2.infrastructure.logging import LOG_LEVELS, logger
from subio_v2.workflow.config import ConfigLoader
from subio_v2.workflow.engine import WorkflowEngine
from subio_v2.workflow.parameters import (
    ParameterError,
    normalize_parameters,
)
from subio_v2.workflow.report import build_report, render_report
from subio_v2.workflow.starter import STARTER_PRESETS, STARTER_TARGETS

# Supported config file extensions in priority order
CONFIG_EXTENSIONS = [".toml", ".yaml", ".yml", ".json", ".json5"]


def _atomic_write_bytes(target: str, data: bytes) -> None:
    atomic_write_bytes(target, data)


def find_default_config() -> str | None:
    """Find default config file by checking supported extensions."""
    for ext in CONFIG_EXTENSIONS:
        path = f"config{ext}"
        if os.path.exists(path):
            return path
    return None


def _resolve_config_path(config: str | None) -> str | None:
    path = config or find_default_config()
    if not path or not os.path.exists(path):
        logger.error(
            "Config file not found. Looked for: "
            + ", ".join(f"config{ext}" for ext in CONFIG_EXTENSIONS)
        )
        return None
    return path


def _write_report(report: dict, output_format: str, output: str | None) -> None:
    content = render_report(report, output_format)
    if output:
        _atomic_write_bytes(output, content.encode("utf-8"))
        logger.info(f"Report written to {output}")
    elif output_format == "json":
        sys.stdout.write(content)
    else:
        print(content, end="")


def _config_secrets(config):
    secrets: list[str] = [
        config.age_secret_key,
        *(provider.age_secret_key for provider in config.providers),
    ]
    for uploader in config.uploaders:
        token = uploader.token
        if isinstance(token, str) and token:
            if token.startswith("ENV_"):
                env_value = os.environ.get(token[4:])
                if env_value:
                    secrets.append(env_value)
            else:
                secrets.append(token)
    for artifact in config.artifacts:
        for spec in artifact.params.values():
            if isinstance(spec.default, str) and spec.default:
                secrets.append(spec.default)
    return secrets


def _run_init(args) -> int:
    from subio_v2.workflow.starter import initialize_project

    try:
        config_path = initialize_project(
            Path(args.directory), preset=args.preset,
            targets=tuple(args.target or ("mihomo",)),
        )
    except (OSError, ValueError) as exc:
        logger.error(f"Project initialization failed: {exc}")
        return 1
    logger.success(f"Created starter project: {config_path}")
    logger.info("Update the example servers and credentials before using with a client.")
    return 0


def _subscription_qr(url: str) -> bytes:
    try:
        import qrcode
        from qrcode.image.svg import SvgPathImage
    except ImportError:
        raise ParameterError("Install subio[qr] to create QR codes") from None
    try:
        return qrcode.make(url, image_factory=SvgPathImage).to_string()
    except (qrcode.exceptions.DataOverflowError, ValueError):
        # qrcode 8.2 can reject auto-fit version 41 with ValueError.
        raise ParameterError("Subscription URL exceeds QR code capacity") from None


def _run_links(args) -> int:
    from dataclasses import asdict
    from subio_v2.workflow.subscription_links import build_subscription_links

    try:
        pairs = []
        for raw in args.param:
            name, separator, value = raw.partition("=")
            if not separator:
                raise ParameterError("Rendering parameter must use NAME=VALUE")
            pairs.append((name, value))
        config_path = args.config or find_default_config()
        if config_path is None:
            raise ParameterError("Config file not found")
        config = ConfigLoader.load(config_path)
        links = build_subscription_links(
            config, args.base_url, os.environ.get("SUBIO_RENDER_TOKEN", ""),
            artifact_name=args.artifact, parameter_pairs=tuple(pairs),
        )
        if args.qr and len(links) != 1:
            raise ParameterError("Select one output with --artifact to create a QR code")
        if args.qr and args.output and Path(args.qr).resolve() == Path(args.output).resolve():
            raise ParameterError("Link output and QR output must use different files")
        qr = _subscription_qr(links[0].url) if args.qr else None
        if args.qr and args.output:
            output_path, qr_path = Path(args.output).resolve(), Path(args.qr).resolve()
            output_path.parent.mkdir(parents=True, exist_ok=True)
            qr_path.parent.mkdir(parents=True, exist_ok=True)
            if output_path.parent.samefile(qr_path.parent):
                aliases = filename_aliases(output_path.parent, (output_path.name, qr_path.name))
                if aliases[output_path.name] == aliases[qr_path.name]:
                    raise ParameterError("Link output and QR output must use different files")
        if args.report_format == "json":
            content = json.dumps([asdict(link) for link in links], ensure_ascii=False, indent=2) + "\n"
        else:
            content = "".join(
                f"{link.file_name} ({link.target})\n  URL: {link.url}\n"
                + (f"  Import: {link.install_url}\n" if link.install_url else "")
                for link in links
            )
        if args.output:
            _atomic_write_bytes(args.output, content.encode("utf-8"))
        if qr is not None:
            _atomic_write_bytes(args.qr, qr)
        if not args.output:
            sys.stdout.write(content)
    except ParameterError as exc:
        logger.error(str(exc))
        return 1
    except ConfigParseError as exc:
        logger.error(f"Subscription link generation failed: {exc}")
        return 1
    except (WorkflowError, OSError, ValueError) as exc:
        logger.error(f"Subscription link generation failed ({type(exc).__name__})")
        return 1
    return 0


def _run_convert(args) -> int:
    parameter_mode = bool(args.param)
    verbose = bool(getattr(args, "verbose", False))
    redactions = [raw.partition("=")[2] for raw in args.param]
    try:
        with (
            logger.at_level("debug") if verbose else nullcontext(),
            logger.redacting(redactions) if any(redactions) else nullcontext(),
        ):
            pairs = []
            for raw in args.param:
                name, separator, value = raw.partition("=")
                if not separator:
                    raise ParameterError("Rendering parameter must use NAME=VALUE")
                pairs.append((name, value))
            parameter_pairs = tuple(pairs)
            # Check transport-independent limits even when there are no artifacts.
            normalize_parameters({}, parameter_pairs)
            config_path = _resolve_config_path(args.config)
            if config_path is None:
                if parameter_mode:
                    raise ConfigError("Config file not found")
                return 1
            config = ConfigLoader.load(config_path)
        parameter_mode = parameter_mode or any(item.parameterized for item in config.providers)
        redactions.extend(_config_secrets(config))
        with (
            logger.at_level("debug") if verbose else nullcontext(),
            logger.redacting(redactions) if any(redactions) else nullcontext(),
        ):
            engine = WorkflowEngine(
                config_path,
                dry_run=args.dry_run,
                clean_gist=args.clean_gist,
                write_manifest=args.write_manifest,
                clean_dist=args.clean_dist,
                parameter_pairs=parameter_pairs,
                config=config,
            )
            engine.run()
    except ConfigParseError as exc:
        with logger.redacting(redactions):
            logger.error(f"Conversion failed: {exc}")
        return 1
    except Exception as exc:
        if not parameter_mode:
            if not isinstance(exc, WorkflowError):
                raise
        with logger.redacting(redactions) if any(redactions) else nullcontext():
            logger.error(f"{type(exc).__name__}: {exc}" if parameter_mode else str(exc))
        return 1
    return 0


def _run_check(args) -> int:
    quiet = args.report_format == "json" and args.output is None
    context = logger.silenced() if quiet else nullcontext()
    with context, ExitStack() as scopes:
        config_path = _resolve_config_path(args.config)
        if config_path is None:
            report = build_report(fatal_error="Config file not found")
        else:
            try:
                config = ConfigLoader.load(config_path)
                scopes.enter_context(logger.redacting(_config_secrets(config)))
                engine = WorkflowEngine(config_path, dry_run=True, config=config)
                preparation = engine.prepare()
                report = build_report(
                    preparation.provider_result,
                    preparation.artifact_result,
                    dist_dir=Path("dist") if args.compare_dist else None,
                    ruleset_metadata=preparation.ruleset_metadata,
                )
            except WorkflowError as exc:
                report = build_report(
                    fatal_error=str(exc),
                    extra_issues=tuple(getattr(exc, "issues", ())),
                )
    _write_report(report, args.report_format, args.output)
    return 1 if report["status"] == "error" else 0


def _run_inspect(args) -> int:
    quiet = args.report_format == "json" and args.output is None
    context = logger.silenced() if quiet else nullcontext()
    with context, ExitStack() as scopes:
        config_path = _resolve_config_path(args.config)
        if config_path is None:
            report = build_report(fatal_error="Config file not found")
        else:
            try:
                config = ConfigLoader.load(config_path)
                scopes.enter_context(logger.redacting(_config_secrets(config)))
                engine = WorkflowEngine(config_path, dry_run=True, config=config)
                if args.inspect_command == "providers":
                    provider_result = engine.load_providers()
                    report = build_report(provider_result)
                else:
                    preparation = engine.prepare()
                    report = build_report(
                        preparation.provider_result,
                        preparation.artifact_result,
                        ruleset_metadata=preparation.ruleset_metadata,
                    )
            except WorkflowError as exc:
                report = build_report(
                    fatal_error=str(exc),
                    extra_issues=tuple(getattr(exc, "issues", ())),
                )
    _write_report(report, args.report_format, args.output)
    return 1 if report["status"] == "error" else 0


def _cmd_age_keygen() -> int:
    """Generate a new X25519 key pair."""
    try:
        secret_key, public_key = age.generate_x25519_keypair()
    except Exception as e:
        logger.error(f"Key generation failed: {e}")
        return 1

    created = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    print(f"# created: {created}")
    print(f"# public key: {public_key}")
    print(secret_key)
    return 0


class _IdentityError(ValueError):
    pass


def _cmd_age_convert(args) -> int:
    """Convert a secret key to its public key."""
    try:
        public_key = age.secret_key_to_public(_age_identity(args))
    except _IdentityError as exc:
        logger.error(str(exc))
        return 1
    except Exception as exc:
        logger.error(f"Failed to convert secret key ({type(exc).__name__})")
        return 1
    print(public_key)
    return 0


def _age_identity(args) -> str:
    if args.identity_file is None:
        return args.secret_key
    try:
        content = Path(args.identity_file).read_text(encoding="utf-8")
    except (OSError, UnicodeError, ValueError) as exc:
        raise _IdentityError("Cannot read identity file") from exc
    identities = [line.strip() for line in content.splitlines()
                  if line.strip() and not line.lstrip().startswith("#")]
    if len(identities) != 1 or age.verify_secret_key(identities[0]) is not None:
        raise _IdentityError("Identity file requires one valid X25519 identity")
    return identities[0]


def _cmd_age_encrypt(args) -> int:
    """Encrypt a file with an age public key."""
    public_key, source, target = args.public_key, args.source, args.target

    if source == "-":
        data = sys.stdin.buffer.read()
    else:
        try:
            with open(source, "rb") as f:
                data = f.read()
        except FileNotFoundError:
            logger.error(f"Source file not found: {source}")
            return 1
        except Exception as e:
            logger.error(f"Failed to read source file: {e}")
            return 1

    try:
        encrypted = age.encrypt_bytes(data, public_key)
    except Exception as e:
        logger.error(f"Encryption failed: {e}")
        return 1

    if target == "-":
        sys.stdout.buffer.write(encrypted)
    else:
        try:
            _atomic_write_bytes(target, encrypted)
            logger.success(f"Encrypted: {source} -> {target}")
        except Exception as e:
            logger.error(f"Failed to write target file: {e}")
            return 1
    return 0


def _cmd_age_decrypt(args) -> int:
    """Decrypt an age-encrypted file with a secret key."""
    source, target = args.source, args.target
    try:
        secret_key = _age_identity(args)
    except _IdentityError as exc:
        logger.error(str(exc))
        return 1

    if source == "-":
        data = sys.stdin.buffer.read()
    else:
        try:
            with open(source, "rb") as f:
                data = f.read()
        except FileNotFoundError:
            logger.error(f"Source file not found: {source}")
            return 1
        except Exception as e:
            logger.error(f"Failed to read source file: {e}")
            return 1

    try:
        decrypted = age.decrypt_bytes(data, secret_key)
    except Exception as e:
        logger.error(f"Decryption failed ({type(e).__name__})")
        return 1

    if target == "-":
        sys.stdout.buffer.write(decrypted)
    else:
        try:
            _atomic_write_bytes(target, decrypted)
            logger.success(f"Decrypted: {source} -> {target}")
        except Exception as e:
            logger.error(f"Failed to write target file: {e}")
            return 1
    return 0



class _PortType(click.ParamType):
    name = "PORT"

    def convert(self, value, param, ctx):
        try:
            port = int(value)
        except (TypeError, ValueError):
            self.fail("Port must be an integer from 1 to 65535", param, ctx)
        if not 1 <= port <= 65535:
            self.fail("Port must be an integer from 1 to 65535", param, ctx)
        return port


class _PositiveSecondsType(click.ParamType):
    name = "SECONDS"

    def convert(self, value, param, ctx):
        try:
            seconds = int(value)
        except (TypeError, ValueError):
            self.fail("Seconds must be a positive integer", param, ctx)
        if seconds <= 0:
            self.fail("Seconds must be a positive integer", param, ctx)
        return seconds


class _RedactingCommand(click.Command):
    allow_extra_args = True

    def parse_args(self, ctx, args):
        remaining = super().parse_args(ctx, args)
        if remaining and not ctx.resilient_parsing:
            label = "argument" if len(remaining) == 1 else "arguments"
            ctx.fail(f"Got unexpected extra {label} (<redacted>)")
        return remaining


def _validate_param_values(ctx, param, values):
    if any(value.startswith("--") for value in values):
        ctx.fail("Option '--param' requires an argument")
    return values


def _command_args(**values):
    return SimpleNamespace(**values)


def _run_report_command(config, report_format, output, compare_dist=False):
    return _run_check(_command_args(
        config=config,
        report_format=report_format,
        output=output,
        compare_dist=compare_dist,
    ))


@click.group(
    "subio",
    context_settings={"help_option_names": ["-h", "--help"]},
    invoke_without_command=True,
    help="Convert and manage proxy subscriptions.",
)
@click.pass_context
def cli(ctx):
    """Convert and manage proxy subscriptions."""
    if ctx.invoked_subcommand is None:
        click.echo(ctx.get_help())


@cli.command("init", help="Create a starter project.",
             epilog="DIRECTORY: Target directory (must be new or empty)")
@click.argument("directory", default=".", required=False)
@click.option("--preset", type=click.Choice(STARTER_PRESETS), default="basic", show_default=True,
              help="Starter project layout")
@click.option("--target", "targets", type=click.Choice(STARTER_TARGETS), multiple=True,
              help="Output target (repeatable; default: mihomo)")
def init_command(directory, preset, targets):
    return _run_init(_command_args(directory=directory, preset=preset, target=list(targets)))


_CONFIG_HELP = "CONFIG: Path to config file"


@cli.command("links", cls=_RedactingCommand, help="Print subscription and client import URLs.",
             epilog=_CONFIG_HELP)
@click.argument("config", required=False)
@click.option("--base-url", required=True, metavar="URL", help="Public server URL, including any path prefix")
@click.option("--artifact", metavar="NAME", help="Filter to a single output filename")
@click.option("--param", "param", multiple=True,
              metavar="NAME=VALUE", callback=_validate_param_values,
              help="Bind a template parameter (repeatable, literal value)")
@click.option("--format", "report_format", type=click.Choice(("text", "json")), default="text", show_default=True,
              help="Output format")
@click.option("--output", help="Write links to a file instead of stdout")
@click.option("--qr", metavar="SVG_FILE", help="Write a QR code SVG for a single output (requires subio[qr])")
def links_command(config, base_url, artifact, param, report_format, output, qr):
    return _run_links(_command_args(
        config=config, base_url=base_url, artifact=artifact, param=param,
        report_format=report_format, output=output, qr=qr,
    ))


@cli.command("convert", cls=_RedactingCommand, short_help="Convert subscriptions",
             help="Build subscription artifacts from a config file.", epilog=_CONFIG_HELP)
@click.argument("config", required=False)
@click.option("--dry-run", is_flag=True, help="Build and validate locally without uploading")
@click.option("--clean-gist", is_flag=True, help="Remove existing files from the Gist before pushing")
@click.option("--write-manifest", is_flag=True, help="Write a manifest file to dist/")
@click.option("--clean-dist", is_flag=True, help="Remove stale files tracked by the previous manifest")
@click.option("--param", "param", multiple=True,
              metavar="NAME=VALUE", callback=_validate_param_values,
              help="Bind a template parameter (repeatable, literal value)")
@click.option("-v", "--verbose", is_flag=True, help="Show per-node diagnostics and upload details")
def convert_command(config, dry_run, clean_gist, write_manifest, clean_dist, param, verbose):
    return _run_convert(_command_args(
        config=config, dry_run=dry_run, clean_gist=clean_gist,
        write_manifest=write_manifest, clean_dist=clean_dist, param=param,
        verbose=verbose,
    ))


@cli.command("serve", help="Start the HTTP rendering server.", epilog=_CONFIG_HELP)
@click.argument("config", required=False)
@click.option("--host", default="127.0.0.1", metavar="HOST", show_default=True,
              help="Address to bind (use 0.0.0.0 for all IPv4 interfaces)")
@click.option("--port", type=_PortType(), default=8000, metavar="PORT", show_default=True,
              help="Port to listen on")
@click.option("--log-level", type=click.Choice(tuple(LOG_LEVELS), case_sensitive=False), default="info",
              show_default=True, help="Minimum log level (use debug for resource details)")
@click.option("--refresh-interval", type=_PositiveSecondsType(), default=300, metavar="SECONDS", show_default=True,
              help="Seconds between resource refreshes")
@click.option("--max-snapshot-age", type=_PositiveSecondsType(), default=900, metavar="SECONDS", show_default=True,
              help="Maximum snapshot age in seconds (must be >= refresh interval)")
def serve_command(config, host, port, log_level, refresh_interval, max_snapshot_age):
    if max_snapshot_age < refresh_interval:
        raise click.UsageError("Maximum snapshot age must be at least the refresh interval")
    try:
        from subio_v2.server import serve
    except ImportError:
        logger.error("Serving requires the server extra: install subio[server]")
        return 1
    config_path = config or find_default_config()
    if config_path is None:
        logger.error("Render service configuration is invalid")
        return 1
    return serve(
        config_path, host=host, port=port, log_level=log_level.lower(),
        refresh_interval=refresh_interval, max_snapshot_age=max_snapshot_age,
    )


@cli.command("check", short_help="Validate config and templates",
             help="Validate config, providers, and templates without writing files or uploading.", epilog=_CONFIG_HELP)
@click.argument("config", required=False)
@click.option("--format", "report_format", type=click.Choice(("text", "json")), default="text", show_default=True,
              help="Output format")
@click.option("--output", help="Write the report to a file")
@click.option("--compare-dist", is_flag=True, help="Compare generated output hashes against dist/")
def check_command(config, report_format, output, compare_dist):
    return _run_report_command(config, report_format, output, compare_dist)


@cli.group("inspect", invoke_without_command=True, help="Inspect loaded providers or generated artifacts.")
@click.pass_context
def inspect_group(ctx):
    if ctx.invoked_subcommand is None:
        click.echo(ctx.get_help())


def _add_report_options(command):
    command = click.option("--output", help="Write the report to a file")(command)
    command = click.option("--format", "report_format", type=click.Choice(("text", "json")), default="text", show_default=True, help="Output format")(command)
    command = click.argument("config", required=False)(command)
    return command


@inspect_group.command("providers", help="Inspect loaded providers.", epilog=_CONFIG_HELP)
@_add_report_options
def inspect_providers_command(config, report_format, output):
    return _run_inspect(_command_args(config=config, report_format=report_format, output=output,
                                      inspect_command="providers"))


@inspect_group.command("artifacts", help="Inspect generated artifacts.", epilog=_CONFIG_HELP)
@_add_report_options
def inspect_artifacts_command(config, report_format, output):
    return _run_inspect(_command_args(config=config, report_format=report_format, output=output,
                                      inspect_command="artifacts"))


@cli.group("age", invoke_without_command=True, short_help="Age encryption helpers")
@click.pass_context
def age_group(ctx):
    """Age encryption helpers for keys and files."""
    if ctx.invoked_subcommand is None:
        click.echo(ctx.get_help())


@age_group.command("keygen", help="Generate a new X25519 key pair")
def age_keygen_command():
    return _cmd_age_keygen()


@age_group.command("convert", cls=_RedactingCommand, help="Derive the public key from a secret key",
                   epilog="SECRET_KEY: Legacy age secret key argument")
@click.argument("secret_key", required=False)
@click.option("--identity-file", type=click.Path(path_type=str), help="File containing one X25519 identity")
def age_convert_command(secret_key, identity_file):
    if (identity_file is None) == (secret_key is None):
        raise click.UsageError("Select one identity input")
    return _cmd_age_convert(_command_args(secret_key=secret_key, identity_file=identity_file))


@age_group.command("encrypt", help="Encrypt a file with an age public key",
                   epilog="\b\nPUBLIC_KEY: Age public key (age1...)\n"
                          "SOURCE: Input file path (or '-' for stdin)\n"
                          "TARGET: Output file path (or '-' for stdout; default: '-')")
@click.argument("public_key")
@click.argument("source")
@click.argument("target", required=False, default="-")
def age_encrypt_command(public_key, source, target):
    return _cmd_age_encrypt(_command_args(public_key=public_key, source=source, target=target))


@age_group.command("decrypt", cls=_RedactingCommand, help="Decrypt an age-encrypted file",
                   epilog="ARG: SOURCE [TARGET], or legacy SECRET_KEY SOURCE [TARGET]; '-' uses stdin/stdout")
@click.option("--identity-file", type=click.Path(path_type=str), help="File containing one X25519 identity")
@click.argument("paths", nargs=-1, metavar="[ARG]...")
def age_decrypt_command(identity_file, paths):
    if identity_file is None:
        if not 2 <= len(paths) <= 3:
            raise click.UsageError("Expected SECRET_KEY SOURCE [TARGET]")
        secret_key, source, *target = paths
    else:
        if not 1 <= len(paths) <= 2:
            raise click.UsageError("Expected SOURCE [TARGET]")
        secret_key = None
        source, *target = paths
    return _cmd_age_decrypt(_command_args(
        identity_file=identity_file, secret_key=secret_key,
        source=source, target=target[0] if target else "-",
    ))


def _sanitize_click_exception(exc):
    ctx = getattr(exc, "ctx", None)
    values = []
    if ctx is not None:
        for raw in ctx.params.get("param") or ():
            name, separator, value = raw.partition("=")
            values.append(value if separator else name)
        if secret_key := ctx.params.get("secret_key"):
            values.append(secret_key)
    values.extend(re.findall(r"AGE-SECRET-KEY-[A-Za-z0-9_-]+", exc.message, re.IGNORECASE))
    if any(values):
        with logger.redacting(values):
            exc.message = logger.redact(exc.message)
    return exc


def main(argv=None) -> int:
    command_args = list(sys.argv[1:] if argv is None else argv)
    try:
        with cli.make_context("subio", command_args) as ctx:
            return int(cli.invoke(ctx) or 0)
    except click.exceptions.Exit as exc:
        raise SystemExit(exc.exit_code) from None
    except click.ClickException as exc:
        _sanitize_click_exception(exc).show()
        raise SystemExit(exc.exit_code) from None


if __name__ == "__main__":
    sys.exit(main())
