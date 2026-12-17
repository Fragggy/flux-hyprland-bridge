"""Command line: `flux-hyprland-bridge register | run | doctor` (also `python3 -m flux_hyprland_bridge …`)."""

from __future__ import annotations

import argparse
import logging
import sys

from flux_hyprland_bridge import __version__, doctor
from flux_hyprland_bridge.bridge.service import APP
from flux_hyprland_bridge.polymath import registration as reg
from flux_hyprland_bridge.polymath.errors import PolymathError
from flux_hyprland_bridge.polymath.keystore import Keystore, KeystoreError, SecretToolKeystore

CLI_REGISTER_TIMEOUT = 300.0  # the user has to open the Polymath window first
LOG_FORMAT = "%(levelname)s %(name)s: %(message)s"


def make_keystore() -> Keystore:
    """Factory (replaced in tests)."""
    return SecretToolKeystore()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="flux-hyprland-bridge",
        description="Hyprland → Flux Keyboard (Polymath) app detection bridge",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("-v", "--verbose", action="store_true", help="debug logging (counts only, no class names)")
    sub = parser.add_subparsers(dest="command", required=True)
    p_reg = sub.add_parser("register", help="register with Polymath once (click 'Allow' in the Polymath window)")
    p_reg.add_argument("app", nargs="?", default=APP, choices=[APP], help=argparse.SUPPRESS)
    p_reg.add_argument(
        "--timeout", type=float, default=CLI_REGISTER_TIMEOUT,
        help="seconds to wait for your answer in Polymath (default %(default).0f)",
    )
    p_reg.add_argument("--force", action="store_true", help="register even if the stored key still works")
    sub.add_parser("run", help="run the bridge (systemd: flux-hyprland-bridge.service)")
    sub.add_parser("doctor", help="check Polymath, TLS, API key, Hyprland socket and layout")
    return parser


def cmd_register(args: argparse.Namespace) -> int:
    registrar = reg.Registrar(APP, keystore=make_keystore(), timeout=args.timeout)
    try:
        if not args.force:
            reason = registrar.missing_reason()
            if reason is None:
                print(f"{APP}: already registered, stored key accepted by Polymath (use --force to re-register)")
                return 0
            print(f"{APP}: {reason}")
        if reg.is_blocked(APP):
            print(f"{APP}: clearing the marker of an earlier denied registration")
        reg.clear_denied(APP)
        print(
            f"Open the Polymath window (ideally fullscreen) and click 'Allow' for {APP}.\n"
            f"Waiting up to {args.timeout:.0f} s for your answer ..."
        )
        sys.stdout.flush()
        outcome = registrar.register()
    except (PolymathError, KeystoreError) as err:
        print(f"{APP}: failed – {err}", file=sys.stderr)
        return 1
    messages = {
        reg.Outcome.REGISTERED: "registered, key stored in the keyring and verified",
        reg.Outcome.DENIED: "denied in Polymath – not retried; run this command again to retry",
        reg.Outcome.BANNED: "Polymath has banned this app – unban it in Polymath's Flux API settings first",
        reg.Outcome.TIMEOUT: (
            "no answer in time. Do not click 'Allow' for this request any more – the key would not be stored.\n"
            "Run 'flux-hyprland-bridge register' again (optionally with a longer --timeout)."
        ),
    }
    print(f"{APP}: {messages.get(outcome, outcome.value)}")
    return 0 if outcome is reg.Outcome.REGISTERED else 1


def cmd_doctor(_: argparse.Namespace) -> int:
    checks = doctor.run(keystore=make_keystore())
    print(doctor.render(checks))
    return doctor.exit_code(checks)


def configure_service_logging(verbose: bool) -> None:
    """Third-party loggers WARNING+, our own INFO (state changes), DEBUG with -v."""
    logging.basicConfig(level=logging.WARNING, format=LOG_FORMAT, stream=sys.stderr, force=True)
    logging.getLogger("flux_hyprland_bridge").setLevel(logging.DEBUG if verbose else logging.INFO)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "run":
        from flux_hyprland_bridge.bridge import service

        configure_service_logging(args.verbose)
        return service.main()
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING, format=LOG_FORMAT, stream=sys.stderr)
    if args.command == "register":
        return cmd_register(args)
    return cmd_doctor(args)


if __name__ == "__main__":
    sys.exit(main())
