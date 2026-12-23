#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Entry point for KittySploit console (CLI). Used by kittyconsole.py and by the
pip-installed 'kittysploit' command.
"""

import argparse
import getpass
import os
import signal
import sys
import time
from core.output_handler import print_info, print_success, print_error, print_warning, print_debug, print_status
from core.utils.shutdown import graceful_shutdown


def parse_arguments():
    parser = argparse.ArgumentParser(description='KittySploit - A modular penetration testing framework')
    parser.add_argument('command', nargs='?', help='Optional command (e.g. agent)')
    parser.add_argument('command_args', nargs='*', help='Optional command arguments')
    parser.add_argument('-q', '--quiet', action='store_true', help='Start without banner')
    parser.add_argument(
        '--durable-sessions',
        action='store_true',
        help='Restore HTTP polling beacon sessions from DB on startup (default)',
    )
    parser.add_argument(
        '--clean-sessions',
        action='store_true',
        help='Do not restore sessions from DB (fresh session list)',
    )
    parser.add_argument('-m', '--module', help='Specify a module to use directly')
    parser.add_argument('-o', '--options', help='Module options in format "option1=value1,option2=value2"')
    parser.add_argument('-e', '--execute', action='store_true', help='Execute the module and exit')
    parser.add_argument('-v', '--version', action='store_true', help='Show version information')
    parser.add_argument(
        '--reset-key',
        action='store_true',
        help='Delete the master key files in ~/.kittysploit and exit (encrypted data becomes unreadable)',
    )

    # Options for the RPC server
    parser.add_argument('-r', '--rpc', action='store_true', help='Start the RPC server')
    parser.add_argument('--rpc-port', type=int, default=8888, help='Port for the RPC server (default: 8888)')
    parser.add_argument('--rpc-host', default='127.0.0.1', help='Host for the RPC server (default: 127.0.0.1)')

    # Options for the API server
    parser.add_argument('-a', '--api', action='store_true', help='Start the API server')
    parser.add_argument('--api-port', type=int, default=5000, help='Port for the API server (default: 5000)')
    parser.add_argument('--api-host', default='127.0.0.1', help='Host for the API server (default: 127.0.0.1)')
    parser.add_argument(
        '--api-key',
        help='API key for RPC/API servers (or set KITTYSPLOIT_API_KEY)',
    )
    parser.add_argument(
        '--ssl',
        action='store_true',
        help='Enable HTTPS for API/RPC servers',
    )
    parser.add_argument(
        '--ssl-generate',
        action='store_true',
        help='Generate a self-signed cert/key in ~/.kittysploit/tls/ (implies --ssl)',
    )
    parser.add_argument(
        '--ssl-cert',
        help='SSL certificate PEM file (or KITTYSPLOIT_SSL_CERT)',
    )
    parser.add_argument(
        '--ssl-key',
        help='SSL private key PEM file (or KITTYSPLOIT_SSL_KEY)',
    )

    # Headless Telegram bot (keeps process alive for remote control)
    parser.add_argument(
        '--telegram',
        action='store_true',
        help='Start Telegram bot and keep running (no interactive CLI)',
    )
    parser.add_argument(
        '--telegram-dangerous-consent',
        action='store_true',
        help='Allow risky console commands from Telegram (/cmd, plain lines)',
    )
    parser.add_argument('--telegram-token', default='', help='Telegram bot token override')
    parser.add_argument(
        '--telegram-chat-id',
        action='append',
        type=int,
        dest='telegram_chat_ids',
        default=None,
        help='Authorized Telegram chat ID (repeatable)',
    )

    # Embedded proxy options for kittyconsole
    parser.add_argument('--proxy', action='store_true', help='Start integrated proxy with interactive CLI')
    parser.add_argument('--proxy-host', default='127.0.0.1', help='Proxy bind host (default: 127.0.0.1)')
    parser.add_argument('--proxy-port', type=int, default=8888, help='Proxy bind port (default: 8888)')
    parser.add_argument('--proxy-mode', choices=['http', 'socks'], default='http',
                        help='Proxy mode (default: http)')
    parser.add_argument('--proxy-socks-user', help='SOCKS username (optional)')
    parser.add_argument('--proxy-socks-pass', help='SOCKS password (optional)')
    parser.add_argument('--proxy-verbose', action='store_true', help='Enable verbose proxy logs')

    args, unknown_args = parser.parse_known_args()
    if getattr(args, 'command', None) and unknown_args:
        # Forward unparsed command-specific arguments (e.g. agent --llm-local).
        args.command_args = list(getattr(args, 'command_args', [])) + unknown_args
    return args


def _resolve_server_api_key(cli_value):
    k = (cli_value or "").strip()
    if k:
        return k
    return (os.environ.get("KITTYSPLOIT_API_KEY") or "").strip() or None


def _resolve_server_ssl_context(args):
    from interfaces.server_tls import prepare_server_tls

    ssl_context, cert_path, key_path = prepare_server_tls(
        ssl_enabled=getattr(args, "ssl", False),
        ssl_generate=getattr(args, "ssl_generate", False),
        cert=getattr(args, "ssl_cert", None),
        key=getattr(args, "ssl_key", None),
    )
    if getattr(args, "ssl_generate", False) and cert_path and key_path:
        print_success(f"Generated SSL certificate: {cert_path}")
        print_success(f"Generated SSL private key: {key_path}")
    return ssl_context


def _serve_until_stopped(server, label):
    """Keep the process alive while a daemon server thread is running."""

    def signal_handler(signum, frame):
        print_info(f"Interrupt received, shutting down {label}...")
        server.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, signal_handler)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, signal_handler)

    if not server.running:
        print_error(f"Failed to start {label}.")
        return

    print_info("Press Ctrl+C to stop")
    try:
        while server.running:
            time.sleep(0.1)
    except KeyboardInterrupt:
        print_info("Keyboard interrupt received")
    finally:
        print_info(f"Shutting down {label}...")
        server.stop()


def _master_password_from_env() -> str:
    for env_name in ("KITTYSPLOIT_MASTER_KEY", "KITTY_MASTER_KEY"):
        value = (os.environ.get(env_name) or "").strip()
        if value:
            return value
    return ""


def _should_prompt_master_password_early() -> bool:
    """Avoid importing Framework when the user must type the master password interactively."""
    if os.environ.get("KITTYSPLOIT_EARLY_MASTER_PROMPT", "1").strip().lower() in (
        "0",
        "false",
        "no",
        "off",
    ):
        return False
    from core.encryption_manager import HAS_CRYPTOGRAPHY, EncryptionManager

    if not HAS_CRYPTOGRAPHY:
        return False
    mgr = EncryptionManager()
    if not mgr.is_initialized():
        return False
    if _master_password_from_env():
        return False
    if (os.environ.get("KITTYSPLOIT_SESSION_KEY") or os.environ.get("KITTY_SESSION_KEY") or "").strip():
        return False
    return True


def _prompt_master_password_early() -> str:
    print_status("Enter master password to decrypt sensitive data...")
    try:
        password = getpass.getpass("Master password: ")
    except KeyboardInterrupt:
        print_info("Operation cancelled by user.")
        raise SystemExit(130)
    if not password:
        print_error("Password cannot be empty.")
        raise SystemExit(1)
    return password


def _ensure_encryption_unlocked(framework, master_password: str = None) -> bool:
    """Prompt for / load master key before touching encrypted session data."""
    if framework.is_encryption_loaded():
        return True
    from core.encryption_manager import HAS_CRYPTOGRAPHY

    if not HAS_CRYPTOGRAPHY:
        print_warning(
            "The 'cryptography' package is not installed. "
            "Encryption is disabled — sensitive data will be stored in plaintext."
        )
        return True
    if not framework.is_encryption_initialized():
        print_info("Setting up encryption for sensitive data protection...")
        if not framework.initialize_encryption(master_password):
            print_error("Failed to initialize encryption. Stopping framework.")
            return False
        return True
    if master_password and not framework.is_encryption_loaded():
        if not framework.load_encryption(master_password):
            print_error("Failed to load encryption. Stopping framework.")
            return False
        return True
    if not framework.load_encryption():
        print_error("Failed to load encryption. Stopping framework.")
        return False
    return True


def _reset_master_key() -> bool:
    """Delete master-key files without starting the console or asking for the password."""
    from core.encryption_manager import EncryptionManager

    manager = EncryptionManager()
    targets = (manager.key_file, manager.salt_file, manager.config_file)
    present = [path for path in targets if os.path.exists(path)]
    if not present:
        print_info("No master key is configured. Nothing to reset.")
        return True

    print_warning("Deleting the master key. Data encrypted with it will be unreadable.")
    if not manager.reset_encryption():
        return False
    for path in present:
        print_status(f"Removed {path}")
    print_info("Restart KittySploit to choose a new master key.")
    return True


def main():
    args = parse_arguments()

    # Before framework startup: a forgotten key cannot unlock the console.
    if getattr(args, "reset_key", False):
        sys.exit(0 if _reset_master_key() else 1)

    if args.version:
        from core.config import Config

        print_info(f"KittySploit v{Config.VERSION}")
        return

    early_master_password = None
    if _should_prompt_master_password_early():
        early_master_password = _prompt_master_password_early()

    # Initialize the framework (heavy import intentionally after early master-password prompt).
    from core.framework.framework import Framework
    from core.proxy_manager import ProxyManager
    from core.session import Session
    from core.output_handler import OutputHandler
    from interfaces.command_system.command_registry import CommandRegistry

    clean_sessions = None
    if getattr(args, "clean_sessions", False):
        clean_sessions = True
    elif getattr(args, "durable_sessions", False):
        clean_sessions = False
    framework = Framework(clean_sessions=clean_sessions)

    # Check charter acceptance for all modes except --version
    if not framework.check_charter_acceptance():
        print_info("FIRST STARTUP OF KITTYSPLOIT")
        if not framework.prompt_charter_acceptance():
            print_error("[!] Charter not accepted. Stopping framework.")
            return

    # Unlock master key BEFORE restoring durable sessions / auto-starting listeners
    # (and before Zig install noise), so encrypted host/session fields decrypt cleanly.
    if not _ensure_encryption_unlocked(framework, master_password=early_master_password):
        return
    try:
        framework.complete_sensitive_startup()
    except Exception as exc:
        print_warning(f"Post-encryption session restore skipped: {exc}")

    # Zig is only required for payload compilation; check on-demand unless opted in.
    command_name = str(getattr(args, "command", "") or "").lower()
    zig_opt_in = os.environ.get("KITTYSPLOIT_STARTUP_ZIG", "").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )
    skip_zig_startup_check = command_name in ("agent", "scanner") or not zig_opt_in
    if not skip_zig_startup_check:
        try:
            from core.lib.compiler.zig_installer import install_zig_if_needed
            print_status("Checking Zig compiler installation...")
            if install_zig_if_needed():
                print_success("Zig compiler is ready!")
            else:
                print_warning("Zig compiler installation failed or was cancelled.")
                print_info("Zig will be automatically installed when needed, or you can install it manually.")
        except Exception as e:
            print_warning(f"Could not check Zig compiler installation: {e}")
            print_info("Zig will be automatically installed when needed.")

    # Start the RPC server if requested
    if args.rpc:
        try:
            api_key = _resolve_server_api_key(getattr(args, "api_key", None))
            if not api_key:
                print_error("RPC server requires --api-key or KITTYSPLOIT_API_KEY environment variable.")
                return
            ssl_context = _resolve_server_ssl_context(args)
            from interfaces.server_tls import service_scheme

            scheme = service_scheme(ssl_context)
            print_success(f"Starting RPC server on {scheme}://{args.rpc_host}:{args.rpc_port}...")
            from interfaces.rpc_server import RpcServer

            rpc_server = RpcServer(
                framework,
                host=args.rpc_host,
                port=args.rpc_port,
                api_key=api_key,
                ssl_context=ssl_context,
            )
            rpc_server.start()
            _serve_until_stopped(rpc_server, "RPC server")
            return
        except ImportError:
            print_error("Error: RPC server module not found")
            return
        except Exception as e:
            print_error(f"Error starting RPC server: {str(e)}")
            return

    # Start the API server if requested
    if args.api:
        try:
            api_key = _resolve_server_api_key(getattr(args, "api_key", None))
            if not api_key:
                print_error("API server requires --api-key or KITTYSPLOIT_API_KEY environment variable.")
                return
            ssl_context = _resolve_server_ssl_context(args)
            from interfaces.server_tls import service_scheme

            scheme = service_scheme(ssl_context)
            print_success(f"Starting API server on {scheme}://{args.api_host}:{args.api_port}...")
            print_info(f"Cluster node API: {scheme}://{args.api_host}:{args.api_port}/api/node/status")
            from interfaces.api_server import ApiServer

            api_server = ApiServer(
                framework,
                host=args.api_host,
                port=args.api_port,
                api_key=api_key,
                ssl_context=ssl_context,
            )
            api_server.start()
            _serve_until_stopped(api_server, "API server")
            return
        except ImportError:
            print_error("Error: API server module not found")
            return
        except Exception as e:
            print_error(f"Error starting API server: {str(e)}")
            return

    if getattr(args, "telegram", False):
        try:
            from interfaces.telegram_bot import start_telegram_service

            dangerous = bool(getattr(args, "telegram_dangerous_consent", False)) or (
                os.environ.get("KITTYSPLOIT_TELEGRAM_DANGEROUS_CONSENT", "").strip().lower()
                in ("1", "true", "yes", "on")
            )
            service = start_telegram_service(
                framework,
                bot_token=getattr(args, "telegram_token", "") or "",
                allowed_chat_ids=getattr(args, "telegram_chat_ids", None),
                dangerous_consent=dangerous,
            )
            framework._telegram_console = {"service": service, "started_at": time.time()}
            print_success("Telegram bot started (headless). Send /help from an authorized chat.")
            print_info("SSH persistence: run this command inside tmux/screen/systemd.")
            _serve_until_stopped(service, "Telegram bot")
            return
        except ValueError as exc:
            print_error(str(exc))
            return
        except Exception as exc:
            print_error(f"Error starting Telegram bot: {exc}")
            return

    # Direct command mode (e.g. kittysploit agent target.com)
    if args.command:
        session = Session()
        output_handler = OutputHandler()
        command_registry = CommandRegistry(framework, session, output_handler)
        setattr(framework, "_command_user_error_shown", False)
        ok = command_registry.execute_command(args.command, args.command_args, framework=framework)
        if not ok and not getattr(framework, "_command_user_error_shown", False):
            print_error(f"Command '{args.command}' failed")
        return

    # Mode CLI interactif
    if not args.module:
        from interfaces.cli import CLI

        quiet = bool(args.quiet)
        auto_started_proxy = False
        proxy_manager = None

        if args.proxy:
            proxy_manager = getattr(framework, 'proxy_manager', None)
            if proxy_manager is None:
                proxy_manager = ProxyManager(verbose=args.proxy_verbose)
                framework.proxy_manager = proxy_manager
            else:
                proxy_manager.verbose = bool(args.proxy_verbose)

            if proxy_manager.is_running:
                print_warning(
                    f"Proxy is already running on {proxy_manager.proxy_host}:{proxy_manager.proxy_port} ({proxy_manager.mode.upper()})"
                )
            else:
                if not proxy_manager.start(
                    args.proxy_host,
                    args.proxy_port,
                    mode=args.proxy_mode,
                    socks_username=args.proxy_socks_user,
                    socks_password=args.proxy_socks_pass
                ):
                    print_error("Failed to start integrated proxy. Aborting interactive CLI startup.")
                    return
                auto_started_proxy = True
                print_success(
                    f"Integrated {args.proxy_mode.upper()} proxy started on {args.proxy_host}:{args.proxy_port}"
                )

        cli = CLI(framework, quiet)
        try:
            cli.start()
        finally:
            graceful_shutdown(framework)
            if auto_started_proxy and proxy_manager and proxy_manager.is_running:
                proxy_manager.stop()
                print_info("Integrated proxy stopped.")
        return

    # Non-interactive mode with a specified module
    try:
        module = framework.load_module(args.module)

        # Set the options if provided
        if args.options:
            options = args.options.split(',')
            for option in options:
                if '=' in option:
                    key, value = option.split('=', 1)
                    module.set_option(key.strip(), value.strip())

        # Execute the module if requested
        if args.execute:
            if not module.check_options():
                print_error("Error: Missing required options. Use interactive mode to see which options are required.")
                return

            result = module.run()
            if result:
                print_success("Module execution completed successfully.")
            else:
                print_error("Module execution failed.")

    except Exception as e:
        print_error(f"Error: {str(e)}")
