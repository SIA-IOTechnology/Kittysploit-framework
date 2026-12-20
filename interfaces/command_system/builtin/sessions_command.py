#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Sessions command implementation
"""

import time
from datetime import datetime
from interfaces.command_system.base_command import BaseCommand
from core.output_handler import print_info, print_success, print_error, print_warning

class SessionsCommand(BaseCommand):
    """Command to manage sessions"""
    
    @property
    def name(self) -> str:
        return "sessions"
    
    @property
    def description(self) -> str:
        return "Manage active sessions (list, access, kill)"
    
    @property
    def usage(self) -> str:
        return "sessions [list|access|interact|run|kill|help] [session_id]"
    
    @property
    def help_text(self) -> str:
        return f"""
{self.description}

Usage: {self.usage}

This command allows you to manage active sessions in the framework.

Subcommands:
    list                    List all active sessions (default)
    access <session_id>     Access/view information about a specific session
    interact <session_id>   Create shell and interact with a session
    run -c <command>        Run a command on selected sessions (parallel)
    kill <session_id>       Terminate a specific session
    kill all                Terminate all sessions
    help                    Show this help message

Examples:
    sessions                # List all sessions
    sessions list           # List all sessions
    sessions access abc123  # View session information
    sessions interact abc123 # Create shell and interact with session
    sessions kill abc123    # Kill session with ID abc123
    sessions kill all       # Kill all sessions
    sessions run -a -c whoami           # Run command on all sessions
    sessions run -i <id> -c sysinfo       # Run on one session
    sessions help           # Show this help message

Session Types:
    - Standard sessions: Regular exploit sessions
    - Browser sessions: Browser-based sessions for web exploitation
        """
    
    def execute(self, args, **kwargs) -> bool:
        """Execute the sessions command"""
        if not args:
            # Default to list if no arguments
            return self._list_sessions()
        
        subcommand = args[0].lower()
        
        try:
            if subcommand == "list":
                return self._list_sessions()
            elif subcommand == "access":
                if len(args) < 2:
                    print_error("Session ID required for access command")
                    print_info("Usage: sessions access <session_id>")
                    return False
                return self._access_session(args[1])
            elif subcommand == "interact":
                if len(args) < 2:
                    print_error("Session ID required for interact command")
                    print_info("Usage: sessions interact <session_id>")
                    return False
                return self._interact_session(args[1])
            elif subcommand == "run":
                return self._run_on_sessions(args[1:])
            elif subcommand == "kill":
                if len(args) < 2:
                    print_error("Session ID required for kill command")
                    print_info("Usage: sessions kill <session_id>")
                    return False
                return self._kill_session(args[1])
            elif subcommand == "help":
                return self._show_help()
            else:
                print_error(f"Unknown subcommand: {subcommand}")
                print_info("Available subcommands: list, access, interact, kill, help")
                return False
                
        except Exception as e:
            print_error(f"Error executing sessions command: {str(e)}")
            return False
    
    def _list_sessions(self) -> bool:
        """List all active sessions"""
        try:
            # Get session manager from framework
            if not hasattr(self.framework, 'session_manager'):
                print_error("Session manager not available")
                return False
            
            session_manager = self.framework.session_manager
            all_sessions = session_manager.get_all_sessions()
            
            standard_sessions = all_sessions.get('standard', [])
            browser_sessions = all_sessions.get('browser', [])
            
            if not standard_sessions and not browser_sessions:
                print_info("No active sessions found")
                return True
            
            print_info("Active Sessions:")
            print_info("=" * 80)
            
            # Display standard sessions
            if standard_sessions:
                print_info(f"\n[STANDARD SESSIONS] ({len(standard_sessions)} sessions)")
                print_info("-" * 80)
                print_info(f"{'ID':<36} {'Host':<18} {'Type':<12} {'Implant':<16} {'Status'}")
                print_info("-" * 80)
                
                for session in standard_sessions:
                    data = getattr(session, "data", {}) or {}
                    if not isinstance(data, dict):
                        data = {}
                    transport_state = str(data.get("transport_state") or "").lower()
                    pending = bool(data.get("pending_rebind") or data.get("durable"))
                    if transport_state == "disconnected":
                        status = "Waiting" if pending or str(session.session_type).lower() in (
                            "polling",
                            "http_polling",
                            "beacon",
                        ) else "Disconnected"
                    else:
                        status = "Active"
                    implant = str(data.get("implant_id") or data.get("client_id") or "-")[:16]
                    host = str(data.get("client_ip") or session.host or "")
                    # Avoid dumping encrypted blobs in the table
                    if host.startswith("Z0FBQUFBQ") or len(host) > 40:
                        host = str(data.get("client_ip") or "(encrypted)")[:18]
                    if len(host) > 18:
                        host = host[:15] + "..."
                    print_info(
                        f"{session.id:<36} {host:<18} {session.session_type:<12} {implant:<16} {status}"
                    )
            
            # Display browser sessions
            if browser_sessions:
                print_info(f"\n[BROWSER SESSIONS] ({len(browser_sessions)} sessions)")
                print_info("-" * 80)
                print_info(f"{'ID':<36} {'Type':<15} {'Commands':<10} {'Last Seen':<20} {'Status'}")
                print_info("-" * 80)
                
                for session in browser_sessions:
                    status = "Active" if session.get('active', True) else "Inactive"
                    commands_info = f"{session.get('commands_executed', 0)}/{session.get('commands_sent', 0)}"
                    last_seen = self._format_timestamp(session.get('last_seen', 0))
                    print_info(f"{session['id']:<36} {'browser':<15} {commands_info:<10} {last_seen:<20} {status}")
            
            print_info(f"\nTotal: {len(standard_sessions) + len(browser_sessions)} sessions")
            print_info("Use 'sessions access <id>' to interact with a session")
            print_info("Use 'sessions kill <id>' to terminate a session")

            try:
                from interfaces.command_system.builtin.assistant import (
                    AssistantContext,
                    maybe_show_assistant,
                )

                session_rows = list(standard_sessions) + list(browser_sessions)
                maybe_show_assistant(
                    self.framework,
                    AssistantContext(
                        event="sessions_list",
                        sessions=session_rows,
                    ),
                )
            except Exception:
                pass

            plugin_manager = getattr(self.framework, 'plugin_manager', None)
            metasploit_plugin = plugin_manager.get_plugin("metasploit") if plugin_manager else None
            if metasploit_plugin and getattr(metasploit_plugin, "_console_alive", lambda: False)():
                print_info("\n[METASPLOIT SESSIONS]")
                print_info("-" * 80)
                msf_output = metasploit_plugin.list_msf_sessions()
                if not msf_output.strip():
                    print_info("No active Metasploit sessions")
                else:
                    print_info("Prefix Metasploit ids with `msf:` for access/kill, e.g. `sessions access msf:1`")
            
            return True
            
        except Exception as e:
            print_error(f"Error listing sessions: {str(e)}")
            return False
    
    def _access_session(self, session_id: str) -> bool:
        """Access a specific session"""
        try:
            if not hasattr(self.framework, 'session_manager'):
                print_error("Session manager not available")
                return False
            
            session_manager = self.framework.session_manager

            if session_id.startswith("msf:"):
                plugin_manager = getattr(self.framework, 'plugin_manager', None)
                metasploit_plugin = plugin_manager.get_plugin("metasploit") if plugin_manager else None
                if metasploit_plugin is None:
                    print_error("Metasploit plugin not available")
                    return False
                target_id = session_id.split(":", 1)[1]
                output = metasploit_plugin.access_msf_session(target_id)
                if not output.strip():
                    print_warning(f"No output for Metasploit session {target_id}")
                return True
            
            # Check if it's a standard session
            standard_session = session_manager.get_session(session_id)
            if standard_session:
                print_success(f"Accessing standard session: {session_id}")
                print_info(f"Host: {standard_session.host}")
                print_info(f"Port: {standard_session.port}")
                print_info(f"Type: {standard_session.session_type}")
                print_info("Session data:")
                for key, value in standard_session.data.items():
                    self._print_session_field(key, value)
                return True
            
            # Check if it's a browser session
            browser_session = session_manager.get_browser_session(session_id)
            if browser_session:
                print_success(f"Accessing browser session: {session_id}")
                print_info(f"Type: browser")
                print_info(f"Commands executed: {browser_session.get('commands_executed', 0)}")
                print_info(f"Commands sent: {browser_session.get('commands_sent', 0)}")
                print_info(f"First seen: {self._format_timestamp(browser_session.get('first_seen', 0))}")
                print_info(f"Last seen: {self._format_timestamp(browser_session.get('last_seen', 0))}")
                print_info("Session info:")
                for key, value in browser_session.get('info', {}).items():
                    self._print_session_field(key, value)
                return True
            
            print_error(f"Session not found: {session_id}")
            print_info("Use 'sessions list' to see available sessions")
            return False
            
        except Exception as e:
            print_error(f"Error accessing session: {str(e)}")
            return False
    
    def _interact_session(self, session_id: str) -> bool:
        """Interact with a session by creating and switching to appropriate shell"""
        try:
            if not hasattr(self.framework, 'shell_manager'):
                print_error("Shell manager not available")
                return False

            if session_id.startswith("msf:"):
                plugin_manager = getattr(self.framework, 'plugin_manager', None)
                metasploit_plugin = plugin_manager.get_plugin("metasploit") if plugin_manager else None
                if metasploit_plugin is None:
                    print_error("Metasploit plugin not available")
                    return False
                target_id = session_id.split(":", 1)[1]
                print_info("Switching interaction to the integrated Metasploit console")
                metasploit_plugin.access_msf_session(target_id)
                return metasploit_plugin._cmd_mode([], resume_only=True)
            
            # Check if session exists
            session = self.framework.session_manager.get_session(session_id)
            browser_session = self.framework.session_manager.get_browser_session(session_id)
            
            if not session and not browser_session:
                print_error(f"Session not found: {session_id}")
                print_info("Use 'sessions list' to see available sessions")
                return False
            
            # Determine session type and appropriate shell type
            if browser_session:
                session_type = "browser"
                shell_type = "javascript"
                # Check if browser server is available for JavaScript shell
                if not hasattr(self.framework, 'browser_server') or not self.framework.browser_server:
                    print_error("Browser server not available. Cannot create JavaScript shell for browser session.")
                    print_info("Start the browser server first with: browser_server start")
                    return False
            elif session and session.session_type and session.session_type.lower() == "ssh":
                session_type = "ssh"
                shell_type = "ssh"
            elif session and session.session_type and session.session_type.lower() == "android":
                session_type = "android"
                shell_type = "android"
            elif session and session.session_type and session.session_type.lower() in ("php", "webshell", "http", "https"):
                session_type = session.session_type.lower()
                shell_type = "php"
            elif session and session.session_type and session.session_type.lower() == "mysql":
                session_type = "mysql"
                shell_type = "mysql"
            elif session and session.session_type and session.session_type.lower() == "postgresql":
                session_type = "postgresql"
                shell_type = "postgresql"
            elif session and session.session_type and session.session_type.lower() == "redis":
                session_type = "redis"
                shell_type = "redis"
            elif session and session.session_type and session.session_type.lower() == "ldap":
                session_type = "ldap"
                shell_type = "ldap"
            elif session and session.session_type and session.session_type.lower() == "mongodb":
                session_type = "mongodb"
                shell_type = "mongodb"
            elif session and session.session_type and session.session_type.lower() == "elasticsearch":
                session_type = "elasticsearch"
                shell_type = "elasticsearch"
            elif session and session.session_type and session.session_type.lower() == "mssql":
                session_type = "mssql"
                shell_type = "mssql"
            elif session and session.session_type and session.session_type.lower() == "ftp":
                session_type = "ftp"
                shell_type = "ftp"
            elif session and session.session_type and session.session_type.lower() == "aws":
                session_type = "aws"
                # Check if it's a command executor or interactive shell
                session_data = session.data if hasattr(session, 'data') else {}
                if session_data and session_data.get('command_executor'):
                    shell_type = "aws_sqs_command"
                else:
                    shell_type = "aws_sqs"
            elif session and session.session_type and session.session_type.lower() == "email":
                session_type = "email"
                shell_type = "email"
            elif session and session.session_type and session.session_type.lower() == "gcp_api":
                session_type = "gcp_api"
                shell_type = "gcp_api"
            elif session and session.session_type and session.session_type.lower() == "gcp_compute_ssh":
                session_type = "gcp_compute_ssh"
                shell_type = "gcp_compute_ssh"
            elif session and session.session_type and session.session_type.lower() == "azure_run_command":
                session_type = "azure_run_command"
                shell_type = "azure_run_command"
            elif session and session.session_type and session.session_type.lower() == "kubernetes":
                session_type = "kubernetes"
                shell_type = "kubernetes"
            elif session and session.session_type and session.session_type.lower() == "cicd":
                session_type = "cicd"
                shell_type = "cicd"
            elif session and session.session_type and session.session_type.lower() == "ble":
                session_type = "ble"
                shell_type = "ble"
            elif session and session.session_type and session.session_type.lower() == "http_cmd":
                session_type = "http_cmd"
                shell_type = "http_cmd"
            elif session and session.session_type and session.session_type.lower() == "polling":
                session_type = "polling"
                shell_type = "polling"
            elif session and session.session_type and session.session_type.lower() == "winrm":
                session_type = "winrm"
                shell_type = "winrm"
            elif session and session.session_type and session.session_type.lower() == "smb":
                session_type = "smb"
                shell_type = "smb"
            elif session and session.session_type and session.session_type.lower() == "s7comm":
                session_type = "s7comm"
                shell_type = "s7comm"
            elif session and session.session_type and session.session_type.lower() == "modbus":
                session_type = "modbus"
                shell_type = "modbus"
            elif session and session.session_type and session.session_type.lower() == "enip":
                session_type = "enip"
                shell_type = "enip"
            elif session and session.session_type and session.session_type.lower() == "fins":
                session_type = "fins"
                shell_type = "fins"
            elif session and session.session_type and session.session_type.lower() == "slmp":
                session_type = "slmp"
                shell_type = "slmp"
            elif session and session.session_type and session.session_type.lower() == "opcua":
                session_type = "opcua"
                shell_type = "opcua"
            elif session and session.session_type and session.session_type.lower() == "quic":
                session_type = "quic"
                shell_type = "quic"
            else:
                session_type = "standard"
                shell_type = "classic"
            
            # Check if shell already exists
            existing_shell = self.framework.shell_manager.get_shell(session_id)
            if existing_shell:
                print_info(f"Shell already exists for session {session_id}")
                if getattr(existing_shell, "shell_name", "") == "classic":
                    existing_shell._refresh_connection()
                    existing_shell._normalize_connection()
                    if not existing_shell.is_session_available():
                        transport_state = (session.data or {}).get("transport_state") if session else None
                        if transport_state == "disconnected":
                            print_error(
                                "Session disconnected — wait for implant reconnect or kill this session."
                            )
                            return False
                # Polling shells must rebind to the live listener (UUID changes on restart)
                if getattr(existing_shell, "shell_name", "") == "polling":
                    if hasattr(existing_shell, "rebind_listener"):
                        if not existing_shell.rebind_listener():
                            print_warning(
                                "No live HTTP polling listener bound — start/run the listener, then retry."
                            )
                # Switch to existing shell
                success = self.framework.shell_manager.switch_shell(session_id)
                if success:
                    print_success(f"Switched to existing {shell_type} shell for session {session_id}")
                    # Start interactive session
                    return self._start_interactive_session(session_id)
                else:
                    print_error(f"Failed to switch to existing shell for session {session_id}")
                    return False
            
            # Get browser server if available
            browser_server = None
            if hasattr(self.framework, 'browser_server') and self.framework.browser_server:
                browser_server = self.framework.browser_server
            
            # Create new shell
            shell = self.framework.shell_manager.create_shell(
                session_id=session_id,
                shell_type=shell_type,
                session_type=session_type,
                browser_server=browser_server,
                framework=self.framework
            )
            
            if not shell:
                print_error(f"Failed to create {shell_type} shell for session {session_id}")
                return False
            
            # Switch to the new shell
            success = self.framework.shell_manager.switch_shell(session_id)
            if success:
                print_success(f"Created and switched to {shell_type} shell for session {session_id}")
                print_info(f"Shell prompt: {shell.get_prompt()}")
                print_info("You can now execute commands in this shell")
                
                # Start interactive session
                return self._start_interactive_session(session_id)
            else:
                print_error(f"Failed to switch to shell for session {session_id}")
                return False
                
        except Exception as e:
            print_error(f"Error interacting with session: {str(e)}")
            return False
    
    def _start_interactive_session(self, session_id: str) -> bool:
        """Start an interactive session with the shell"""
        try:
            shell = self.framework.shell_manager.get_shell(session_id)
            if not shell:
                print_error(f"No shell found for session {session_id}")
                return False
            
            print_info("Starting interactive session...")
            print_info("Type 'exit', 'back' or 'background' to return to main shell (session remains active), 'help' for shell commands")
            print_info("-" * 50)

            if getattr(shell, "shell_name", "") == "classic":
                shell._refresh_connection()
                shell._normalize_connection()
                if not shell.is_session_available():
                    print_error(
                        "Session disconnected — wait for implant reconnect or kill this session."
                    )
                    return False
                if hasattr(shell, "prepare_interactive_session"):
                    shell.prepare_interactive_session()

            # SSH needs a persistent PTY channel for stateful workflows (su/sudo/cd/export).
            if getattr(shell, "shell_name", "") == "ssh" and hasattr(shell, "start_interactive_shell_loop"):
                print_info("Using persistent SSH PTY mode for this interactive session.")
                return bool(shell.start_interactive_shell_loop())

            # Classic reverse shells: raw PTY/ConPTY relay when supported.
            if (
                getattr(shell, "shell_name", "") == "classic"
                and hasattr(shell, "start_interactive_shell_loop")
                and hasattr(shell, "supports_pty_mode")
                and shell.supports_pty_mode()
            ):
                print_info("Using persistent PTY mode for this interactive session (Ctrl+C remote, Ctrl+] or back/background/exit + Enter to return).")
                if shell.start_interactive_shell_loop():
                    return True
                print_warning(
                    "PTY mode failed or stayed silent — falling back to line-by-line shell. "
                    "Type 'back' to leave; re-run the exploit after restarting KittySploit if commands hang."
                )
            
            while True:
                try:
                    # Check if shell connection is still active (for SSH shells)
                    if hasattr(shell, 'is_connected') and not shell.is_connected:
                        print_error("SSH connection lost. Exiting interactive session...")
                        break
                    if getattr(shell, "shell_name", "") == "classic" and hasattr(shell, "is_session_available"):
                        if not shell.is_session_available():
                            print_error("Remote session disconnected. Exiting interactive session...")
                            break
                    
                    # Get shell prompt
                    prompt = shell.get_prompt()
                    command = input(prompt)
                    
                    if not command.strip():
                        continue
                    
                    # Handle special commands
                    if command.lower() in ['exit', 'back', 'background']:
                        print_info("Returning to main shell (session remains active)...")
                        break
                    elif command.lower() == 'help':
                        # Use shell's built-in help command if available
                        result = shell.execute_command('help')
                        if result.get('output'):
                            print_info(result['output'])
                        elif result.get('error'):
                            print_error(result['error'])
                        else:
                            # Fallback to simple help
                            self._show_shell_help(shell)
                        continue
                    
                    # Execute command in shell
                    result = shell.execute_command(command)
                    
                    # Check if result indicates interactive shell should start (check BEFORE displaying output)
                    if result and isinstance(result, dict) and result.get('interactive_shell'):
                        if hasattr(shell, 'start_interactive_shell_loop'):
                            # Don't display the output message, just start the loop directly
                            shell.start_interactive_shell_loop()
                            continue
                        else:
                            print_warning("[DEBUG] Shell does not have start_interactive_shell_loop method")
                    elif result and isinstance(result, dict):
                        # Debug: check if result is a dict but doesn't have interactive_shell flag
                        if command.lower() == 'shell' and 'interactive_shell' not in result:
                            print_warning(f"[DEBUG] Shell command returned result without interactive_shell flag: {list(result.keys())}")
                    
                    # Display output (only if not starting interactive shell)
                    if result and result.get('output'):
                        output = result['output']
                        # Ensure output ends with newline if it doesn't already
                        if output and not output.endswith('\n'):
                            output += '\n'
                        print_info(output)
                    
                    if result and result.get('error'):
                        error_msg = result['error']
                        print_error(error_msg)
                        
                        # Check if error indicates connection lost (SSH, socket, etc.)
                        connection_lost_indicators = [
                            '10054',  # Windows: connection reset by peer
                            '10053',  # Windows: connection aborted
                            'Socket exception',
                            'connexion existante a dû être fermée',
                            'connection closed',
                            'Connection closed',
                            'Connection reset',
                            'connection reset',
                            'connection lost or no response',
                            'remote session disconnected',
                            'brokenpipe',
                            'session disconnected',
                            'SSH execution error',
                            'Socket connection is closed',
                            'Connection closed by remote',
                            'Connection closed by remote host',
                            'Not connected to SSH server'
                        ]
                        
                        # Check if error contains any connection lost indicator
                        error_lower = error_msg.lower()
                        if any(indicator.lower() in error_lower for indicator in connection_lost_indicators):
                            print_error("Connection lost. Exiting interactive session...")
                            # Mark shell as inactive if possible
                            if hasattr(shell, 'disconnect'):
                                try:
                                    shell.disconnect()
                                except:
                                    pass
                            if hasattr(shell, 'deactivate'):
                                try:
                                    shell.deactivate()
                                except:
                                    pass
                            break
                    
                    # Check if shell is still active
                    if not shell.is_active:
                        print_error("Shell has been deactivated")
                        break
                        
                except KeyboardInterrupt:
                    print_info("\nReturning to main shell (session remains active)...")
                    break
                except EOFError:
                    print_info("\nReturning to main shell (session remains active)...")
                    break
                except Exception as e:
                    print_error(f"Error executing command: {str(e)}")
                    continue
            
            return True
            
        except Exception as e:
            print_error(f"Error starting interactive session: {str(e)}")
            return False
    
    def _show_shell_help(self, shell):
        """Show help for the specific shell"""
        try:
            if hasattr(shell, 'get_available_commands'):
                commands = shell.get_available_commands()
                print_info(f"Available commands for {shell.shell_name} shell:")
                print_info("-" * 40)
                for cmd in sorted(commands):
                    print_info(f"  {cmd}")
                print_info("-" * 40)
                print_info("Special commands: exit/back/background (return to main shell, session remains active), help")
            else:
                print_info("No command help available for this shell")
        except Exception as e:
            print_error(f"Error showing shell help: {str(e)}")
    
    def _cleanup_session_transport(self, session_id: str) -> None:
        """Close listener transport and remove the associated shell."""
        session = None
        if hasattr(self.framework, "session_manager"):
            session = self.framework.session_manager.get_session(session_id)
        if session:
            listener_id = (session.data or {}).get("listener_id")
            listener = (getattr(self.framework, "active_listeners", None) or {}).get(listener_id)
            if listener and hasattr(listener, "remove_session_connection"):
                listener.remove_session_connection(session_id)
        if hasattr(self.framework, "shell_manager"):
            self.framework.shell_manager.remove_shell(session_id)

    def _cleanup_ics_session(self, session_id: str) -> None:
        """Close live ICS protocol clients stored outside the session manager."""
        registry = getattr(self.framework, "_ics_session_clients", None) or {}
        client = registry.pop(session_id, None)
        if client and hasattr(client, "close"):
            try:
                client.close()
            except Exception:
                pass
        if hasattr(self.framework, "shell_manager"):
            self.framework.shell_manager.remove_shell(session_id)

    def _kill_session(self, session_id: str) -> bool:
        """Kill a specific session or all sessions"""
        try:
            if not hasattr(self.framework, 'session_manager'):
                print_error("Session manager not available")
                return False
            
            session_manager = self.framework.session_manager

            if session_id.lower().startswith("msf:"):
                plugin_manager = getattr(self.framework, 'plugin_manager', None)
                metasploit_plugin = plugin_manager.get_plugin("metasploit") if plugin_manager else None
                if metasploit_plugin is None:
                    print_error("Metasploit plugin not available")
                    return False
                target_id = session_id.split(":", 1)[1]
                if metasploit_plugin.kill_msf_session(target_id):
                    print_success(f"Metasploit session killed: {target_id}")
                    return True
                print_error(f"Failed to kill Metasploit session: {target_id}")
                return False
            
            if session_id.lower() == "all":
                return self._kill_all_sessions(session_manager)
            
            # Try to kill standard session
            self._cleanup_session_transport(session_id)
            self._cleanup_ics_session(session_id)
            # Beacon: clear pending C2 tasks so they don't resurrect on restart
            active = getattr(self.framework, "active_listeners", None) or {}
            for listener in active.values():
                if hasattr(listener, "retire_beacon_session"):
                    try:
                        listener.retire_beacon_session(session_id, remove=False)
                    except Exception:
                        pass
            try:
                from lib.c2.ops_log import get_ops_log

                get_ops_log(self.framework).kill_pending_for_session(session_id)
            except Exception:
                pass
            if session_manager.remove_session(session_id):
                print_success(f"Standard session killed: {session_id}")
                return True
            
            # Try to kill browser session
            if session_manager.remove_browser_session(session_id):
                print_success(f"Browser session killed: {session_id}")
                return True
            
            print_error(f"Session not found: {session_id}")
            print_info("Use 'sessions list' to see available sessions")
            return False
            
        except Exception as e:
            print_error(f"Error killing session: {str(e)}")
            return False
    
    def _kill_all_sessions(self, session_manager) -> bool:
        """Kill all sessions"""
        try:
            all_sessions = session_manager.get_all_sessions()
            standard_sessions = all_sessions.get('standard', [])
            browser_sessions = all_sessions.get('browser', [])
            
            total_sessions = len(standard_sessions) + len(browser_sessions)
            
            if total_sessions == 0:
                print_info("No sessions to kill")
                return True
            
            # Confirm before killing all sessions
            print_warning(f"This will kill {total_sessions} sessions:")
            print_info(f"  - {len(standard_sessions)} standard sessions")
            print_info(f"  - {len(browser_sessions)} browser sessions")
            
            # For now, we'll proceed without confirmation
            # In a real implementation, you might want to add confirmation
            
            killed_count = 0
            
            # Kill standard sessions
            for session in standard_sessions[:]:  # Copy list to avoid modification during iteration
                self._cleanup_ics_session(session.id)
                self._cleanup_session_transport(session.id)
                active = getattr(self.framework, "active_listeners", None) or {}
                for listener in active.values():
                    if hasattr(listener, "retire_beacon_session"):
                        try:
                            listener.retire_beacon_session(session.id, remove=False)
                        except Exception:
                            pass
                try:
                    from lib.c2.ops_log import get_ops_log

                    get_ops_log(self.framework).kill_pending_for_session(session.id)
                except Exception:
                    pass
                if session_manager.remove_session(session.id):
                    killed_count += 1
                    print_success(f"Killed standard session: {session.id}")
            
            # Kill browser sessions
            for session in browser_sessions[:]:  # Copy list to avoid modification during iteration
                if session_manager.remove_browser_session(session['id']):
                    killed_count += 1
                    print_success(f"Killed browser session: {session['id']}")
            
            print_success(f"Successfully killed {killed_count} sessions")
            return True
            
        except Exception as e:
            print_error(f"Error killing all sessions: {str(e)}")
            return False

    def _run_on_sessions(self, args: list) -> bool:
        """Run a command on one or many sessions in parallel."""
        import argparse
        from core.session_job_manager import get_session_job_manager

        parser = argparse.ArgumentParser(prog="sessions run", add_help=False)
        parser.add_argument("-a", "--all", action="store_true", help="Target all active sessions")
        parser.add_argument("-i", "--id", action="append", default=[], dest="session_ids", help="Session ID (repeatable)")
        parser.add_argument("-c", "--command", required=True, help="Command to execute remotely")
        parser.add_argument("--wait", action="store_true", help="Wait for all results before returning")
        try:
            parsed = parser.parse_args(args)
        except SystemExit:
            return True

        sm = self.framework.session_manager
        targets = [sid.strip() for sid in (parsed.session_ids or []) if sid and sid.strip()]
        if parsed.all:
            targets = list(sm.sessions.keys())
        elif not targets:
            print_error("Specify -a/--all or at least one -i/--id <session_id>")
            return False

        mgr = getattr(self.framework, "session_job_manager", None) or get_session_job_manager(self.framework)
        job = mgr.run_command_on_sessions(targets, parsed.command, wait=bool(parsed.wait))

        if parsed.wait:
            for sid, result in job.results.items():
                label = sid[:8]
                if result.status == "completed":
                    print_success(f"[{label}] {result.output.strip()}")
                else:
                    print_error(f"[{label}] {result.error or result.output or result.status}")
        else:
            print_info(f"Started parallel session job {job.id[:8]} on {len(targets)} session(s)")
        return True
    
    def _print_session_field(self, key: str, value, indent: int = 2) -> None:
        """Print session metadata; nested dicts (e.g. browser_info) are shown one field per line."""
        pad = " " * indent
        if isinstance(value, dict):
            if not value:
                print_info(f"{pad}{key}: {{}}")
                return
            print_info(f"{pad}{key}:")
            for sub_key, sub_val in value.items():
                self._print_session_field(sub_key, sub_val, indent + 2)
            return
        if isinstance(value, (list, tuple)):
            if not value:
                print_info(f"{pad}{key}: []")
                return
            if all(isinstance(item, dict) for item in value):
                print_info(f"{pad}{key}:")
                for index, item in enumerate(value):
                    print_info(f"{pad}  [{index}]")
                    for sub_key, sub_val in item.items():
                        self._print_session_field(sub_key, sub_val, indent + 4)
                return
        print_info(f"{pad}{key}: {value}")

    def _format_timestamp(self, timestamp: float) -> str:
        """Format timestamp for display"""
        try:
            if timestamp == 0:
                return "Never"
            dt = datetime.fromtimestamp(timestamp)
            return dt.strftime("%Y-%m-%d %H:%M:%S")
        except:
            return "Invalid"
    
    def _show_help(self) -> bool:
        """Show detailed help for the sessions command"""
        try:
            print_info(self.help_text)
            return True
        except Exception as e:
            print_error(f"Error showing help: {str(e)}")
            return False
