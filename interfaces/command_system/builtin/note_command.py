#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Notes command — workspace-scoped findings and scratch pad."""

import argparse
import json

from interfaces.command_system.base_command import BaseCommand
from core.output_handler import print_info, print_success, print_error, print_warning, print_table


class NoteCommand(BaseCommand):
    """Manage notes in the current workspace."""

    @property
    def name(self) -> str:
        return "note"

    @property
    def aliases(self) -> list:
        return ["notes"]

    @property
    def description(self) -> str:
        return "Manage notes and findings in the database"

    @property
    def usage(self) -> str:
        return "notes [--list] [--add] [--delete] [--info] [--search]"

    def _resolve_workspace(self, session):
        from core.models.models import Workspace

        name = "default"
        if hasattr(self.framework, "get_current_workspace_name"):
            name = self.framework.get_current_workspace_name() or name
        elif hasattr(self.framework, "workspace_manager"):
            current = self.framework.workspace_manager.get_current_workspace()
            if current is not None:
                name = current.name
        workspace = session.query(Workspace).filter(Workspace.name == name).first()
        if not workspace:
            print_error(f"Workspace {name!r} not found")
            return None
        return workspace

    @staticmethod
    def _fmt_date(dt, with_time: bool = False) -> str:
        if not dt:
            return "Unknown"
        if with_time:
            return dt.strftime("%d/%m/%Y %H:%M:%S")
        return dt.strftime("%d/%m/%Y")

    @staticmethod
    def _content_preview(content: str, max_length: int = 48) -> str:
        if not content:
            return ""
        text = " ".join(content.split())
        if len(text) <= max_length:
            return text
        return text[: max_length - 3] + "..."

    def __init__(self, framework, session, output_handler):
        super().__init__(framework, session, output_handler)
        self.parser = self._create_parser()

    def _create_parser(self) -> argparse.ArgumentParser:
        parser = argparse.ArgumentParser(description=self.description)
        parser.add_argument("--list", "-l", action="store_true", help="List notes")
        parser.add_argument("--add", "-a", action="store_true", help="Add a note")
        parser.add_argument("--title", "-t", help="Note title (with --add)")
        parser.add_argument("--content", "-c", default="", help="Note body (with --add)")
        parser.add_argument(
            "--category",
            default="general",
            choices=["recon", "exploit", "post", "general", "other"],
            help="Note category (with --add)",
        )
        parser.add_argument("--host", type=int, default=None, help="Link note to host ID")
        parser.add_argument("--delete", "-d", dest="delete_id", type=int, help="Delete note by ID")
        parser.add_argument("--info", "-i", dest="info_id", type=int, help="Show note details")
        parser.add_argument("--search", "-s", dest="search_term", help="Search notes")
        parser.add_argument("--limit", type=int, default=50, help="Max results")
        parser.add_argument("--json", action="store_true", help="JSON output")
        return parser

    def execute(self, args, **kwargs) -> bool:
        try:
            parsed_args = self.parser.parse_args(args)
        except SystemExit:
            return True

        if not hasattr(self.framework, "get_db_session"):
            print_error("Database not available")
            return False

        session = self.framework.get_db_session()

        if parsed_args.add:
            return self._add_note(session, parsed_args)
        if parsed_args.delete_id is not None:
            return self._delete_note(session, parsed_args.delete_id)
        if parsed_args.info_id is not None:
            return self._show_note_info(session, parsed_args.info_id)
        if parsed_args.search_term:
            return self._search_notes(session, parsed_args)
        return self._list_notes(session, parsed_args)

    def _add_note(self, session, parsed_args) -> bool:
        from core.models.models import Note, Host

        workspace = self._resolve_workspace(session)
        if workspace is None:
            return False

        title = (parsed_args.title or "").strip()
        if not title:
            print_error("Title is required (use --title)")
            return False

        host_id = parsed_args.host
        if host_id is not None:
            host = (
                session.query(Host)
                .filter(Host.id == host_id, Host.workspace_id == workspace.id)
                .first()
            )
            if not host:
                print_error(f"Host with ID {host_id} not found in this workspace")
                return False

        existing = (
            session.query(Note)
            .filter(Note.workspace_id == workspace.id, Note.title == title)
            .first()
        )
        if existing:
            print_warning(f"Note {title!r} already exists (ID: {existing.id})")
            return True

        note = Note(
            workspace_id=workspace.id,
            title=title,
            content=parsed_args.content or "",
            category=parsed_args.category,
            host_id=host_id,
        )
        session.add(note)
        session.commit()
        print_success(f"Added note {title!r} (ID: {note.id})")
        return True

    def _list_notes(self, session, parsed_args) -> bool:
        from core.models.models import Note

        workspace = self._resolve_workspace(session)
        if workspace is None:
            return False

        notes = (
            session.query(Note)
            .filter(Note.workspace_id == workspace.id)
            .order_by(Note.updated_at.desc())
            .limit(parsed_args.limit)
            .all()
        )

        if not notes:
            print_info("No notes found in database")
            return True

        if parsed_args.json:
            print(
                json.dumps(
                    [
                        {
                            **n.to_dict(),
                            "preview": self._content_preview(n.content or ""),
                        }
                        for n in notes
                    ],
                    indent=2,
                )
            )
        else:
            headers = ["ID", "Title", "Category", "Preview", "Updated"]
            rows = [
                [
                    str(n.id),
                    (n.title[:37] + "...") if len(n.title) > 40 else n.title,
                    n.category or "general",
                    self._content_preview(n.content or ""),
                    self._fmt_date(n.updated_at),
                ]
                for n in notes
            ]
            print_table(headers, rows)
            print_info(f"Found {len(notes)} notes")

        return True

    def _search_notes(self, session, parsed_args) -> bool:
        from core.models.models import Note
        from sqlalchemy import or_

        workspace = self._resolve_workspace(session)
        if workspace is None:
            return False

        term = f"%{parsed_args.search_term.lower()}%"
        notes = (
            session.query(Note)
            .filter(
                Note.workspace_id == workspace.id,
                or_(
                    Note.title.ilike(term),
                    Note.content.ilike(term),
                    Note.category.ilike(term),
                ),
            )
            .order_by(Note.updated_at.desc())
            .limit(parsed_args.limit)
            .all()
        )

        if not notes:
            print_info(f"No notes matching {parsed_args.search_term!r}")
            return True

        parsed_args.json = getattr(parsed_args, "json", False)
        return self._render_note_results(notes, parsed_args, f"matching {parsed_args.search_term!r}")

    def _render_note_results(self, notes, parsed_args, label: str) -> bool:
        if parsed_args.json:
            print(json.dumps([n.to_dict() for n in notes], indent=2))
        else:
            headers = ["ID", "Title", "Category", "Preview", "Updated"]
            rows = [
                [
                    str(n.id),
                    n.title,
                    n.category or "general",
                    self._content_preview(n.content or ""),
                    self._fmt_date(n.updated_at),
                ]
                for n in notes
            ]
            print_table(headers, rows)
            print_info(f"Found {len(notes)} notes {label}")
        return True

    def _delete_note(self, session, note_id: int) -> bool:
        from core.models.models import Note

        workspace = self._resolve_workspace(session)
        if workspace is None:
            return False

        note = (
            session.query(Note)
            .filter(Note.id == note_id, Note.workspace_id == workspace.id)
            .first()
        )
        if not note:
            print_error(f"Note with ID {note_id} not found in this workspace")
            return False

        session.delete(note)
        session.commit()
        print_success(f"Deleted note {note.title!r} (ID: {note_id})")
        return True

    def _show_note_info(self, session, note_id: int) -> bool:
        from core.models.models import Note

        workspace = self._resolve_workspace(session)
        if workspace is None:
            return False

        note = (
            session.query(Note)
            .filter(Note.id == note_id, Note.workspace_id == workspace.id)
            .first()
        )
        if not note:
            print_error(f"Note with ID {note_id} not found in this workspace")
            return False

        print_info(f"Note — ID {note_id}")
        print_info("=" * 50)
        print_info(f"Title: {note.title}")
        print_info(f"Category: {note.category or 'general'}")
        if note.host_id:
            print_info(f"Host ID: {note.host_id}")
        print_info(f"Created: {self._fmt_date(note.created_at, with_time=True)}")
        print_info(f"Updated: {self._fmt_date(note.updated_at, with_time=True)}")
        if note.content:
            print_info("\nContent:")
            print_info(note.content)
        return True