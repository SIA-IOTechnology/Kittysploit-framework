#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""List GridFS buckets and file metadata across MongoDB databases."""

from kittysploit import *
from lib.protocols.mongodb.mongodb_client import MongoDBClient


class Module(Post, MongoDBClient):
    __info__ = {
        "name": "MongoDB GridFS Inventory",
        "description": "Find fs.files / GridFS collections and list recent file metadata",
        "author": "KittySploit Team",
        "session_type": SessionType.MONGODB,
        "tags": ["mongodb", "gridfs", "gather", "loot", "post"],
        "agent": {"risk": "intrusive", "approval_required": True, "produces": ["loot"]},
    }

    database = OptString("", "Single database (empty = all)", False)
    max_files = OptInteger(25, "Max file documents per bucket", False)

    def run(self):
        databases = self.list_databases()
        db_filter = str(self.database or "").strip()
        if db_filter:
            databases = [db for db in databases if db == db_filter]
        limit = max(1, int(self.max_files or 25))

        print_info("=" * 80)
        print_status("GridFS inventory")
        found = 0
        conn = self.get_mongodb_connection()
        for db_name in databases:
            for coll in self.list_collections(db_name):
                if not (coll.endswith(".files") or coll == "fs.files"):
                    continue
                bucket = coll.replace(".files", "").replace("fs.files", "fs")
                print_info(f"\n  {db_name}.{coll} (bucket={bucket or 'fs'})")
                try:
                    cursor = conn[db_name][coll].find({}, {"filename": 1, "length": 1, "uploadDate": 1}).limit(limit)
                    for doc in cursor:
                        found += 1
                        print_info(
                            f"    - {doc.get('filename', doc.get('_id'))} "
                            f"len={doc.get('length')} date={doc.get('uploadDate')}"
                        )
                except Exception as exc:
                    print_warning(f"    read error: {exc}")

        print_info("=" * 80)
        if found:
            print_success(f"Listed {found} GridFS file record(s)")
        else:
            print_warning("No GridFS *.files collections found")
        return True