#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Discover on-disk modules and build capability metadata without loading exploit code."""

import ast
import logging
import os
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence

logger = logging.getLogger(__name__)

from interfaces.command_system.builtin.agent.agent_constants import (
    EXPANDED_SURFACE_MODULE_PREFIXES,
    NOTABLE_CATALOG_KEYWORDS,
    PURE_DETECTION_PATH_MARKERS,
    STRONG_VULN_SIGNAL_PHRASES,
)
from interfaces.command_system.builtin.agent.agent_module_meta import normalize_agent_block
from interfaces.command_system.builtin.agent.metadata_chain_inference import enrich_agent_metadata

RawModuleMap = Dict[str, str]


def _catalog_progress(
    current: int,
    total: int,
    *,
    label: str,
    extra: str = "",
    enabled: bool,
    interval: int = 200,
) -> None:
    if not enabled or total <= 0:
        return
    if current != 1 and current < total and current % interval != 0:
        return
    try:
        from core.output_handler import print_progress

        print_progress(
            current,
            total,
            label=label,
            extra=(extra or "")[:48],
        )
    except Exception:
        pass


def _extract_agent_from_info_node(info_node: Any) -> Any:
    if not isinstance(info_node, ast.Dict):
        return None
    for key, value in zip(info_node.keys, info_node.values):
        if isinstance(key, ast.Constant) and str(key.value) == "agent":
            try:
                agent_raw = ast.literal_eval(value)
            except Exception:
                return None
            return normalize_agent_block(agent_raw)
    return None


def _partial_info_from_info_node(info_node: ast.Dict) -> Dict[str, Any]:
    info: Dict[str, Any] = {}
    for key, value in zip(info_node.keys, info_node.values):
        if not isinstance(key, ast.Constant):
            continue
        field = str(key.value)
        try:
            parsed = ast.literal_eval(value)
        except Exception:
            if isinstance(value, ast.Constant):
                parsed = value.value
            else:
                continue
        info[field] = parsed
    return info


class ModuleCatalogService:
    """Side-effect-free views over `modules/` for planning and ranking."""

    def __init__(self, framework) -> None:
        self.framework = framework
        self._module_catalog_cache: Optional[RawModuleMap] = None
        self._agent_meta_cache: Dict[str, Any] = {}
        self._inline_module_info: Dict[str, Any] = {}

    def _get_module_catalog(self) -> RawModuleMap:
        """Lazy in-memory cache of ``discover_modules()`` for this instance (one agent run)."""
        if self._module_catalog_cache is not None:
            return self._module_catalog_cache
        discovered = self.framework.module_loader.discover_modules()
        if isinstance(discovered, list):
            normalized: RawModuleMap = {}
            for row in discovered:
                if not isinstance(row, dict):
                    continue
                path = str(row.get("path", "")).strip()
                if not path:
                    continue
                normalized[path] = str(row.get("file_path") or path)
            self._module_catalog_cache = normalized
            self._inline_module_info = {
                str(row.get("path", "")).strip(): row.get("__info__", {})
                for row in discovered
                if isinstance(row, dict) and str(row.get("path", "")).strip()
            }
            return normalized
        self._inline_module_info = {}
        self._module_catalog_cache = discovered
        return discovered

    def _discover_campaign_catalog_paths(self, expanded: bool = False) -> RawModuleMap:
        """Scanner-oriented discovery without walking unrelated module trees."""
        loader = self.framework.module_loader
        paths: RawModuleMap = {}
        try:
            paths.update(loader.discover_modules_scoped("scanner"))
            paths.update(loader.discover_modules_under_prefix("auxiliary/scanner"))
        except Exception:
            return self._get_module_catalog()
        if expanded:
            for prefix in EXPANDED_SURFACE_MODULE_PREFIXES:
                stem = str(prefix or "").strip().strip("/")
                if not stem:
                    continue
                try:
                    paths.update(loader.discover_modules_under_prefix(stem))
                except Exception:
                    continue
        return paths

    def invalidate_module_catalog_cache(self) -> None:
        """Drop cache (e.g. after module tree changes on disk)."""
        self._module_catalog_cache = None
        self._agent_meta_cache.clear()
        self._inline_module_info.clear()

    def extract_static_module_metadata(self, file_path: str) -> Dict[str, Any]:
        metadata = {
            "name": "",
            "description": "",
            "author": "",
            "tags": [],
            "modules": [],
            "severity": "",
            "agent": None,
        }
        if not file_path or not os.path.isfile(file_path):
            return metadata
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as handle:
                source = handle.read()
            tree = ast.parse(source, filename=file_path)
        except Exception:
            return metadata

        info_node = None
        for node in ast.walk(tree):
            if not isinstance(node, ast.Assign):
                continue
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "__info__":
                    info_node = node.value
                    break
            if info_node is not None:
                break

        if info_node is None:
            return metadata
        try:
            info = ast.literal_eval(info_node)
        except Exception:
            if isinstance(info_node, ast.Dict):
                info = _partial_info_from_info_node(info_node)
                metadata["agent"] = _extract_agent_from_info_node(info_node)
            else:
                return metadata
        if not isinstance(info, dict):
            return metadata

        metadata["name"] = str(info.get("name", "") or "")
        metadata["description"] = str(info.get("description", "") or "")
        author = info.get("author", "")
        if isinstance(author, (list, tuple)):
            metadata["author"] = ", ".join([str(x) for x in author if str(x).strip()])
        else:
            metadata["author"] = str(author or "")
        tags = info.get("tags", []) or []
        if isinstance(tags, (list, tuple, set)):
            metadata["tags"] = [str(tag).lower() for tag in tags if str(tag).strip()]
        modules = info.get("modules", []) or []
        if isinstance(modules, (list, tuple, set)):
            metadata["modules"] = [str(path).strip() for path in modules if str(path).strip()]
        metadata["severity"] = str(info.get("severity", "") or "")
        if metadata.get("agent") is None:
            metadata["agent"] = normalize_agent_block(info.get("agent")) if "agent" in info else None
        return metadata

    def get_agent_metadata(self, module_path: str) -> Any:
        """Normalized ``__info__['agent']`` for ``module_path``, enriched with inferred chain."""
        if not module_path:
            return None
        key = str(module_path).strip()
        if key in self._agent_meta_cache:
            return self._agent_meta_cache[key]
        inline = self._inline_module_info.get(key)
        static_info: Dict[str, Any] = {}
        static_agent = None
        if isinstance(inline, dict):
            static_info = {
                k: inline.get(k)
                for k in ("name", "description", "tags", "modules", "severity")
                if k in inline
            }
            if "agent" in inline:
                static_agent = normalize_agent_block(inline.get("agent"))
        try:
            discovered = self._get_module_catalog()
            file_path = discovered.get(key)
            if file_path:
                meta = self.extract_static_module_metadata(file_path)
                static_info = {
                    "name": meta.get("name", ""),
                    "description": meta.get("description", ""),
                    "tags": meta.get("tags", []),
                    "modules": meta.get("modules", []),
                    "severity": meta.get("severity", ""),
                }
                if meta.get("agent") is not None:
                    static_agent = meta.get("agent")
        except Exception:
            file_path = None
        if not file_path and static_agent is None:
            self._agent_meta_cache[key] = None
            return None
        ag = enrich_agent_metadata(key, static_agent, static_info)
        self._agent_meta_cache[key] = ag
        return ag

    def build_campaign_module_row(self, module_path: str) -> Optional[Dict[str, Any]]:
        """Single campaign-facing module record (metadata + agent block)."""
        key = str(module_path or "").strip()
        if not key:
            return None
        try:
            discovered = self._get_module_catalog()
            file_path = discovered.get(key)
        except Exception:
            file_path = None
        if not file_path:
            return None
        static_meta = self.extract_static_module_metadata(file_path)
        agent = self.get_agent_metadata(key)
        return {
            "path": key,
            "file_path": file_path,
            "name": static_meta.get("name") or key,
            "description": static_meta.get("description", ""),
            "author": static_meta.get("author", ""),
            "tags": static_meta.get("tags", []),
            "modules": static_meta.get("modules", []),
            "severity": static_meta.get("severity", ""),
            "agent": agent,
        }

    def enrich_campaign_pool(
        self,
        pool: List[Dict[str, Any]],
        *,
        framework: Any,
        kb: Mapping[str, Any],
        tech_hints: Optional[Sequence[str]] = None,
        expanded: bool = False,
        index_limit: int = 28,
    ) -> List[Dict[str, Any]]:
        from interfaces.command_system.builtin.agent.campaign_shortlist import (
            build_kb_search_query,
            merge_index_paths_into_pool,
            paths_from_index_search,
        )

        query = build_kb_search_query(kb if isinstance(kb, Mapping) else {}, tech_hints)
        if not query:
            return list(pool or [])
        paths = paths_from_index_search(framework, query, limit=index_limit)
        if not paths:
            return list(pool or [])
        return merge_index_paths_into_pool(
            pool or [],
            paths,
            self,
            expanded=expanded,
        )

    def discover_campaign_modules(self, expanded: bool = False) -> List[Dict[str, Any]]:
        modules = []
        try:
            discovered = self._discover_campaign_catalog_paths(expanded=expanded)
            for module_path, file_path in discovered.items():
                in_core = (
                    module_path.startswith("scanner/")
                    or module_path.startswith("auxiliary/scanner/")
                )
                in_expanded = bool(expanded) and any(
                    module_path.startswith(p) for p in EXPANDED_SURFACE_MODULE_PREFIXES
                )
                if not (in_core or in_expanded):
                    continue
                static_meta = self.extract_static_module_metadata(file_path)
                agent = self.get_agent_metadata(module_path)
                modules.append({
                    "path": module_path,
                    "file_path": file_path,
                    "name": static_meta.get("name") or module_path,
                    "description": static_meta.get("description", ""),
                    "author": static_meta.get("author", ""),
                    "tags": static_meta.get("tags", []),
                    "modules": static_meta.get("modules", []),
                    "severity": static_meta.get("severity", ""),
                    "agent": agent,
                })
        except Exception:
            return []
        return sorted(modules, key=lambda row: row["path"])

    def audit_agent_metadata(
        self,
        *,
        limit_sample: int = 12,
        show_progress: bool = False,
    ) -> Dict[str, Any]:
        from interfaces.command_system.builtin.agent.metadata_chain_inference import chain_is_empty
        from interfaces.command_system.builtin.agent.metadata_linter import lint_agent_block

        if show_progress:
            try:
                from core.output_handler import print_status

                print_status("Indexing modules for metadata audit…")
            except Exception:
                pass
        discovered = self._get_module_catalog()
        rows: List[Dict[str, Any]] = []
        compliant = partial = missing = 0
        chain_ready = 0
        by_risk: Dict[str, int] = {}
        paths = sorted(discovered)
        total = len(paths)
        for idx, module_path in enumerate(paths, start=1):
            _catalog_progress(
                idx,
                total,
                label="Metadata audit",
                extra=module_path,
                enabled=show_progress,
            )
            file_path = discovered.get(module_path, "")
            static_meta = self.extract_static_module_metadata(file_path) if file_path else {}
            static_agent = static_meta.get("agent")
            agent = self.get_agent_metadata(module_path)
            issues = lint_agent_block(agent)
            has_effective_chain = not chain_is_empty((agent or {}).get("chain"))
            if has_effective_chain:
                chain_ready += 1
            on_disk_chain = not chain_is_empty(
                (normalize_agent_block(static_agent) or {}).get("chain")
                if static_agent is not None
                else None
            )
            if agent is None:
                status = "missing"
                missing += 1
            elif issues:
                status = "partial"
                partial += 1
            else:
                status = "compliant"
                compliant += 1
                risk = str((agent or {}).get("risk") or "unknown")
                by_risk[risk] = int(by_risk.get(risk, 0)) + 1
            if issues or status != "compliant" or (has_effective_chain and not on_disk_chain):
                row_issues = list(issues)
                if has_effective_chain and not on_disk_chain:
                    row_issues.append("chain inferred at runtime (not on disk)")
                rows.append({
                    "path": module_path,
                    "status": status,
                    "issues": row_issues,
                    "chain_effective": has_effective_chain,
                    "chain_on_disk": on_disk_chain,
                })
        sample = rows[: max(0, int(limit_sample))]
        total = len(discovered)
        return {
            "ok": compliant > 0 and missing < total,
            "total_modules": total,
            "compliant": compliant,
            "partial": partial,
            "missing": missing,
            "coverage_ratio": round(compliant / total, 4) if total else 0.0,
            "chain_coverage_ratio": round(chain_ready / total, 4) if total else 0.0,
            "chain_ready": chain_ready,
            "by_risk": by_risk,
            "non_compliant_sample": sample,
            "non_compliant_count": len(rows),
        }

    def build_module_capability_catalog(self, *, show_progress: bool = False) -> Dict[str, Any]:
        catalog = {
            "total_modules": 0,
            "by_family": {},
            "notable_modules": [],
            "all_paths": [],
            "semantic_index": [],
            "modules": [],
        }
        try:
            if show_progress:
                try:
                    from core.output_handler import print_status

                    print_status("Building agent module capability catalog…")
                except Exception:
                    pass
            discovered = self._get_module_catalog()
            catalog["total_modules"] = len(discovered)
            module_rows: List[Dict[str, Any]] = []
            items = list(discovered.items())
            total = len(items)
            for idx, (module_path, file_path) in enumerate(items, start=1):
                _catalog_progress(
                    idx,
                    total,
                    label="Module catalog",
                    extra=module_path,
                    enabled=show_progress,
                    interval=250,
                )
                family = str(module_path).split("/")[0] if "/" in str(module_path) else "other"
                static_meta = self.extract_static_module_metadata(file_path)
                agent = self.get_agent_metadata(module_path)
                catalog["by_family"][family] = int(catalog["by_family"].get(family, 0)) + 1
                catalog["all_paths"].append(module_path)
                module_rows.append({
                    "path": module_path,
                    "agent": agent,
                    "tags": static_meta.get("tags", []),
                    "description": static_meta.get("description", ""),
                })
                semantic_text = " ".join([
                    str(module_path),
                    str(static_meta.get("name", "")),
                    str(static_meta.get("description", "")),
                    " ".join([str(tag) for tag in static_meta.get("tags", [])]),
                    str(static_meta.get("severity", "")),
                ])
                catalog["semantic_index"].append({
                    "path": module_path,
                    "family": family,
                    "tokens": self._semantic_tokens(semantic_text)[:80],
                })

                is_notable = False
                path_blob = " ".join([
                    str(module_path).lower(),
                    str(static_meta.get("name", "")).lower(),
                    str(static_meta.get("description", "")).lower(),
                    " ".join([str(tag).lower() for tag in static_meta.get("tags", [])]),
                ])
                if module_path.startswith("exploits/"):
                    is_notable = True
                if any(token in path_blob for token in NOTABLE_CATALOG_KEYWORDS):
                    is_notable = True

                if is_notable:
                    catalog["notable_modules"].append({
                        "path": module_path,
                        "family": family,
                        "severity": static_meta.get("severity", "") or "unknown",
                        "tags": static_meta.get("tags", []),
                        "description": static_meta.get("description", ""),
                        "module_link": (static_meta.get("modules", []) or [None])[0],
                    })
            catalog["all_paths"] = sorted(list(set(catalog["all_paths"])))
            catalog["semantic_index"] = sorted(
                catalog["semantic_index"],
                key=lambda row: row.get("path", ""),
            )[:1200]
            catalog["notable_modules"] = sorted(
                catalog["notable_modules"],
                key=lambda row: (
                    0 if row.get("module_link") else 1,
                    0 if row.get("severity") in ("critical", "high") else 1,
                    row.get("path", ""),
                ),
            )[:300]
            catalog["modules"] = sorted(module_rows, key=lambda row: row.get("path", ""))[:800]
        except Exception as exc:
            logger.warning("Agent capability catalog build degraded: %s", exc)
        return catalog

    def _semantic_tokens(self, text: str) -> List[str]:
        stop = {
            "the", "and", "for", "with", "from", "this", "that", "module", "scanner",
            "detect", "detected", "target", "http", "https", "auxiliary", "exploit",
            "exploits", "vulnerability", "vulnerabilities", "check", "checks",
        }
        raw = re.findall(r"[a-zA-Z0-9_./-]{3,}", str(text or "").lower().replace("-", "_"))
        out: List[str] = []
        seen = set()
        for token in raw:
            for part in re.split(r"[/._]", token):
                if len(part) < 3 or part in stop or part.isdigit() or part in seen:
                    continue
                seen.add(part)
                out.append(part)
        return out

    def normalize_exploit_module_path(self, value: Any) -> str:
        if isinstance(value, str):
            cleaned = value.strip()
            if cleaned.startswith(("exploit/", "exploits/")):
                return cleaned
            return ""
        if isinstance(value, (list, tuple)):
            for item in value:
                cleaned = self.normalize_exploit_module_path(item)
                if cleaned:
                    return cleaned
        return ""

    def normalize_linked_module_paths(self, value: Any) -> List[str]:
        normalized = []
        seen = set()
        raw_items = []
        if isinstance(value, str):
            raw_items = [value]
        elif isinstance(value, (list, tuple, set)):
            raw_items = list(value)
        for item in raw_items:
            if not isinstance(item, str):
                continue
            cleaned = item.strip()
            if not cleaned:
                continue
            if not cleaned.startswith(("scanner/", "auxiliary/scanner/", "exploit/", "exploits/")):
                continue
            if cleaned in seen:
                continue
            seen.add(cleaned)
            normalized.append(cleaned)
        return normalized

    def is_pure_technology_detection_module(self, path: str, message: str = "") -> bool:
        path_low = str(path or "").lower()
        msg_low = str(message or "").lower()
        if not any(token in path_low for token in PURE_DETECTION_PATH_MARKERS):
            return False
        return not any(token in msg_low for token in STRONG_VULN_SIGNAL_PHRASES)
