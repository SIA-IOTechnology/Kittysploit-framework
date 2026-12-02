"""GeoServer WFS CreateStoredQuery helpers (CVE-2026-129243)."""

from __future__ import annotations


def geoserver_path(base_path: str, *parts: str) -> str:
    base = (base_path or "/").rstrip("/")
    suffix = "/".join(p.strip("/") for p in parts if p)
    if base:
        return f"{base}/{suffix}"
    return f"/{suffix}"


def create_stored_query_body(service: str, qid: str) -> str:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<wfs:CreateStoredQuery service="{service}" version="2.0.0" xmlns:wfs="http://www.opengis.net/wfs/2.0">
  <wfs:StoredQueryDefinition id="{qid}">
    <wfs:QueryExpressionText returnFeatureTypes="" language="urn:ogc:def:queryLanguage:OGC-WFS::WFSQueryExpression" isPrivate="false">
      <wfs:Query typeNames="">kitty-marker-{qid}</wfs:Query>
    </wfs:QueryExpressionText>
  </wfs:StoredQueryDefinition>
</wfs:CreateStoredQuery>"""