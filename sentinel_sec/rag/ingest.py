"""Ingest global security datasets into the offline SQLite Hybrid RAG & Advisory DB."""

from __future__ import annotations

import csv
import gzip
import json
import re
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

import yaml

from sentinel_sec.config import KB_DB_PATH, RAW_DATA_DIR
from sentinel_sec.rag.store import KnowledgeStore, embed_texts_local

CHUNK_MAX_CHARS = 1400
CHUNK_OVERLAP = 150


def _split_markdown_sections(text: str, default_title: str) -> list[tuple[str, str]]:
    sections: list[tuple[str, str]] = []
    heading = default_title
    buf: list[str] = []

    for line in text.splitlines():
        if line.startswith(("# ", "## ", "### ")):
            if buf:
                sections.append((heading, "\n".join(buf).strip()))
                buf = []
            heading = line.lstrip("# ").strip()
        else:
            buf.append(line)
    if buf:
        sections.append((heading, "\n".join(buf).strip()))

    chunks: list[tuple[str, str]] = []
    for title, body in sections:
        if len(body) < 80:
            continue
        if len(body) <= CHUNK_MAX_CHARS:
            chunks.append((title, body))
        else:
            start = 0
            while start < len(body):
                piece = body[start : start + CHUNK_MAX_CHARS].strip()
                if len(piece) >= 80:
                    chunks.append((title, piece))
                start += CHUNK_MAX_CHARS - CHUNK_OVERLAP
    return chunks


def _classify_owasp_domain(filename: str) -> str:
    lower = filename.lower()
    if "docker" in lower or "kubernetes" in lower:
        return "docker"
    if "linux" in lower or "os_" in lower:
        return "kernel"
    if "vulnerability" in lower or "disclosure" in lower:
        return "triage"
    return "owasp"


def ingest_owasp_cheatsheets(raw_dir: Path) -> list[tuple[str, str, str, str, str]]:
    cs_dir = raw_dir / "owasp-cheatsheets" / "cheatsheets"
    if not cs_dir.exists():
        return []
    records: list[tuple[str, str, str, str, str]] = []
    for md in sorted(cs_dir.glob("*.md")):
        text = md.read_text(encoding="utf-8", errors="replace")
        domain = _classify_owasp_domain(md.name)
        base_title = md.stem.replace("_", " ")
        for heading, body in _split_markdown_sections(text, base_title):
            citation = f"OWASP:{md.stem}#{heading[:60]}"
            records.append((domain, f"owasp-cheatsheets/{md.name}", f"{base_title} — {heading}", citation, body))
    return records


def ingest_semgrep_rules(raw_dir: Path) -> list[tuple[str, str, str, str, str]]:
    sg_dir = raw_dir / "semgrep-rules"
    if not sg_dir.exists():
        return []
    records: list[tuple[str, str, str, str, str]] = []
    for yml in sorted(sg_dir.rglob("*.yaml")):
        rel = yml.relative_to(sg_dir)
        top = rel.parts[0].lower() if rel.parts else ""
        if top not in {"python", "javascript", "typescript", "go", "java", "dockerfile", "yaml", "generic", "bash", "c"}:
            continue
        try:
            data = yaml.safe_load(yml.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        if not isinstance(data, dict) or not isinstance(data.get("rules"), list):
            continue
        domain = "docker" if top == "dockerfile" else "owasp"
        for rule in data["rules"]:
            if not isinstance(rule, dict):
                continue
            rid = str(rule.get("id", yml.stem))
            msg = str(rule.get("message", "")).strip()
            if len(msg) < 25:
                continue
            meta = rule.get("metadata") or {}
            cwe = meta.get("cwe", "")
            owasp = meta.get("owasp", "")
            sev = rule.get("severity", "WARNING")
            content = (
                f"Semgrep Rule `{rid}` ({top}, severity={sev})\n"
                f"CWE: {cwe} | OWASP: {owasp}\n"
                f"Guidance: {msg[:1000]}"
            )
            records.append((domain, f"semgrep-rules/{rel.as_posix()}", f"Semgrep {top}: {rid}", f"Semgrep:{rid}", content))
    return records


def ingest_trivy_checks(raw_dir: Path) -> list[tuple[str, str, str, str, str]]:
    checks_dir = raw_dir / "trivy-checks" / "checks"
    if not checks_dir.exists():
        return []
    records: list[tuple[str, str, str, str, str]] = []
    for sub in ("docker", "kubernetes"):
        sub_dir = checks_dir / sub
        if not sub_dir.exists():
            continue
        for rego in sorted(sub_dir.rglob("*.rego")):
            if rego.name.endswith("_test.rego"):
                continue
            text = rego.read_text(encoding="utf-8", errors="replace")
            head_lines = [ln[1:].rstrip() for ln in text.splitlines()[:40] if ln.startswith("#")]
            head = "\n".join(head_lines)
            if "title:" not in head:
                continue
            title_m = re.search(r"title:\s*(.+)", head)
            desc_m = re.search(r"description:\s*(.+)", head)
            id_m = re.search(r"id:\s*([A-Z0-9-]+)", head)
            sev_m = re.search(r"severity:\s*([A-Z]+)", head)
            act_m = re.search(r"recommended_action:\s*(.+)", head)
            cid = id_m.group(1) if id_m else rego.stem
            title = title_m.group(1).strip() if title_m else rego.stem
            content = (
                f"Trivy Check {cid} ({sub}, severity={sev_m.group(1) if sev_m else 'MEDIUM'}): {title}\n"
                f"Description: {desc_m.group(1).strip() if desc_m else ''}\n"
                f"Recommended Action: {act_m.group(1).strip() if act_m else ''}"
            )
            records.append(("docker", f"trivy-checks/{sub}/{rego.name}", f"Trivy {cid}: {title}", f"Trivy:{cid}", content))
    return records


def ingest_docker_bench(raw_dir: Path) -> list[tuple[str, str, str, str, str]]:
    tests_dir = raw_dir / "docker-bench-security" / "tests"
    if not tests_dir.exists():
        return []
    records: list[tuple[str, str, str, str, str]] = []
    check_re = re.compile(r'check_(\d+_\d+)\s*\(\)\s*\{(.*?)\n\}', re.DOTALL)
    for sh in sorted(tests_dir.glob("*.sh")):
        text = sh.read_text(encoding="utf-8", errors="replace")
        descs = dict(re.findall(r'desc_(\d+_\d+)="([^"]+)"', text))
        for cid, body in check_re.findall(text):
            desc = descs.get(cid, f"Docker Bench Check {cid.replace('_', '.')}")
            snippet = f"CIS Docker Check {cid.replace('_', '.')}: {desc}\n\n{body.strip()[:900]}"
            records.append((
                "docker",
                f"docker-bench-security/{sh.name}",
                f"CIS Docker {cid.replace('_', '.')}: {desc[:80]}",
                f"CIS-Docker-{cid.replace('_', '.')}",
                snippet,
            ))
    return records


def ingest_linux_docs_and_kspp(raw_dir: Path) -> list[tuple[str, str, str, str, str]]:
    records: list[tuple[str, str, str, str, str]] = []

    sysctl_dir = raw_dir / "linux-sysctl"
    if sysctl_dir.exists():
        for rst in sorted(sysctl_dir.glob("*.rst")):
            text = rst.read_text(encoding="utf-8", errors="replace")
            blocks = re.split(r"\n([^\n]+)\n[=\-]{3,}\n", text)
            if len(blocks) < 3:
                for title, body in _split_markdown_sections(text, rst.stem):
                    records.append(("kernel", f"linux-sysctl/{rst.name}", title, f"Linux-Sysctl:{rst.stem}", body))
                continue
            for i in range(1, len(blocks) - 1, 2):
                param = blocks[i].strip()
                body = blocks[i + 1].strip()
                if len(body) < 40:
                    continue
                records.append((
                    "kernel",
                    f"linux-sysctl/{rst.name}",
                    f"sysctl {rst.stem}.{param}",
                    f"Linux-Kernel-Sysctl:{rst.stem}/{param}",
                    f"Parameter: {param} (domain: {rst.stem})\n{body[:CHUNK_MAX_CHARS]}",
                ))

    sec_dir = raw_dir / "linux-security"
    if sec_dir.exists():
        for rst in sorted(sec_dir.glob("*.rst")):
            text = rst.read_text(encoding="utf-8", errors="replace")
            for idx, start in enumerate(range(0, len(text), CHUNK_MAX_CHARS - CHUNK_OVERLAP), start=1):
                piece = text[start : start + CHUNK_MAX_CHARS].strip()
                if len(piece) >= 80:
                    records.append((
                        "kernel",
                        f"linux-security/{rst.name}",
                        f"Linux Kernel Security: {rst.stem} (part {idx})",
                        f"Linux-Kernel-Doc:{rst.stem}#{idx}",
                        piece,
                    ))

    # DevSec Linux Baseline controls
    controls_dir = raw_dir / "linux-baseline" / "controls"
    if controls_dir.exists():
        for rb in sorted(controls_dir.glob("*.rb")):
            text = rb.read_text(encoding="utf-8", errors="replace")
            for idx, start in enumerate(range(0, len(text), CHUNK_MAX_CHARS - CHUNK_OVERLAP), start=1):
                piece = text[start : start + CHUNK_MAX_CHARS].strip()
                if len(piece) >= 80:
                    records.append((
                        "kernel",
                        f"linux-baseline/{rb.name}",
                        f"DevSec Linux Baseline: {rb.stem} #{idx}",
                        f"DevSec-Linux:{rb.stem}#{idx}",
                        piece,
                    ))

    # CISOfy Lynis kernel/container/hardening checks
    lynis_inc = raw_dir / "lynis" / "include"
    if lynis_inc.exists():
        for lf in sorted(lynis_inc.glob("tests_*")):
            if not any(k in lf.name for k in ("kernel", "hardening", "containers", "networking", "filesystems")):
                continue
            text = lf.read_text(encoding="utf-8", errors="replace")
            for idx, start in enumerate(range(0, len(text), CHUNK_MAX_CHARS - CHUNK_OVERLAP), start=1):
                piece = text[start : start + CHUNK_MAX_CHARS].strip()
                if len(piece) >= 80:
                    records.append((
                        "kernel",
                        f"lynis/{lf.name}",
                        f"Lynis Hardening Audit: {lf.name} #{idx}",
                        f"Lynis:{lf.name}#{idx}",
                        piece,
                    ))
    return records


def ingest_asvs_wstg_gtfobins_patt_hf(raw_dir: Path) -> list[tuple[str, str, str, str, str]]:
    """Ingest OWASP ASVS, OWASP WSTG, GTFOBins, PayloadsAllTheThings, and HF SecQA."""
    records: list[tuple[str, str, str, str, str]] = []

    # 1. OWASP ASVS (5.0 / 4.0)
    asvs_dir = raw_dir / "owasp-asvs" / "5.0"
    if not asvs_dir.exists():
        asvs_dir = raw_dir / "owasp-asvs" / "4.0"
    if asvs_dir.exists():
        for md in sorted(asvs_dir.rglob("*.md")):
            text = md.read_text(encoding="utf-8", errors="replace")
            for heading, body in _split_markdown_sections(text, f"ASVS {md.stem}"):
                records.append((
                    "owasp",
                    f"owasp-asvs/{md.name}",
                    f"OWASP ASVS — {heading}",
                    f"OWASP-ASVS:{md.stem}#{heading[:50]}",
                    body,
                ))

    # 2. OWASP WSTG (Web Security Testing Guide)
    wstg_doc = raw_dir / "owasp-wstg" / "document"
    if wstg_doc.exists():
        for md in sorted(wstg_doc.rglob("*.md")):
            text = md.read_text(encoding="utf-8", errors="replace")
            for heading, body in _split_markdown_sections(text, f"WSTG {md.stem}"):
                records.append((
                    "owasp",
                    f"owasp-wstg/{md.name}",
                    f"OWASP WSTG — {heading}",
                    f"OWASP-WSTG:{md.stem}#{heading[:50]}",
                    body,
                ))

    # 3. GTFOBins (binary capability / SUID / sudo escape risks for Linux & container hardening)
    gtfo_dir = raw_dir / "gtfobins" / "_gtfobins"
    if gtfo_dir.exists():
        for gfile in sorted(gtfo_dir.iterdir()):
            if gfile.is_symlink() or not gfile.is_file():
                continue
            try:
                text = gfile.read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                continue
            if len(text) < 20:
                continue
            bin_name = gfile.stem
            records.append((
                "kernel",
                f"gtfobins/{gfile.name}",
                f"GTFOBins Privilege Escalation Risk: `{bin_name}`",
                f"GTFOBins:{bin_name}",
                f"Binary `{bin_name}` has documented Linux SUID/sudo/capabilities escape vectors. "
                f"Strip from minimal containers or drop capabilities/NoNewPrivileges.\n\n{text[:1000]}",
            ))

    # 4. PayloadsAllTheThings (category READMEs & methodology/remediation)
    patt_dir = raw_dir / "payloads-all-the-things"
    if patt_dir.exists():
        for md in sorted(patt_dir.glob("*/README.md")):
            topic = md.parent.name
            text = md.read_text(encoding="utf-8", errors="replace")
            dom = "docker" if "docker" in topic.lower() else ("kernel" if "linux" in topic.lower() else "owasp")
            for heading, body in _split_markdown_sections(text, topic)[:6]:
                records.append((
                    dom,
                    f"payloads-all-the-things/{topic}/README.md",
                    f"PayloadsAllTheThings: {topic} — {heading}",
                    f"PATT:{topic}#{heading[:50]}",
                    body,
                ))

    # 5. HF SecQA benchmark knowledge
    secqa_file = raw_dir / "hf" / "secqa.jsonl"
    if secqa_file.exists():
        for idx, line in enumerate(secqa_file.read_text(encoding="utf-8").splitlines(), start=1):
            if not line.strip():
                continue
            row = json.loads(line)
            ans_key = row.get("Answer", "")
            ans_txt = row.get(ans_key, "")
            content = (
                f"Question: {row.get('Question', '')}\n"
                f"Verified Answer ({ans_key}): {ans_txt}\n"
                f"Explanation: {row.get('Explanation', '')}"
            )
            records.append((
                "triage",
                "hf-secqa",
                f"SecQA #{idx}: {str(row.get('Question', ''))[:70]}",
                f"SecQA:{row.get('_config', 'v1')}-{idx}",
                content[:CHUNK_MAX_CHARS],
            ))

    return records


def ingest_kev_epss_cwe_capec(store: KnowledgeStore, raw_dir: Path) -> tuple[dict, list[tuple[str, str, str, str, str]]]:
    counts = {"kev": 0, "epss": 0, "cwe": 0, "capec": 0}
    rag_records: list[tuple[str, str, str, str, str]] = []

    # 1. CISA KEV
    kev_path = raw_dir / "cisa_kev.json"
    if kev_path.exists():
        vulns = json.loads(kev_path.read_text(encoding="utf-8")).get("vulnerabilities", [])
        store.conn.executemany(
            """
            INSERT OR REPLACE INTO kev_catalog
            (cve_id, vendor, product, vulnerability_name, date_added, due_date, ransomware_use,
             short_description, required_action, cwes_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    v.get("cveID", "").upper(),
                    v.get("vendorProject", ""),
                    v.get("product", ""),
                    v.get("vulnerabilityName", ""),
                    v.get("dateAdded", ""),
                    v.get("dueDate", ""),
                    v.get("knownRansomwareCampaignUse", ""),
                    v.get("shortDescription", ""),
                    v.get("requiredAction", ""),
                    json.dumps(v.get("cwes", [])),
                )
                for v in vulns
                if v.get("cveID")
            ],
        )
        counts["kev"] = len(vulns)

    # 2. FIRST EPSS (all CVEs globally)
    epss_gz = raw_dir / "epss_scores-current.csv.gz"
    if epss_gz.exists():
        batch: list[tuple[str, float, float]] = []
        with gzip.open(epss_gz, "rt", encoding="utf-8") as fh:
            reader = csv.reader(fh)
            for row in reader:
                if not row or row[0].startswith("#") or row[0] == "cve":
                    continue
                if len(row) >= 3:
                    batch.append((row[0].upper(), float(row[1]), float(row[2])))
                    if len(batch) >= 25000:
                        store.conn.executemany(
                            "INSERT OR REPLACE INTO epss_scores (cve_id, epss, percentile) VALUES (?, ?, ?)",
                            batch,
                        )
                        counts["epss"] += len(batch)
                        batch.clear()
        if batch:
            store.conn.executemany(
                "INSERT OR REPLACE INTO epss_scores (cve_id, epss, percentile) VALUES (?, ?, ?)",
                batch,
            )
            counts["epss"] += len(batch)

    # 3. MITRE CWE
    cwe_xml = raw_dir / "cwe" / "cwec_latest.xml"
    if cwe_xml.exists():
        ns = {"cwe": "http://cwe.mitre.org/cwe-8"}
        root = ET.parse(cwe_xml).getroot()
        rows: list[tuple[str, str, str, str, str]] = []
        for w in root.findall(".//cwe:Weaknesses/cwe:Weakness", ns):
            wid = w.attrib.get("ID", "")
            if not wid:
                continue
            cwe_id = f"CWE-{wid}"
            name = w.attrib.get("Name", "")
            abstraction = w.attrib.get("Abstraction", "")
            desc_el = w.find("cwe:Description", ns)
            desc = "".join(desc_el.itertext()).strip() if desc_el is not None else ""
            mit_texts = []
            for m in w.findall(".//cwe:Potential_Mitigations/cwe:Mitigation", ns):
                m_desc = m.find("cwe:Description", ns)
                if m_desc is not None:
                    mit_texts.append(" ".join("".join(m_desc.itertext()).split()))
            mitigation = " | ".join(mit_texts[:3])[:1200]
            rows.append((cwe_id, name, abstraction, desc[:1200], mitigation))
            if abstraction in {"Base", "Variant", "Class"} and mitigation:
                rag_records.append((
                    "triage",
                    "mitre-cwe",
                    f"{cwe_id}: {name}",
                    cwe_id,
                    f"{cwe_id} ({name} — {abstraction})\nDescription: {desc[:700]}\nMitigations: {mitigation[:600]}",
                ))
        store.conn.executemany(
            "INSERT OR REPLACE INTO cwe_catalog (cwe_id, name, abstraction, description, mitigations) VALUES (?, ?, ?, ?, ?)",
            rows,
        )
        counts["cwe"] = len(rows)

    # 4. MITRE CAPEC
    capec_xml = raw_dir / "capec" / "capec_latest.xml"
    if capec_xml.exists():
        ns_c = {"capec": "http://capec.mitre.org/capec-3"}
        root = ET.parse(capec_xml).getroot()
        capec_rows: list[tuple[str, str, str, str, str, str]] = []
        for ap in root.findall(".//capec:Attack_Patterns/capec:Attack_Pattern", ns_c):
            aid = ap.attrib.get("ID", "")
            if not aid:
                continue
            cid = f"CAPEC-{aid}"
            name = ap.attrib.get("Name", "")
            sev_el = ap.find("capec:Typical_Severity", ns_c)
            lik_el = ap.find("capec:Likelihood_Of_Attack", ns_c)
            desc_el = ap.find("capec:Description", ns_c)
            mit_els = ap.findall(".//capec:Mitigations/capec:Mitigation", ns_c)
            sev = "".join(sev_el.itertext()).strip() if sev_el is not None else ""
            lik = "".join(lik_el.itertext()).strip() if lik_el is not None else ""
            desc = " ".join("".join(desc_el.itertext()).split())[:1000] if desc_el is not None else ""
            mits = " | ".join(" ".join("".join(m.itertext()).split()) for m in mit_els[:3])[:1000]
            capec_rows.append((cid, name, sev, lik, desc, mits))
            if mits:
                rag_records.append((
                    "triage",
                    "mitre-capec",
                    f"{cid}: {name}",
                    cid,
                    f"{cid} ({name}, severity={sev}, likelihood={lik})\nDescription: {desc[:600]}\nMitigations: {mits[:600]}",
                ))
        store.conn.executemany(
            "INSERT OR REPLACE INTO capec_catalog (capec_id, name, severity, likelihood, description, mitigations) VALUES (?, ?, ?, ?, ?, ?)",
            capec_rows,
        )
        counts["capec"] = len(capec_rows)

    store.conn.commit()
    return counts, rag_records


def ingest_osv_archives(store: KnowledgeStore, raw_dir: Path) -> int:
    osv_dir = raw_dir / "osv"
    if not osv_dir.exists():
        return 0
    total = 0
    for zpath in sorted(osv_dir.glob("*.zip")):
        eco_default = zpath.stem
        batch: list[tuple[str, str, str, str, str, str, str, str]] = []
        with zipfile.ZipFile(zpath) as zf:
            for name in zf.namelist():
                if not name.endswith(".json"):
                    continue
                try:
                    doc = json.loads(zf.read(name))
                except Exception:
                    continue
                adv_id = str(doc.get("id", ""))
                if not adv_id:
                    continue
                aliases = json.dumps(doc.get("aliases") or [])
                summary = str(doc.get("summary") or doc.get("details") or "")[:400]
                sev = ""
                db_spec = doc.get("database_specific") or {}
                if isinstance(db_spec, dict):
                    sev = str(db_spec.get("severity", ""))
                for aff in doc.get("affected") or []:
                    pkg = aff.get("package") or {}
                    pkg_name = str(pkg.get("name", "")).strip().lower()
                    eco = str(pkg.get("ecosystem") or eco_default)
                    if not pkg_name:
                        continue
                    ranges = json.dumps(aff.get("ranges") or [])
                    versions = json.dumps((aff.get("versions") or [])[:150])
                    batch.append((adv_id, eco, pkg_name, aliases, sev, summary, ranges, versions))
                    if len(batch) >= 10000:
                        store.conn.executemany(
                            """
                            INSERT OR REPLACE INTO osv_advisories
                            (id, ecosystem, package_name, aliases_json, severity, summary, ranges_json, versions_json)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            batch,
                        )
                        total += len(batch)
                        batch.clear()
        if batch:
            store.conn.executemany(
                """
                INSERT OR REPLACE INTO osv_advisories
                (id, ecosystem, package_name, aliases_json, severity, summary, ranges_json, versions_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                batch,
            )
            total += len(batch)
        store.conn.commit()
        print(f"[osv] indexed {zpath.name} (running total={total:,})", flush=True)
    return total


def embed_pending_chunks(
    db_path: Path = KB_DB_PATH,
    batch_size: int = 32,
    max_embed: int | None = None,
) -> dict:
    """Embed chunks where embedding IS NULL, balancing across all 4 security domains."""
    store = KnowledgeStore(db_path)
    try:
        domains = ("docker", "kernel", "triage", "owasp")
        per_domain_limit = (max_embed // len(domains)) if max_embed else None
        selected_rows = []
        seen_ids: set[int] = set()

        for dom in domains:
            sql = "SELECT id, title, content FROM chunks WHERE embedding IS NULL AND domain = ? ORDER BY id"
            params: list = [dom]
            if per_domain_limit:
                sql += " LIMIT ?"
                params.append(per_domain_limit)
            for r in store.conn.execute(sql, params).fetchall():
                selected_rows.append(r)
                seen_ids.add(r["id"])

        if max_embed and len(selected_rows) < max_embed:
            rem = max_embed - len(selected_rows)
            for r in store.conn.execute(
                "SELECT id, title, content FROM chunks WHERE embedding IS NULL ORDER BY id LIMIT ?",
                (rem + len(seen_ids),),
            ).fetchall():
                if r["id"] not in seen_ids:
                    selected_rows.append(r)
                    seen_ids.add(r["id"])
                    if len(selected_rows) >= max_embed:
                        break

        embedded = 0
        for start in range(0, len(selected_rows), batch_size):
            batch = selected_rows[start : start + batch_size]
            texts = [f"{r['title']}\n{r['content'][:1200]}" for r in batch]
            vecs = embed_texts_local(texts)
            store.conn.executemany(
                "UPDATE chunks SET embedding = ? WHERE id = ?",
                [(vecs[i].tobytes(), batch[i]["id"]) for i in range(len(batch))],
            )
            store.conn.commit()
            embedded += len(batch)
            print(f"[embed] +{embedded}/{len(selected_rows)} chunks vectorized", flush=True)

        return store.stats()
    finally:
        store.close()


def build_knowledge_base(
    db_path: Path = KB_DB_PATH,
    embed: bool = True,
    batch_size: int = 32,
    resume: bool = False,
    max_embed: int | None = None,
) -> dict:
    """Build or resume the global offline SQLite FTS5 + advisory + embedding knowledge base."""
    if resume and db_path.exists():
        if embed:
            return embed_pending_chunks(db_path=db_path, batch_size=batch_size, max_embed=max_embed)
        store = KnowledgeStore(db_path)
        try:
            return store.stats()
        finally:
            store.close()

    if db_path.exists():
        # Preserve user-learned skills across rebuilds
        old_store = KnowledgeStore(db_path)
        saved_skills = old_store.list_skills()
        saved_skill_chunks = [
            tuple(r)
            for r in old_store.conn.execute(
                "SELECT domain, source, title, citation, content, skill_name, embedding FROM chunks WHERE skill_name != ''"
            ).fetchall()
        ]
        old_store.close()
        db_path.unlink()
    else:
        saved_skills = []
        saved_skill_chunks = []

    store = KnowledgeStore(db_path)
    store.conn.execute("PRAGMA synchronous = OFF")

    records: list[tuple[str, str, str, str, str]] = []
    records.extend(ingest_owasp_cheatsheets(RAW_DATA_DIR))
    records.extend(ingest_semgrep_rules(RAW_DATA_DIR))
    records.extend(ingest_trivy_checks(RAW_DATA_DIR))
    records.extend(ingest_docker_bench(RAW_DATA_DIR))
    records.extend(ingest_linux_docs_and_kspp(RAW_DATA_DIR))
    records.extend(ingest_asvs_wstg_gtfobins_patt_hf(RAW_DATA_DIR))
    counts, xml_chunks = ingest_kev_epss_cwe_capec(store, RAW_DATA_DIR)
    records.extend(xml_chunks)
    print(f"[kb] inserting {len(records):,} RAG chunks + FTS5 index...", flush=True)

    store.conn.executemany(
        "INSERT INTO chunks (domain, source, title, citation, content) VALUES (?, ?, ?, ?, ?)",
        records,
    )
    if saved_skill_chunks:
        store.conn.executemany(
            "INSERT INTO chunks (domain, source, title, citation, content, skill_name, embedding) VALUES (?, ?, ?, ?, ?, ?, ?)",
            saved_skill_chunks,
        )
        store.conn.executemany(
            "INSERT OR REPLACE INTO skills (name, source, source_type, domain, chunk_count, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            [
                (s["name"], s["source"], s["source_type"], s["domain"], s["chunk_count"], s["created_at"])
                for s in saved_skills
            ],
        )
    store.conn.commit()

    osv_count = ingest_osv_archives(store, RAW_DATA_DIR)
    store.conn.execute("PRAGMA synchronous = NORMAL")
    store.conn.commit()
    store.close()

    if embed and records:
        stats = embed_pending_chunks(db_path=db_path, batch_size=batch_size, max_embed=max_embed)
    else:
        store = KnowledgeStore(db_path)
        try:
            stats = store.stats()
        finally:
            store.close()

    stats["ingest_counts"] = {**counts, "osv": osv_count}
    return stats
