"""Fetch EXIficient Grammars Maven JARs and official V2G XSD schemas."""

import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
JAR_DIR = BASE / "tools" / "jars"
SCHEMA_DIR = BASE / "schemas"
MAVEN_BASE = "https://repo1.maven.org/maven2"


def fetch_url(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "v2g-static-analyzer/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


def _parse_pom_props(root: ET.Element, ns: dict) -> dict[str, str]:
    props = {}
    proj_ver = root.findtext("m:version", "", ns) or root.findtext("m:parent/m:version", "", ns)
    props["project.version"] = proj_ver
    props_el = root.find("m:properties", ns)
    if props_el is not None:
        for child in props_el:
            tag = child.tag.split("}", 1)[-1]
            if child.text:
                props[tag] = child.text.strip()
    return props


def _resolve_prop(val: str, props: dict[str, str]) -> str:
    if not val:
        return ""
    for _ in range(3):
        if "${" not in val:
            break
        for k, v in props.items():
            val = val.replace(f"${{{k}}}", v)
    return val


def download_maven_tree(group: str, artifact: str, version: str, visited: set) -> None:
    key = (group, artifact, version)
    if key in visited:
        return
    visited.add(key)

    JAR_DIR.mkdir(parents=True, exist_ok=True)
    path_prefix = f"{group.replace('.', '/')}/{artifact}/{version}"
    jar_path = JAR_DIR / f"{artifact}-{version}.jar"
    if not jar_path.exists():
        print(f"Downloading {artifact}-{version}.jar...")
        try:
            jar_path.write_bytes(fetch_url(f"{MAVEN_BASE}/{path_prefix}/{artifact}-{version}.jar"))
        except Exception as exc:
            print(f"  WARN: {exc}")
            return

    try:
        pom_bytes = fetch_url(f"{MAVEN_BASE}/{path_prefix}/{artifact}-{version}.pom")
    except Exception:
        return

    ns = {"m": "http://maven.apache.org/POM/4.0.0"}
    root = ET.fromstring(pom_bytes)
    props = _parse_pom_props(root, ns)

    for dep in root.findall(".//m:dependencies/m:dependency", ns):
        scope = (dep.findtext("m:scope", "", ns) or "compile").strip()
        optional = (dep.findtext("m:optional", "", ns) or "false").strip().lower()
        if scope in ("test", "provided", "system") or optional == "true":
            continue
        dg = _resolve_prop((dep.findtext("m:groupId", "", ns) or "").strip(), props)
        da = _resolve_prop((dep.findtext("m:artifactId", "", ns) or "").strip(), props)
        dv = _resolve_prop((dep.findtext("m:version", "", ns) or "").strip(), props)
        if dg and da and dv and "${" not in dv:
            download_maven_tree(dg, da, dv, visited)


def download_github_tree(api_url: str, target_dir: Path) -> None:
    import json
    target_dir.mkdir(parents=True, exist_ok=True)
    items = json.loads(fetch_url(api_url).decode("utf-8"))
    for it in items:
        if it["type"] == "file":
            out = target_dir / it["name"]
            if not out.exists():
                print(f"Downloading schema {target_dir.name}/{it['name']}...")
                out.write_bytes(fetch_url(it["download_url"]))
        elif it["type"] == "dir":
            download_github_tree(it["url"], target_dir / it["name"])


def main() -> None:
    visited = set()
    download_maven_tree("com.siemens.ct.exi", "exificient-grammars", "1.0.7", visited)
    # Fetch SAP + ISO 15118-2 + DIN 70121 schemas from FlUxIuS/V2Gdecoder & SwitchEV/RISE-V2G
    download_github_tree(
        "https://api.github.com/repos/FlUxIuS/V2Gdecoder/contents/schemas",
        SCHEMA_DIR / "v2gdecoder",
    )
    download_github_tree(
        "https://api.github.com/repos/SwitchEV/RISE-V2G/contents/RISE-V2G-Shared/src/main/resources/schemas",
        SCHEMA_DIR / "rise_v2g",
    )
    print("Done fetching JARs and XSD schemas.")


if __name__ == "__main__":
    main()
