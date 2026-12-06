"""Text, JSON and SARIF output. Secrets are always masked."""
import json

from .rules import MITRE, RULES

LEVEL = {"high": "error", "medium": "warning", "low": "note"}


def to_text(results) -> str:
    if not results:
        return "No secrets found.\n"
    out = []
    for r in results:
        out.append(f"{r.path}  score {r.score}/100")
        for f in r.findings:
            out.append(f"  line {f.line}: [{f.severity}] {f.rule_id} {f.title} (+{f.points}) {f.preview}")
            out.append(f"      why: {f.why}")
    total = sum(len(r.findings) for r in results)
    out.append(f"\n{total} finding(s) in {len(results)} file(s). MITRE ATT&CK {MITRE}.")
    return "\n".join(out) + "\n"


def to_json(results) -> str:
    return json.dumps([{
        "path": r.path, "score": r.score,
        "findings": [f.__dict__ for f in r.findings]} for r in results], indent=2)


def to_sarif(results) -> str:
    rules = [{"id": r.rule_id, "name": r.title, "shortDescription": {"text": r.title},
              "fullDescription": {"text": r.why},
              "properties": {"mitre": MITRE}} for r in RULES]
    rules.append({"id": "SS008", "name": "High-entropy secret value",
                  "shortDescription": {"text": "High-entropy secret value"},
                  "properties": {"mitre": MITRE}})
    res = [{"ruleId": f.rule_id, "level": LEVEL[f.severity],
            "message": {"text": f"{f.title}: {f.preview}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.path.replace("\\", "/")},
                "region": {"startLine": f.line}}}]}
           for r in results for f in r.findings]
    return json.dumps({"version": "2.1.0",
                       "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                       "runs": [{"tool": {"driver": {"name": "SecretSweep", "rules": rules}},
                                 "results": res}]}, indent=2)
