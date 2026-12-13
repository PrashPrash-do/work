"""Measures how often each method is wrong on labelled cases. Use --llm with GEMINI_API_KEY set."""
import json
import pathlib
import sys

from triage import llm, parse, rules

cases = json.loads((pathlib.Path(__file__).parent / "cases.json").read_text())
for name, classify in [("rules", rules)] + ([("llm", llm)] if "--llm" in sys.argv else []):
    wrong = []
    for case in cases:
        events = next(iter(parse(case["lines"]).values()))
        got = classify(events)[0]
        if got != case["label"]:
            wrong.append(f"  {case['name']}: expected {case['label']}, got {got}")
    print(f"{name}: {len(wrong)}/{len(cases)} wrong")
    print("\n".join(wrong))
