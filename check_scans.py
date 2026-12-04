"""Validate expected policy outcomes of independently produced Trivy reports."""
from datetime import date
import json
from pathlib import Path
from gate import evaluate

root = Path(__file__).resolve().parent
for name, expected in [('unsafe', False), ('fixed', True)]:
    path = root / 'reports' / f'{name}-scan.json'
    if not path.exists():
        path = root / f'{name}-scan.json'
    result = evaluate(json.loads(path.read_text()), [], date.today())
    assert result['passed'] == expected, (name, result)
    print(name, 'allowed' if result['passed'] else 'blocked', len(result['blocked']))
