"""Run a locally installed Trivy binary, retain JSON, and apply the release policy."""
import argparse
from datetime import date
import json
from pathlib import Path
import shutil
import subprocess

from gate import evaluate


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--trivy', default='trivy')
    parser.add_argument('--exceptions', type=Path)
    parser.add_argument('--scanners', choices=['misconfig', 'vuln,misconfig'], default='vuln,misconfig')
    args = parser.parse_args()
    try:
        binary = shutil.which(args.trivy)
        if not binary:
            raise ValueError('Trivy executable not found; provide --trivy with its path')
        target = args.directory.resolve(strict=True)
        if not target.is_dir():
            raise ValueError('target must be a directory')
        output = args.output.resolve()
        output.parent.mkdir(parents=True, exist_ok=True)
        # Reports can include package/configuration details. Only scan a chosen checkout.
        subprocess.run([binary, 'fs', '--scanners', args.scanners, '--format', 'json',
                        '--output', str(output), str(target)], check=True)
        report = json.loads(output.read_text())
        exceptions = json.loads(args.exceptions.read_text()) if args.exceptions else []
        result = evaluate(report, exceptions, date.today())
        print(json.dumps(result, indent=2))
        return 0 if result['passed'] else 1
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        parser.exit(2, f'{error}\n')


if __name__ == '__main__':
    raise SystemExit(main())
