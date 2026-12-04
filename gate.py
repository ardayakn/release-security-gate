"""Apply an expiring exception policy to Trivy JSON scan results."""
import argparse
from datetime import date
import json
from pathlib import Path


def evaluate(report,exceptions,today):
    if not isinstance(report, dict) or not isinstance(report.get('Results'), list):
        raise ValueError('Trivy report must contain a Results list')
    if not isinstance(exceptions, list):
        raise ValueError('exceptions must be a list')
    for exception in exceptions:
        if not isinstance(exception, dict) or not all(isinstance(exception.get(key), str) and exception[key].strip() for key in ('id','package','version','expires','owner','reason')):
            raise ValueError('each exception needs id, package, version, expires, owner and reason')
        date.fromisoformat(exception['expires'])
    blocked=[]
    waived=[]
    for result in report.get('Results',[]):
        if not isinstance(result, dict):
            raise ValueError('invalid Trivy result')
        findings = []
        for field in ('Vulnerabilities', 'Misconfigurations', 'Secrets'):
            values = result.get(field) or []
            if not isinstance(values, list):
                raise ValueError('invalid finding list')
            for finding in values:
                if not isinstance(finding, dict) or finding.get('Severity') not in ('UNKNOWN','LOW','MEDIUM','HIGH','CRITICAL'):
                    raise ValueError('missing or unknown severity')
                item = dict(finding)
                if field != 'Vulnerabilities':
                    item.update(VulnerabilityID=finding.get('ID') or finding.get('RuleID'),
                                PkgName=field, InstalledVersion='file')
                findings.append(item)
        for finding in findings:
            if finding.get('Severity') not in ('HIGH','CRITICAL'):
                continue
            identifier=finding['VulnerabilityID']
            if not identifier:
                raise ValueError('missing finding id')
            package=finding['PkgName']
            version=finding['InstalledVersion']
            matching=[exception for exception in exceptions
                      if exception['id']==identifier and exception['package']==package
                      and exception['version']==version]
            valid=[exception for exception in matching
                   if date.fromisoformat(exception['expires'])>=today
                   and exception.get('owner') and exception.get('reason')]
            record={'id':identifier,'package':package,'version':version,
                    'target':result.get('Target'),'severity':finding['Severity'],
                    'fixed_version':finding.get('FixedVersion'),
                    'title':finding.get('Title') or identifier,
                    'description':finding.get('Description', '')}
            (waived if valid else blocked).append(record)
    return {'blocked':blocked,'waived':waived,'passed':not blocked}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report',type=Path)
    parser.add_argument('--exceptions',type=Path)
    args=parser.parse_args()
    try:
        report=json.loads(args.report.read_text())
        exceptions=json.loads(args.exceptions.read_text()) if args.exceptions else []
        result=evaluate(report,exceptions,date.today())
    except (ValueError,KeyError,TypeError,OSError) as error:
        parser.exit(2,f'{error}\n')
    print(json.dumps(result,indent=2))
    return 0 if result['passed'] else 1


if __name__=='__main__':
    raise SystemExit(main())
