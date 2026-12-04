from datetime import date
from gate import evaluate


def run(payload):
    report = evaluate(payload['report'], payload.get('exceptions', []), date.today())
    return {'message': 'Yayın politikası geçti.' if report['passed'] else 'Yayın politikası bulgular nedeniyle engellendi.',
            'metrics': {'Engelleyen bulgu': len(report['blocked']), 'Geçerli istisna': len(report['waived'])},
            'findings': report['blocked'], 'details': report}
