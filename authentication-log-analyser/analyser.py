from datetime import datetime
from pathlib import Path

FAILURE_THRESHOLD = 5
SPRAY_THRESHOLD = 3


def create_alert(severity, ip, message):
    return {'severity': severity, 'ip': ip, 'message': message}


def analyse_logs(filename):
    total = invalid = successful = failed = 0
    failed_by_ip = {}
    successful_by_ip = {}
    consecutive_failures = {}
    targeted_users = {}
    all_ips = set()
    alerts = []

    with open(filename, 'r', encoding='utf-8') as file:
        for line in file:
            if not line.strip():
                continue
            parts = line.split()
            if len(parts) != 5:
                invalid += 1
                continue
            date, time, status, username, ip = parts
            key = (ip, username)
            if status == 'FAILED':
                failed += 1
                failed_by_ip[ip] = failed_by_ip.get(ip, 0) + 1
                consecutive_failures[key] = consecutive_failures.get(key, 0) + 1
                if ip not in targeted_users:
                    targeted_users[ip] = set()
                targeted_users[ip].add(username)
            elif status == 'SUCCESS':
                successful += 1
                successful_by_ip[ip] = successful_by_ip.get(ip, 0) + 1
                previous_failures = consecutive_failures.get(key, 0)
                if previous_failures >= FAILURE_THRESHOLD:
                    alerts.append(create_alert('HIGH', ip,
                        f'Potential account compromise: User {username} logged in successfully '
                        f'after {previous_failures} consecutive failures at {date} {time}.'))
                consecutive_failures[key] = 0
            else:
                invalid += 1
                continue
            total += 1
            all_ips.add(ip)

    for ip, count in failed_by_ip.items():
        if count >= FAILURE_THRESHOLD:
            alerts.append(create_alert('MEDIUM', ip,
                f'Potential brute-force activity: {count} failed login attempts.'))
    for ip, users in targeted_users.items():
        if len(users) >= SPRAY_THRESHOLD:
            alerts.append(create_alert('MEDIUM', ip,
                f'Potential password spraying: {len(users)} distinct accounts targeted.'))

    failure_rate = failed / total * 100 if total > 0 else 0
    report = [
        'AUTHENTICATION SECURITY REPORT', '=' * 40,
        f'Generated: {datetime.now():%Y-%m-%d %H:%M:%S}',
        f'Source file: {Path(filename).name}', '',
        'LOGIN STATISTICS', '-' * 40,
        f'Total login attempts: {total}',
        f'Successful logins: {successful}',
        f'Failed logins: {failed}',
        f'Malformed entries: {invalid}',
        f'Unique IP addresses: {len(all_ips)}',
        f'Failure rate: {failure_rate:.2f}%', '',
        'FAILED LOGINS BY IP', '-' * 40,
    ]
    for ip, count in failed_by_ip.items():
        report.append(f'{ip}: {count} failed attempts')
    report.extend(['', 'SUCCESSFUL LOGINS BY IP', '-' * 40])
    for ip, count in successful_by_ip.items():
        report.append(f'{ip}: {count} successful attempts')
    report.extend(['', 'SECURITY ALERTS', '-' * 40])
    if not alerts:
        report.append('No suspicious activity detected.')
    for alert in alerts:
        report.append(f"[{alert['severity']}] {alert['ip']}")
        report.append(alert['message'])
        report.append('')
    report.extend([f'Total alerts: {len(alerts)}', '=' * 40])
    return '\n'.join(report)


def save_report(report, filename):
    with open(filename, 'w', encoding='utf-8') as file:
        file.write(report)


def main():
    base_dir = Path(__file__).resolve().parent
    log_file = base_dir / 'sample_logs.txt'
    report_file = base_dir / 'security_report.txt'
    try:
        report = analyse_logs(log_file)
        print(report)
        save_report(report, report_file)
        print('\nReport successfully saved.')
    except FileNotFoundError:
        print('Error: Log file not found.')
    except PermissionError:
        print('Error: Permission denied.')
    except OSError as error:
        print(f'File operation failed: {error}')
    except UnicodeError:
        print('Error: Invalid text encoding.')


if __name__ == '__main__':
    main()
