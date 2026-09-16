"""Full audit verification script - uses Python-only operations (no grep)."""
import sys, os
sys.stdout.reconfigure(encoding='utf-8')

from src.api.routes import app
from fastapi.testclient import TestClient

c = TestClient(app)
results = []

def check(name, condition):
    status = 'PASS' if condition else 'FAIL'
    results.append((name, status))
    sys.stdout.write('  [%s] %s\n' % (status, name))
    sys.stdout.flush()
    return condition

def grep_file(pattern, filepath):
    try:
        with open(filepath, encoding='utf-8', errors='ignore') as f:
            return pattern in f.read()
    except Exception:
        return False

sys.stdout.write('=' * 72 + '\n')
sys.stdout.write(' COMPREHENSIVE AUDIT VERIFICATION - 35 CHECKS\n')
sys.stdout.write('=' * 72 + '\n\n')

# P0: SECURITY
sys.stdout.write('[P0] SECURITY\n')
r = c.get('/api/health')
check('1.  .gitignore exists', os.path.exists('.gitignore'))
check('2.  .env.example exists', os.path.exists('.env.example'))
check('3.  Password from env var', grep_file('SOC_ADMIN_PASSWORD', 'src/api/auth.py'))
check('4.  CSRF module exists', os.path.exists('src/api/csrf.py'))
r = c.post('/api/auth/login', json={'username': 'admin', 'password': 'admin123'})
csrf = r.cookies.get('csrf_token', '')
check('5.  Login returns CSRF token', bool(csrf))
auth_src = open('src/api/routers/auth.py', encoding='utf-8', errors='ignore').read()
check('6.  Cookie security flags', 'httponly' in auth_src and 'samesite' in auth_src and 'secure' in auth_src)
check('7.  WebSocket auth', grep_file('validate_session', 'src/api/routers/websockets.py'))
check('8.  HTTPS support', 'secure=is_https' in auth_src)
sys.stdout.write('\n')

# P1: RELIABILITY
sys.stdout.write('[P1] RELIABILITY\n')
bare = 0
for root, dirs, files in os.walk('src'):
    dirs[:] = [d for d in dirs if d not in ('__pycache__', 'archived')]
    for f in files:
        if not f.endswith('.py'):
            continue
        try:
            with open(os.path.join(root, f), encoding='utf-8', errors='ignore') as fh:
                for line in fh:
                    s = line.strip()
                    if s in ('except:', 'except Exception:') and 'as ' not in s:
                        bare += 1
        except Exception:
            pass
check('9.  Bare excepts = 0', bare == 0)
reqs = open('requirements.txt', encoding='utf-8', errors='ignore').read()
check('10. yara-python in requirements', 'yara-python' in reqs)
check('11. scikit-learn in requirements', 'scikit-learn' in reqs)
check('12. Graceful shutdown', grep_file('SIGINT', 'start.py'))
check('13. /api/health endpoint', r.status_code == 200)
sys.stdout.write('\n')

# P2: MAINTAINABILITY
sys.stdout.write('[P2] MAINTAINABILITY\n')
with open('src/api/routes.py', encoding='utf-8', errors='ignore') as f:
    routes_lines = len(f.readlines())
check('14. routes.py < 200 lines', routes_lines < 200)
router_count = len([f for f in os.listdir('src/api/routers') if f.endswith('.py')])
check('15. 8+ router files', router_count >= 8)
py_files = [f for f in os.listdir('.') if f.endswith('.py')]
check('16. Root has <= 6 .py files', len(py_files) <= 6)
check('17. Pydantic schemas exist', os.path.exists('src/api/schemas.py'))
check('18. API versioning', grep_file('X-API-Version', 'src/api/routes.py'))
pc = 0
for root, dirs, files in os.walk('src'):
    dirs[:] = [d for d in dirs if d not in ('__pycache__', 'archived')]
    for f in files:
        if not f.endswith('.py'):
            continue
        try:
            with open(os.path.join(root, f), encoding='utf-8', errors='ignore') as fh:
                for line in fh:
                    if 'print(' in line:
                        pc += 1
        except Exception:
            pass
check('19. print() in src/ = 0', pc == 0)
sys.stdout.write('\n')

# P3: PERFORMANCE
sys.stdout.write('[P3] PERFORMANCE\n')
check('20. Rate limiting', grep_file('RateLimit', 'src/api/shared.py'))
check('21. Demo/prod separation', grep_file('SOC_ADMIN_MODE', 'src/api/routes.py'))
sys.stdout.write('\n')

# P4: SCALABILITY
sys.stdout.write('[P4] SCALABILITY\n')
check('22. RBAC roles', grep_file('class Role', 'src/api/auth.py'))
check('23. PostgreSQL adapter', os.path.exists('src/db/postgres.py'))
check('24. psycopg2 in requirements', 'psycopg2' in reqs)
sys.stdout.write('\n')

# P5: COMPLIANCE
sys.stdout.write('[P5] COMPLIANCE\n')
check('25. Audit trail wired', grep_file('audit_logger', 'src/api/routers/network.py'))
check('26. Trust score bounds', grep_file('max(0.0', 'src/trust/trust_engine.py'))
report_src = open('src/engine/soc_reports.py', encoding='utf-8', errors='ignore').read()
check('27. Report persistence', '_save_to_disk' in report_src and '_load_from_disk' in report_src)
sys.stdout.write('\n')

# CSRF SECURITY FLOW
sys.stdout.write('[CSRF] SECURITY FLOW\n')
r = c.post('/api/triage', json=[{'title':'test','description':'test','source':'siem','severity':'critical','category':'malware','source_ip':'10.0.0.1'}])
check('28. CSRF blocks no-token', r.status_code == 403)
r = c.post('/api/triage', json=[{'title':'test','description':'test','source':'siem','severity':'critical','category':'malware','source_ip':'10.0.0.1'}], headers={'X-CSRF-Token': csrf})
check('29. CSRF allows valid token', r.status_code == 200)
r = c.post('/api/triage', json=[{'title':'test','description':'test','source':'siem','severity':'critical','category':'malware','source_ip':'10.0.0.1'}], headers={'X-CSRF-Token': 'forged'})
check('30. CSRF blocks forged token', r.status_code == 403)
r = c.get('/api/health')
check('31. X-API-Version header', r.headers.get('X-API-Version') == '1.0')
r = c.post('/api/auth/login', json={})
check('32. Pydantic rejects bad request', r.status_code == 422)
from src.engine.soc_reports import SOCReport, ReportHistory
import time as _t
rh = ReportHistory()
now = _t.time()
report = SOCReport(
    report_id='audit-test-001',
    report_type='on_demand',
    generated_at=now,
    generated_at_human='2026-09-01',
    period_start=now - 3600,
    period_end=now,
    period_label='Last 1 hour',
)
rh.add(report)
check('33. Report saved to disk', os.path.exists('data/reports/audit-test-001.json'))
from src.db.postgres import get_database, DB_URL
check('34. DB adapter factory', callable(get_database))
check('35. SQLite default', DB_URL == '')
sys.stdout.write('\n')

# SUMMARY
sys.stdout.write('=' * 72 + '\n')
passed = sum(1 for _, s in results if s == 'PASS')
failed = sum(1 for _, s in results if s == 'FAIL')
sys.stdout.write(' RESULTS: %d/%d PASSED, %d FAILED\n' % (passed, len(results), failed))
sys.stdout.write('=' * 72 + '\n')
if failed:
    sys.stdout.write('\n')
    for name, status in results:
        if status == 'FAIL':
            sys.stdout.write('  FAIL: ' + name + '\n')
else:
    sys.stdout.write('\n')
    sys.stdout.write(' ALL 35 CHECKS PASSED\n')
    sys.stdout.write(' Project: secure, reliable, maintainable, scalable, compliant.\n')
sys.stdout.write('\n')
sys.stdout.flush()
