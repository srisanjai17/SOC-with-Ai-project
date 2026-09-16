import http.cookiejar, json, urllib.request, re, sys

try:
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    opener.open(urllib.request.Request(
        'http://127.0.0.1:8002/api/auth/login',
        data=json.dumps({'username': 'admin', 'password': 'admin123'}).encode(),
        headers={'Content-Type': 'application/json'}
    ))
    r = opener.open(urllib.request.Request('http://127.0.0.1:8002/'))
    d = r.read().decode()
    ep = re.compile('[\U0001F300-\U0001F9FF\U0001F000-\U0001FFFF\U00002600-\U000027BF\U00002702-\U000027BF\U00002B05-\U00002B55]', re.UNICODE)
    emojis = ep.findall(d)
    print(f'Dashboard: {len(d)} bytes')
    print(f'Emojis in dashboard: {len(emojis)}')
    sections = ['SOC with AI', 'Network Admin Center', 'Prioritized Alerts', 'Incident Timeline']
    for s in sections:
        if s in d:
            print(f'  Section found: {s}')
        else:
            print(f'  MISSING: {s}')
except Exception as e:
    print(f'Error: {e}')
