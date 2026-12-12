import json, os, socket, struct, subprocess, tempfile, time, urllib.request, urllib.error
from pathlib import Path
import sys
binary = str(Path(sys.argv[1]).resolve()) if len(sys.argv) > 1 else str(Path(__file__).resolve().parents[1] / 'target/debug/dnslog-rs')
last_headers = {}
def port(kind):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(('127.0.0.1', 0)); return s.getsockname()[1]
http_port, dns_port = port(socket.SOCK_STREAM), port(socket.SOCK_DGRAM)
base = f'http://127.0.0.1:{http_port}'
def req(path, token=None, body=None, method=None, cookie=None):
    global last_headers
    headers = {'Content-Type': 'application/json'}
    if token: headers['token'] = token
    if cookie: headers['Cookie'] = cookie
    r = urllib.request.Request(base+path, headers=headers, data=json.dumps(body).encode() if body is not None else None, method=method)
    try: response = urllib.request.urlopen(r, timeout=3)
    except urllib.error.HTTPError as e: response = e
    with response:
        last_headers = {k.lower(): v for k, v in response.headers.items()}
        raw = response.read()
        try: data = json.loads(raw)
        except ValueError: data = None
        return response.status, data

def dns(name):
    packet = struct.pack('!6H', 1234, 0x100, 1, 0, 0, 0)+b''.join(bytes([len(p)])+p.encode() for p in name.split('.'))+b'\0'+struct.pack('!HH', 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(2); s.sendto(packet, ('127.0.0.1', dns_port)); response = s.recv(1500)
        assert response[:2] == packet[:2] and response[-4:] == b'\x7f\0\0\1'
with tempfile.TemporaryDirectory(prefix='dnslog-smoke-') as directory:
    env = dict(os.environ, HTTP_ADDR=f'127.0.0.1:{http_port}', DNS_ADDR=f'127.0.0.1:{dns_port}', DNS_DOMAIN='demo.com', DNS_ANSWER='127.0.0.1', ADMIN_USERNAME='admin', ADMIN_PASSWORD='local-test-password', ADMIN_SUBDOMAIN='admin', ADMIN_PATH='smoke', DATABASE_URL='sqlite://test.db', COOKIE_SECURE='false')
    with open(Path(directory, 'output.log'), 'w+') as log:
        proc = subprocess.Popen([binary], cwd=directory, env=env, stdout=log, stderr=log)
        try:
            for _ in range(100):
                if proc.poll() is not None:
                    log.seek(0); raise RuntimeError(log.read())
                try:
                    if req('/')[0] == 200: break
                except OSError: pass
                time.sleep(.05)
            else: raise AssertionError('startup timeout')
            status, login = req('/admin/smoke/api/login', body={'username':'admin','password':'local-test-password'})
            admin = login['data']['token']
            for label in ['alice','bob']:
                assert req('/admin/smoke/api/users', admin, {'token': label+'-token', 'subdomain':label})[1]['code'] == 200
            assert req('/api/records')[0] == 401
            assert req('/api/verifyToken', body={'token': 'alice-token'})[1]['code'] == 200
            cookie = last_headers['set-cookie']
            assert 'HttpOnly' in cookie
            sid = cookie.split(';')[0]
            assert req('/', cookie=sid)[0] == 200
            assert req('/api/logout', method='POST', cookie=sid)[1]['code'] == 200
            assert 'Max-Age=0' in last_headers['set-cookie']
            assert req('/admin/smoke/api/users', admin, {'token': 'invalid token', 'subdomain':'bad'})[1]['code'] == 400
            dns('one.alice.demo.com')
            dns('one.admin.demo.com')
            assert req('/alice/check', body={'hello':'world'})[0] == 404
            for _ in range(60):
                page = req('/api/records', 'alice-token')[1]['data']
                if len(page['records']) == 2 and len(req('/api/records', admin)[1]['data']['records']) == 1:
                    break
                time.sleep(.05)
            assert len(page['records']) == 2, page
            assert all('Request' not in r for r in page['records'])
            record = next(r for r in page['records'] if r['Type']=='HTTP')
            assert req('/api/records/'+str(record['Id']), 'bob-token')[0] == 404
            detail = req('/api/records/'+str(record['Id']), 'alice-token')[1]['data']
            assert 'world' in detail['Request']
            assert req('/api/records?after='+str(page['cursor']), 'alice-token')[1]['data']['records'] == []
            assert req('/alice/second')[0] == 404
            delta = req('/api/records?after='+str(page['cursor']), 'alice-token')[1]['data']['records']
            assert len(delta) == 1 and delta[0]['Subdomain'] == '/alice/second'
            legacy = req('/api/getDnsData', 'alice-token')[1]['data']
            assert len(legacy)==3 and 'Request' in legacy[0] and 'Id' not in legacy[0]
            assert req('/admin/smoke/api/users/1', admin, method='DELETE')[1]['code']==400
            assert len(req('/api/records', admin)[1]['data']['records']) == 1
            assert req('/alice/oversized', body={'body': 'x' * 65537})[0] == 404
            records = req('/api/records', 'alice-token')[1]['data']['records']
            oversized = next(r for r in records if r['Subdomain'] == '/alice/oversized')
            assert 'body omitted' in req('/api/records/'+str(oversized['Id']), 'alice-token')[1]['data']['Request']
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(2)
                name = 'outside.example.org'
                packet = struct.pack('!6H', 1234, 0x100, 1, 0, 0, 0)+b''.join(bytes([len(p)])+p.encode() for p in name.split('.'))+b'\0'+struct.pack('!HH', 1, 1)
                s.sendto(packet, ('127.0.0.1', dns_port))
                response = s.recv(1500)
                assert struct.unpack('!H', response[2:4])[0] == 0x8105
                assert struct.unpack('!H', response[6:8])[0] == 0
            users = req('/admin/smoke/api/users', admin)[1]['data']
            alice = next(u for u in users if u['subdomain']=='alice')
            assert req('/admin/smoke/api/users/'+str(alice['id']), admin, method='DELETE')[1]['code'] == 200
            assert req('/api/records', 'alice-token')[0] == 401
            print('PASS: UDP DNS response and persistence; HTTP capture; incremental API; lazy details; auth isolation; legacy API; admin protection; user deletion')
        finally:
            proc.terminate()
            try: proc.wait(timeout=3)
            except subprocess.TimeoutExpired: proc.kill(); proc.wait()
