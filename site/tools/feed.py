"""Feeds a demo hub with four fictional hosts, so screenshots show the real UI and no real network."""
import json, math, random, sys, time, urllib.request
BASE, TOKEN = sys.argv[1], open(sys.argv[2]).read().strip()
PI_DIES = float(sys.argv[3])          # seconds until host "pi" stops reporting
G = 1 << 30; M = 60_000; H = 60 * M; D = 24 * H
T0 = int(time.time() * 1000); rnd = random.Random(4)
HOSTS = {  # cores, ram, used, disk, used, cpu%, cpu °C, disk °C, days up, os, arch, ip, nic
    'nas': (4, 8, 3.1, 7300, 5480, 9, 44, 41, 41, 'Debian GNU/Linux 13', 'amd64', '192.168.1.10', 'enp1s0'),
    'mini': (12, 32, 17.8, 930, 402, 23, 56, 43, 12, 'Ubuntu 24.04 LTS', 'amd64', '192.168.1.20', 'eno1'),
    'forge': (16, 64, 38, 1860, 1210, 37, 63, 47, 5, 'Ubuntu 24.04 LTS', 'amd64', '192.168.1.30', 'enp5s0'),
    'pi': (4, 8, 2.2, 116, 39, 6, 51, 0, 88, 'Debian GNU/Linux 13', 'arm64', '192.168.1.40', 'wlan0'),
}

def metrics(n, h, t):
    c0, ram, used, dt, du, cpu, temp, dtemp, up, _, _, _, nic = h
    w = math.sin(t / 47) * .35 + math.sin(t / 11 + len(n)) * .2 + rnd.uniform(-.15, .15)
    c = max(1, cpu * (1 + w)); rx = abs(3e5 * (1 + w) + rnd.uniform(0, 2e5)); wifi = nic[0] == 'w'
    m = dict(ts=int(time.time() * 1000), cpu=c, cores=c0, load1=c * c0 / 100, load5=c * c0 / 110, load15=c * c0 / 115,
             memTotal=ram * G, memUsed=int(used * G * (1 + w * .03)), memAvailable=int((ram - used) * G), swapTotal=4 * G,
             swapUsed=G // 5, oomKills=0, psi=dict(memSome=0, memFull=0, cpuSome=1.2, ioSome=.6), diskTotal=dt * G,
             diskUsed=du * G, uptime=up * 86400 + t, cpuTemp=temp + w * 6, diskTemp=dtemp, netRx=rx, netTx=rx * .4,
             ifaces=[dict(name=nic, rx=rx, tx=rx * .4, up=True, kind='wifi' if wifi else 'ether')], defIface=nic,
             tcp={'ESTAB': 14, 'LISTEN': 9}, sshConns=[], remotes=[])
    if wifi: m['wifi'] = dict(iface=nic, quality=62, signal=-58)
    if n == 'forge': m['gpus'] = [dict(index=0, name='NVIDIA GeForce RTX 3060', util=48 + w * 20, memUsed=7400, memTotal=12288, temp=66, power=121)]
    return m

def ctr(n, img, port, mem, dead=False):
    return dict(id=(n * 12)[:6].encode().hex(), name=n, image=img, state='exited' if dead else 'running',
                status='Exited (1) 40 minutes ago' if dead else 'Up 5 days (healthy)', health='' if dead else 'healthy',
                exitCode=int(dead), restarts=0, oomKilled=False, started=T0 - 5 * D, finished=T0 - 40 * M if dead else 0,
                cpu=2.1, mem=int(mem * G), memLimit=0, ports=[port] if port else [])
CTRS = {'mini': [ctr('jellyfin', 'jellyfin/jellyfin', '0.0.0.0:8096->8096/tcp', 1.4), ctr('immich', 'immich-server', '0.0.0.0:2283->2283/tcp', 2.1),
                 ctr('paperless', 'paperless-ngx', '0.0.0.0:8000->8000/tcp', .7, True), ctr('postgres', 'postgres:17', '', .5)],
        'nas': [ctr('syncthing', 'syncthing/syncthing', '0.0.0.0:8384->8384/tcp', .3)],
        'forge': [ctr('ollama', 'ollama/ollama', '127.0.0.1:11434->11434/tcp', 9.2)]}
DISKS = {'nas': [('sda', 'WDC WD40EFRX', 'ata', 0, 41), ('sdb', 'WDC WD40EFRX', 'ata', 24, 43)],
         'mini': [('nvme0', 'Samsung SSD 980 1TB', 'nvme', 0, 43)], 'forge': [('nvme0', 'WD_BLACK SN770 2TB', 'nvme', 0, 47)]}
PORTS = {'nas': [('tcp', 2049, 'nfsd')], 'mini': [('tcp', 8096, 'docker-proxy'), ('tcp', 2283, 'docker-proxy')], 'pi': [('udp', 53, 'pihole-FTL')]}

def inv(n, h):
    unit = lambda u, d: dict(name=u + '.service', desc=d, active='active', sub='running', since=T0 - 5 * D, restarts=0)
    probe = lambda i, t, k, ms: dict(id=i, target=t, kind=k, ok=True, ms=ms, err='', fails=0)
    mounts = [dict(path='/', dev='/dev/root', fs='ext4', total=h[3] * G, used=h[4] * G, net=False)]
    if n == 'mini': mounts.append(dict(path='/mnt/media', dev='nas:/media', fs='nfs4', total=7300 * G, used=5480 * G, net=True))
    return dict(
        collectors=[dict(name=x, state='ok', msg='') for x in ('systemd', 'journald', 'firewall', 'ports', 'smart', 'updates', 'reach')],
        units=[unit('ssh', 'OpenBSD Secure Shell server'), unit('cron', 'Regular background program processing'), unit('docker', 'Docker Application Container Engine')],
        timers=[], containers=CTRS.get(n), mounts=mounts, pools=[], ups=[], certs=[], gateway='192.168.1.1',
        firewall=dict(kind='ufw', active=True, defaultIn='deny', defaultOut='allow', ruleCount=0, blockedFrom='log', blocked24h=212 if n == 'mini' else 31,
                      rules=[{'to': '22/tcp', 'action': 'ALLOW IN', 'from': '192.168.1.0/24', 'v6': False}], topBlocked=[dict(port='tcp/23', n=88, topSrc='203.0.113.7')]),
        ports=[dict(proto=p, port=q, addr='0.0.0.0', prog=g, pid=900 + q % 97) for p, q, g in [('tcp', 22, 'sshd')] + PORTS.get(n, [])],
        smart=[dict(dev='/dev/' + d, model=m, serial='DEMO' + d.upper(), kind=k, passed=True, temp=t, hours=31200, realloc=p, pending=p // 3, mediaErrors=0,
                    wear=4 if k == 'nvme' else -1, uncorrect=0, critWarning=0) for d, m, k, p, t in DISKS.get(n, [])],
        updates=dict(pending=6 if n == 'mini' else 0, security=0, reboot=False, rebootPkgs=[]),
        reach=[probe('gateway', '192.168.1.1', 'icmp', .6), probe('internet', '1.1.1.1', 'icmp', 11.8), probe('dns', 'one.one.one.one', 'dns', 14)],
        addrs=[dict(iface=h[12], addr=h[11] + '/24')],
        backups=[dict(name='photos', path='/srv/backup/photos-*', last=T0 - 7 * H, size=212 * G, count=7, maxAge=93600)] if n == 'nas' else [])

def state(n, h):
    return dict(hostname=n, os=h[9], kernel='6.12.0', failedUnits=[], pm2=[], agentVer='2.0.0-alpha.0', platform='linux', arch=h[10],
                sessions=[{'user': 'sam', 'tty': 'pts/0', 'from': '192.168.1.55', 'since': '09:12'}] if n == 'mini' else [])

def ev(ago, cat, sev, msg, code, **p):
    t = T0 - ago * M; p = {k: str(v) for k, v in p.items()}
    return dict(id=f'{code}-{t}', ts=t, last=t, count=1, cat=cat, sev=sev, msg=msg, code=code, params=p, fields=p)
EVENTS = {
    'mini': [ev(150, 'SSH', 'info', 'Login succeeded: sam from 192.168.1.55 (publickey)', 'ssh.login_ok', user='sam', ip='192.168.1.55', method='publickey'),
             ev(96, 'NFS', 'warn', 'NFS server nas is not responding', 'nfs.down', server='nas'), ev(88, 'NFS', 'notice', 'NFS server nas is back (OK)', 'nfs.recovered', server='nas'),
             ev(40, 'DOCKER', 'warn', 'Container paperless exited with code 1', 'docker.died', name='paperless', exit_code=1)],
    'forge': [ev(64, 'NET', 'warn', 'Network link enp5s0 went down', 'link.down', iface='enp5s0'), ev(62, 'NET', 'notice', 'Network link enp5s0 is back up', 'link.recovered', iface='enp5s0')],
    'nas': [ev(121, 'SSH', 'notice', 'Login failed: admin from 192.168.1.77 (password)', 'ssh.login_failed', user='admin', ip='192.168.1.77', method='password')]}

i, start = 0, time.time()
while True:
    for n, h in HOSTS.items():
        if n == 'pi' and time.time() - start > PI_DIES: continue
        body = dict(host=n, metrics=metrics(n, h, i))
        if i % 15 == 0: body |= dict(state=state(n, h), inv=inv(n, h))
        if i == 1: body['events'] = EVENTS.get(n, [])
        urllib.request.urlopen(urllib.request.Request(BASE + '/api/ingest', json.dumps(body).encode(), {'Content-Type': 'application/json', 'Authorization': 'Bearer ' + TOKEN}))
    i += 1; time.sleep(1)
