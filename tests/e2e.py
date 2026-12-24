#!/usr/bin/env python3
"""Teste de ponta a ponta contra um servidor DESCARTÁVEL já instalado.
Cria e apaga contas reais.  uso: sudo E2E_SENHA=<palavra-passe do admin> tests/e2e.py"""
import http.client, imaplib, os, re, smtplib, ssl, subprocess, sys, tempfile, time, urllib.parse
from email.message import EmailMessage

TLS = ssl._create_unverified_context()
falhas = 0
def ok(nome, cond, extra=''):
    global falhas
    falhas += not cond
    print(('ok    ' if cond else 'FALHA ') + nome, '' if cond else extra, flush=True)
def sh(*a, **k): return subprocess.run(a, capture_output=True, text=True, timeout=60, **k)
def espera(f, t=15):
    fim = time.time() + t
    while time.time() < fim:
        if f(): return True
        time.sleep(.4)
    return False

class Cliente:
    def __init__(s, nome, senha):
        s.ck = s.csrf = ''
        st, _, h = s.req('POST', '/entrar', nome=nome, senha=senha)
        s.entrou = st == 303
        s.ck = (h.get('Set-Cookie') or '').split(';')[0]
        if s.entrou: s.csrf = re.search(r'name="csrf" value="(\w+)"', s.get(h['Location']))[1]
    def req(s, m, _p, _raw=None, _ct='application/x-www-form-urlencoded', **f):
        c = http.client.HTTPSConnection('127.0.0.1', 2087, context=TLS, timeout=90)
        c.request(m, _p, _raw if _raw is not None else urllib.parse.urlencode(f), {'Cookie': s.ck, 'Content-Type': _ct})
        r = c.getresponse(); return r.status, r.read(), r.headers
    def get(s, p): return s.req('GET', p)[1].decode('utf-8', 'replace')
    def post(s, _p, **f):
        """devolve (correu bem, mensagem)"""
        st, b, h = s.req('POST', _p, csrf=s.csrf, **f)
        if st != 303: return False, f'{st} {re.sub("<[^>]+>", " ", b.decode())[:200]}'
        t = s.get(h['Location'])
        m = re.search(r'<p class="aviso( mau)?" role="status">(.*?)</p>', t, re.S)
        return (not (m and m[1]), m[2] if m else '')
    def upload(s, pasta, nome, dados, csrf=None):
        b = 'XxXx'
        corpo = b''.join(f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode() for k, v in (('csrf', csrf or s.csrf), ('p', pasta)))
        corpo += f'--{b}\r\nContent-Disposition: form-data; name="f"; filename="{nome}"\r\n\r\n'.encode() + dados + f'\r\n--{b}--\r\n'.encode()
        st, _, h = s.req('POST', '/conta/ficheiros/carregar', corpo, 'multipart/form-data; boundary=' + b)
        if st == 303:
            m = re.search(r'<p class="aviso mau" role="status">(.*?)</p>', s.get(h['Location']))
            if m: print('      carregar', nome + ':', m[1])
        return st
    def id(s, conta): 
        t = s.get('/servidor/contas'); return re.search(rf'<b>{conta}</b>.*?name="id" value="(\d+)"', t, re.S)[1]

def web(dom, p='/', porta=80):
    c = (http.client.HTTPConnection if porta == 80 else lambda h, q, timeout: http.client.HTTPSConnection(h, q, context=TLS, timeout=timeout))('127.0.0.1', porta, timeout=20)
    if porta == 443:
        import socket
        c.sock = TLS.wrap_socket(socket.create_connection(('127.0.0.1', 443)), server_hostname=dom)
    c.request('GET', p, headers={'Host': dom}); r = c.getresponse(); return r.status, r.read().decode('utf-8', 'replace')

SA, SB, SR = 'senha-da-ana-1', 'senha-do-beto-1', 'senha-revenda-1'
adm = Cliente('admin', os.environ['E2E_SENHA']); ok('admin entra', adm.entrou)
for n in ('ana', 'beto'): # restos de uma execução interrompida
    if f'<b>{n}</b>' in adm.get('/servidor/contas'): adm.post('/servidor/contas/remover', id=adm.id(n), confirmar=n)
m = re.search(r'<b>revenda</b>.*?name="id" value="(\d+)"', adm.get('/servidor/revendedores'), re.S)
if m: adm.post('/servidor/revendedores/remover', id=m[1])
print('-- hierarquia')
r = adm.post('/servidor/revendedores/criar', nome='revenda', email='', senha=SR, max=2); ok('cria revendedor', *r)
rev = Cliente('revenda', SR)
r = rev.post('/servidor/pacotes/criar', nome='P', disco=200, dominios=3, bases=1, caixas=2); ok('revendedor cria pacote', *r)
pac = re.search(r'<option value="(\d+)">P<', rev.get('/servidor/criar'))[1]
for n, d, s in (('ana', 'ana.test', SA), ('beto', 'beto.test', SB)):
    r = rev.post('/servidor/criar/conta', nome=n, dominio=d, senha=s, pacote=pac, email=''); ok(f'cria conta {n}', *r)
ok('terceira conta recusada (limite do revendedor)', not rev.post('/servidor/criar/conta', nome='ceu', dominio='ceu.test', senha=SA, pacote=pac)[0])
ok('nome de sistema recusado', not adm.post('/servidor/criar/conta', nome='daemon', dominio='x.test', senha=SA, pacote=1)[0])
ana, beto = Cliente('ana', SA), Cliente('beto', SB); ok('clientes entram', ana.entrou and beto.entrou)

print('-- web e PHP')
ok('site inicial', web('ana.test')[0] == 200, str(web('ana.test')))
def desconhecido():
    try: return web('outro.test', porta=443) and False
    except (http.client.HTTPException, OSError): return True
ok('HTTPS para nome desconhecido não mostra site alheio', desconhecido())
ok('HTTPS', web('ana.test', porta=443)[0] == 200)
ok('carregar ficheiro', ana.upload('public_html', 'i.php', b'<?php echo get_current_user(),":",posix_getuid(),":",PHP_VERSION;') == 303)
st, t = web('ana.test', '/i.php'); ok('PHP corre como o cliente', t.startswith('ana:') and ':0:' not in t, t)
ok('ficheiros ocultos bloqueados', ana.upload('public_html', '.env', b'x') == 303 and web('ana.test', '/.env')[0] == 403)
ok('carregar sem CSRF recusado', ana.upload('public_html', 'n.txt', b'x', csrf='nao') == 404 and not os.path.exists('/home/ana/public_html/n.txt'))
r = ana.post('/conta/ficheiros/guardar', p='public_html/olá.html', texto='linha1\r\nção'); ok('editar ficheiro', r[0] and open('/home/ana/public_html/olá.html').read() == 'linha1\nção', r[1])
ok('descarregar', ana.req('GET', '/conta/ficheiros/descarregar?p=public_html/ol%C3%A1.html')[1].decode() == 'linha1\nção')

print('-- isolamento entre contas')
beto.upload('public_html', 'segredo.php', b'<?php $senha="topsecret";')
ana.upload('public_html', 'roubo.php', b'<?php echo @file_get_contents("/home/beto/public_html/segredo.php") ?: "NADA"; echo shell_exec("cat /home/beto/public_html/segredo.php 2>&1");')
ok('PHP não lê outra conta', 'topsecret' not in web('ana.test', '/roubo.php')[1], web('ana.test', '/roubo.php')[1])
sh('runuser', '-u', 'ana', '--', 'ln', '-s', '/home/beto/public_html/segredo.php', '/home/ana/public_html/l.txt'); sh('runuser', '-u', 'ana', '--', 'ln', '-s', '/etc', '/home/ana/etc')
sh('runuser', '-u', 'ana', '--', 'ln', '-s', 'olá.html', '/home/ana/public_html/meu.html'); ok('symlink próprio funciona', 'linha1' in web('ana.test', '/meu.html')[1])
ok('symlink para outra conta recusado pelo nginx', web('ana.test', '/l.txt')[0] in (403, 404) and 'topsecret' not in web('ana.test', '/l.txt')[1], str(web('ana.test', '/l.txt')))
ok('gestor não sai da pasta pessoal', 'root:x' not in ana.get('/conta/ficheiros/descarregar?p=../../etc/passwd') + ana.get('/conta/ficheiros/descarregar?p=etc/passwd') + ana.get('/conta/ficheiros/descarregar?p=/home/ana/etc/passwd'))
ok('subdomínio alheio recusado', not ana.post('/conta/dominios/criar', dominio='loja.beto.test', pasta='public_html/x')[0])
ok('cliente não chega ao servidor', ana.req('GET', '/servidor/contas')[0] == 404)
ok('apagar base alheia recusado', not ana.post('/conta/bases/apagar', nome='beto_x')[0])
u = sh('runuser', '-u', 'ana', '--', 'curl', '-s', '--unix-socket', '/run/embondeiro/agent.sock', 'http://a/do/server.info'); ok('cliente não fala com o agente', u.returncode != 0 and not u.stdout)
ok('estado e segredos ilegíveis para clientes', all(sh('runuser', '-u', 'ana', '--', 'cat', f).returncode for f in ('/etc/embondeiro/accounts/beto.json', '/etc/embondeiro/mail/passwd', '/var/lib/embondeiro/web/painel.db', '/etc/embondeiro/certs/beto.test.key', '/var/log/embondeiro/beto.test.access.log')))

print('-- domínios e DNS')
r = ana.post('/conta/dominios/criar', dominio='loja.ana.test', pasta='public_html/loja'); ok('subdomínio', *r)
ana.upload('public_html/loja', 'index.html', b'LOJA'); ok('subdomínio serve a sua pasta', web('loja.ana.test')[1] == 'LOJA')
dig = lambda n, t: sh('dig', '+short', '+time=2', '@127.0.0.1', n, t).stdout.strip()
ok('DNS da conta', espera(lambda: dig('ana.test', 'A') == '127.0.0.1') and dig('ana.test', 'MX') == '10 mail.ana.test.', dig('ana.test', 'A'))
r = ana.post('/conta/dns/criar', dominio='ana.test', nome='_t', tipo='TXT', valor='a "b" ' + 'x'*300, ttl=300, prio=0); ok('registo TXT longo', r[0] and espera(lambda: dig('_t.ana.test', 'TXT').count('x') == 300), r[1])
ok('injeção na zona recusada', not ana.post('/conta/dns/criar', dominio='ana.test', nome='a', tipo='TXT', valor='x\n$INCLUDE /etc/passwd', ttl=300, prio=0)[0])

print('-- bases de dados')
SDB = "s'enha\\ \"x"
r = ana.post('/conta/bases/criar', nome='site'); ok('cria base', *r)
r = ana.post('/conta/bases/utilizador', nome='u', senha=SDB); ok('utilizador com palavra-passe difícil', *r)
r = ana.post('/conta/bases/permitir', nome='ana_site', para='ana_u'); ok('dá acesso', *r)
ok('limite de bases do pacote', not ana.post('/conta/bases/criar', nome='outra')[0])
my = lambda q: sh('mariadb', '-uana_u', '-p' + SDB, '-NBe', q)
q = my('create table ana_site.t(a int); insert into ana_site.t values(42); select a from ana_site.t; show databases'); ok('base utilizável', '42' in q.stdout and 'mysql' not in q.stdout.split(), q.stderr + q.stdout)
sh('mariadb', '-e', 'create database anaXsite'); ok('o _ da permissão não é curinga', my('create table anaXsite.t(a int)').returncode != 0); sh('mariadb', '-e', 'drop database anaXsite')

print('-- correio')
for n in ('info', 'eu'): r = ana.post('/conta/correio/criar', nome=n, dominio='ana.test', senha='correio-forte-1'); ok(f'caixa {n}', *r)
ok('limite de caixas', not ana.post('/conta/correio/criar', nome='mais', dominio='ana.test', senha='correio-forte-1')[0])
r = ana.post('/conta/reencaminhar/criar', nome='vendas', dominio='ana.test', para='info@ana.test'); ok('reencaminhamento', *r)
def envia(de, para, user=None, porta=587):
    m = EmailMessage(); m['From'], m['To'], m['Subject'] = de, para, 'teste'; m.set_content('ola')
    s = smtplib.SMTP('127.0.0.1', porta, timeout=20)
    if user: s.starttls(context=TLS); s.login(user, 'correio-forte-1')
    s.send_message(m); s.quit()
def tenta(*a, **k):
    try: envia(*a, **k); return ''
    except Exception as e: return repr(e)
e = tenta('eu@ana.test', 'vendas@ana.test', user='eu@ana.test'); ok('envio autenticado', not e, e)
def lido():
    try:
        i = imaplib.IMAP4_SSL('127.0.0.1', 993, ssl_context=TLS, timeout=10); i.login('info@ana.test', 'correio-forte-1')
        n = int(i.select()[1][0]); i.logout(); return n == 1
    except Exception as x: return False
ok('entrega e leitura por IMAP', espera(lido))
ok('mensagens pertencem ao cliente', sh('stat', '-c', '%U', '/home/ana/mail/ana.test/info').stdout.strip() == 'ana')
ok('falsificar remetente recusado', 'not owned' in tenta('info@ana.test', 'eu@ana.test', user='eu@ana.test'))
ok('envio sem autenticação na 587 recusado', bool(tenta('x@fora.test', 'y@fora.test')))
try: imaplib.IMAP4_SSL('127.0.0.1', 993, ssl_context=TLS, timeout=10).login('ana', SA); x = False
except imaplib.IMAP4.error: x = True
ok('senha da conta não abre IMAP', x)

print('-- SFTP, cron e cópias')
ssh = ['sshpass', '-p', SA]; op = ['-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=/dev/null', '-o', 'PreferredAuthentications=password']
p = sh(*ssh, 'sftp', *op, 'ana@127.0.0.1', input='pwd\nls public_html\n'); ok('SFTP', 'i.php' in p.stdout and '/home/ana' in p.stdout, p.stdout + p.stderr)
p = sh(*ssh, 'ssh', *op, 'ana@127.0.0.1', 'id'); ok('sem linha de comandos', 'uid=' not in p.stdout)
r = ana.post('/conta/cron/criar', nome='* * * * *', valor='id -un > /home/ana/cron.txt'); ok('cron criado', r[0] and 'cron.txt' in sh('crontab', '-u', 'ana', '-l').stdout, r[1])
r = ana.post('/conta/copias/criar'); ok('cópia de segurança', *r)
f = re.search(r'copia-ana-[\d-]+\.tar\.gz', ana.get('/conta/copias'))[0]
with tempfile.NamedTemporaryFile(suffix='.tgz') as t:
    t.write(ana.req('GET', '/conta/ficheiros/descarregar?p=backups/' + f)[1]); t.flush()
    l = sh('tar', '-tzf', t.name).stdout; ok('cópia tem site, correio e base', all(x in l for x in ('./public_html/i.php', './backups/ana_site.sql', './mail/ana.test/info/')), l)
    ok('base exportada com dados', '(42)' in sh('tar', '-xOzf', t.name, './backups/ana_site.sql').stdout)
ok('visitas contadas', '/i.php' in ana.get('/conta/visitas'))

print('-- suspender, reativar e remover')
i = rev.id('ana'); r = rev.post('/servidor/contas/suspender', id=i); ok('suspende', *r)
ok('site suspenso', espera(lambda: web('ana.test')[0] == 503, 5) and web('beto.test')[0] == 200, str(web('ana.test')))
ok('painel, IMAP, SFTP e base fechados', not Cliente('ana', SA).entrou and not lido() and sh(*ssh, 'sftp', *op, 'ana@127.0.0.1', input='ls\n').returncode != 0 and my('select 1').returncode != 0)
ok('sessão antiga terminada', ana.req('GET', '/conta')[0] == 303)
r = rev.post('/servidor/contas/reativar', id=i); ok('reativa', r[0] and espera(lambda: web('ana.test', '/i.php')[1].startswith('ana:'), 5) and Cliente('ana', SA).entrou and my('select 1').returncode == 0 and lido(), r[1])
ok('remover sem confirmar recusado', not rev.post('/servidor/contas/remover', id=i, confirmar='')[0])
for n in ('ana', 'beto'): r = rev.post('/servidor/contas/remover', id=rev.id(n), confirmar=n); ok(f'remove {n}', *r)
r = adm.post('/servidor/revendedores/remover', id=re.search(r'<b>revenda</b>.*?name="id" value="(\d+)"', adm.get('/servidor/revendedores'), re.S)[1]); ok('remove revendedor', *r)
resto = [x for x in sh('bash', '-c', "ls -d /home/ana /etc/nginx/conf.d/emb-ana* /etc/php/*/fpm/pool.d/emb-ana* /etc/bind/embondeiro/*ana* /etc/embondeiro/accounts/{ana,beto}.json 2>/dev/null; getent passwd ana; mariadb -NBe \"show databases like 'ana%'; select user from mysql.user where user like 'ana%'\"").stdout.split('\n') if x]
ok('nada fica para trás', not resto, str(resto))
print(f'\n{falhas} falha(s)'); sys.exit(falhas > 0)
