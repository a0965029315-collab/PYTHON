"""點餐管理系統 - Python (Flask) + PostgreSQL 版"""
import os, json, time, hmac, hashlib, base64, secrets, re
from contextlib import contextmanager
from functools import wraps

import bcrypt
import psycopg2
from psycopg2.extras import RealDictCursor
from flask import Flask, request, jsonify, g, send_from_directory
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

app = Flask(__name__, static_folder='public', static_url_path='')
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)

SECRET = (os.environ.get('SECRET') or secrets.token_hex(32)).encode()
DB_URL = os.environ.get('DATABASE_URL')
PERM = {'店長': ['kds', 'orders', 'menu', 'report', 'accounts'],
        '櫃台': ['orders', 'menu', 'report'],
        '廚房': ['kds']}
PAY = ['現金', '信用卡', 'LINE Pay', '街口支付']


class ApiError(Exception):
    def __init__(self, status, msg):
        self.status, self.msg = status, msg


@app.errorhandler(ApiError)
def on_api_error(e):
    return jsonify(error=e.msg), e.status


@app.errorhandler(Exception)
def on_error(e):
    if isinstance(e, HTTPException):
        return e
    app.logger.exception(e)
    return jsonify(error='伺服器發生錯誤，請稍後再試'), 500


# ---------- 資料庫 ----------
@contextmanager
def db():
    """每次開一個連線；with 區塊正常結束就 commit，發生例外就 rollback。"""
    conn = psycopg2.connect(DB_URL)
    try:
        with conn:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                yield cur
    finally:
        conn.close()


def init_db():
    with db() as cur:
        cur.execute("""
        create table if not exists py_menu(
            id serial primary key, cat text not null, name text not null,
            price int not null, descr text default '', stock int not null default 0,
            off boolean not null default false);
        create table if not exists py_orders(
            id serial primary key, uid text not null, who text, tbl text default '',
            items jsonb not null, total int not null, pay text not null,
            st int not null default 0, t bigint not null);
        create table if not exists py_members(phone text primary key, name text not null);
        create table if not exists py_admins(u text primary key, pw text not null, role text not null);
        """)
        cur.execute('select 1 from py_menu limit 1')
        if not cur.fetchone():
            seed = [('主餐', '紅燒牛肉麵', 180, '慢燉牛腱與手工麵條，湯頭濃郁。', 30),
                    ('主餐', '滷肉飯', 60, '古早味滷肉，淋上特製滷汁。', 50),
                    ('主餐', '椒麻雞腿飯', 150, '酥脆雞腿排，微麻帶辣。', 20),
                    ('小菜', '涼拌小黃瓜', 45, '蒜香脆口，開胃小菜。', 40),
                    ('小菜', '炸豆腐', 55, '外酥內嫩，附特調醬料。', 25),
                    ('飲品', '冬瓜檸檬', 40, '清爽解膩，可調整冰量。', 60),
                    ('飲品', '珍珠奶茶', 55, '台灣茶搭配 Q 彈珍珠。', 60)]
            cur.executemany('insert into py_menu(cat,name,price,descr,stock) values(%s,%s,%s,%s,%s)', seed)
        cur.execute('select 1 from py_admins limit 1')
        if not cur.fetchone():
            pw = os.environ.get('ADMIN_PASSWORD') or 'admin123'
            if not os.environ.get('ADMIN_PASSWORD'):
                print('未設定 ADMIN_PASSWORD，店長密碼暫為 admin123，請盡快設定環境變數。')
            cur.execute('insert into py_admins(u,pw,role) values(%s,%s,%s)',
                        ('admin', bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode(), '店長'))


# ---------- 登入憑證 ----------
def b64(b): return base64.urlsafe_b64encode(b).rstrip(b'=').decode()
def unb64(s): return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))
def mac(p): return b64(hmac.new(SECRET, p.encode(), hashlib.sha256).digest())


def sign(u):
    p = b64(json.dumps({**u, 'exp': int(time.time()) + 12 * 3600}).encode())
    return p + '.' + mac(p)


def verify(t):
    try:
        p, s = t.split('.')
        if not hmac.compare_digest(s, mac(p)):
            return None
        u = json.loads(unb64(p))
        return u if u['exp'] > time.time() else None
    except Exception:
        return None


def can(u, p):
    return bool(u) and u['type'] == 'admin' and p in PERM[u['role']]


def auth(required=True, perm=None):
    def deco(f):
        @wraps(f)
        def wrapper(*a, **k):
            t = request.headers.get('Authorization', '').replace('Bearer ', '')
            u = verify(t) if t else None
            if t and not u:
                raise ApiError(401, '登入已過期，請重新登入')
            if u and u['type'] == 'admin':
                with db() as cur:
                    cur.execute('select role from py_admins where u=%s', (u['name'],))
                    r = cur.fetchone()
                if not r:
                    raise ApiError(401, '帳號已停用')
                u['role'] = r['role']
            if required and not u:
                raise ApiError(401, '請先登入')
            if perm and not can(u, perm):
                raise ApiError(403, '沒有權限')
            g.u = u
            return f(*a, **k)
        return wrapper
    return deco


# ---------- 工具 ----------
def fmt(r):
    return {'no': str(r['id']).zfill(4), 'uid': r['uid'], 'who': r['who'], 'table': r['tbl'],
            'items': r['items'], 'total': r['total'], 'pay': r['pay'], 'st': r['st'],
            't': int(r['t'])}


def to_int(v, msg='資料格式錯誤'):
    try:
        return round(float(v))
    except (TypeError, ValueError):
        raise ApiError(400, msg)


def menu_body(b):
    v = {'name': str(b.get('name') or '').strip()[:60], 'cat': str(b.get('cat') or '').strip()[:30],
         'desc': str(b.get('desc') or '').strip()[:200],
         'price': to_int(b.get('price'), '餐點資料不完整'), 'stock': to_int(b.get('stock'), '餐點資料不完整')}
    if not v['name'] or not v['cat'] or v['price'] < 0 or v['stock'] < 0:
        raise ApiError(400, '餐點資料不完整')
    return v


# ---------- 登入 ----------
tries = {}


@app.post('/api/login')
def login():
    b = request.get_json(silent=True) or {}
    typ, name = b.get('type'), str(b.get('a') or '').strip()[:30]
    if not name:
        raise ApiError(400, '請填寫必要欄位')
    if typ == 'member':
        phone = str(b.get('b') or '')
        if not re.fullmatch(r'09\d{8}', phone):
            raise ApiError(400, '請輸入 09 開頭的 10 碼手機號碼')
        with db() as cur:
            cur.execute('insert into py_members(phone,name) values(%s,%s) on conflict do nothing', (phone, name))
            cur.execute('select name from py_members where phone=%s', (phone,))
            u = {'type': 'member', 'name': cur.fetchone()['name'], 'id': phone}
    elif typ == 'guest':
        u = {'type': 'guest', 'name': name, 'id': 'g:' + name}
    elif typ == 'admin':
        ip, now = request.remote_addr, time.time()
        t = [x for x in tries.get(ip, []) if now - x < 900]
        if len(t) >= 10:
            raise ApiError(429, '嘗試次數過多，請 15 分鐘後再試')
        with db() as cur:
            cur.execute('select * from py_admins where u=%s', (name,))
            r = cur.fetchone()
        ok = r and bcrypt.checkpw(str(b.get('b') or '').encode(), r['pw'].encode())
        if not ok:
            t.append(now)
            tries[ip] = t
            raise ApiError(401, '帳號或密碼錯誤')
        u = {'type': 'admin', 'name': r['u'], 'role': r['role'], 'id': 'a:' + r['u']}
    else:
        raise ApiError(400, '登入類型無效')
    return jsonify(token=sign(u), user=u)


# ---------- 狀態（每台裝置定時讀取） ----------
@app.get('/api/state')
@auth(required=False)
def state():
    u = g.u
    with db() as cur:
        cur.execute('select id,cat,name,price,descr as "desc",stock,off from py_menu order by id')
        menu = cur.fetchall()
        orders, members, admins = [], [], []
        if u:
            if can(u, 'orders') or can(u, 'kds') or can(u, 'report'):
                cur.execute('select * from py_orders order by id desc limit 5000')
            else:
                cur.execute('select * from py_orders where uid=%s order by id desc limit 200', (u['id'],))
            orders = [fmt(r) for r in reversed(cur.fetchall())]
        if can(u, 'accounts'):
            cur.execute('select name,phone from py_members order by name'); members = cur.fetchall()
            cur.execute('select u,role from py_admins order by u'); admins = cur.fetchall()
    return jsonify(menu=menu, orders=orders, members=members, admins=admins)


# ---------- 訂單 ----------
@app.post('/api/orders')
@auth()
def create_order():
    b = request.get_json(silent=True) or {}
    lst = b.get('items') if isinstance(b.get('items'), list) else []
    lst = lst[:50]
    if not lst:
        raise ApiError(400, '購物車是空的')
    if b.get('pay') not in PAY:
        raise ApiError(400, '付款方式無效')
    items = []
    with db() as cur:
        for it in lst:
            q, i = to_int(it.get('qty'), '數量或餐點無效'), to_int(it.get('id'), '數量或餐點無效')
            if not 1 <= q <= 99:
                raise ApiError(400, '數量或餐點無效')
            # 一個 SQL 同時檢查並扣庫存，避免兩人搶最後一份
            cur.execute('update py_menu set stock=stock-%s where id=%s and not off and stock>=%s '
                        'returning id,name,price', (q, i, q))
            r = cur.fetchone()
            if not r:
                raise ApiError(409, '有餐點已售完或庫存不足，請重新確認購物車')
            items.append({'id': r['id'], 'name': r['name'], 'price': r['price'], 'qty': q,
                          'note': str(it.get('note') or '')[:100]})
        total = sum(x['price'] * x['qty'] for x in items)
        cur.execute('insert into py_orders(uid,who,tbl,items,total,pay,t) values(%s,%s,%s,%s,%s,%s,%s) returning *',
                    (g.u['id'], g.u['name'], str(b.get('table') or '')[:20], json.dumps(items), total,
                     b['pay'], int(time.time() * 1000)))
        return jsonify(fmt(cur.fetchone()))


def order_id(s):
    if not str(s).isdigit():
        raise ApiError(404, '找不到訂單')
    return int(s)


@app.post('/api/orders/<no>/cancel')
@auth()
def cancel_order(no):
    oid, adm = order_id(no), g.u['type'] == 'admin'
    if adm and not can(g.u, 'orders'):
        raise ApiError(403, '沒有權限')
    with db() as cur:
        cur.execute('select * from py_orders where id=%s for update', (oid,))
        o = cur.fetchone()
        if not o or (not adm and o['uid'] != g.u['id']):
            raise ApiError(404, '找不到訂單')
        if (o['st'] >= 2) if adm else (o['st'] != 0):
            raise ApiError(409, '此訂單目前無法取消')
        for i in o['items']:
            cur.execute('update py_menu set stock=stock+%s where id=%s', (i['qty'], i['id']))
        cur.execute('update py_orders set st=3 where id=%s', (oid,))
    return jsonify(ok=True)


@app.post('/api/orders/<no>/advance')
@auth()
def advance_order(no):
    if not (can(g.u, 'orders') or can(g.u, 'kds')):
        raise ApiError(403, '沒有權限')
    with db() as cur:
        cur.execute('update py_orders set st=st+1 where id=%s and st<2 returning id', (order_id(no),))
        if not cur.fetchone():
            raise ApiError(409, '此訂單狀態已變更')
    return jsonify(ok=True)


# ---------- 菜單 ----------
@app.post('/api/menu')
@auth(perm='menu')
def menu_add():
    v = menu_body(request.get_json(silent=True) or {})
    with db() as cur:
        cur.execute('insert into py_menu(cat,name,price,descr,stock) values(%s,%s,%s,%s,%s)',
                    (v['cat'], v['name'], v['price'], v['desc'], v['stock']))
    return jsonify(ok=True)


@app.put('/api/menu/<int:mid>')
@auth(perm='menu')
def menu_edit(mid):
    v = menu_body(request.get_json(silent=True) or {})
    with db() as cur:
        cur.execute('update py_menu set cat=%s,name=%s,price=%s,descr=%s,stock=%s where id=%s',
                    (v['cat'], v['name'], v['price'], v['desc'], v['stock'], mid))
    return jsonify(ok=True)


@app.post('/api/menu/<int:mid>/toggle')
@auth(perm='menu')
def menu_toggle(mid):
    with db() as cur:
        cur.execute('update py_menu set off=not off where id=%s', (mid,))
    return jsonify(ok=True)


@app.delete('/api/menu/<int:mid>')
@auth(perm='menu')
def menu_delete(mid):
    with db() as cur:
        cur.execute('delete from py_menu where id=%s', (mid,))
    return jsonify(ok=True)


# ---------- 管理者帳號 ----------
@app.post('/api/admins')
@auth(perm='accounts')
def admin_add():
    b = request.get_json(silent=True) or {}
    name, pw, role = str(b.get('u') or '').strip()[:30], str(b.get('p') or ''), b.get('role')
    if not name or len(pw) < 6:
        raise ApiError(400, '帳號必填，密碼至少 6 碼')
    if role not in PERM:
        raise ApiError(400, '角色無效')
    with db() as cur:
        cur.execute('insert into py_admins(u,pw,role) values(%s,%s,%s) on conflict do nothing returning u',
                    (name, bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode(), role))
        if not cur.fetchone():
            raise ApiError(409, '帳號已存在')
    return jsonify(ok=True)


@app.delete('/api/admins/<u>')
@auth(perm='accounts')
def admin_delete(u):
    if u == 'admin':
        raise ApiError(400, '無法刪除主要店長帳號')
    with db() as cur:
        cur.execute('delete from py_admins where u=%s', (u,))
    return jsonify(ok=True)


@app.get('/')
def index():
    return send_from_directory('public', 'index.html')


if DB_URL:
    init_db()

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)), debug=False)
