# Maze (Shaastra CTF) -- DFS over a deterministic blind maze, with
# reconnect-and-replay after each trap death. Core of solver.py from the
# writeup, with logging and safety caps removed.
import socket, re

HOST, PORT = '34.100.195.217', 5002
DIRS = {'w': (0, -1), 's': (0, 1), 'a': (-1, 0), 'd': (1, 0)}
REV  = {'w': 's', 's': 'w', 'a': 'd', 'd': 'a'}
ORDER = ['w', 's', 'a', 'd']


class Win(Exception):
    pass


def read(s, t=4.0):
    s.settimeout(t); buf = b''
    while True:
        try:
            d = s.recv(4096)
        except socket.timeout:
            break
        if not d:
            buf += b'[CLOSED]'; break
        buf += d
        if buf.rstrip().endswith(b'Move>'):
            break
    return buf


def connect():
    s = socket.create_connection((HOST, PORT), 10); read(s); return s


def classify(buf):
    m = re.search(rb'Shaastra\{[^}]*\}', buf)
    if m:
        print(m.group(0).decode()); return 'WIN'
    if b'[CLOSED]' in buf:
        return 'DEATH'
    if b'Moved' in buf:
        return 'MOVE'
    if b'Blocked' in buf:
        return 'WALL'
    return 'DEATH'


def move(s, d):
    s.sendall((d + '\n').encode())
    c = classify(read(s))
    if c == 'WIN':
        raise Win
    return c


def goto(path):                      # reconnect and replay a known-safe path
    s = connect()
    for d in path:
        move(s, d)
    return s


def solve():
    s = connect()
    visited, lethal = {(0, 0)}, set()
    stack = [{'xy': (0, 0), 'path': [], 'rem': list(ORDER)}]
    while stack:
        fr = stack[-1]
        while fr['rem']:
            d = fr['rem'].pop(0)
            x, y = fr['xy']; tgt = (x + DIRS[d][0], y + DIRS[d][1])
            if tgt in visited or tgt in lethal:
                continue
            c = move(s, d)
            if c == 'MOVE':
                visited.add(tgt)
                stack.append({'xy': tgt, 'path': fr['path'] + [d],
                              'rem': [k for k in ORDER if k != REV[d]]})
                break
            if c == 'DEATH':
                lethal.add(tgt); s.close(); s = goto(fr['path'])
        else:                        # cell exhausted: step back to the parent
            done = stack.pop()
            if stack:
                move(s, REV[done['path'][-1]])


try:
    solve()
except Win:
    pass
