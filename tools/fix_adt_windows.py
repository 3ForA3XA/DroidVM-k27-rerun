#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
fix_adt_windows.py — 把 boot.img 里 kernel.macho.adt 的 virtio MMIO 窗口地址整体 +0x1000

背景:App 的 extra_options 加了 --virtio-mmio-block 后,crosvm 的 MMIO 窗口固定顺序是
  [block @0xa000000] [gpu @0xa001000] [snd @0xa002000] [media @0xa003000 + 0xa004000]
而 vmpkg 的 ADT 还是 4 窗口布局(gpu@0xa000000 / snd@0xa001000 / media@0xa002000+0xa003000)。
内核按 ADT 的 reg 找设备,所以要把它改成和新布局一致。

ADT reg 编码 = 实际地址 - 0x1000 (ARMIO_BASE),小端 u64,等宽原地改,不改文件长度。
只写 4 处各 8 字节,兼容安卓 FUSE 存储(不用 mmap)。

用法(Termux,root,VM 停止状态):
  python3 fix_adt_windows.py <boot.img 路径>            # 干跑,只打印不改
  python3 fix_adt_windows.py <boot.img 路径> --apply    # 实际写入(自动留备份 .fix_adt_backup.json)
  python3 fix_adt_windows.py <boot.img 路径> --restore <备份json>
"""
import argparse, json, os, struct, sys

# compatible 前缀: (期望旧地址集合, 数量, 标签)
TARGETS = {
    b'droidvm,virtio-gpu\x00':  ({0x9fff000},            1, 'gpu'),
    b'droidvm,virtio-snd\x00':  ({0xa000000},            1, 'snd'),
    b'droidvm,virtio-media\x00':({0xa001000, 0xa002000}, 2, 'media'),
}
SHIFT = 0x1000
NEW_EXPECT = {0x9fff000: 0xa000000, 0xa000000: 0xa001000, 0xa001000: 0xa002000, 0xa002000: 0xa003000}
CHUNK = 64 * 1024 * 1024

def rd(f, off, n):
    f.seek(off)
    d = f.read(n)
    if len(d) < n:
        d = d + b'\x00' * (n - len(d))
    return d

def find_all(f, needle):
    """分块扫描,返回 needle 的全部绝对偏移"""
    size = os.path.getsize(f.name)
    offs, pos, ov = [], 0, max(len(needle), 64)
    while pos < size:
        f.seek(pos)
        data = f.read(min(CHUNK + ov, size - pos))
        i = 0
        while True:
            j = data.find(needle, i)
            if j < 0: break
            offs.append(pos + j); i = j + 1
        pos += CHUNK
    return offs

def prop_at(f, off):
    name, ln = struct.unpack('<32sI', rd(f, off, 36))
    val = rd(f, off + 36, ln)
    return name.split(b'\x00')[0], val, off + 36 + ((ln + 3) & ~3)

def find_reg_offset(f, coff):
    """compatible 值所在节点里向后找 reg 属性(最多 3 个属性),返回 reg 值的绝对偏移"""
    name, val, _ = prop_at(f, coff - 36)
    if name != b'compatible':
        return None
    off = coff + ((len(val) + 3) & ~3)
    for _ in range(3):
        pname, pval, noff = prop_at(f, off)
        if pname == b'reg' and len(pval) == 16:
            return off + 36
        off = noff
    return None

def parse_tree(f, start, limit):
    """从 start 解析一棵 ADT 节点树,返回 (end, 所有compatible值列表) 或 None"""
    try:
        nprops, nchld = struct.unpack('<II', rd(f, start, 8))
        if not (1 <= nprops <= 64 and 0 <= nchld <= 64):
            return None
        off = start + 8
        comps = []
        for i in range(nprops):
            name, val, off = prop_at(f, off)
            if len(val) > 1 << 20:
                return None
            if i == 0 and name != b'name':
                return None
            if name == b'compatible':
                comps.append(val)
        for _ in range(nchld):
            r = parse_tree(f, off, limit)
            if r is None:
                return None
            off, sub = r
            comps += sub
        if off > limit:
            return None
        return off, comps
    except Exception:
        return None

def adt_bounds(f, anchor, need_tags):
    """从 anchor(compatible命中点)向前找最外层的 ADT 树根,返回 (树起始, 树结束) 或 None"""
    lo = max(0, anchor - 0x40000)
    best = None
    for r in range(anchor, lo, -1):
        # 快速预筛:节点头第一个属性必须是 'name'
        if rd(f, r + 8, 4) != b'name':
            continue
        res = parse_tree(f, r, anchor + 0x40000)
        if res and res[0] > anchor:
            best = (r, res[0], res[1])  # 持续向下找,保留最外层(最小 r)
    if not best:
        return None
    r, end, comps = best
    # 校验这棵树确实包含全部目标 compatible
    for tag in need_tags:
        if not any(c.startswith(tag) for c in comps):
            return None
    return r, end

def parse_props(f, start, path='', out=None):
    """完整解析树,把每个属性的 (路径,属性名,值起始,值长) 记入 out"""
    if out is None:
        out = []
    nprops, nchld = struct.unpack('<II', rd(f, start, 8))
    off = start + 8
    nm = None
    entries = []
    for _ in range(nprops):
        name, val, off = prop_at(f, off)
        if nm is None:
            nm = val.rstrip(b'\x00').decode(errors='replace')
        vstart = off - ((len(val) + 3) & ~3)
        entries.append((path + '/' + nm, name.decode(errors='replace'), vstart, len(val)))
    out.extend(entries)
    for _ in range(nchld):
        # 子节点:子节点的 name 在它自己的第一个属性里,先探一个头
        cname_guess = '?'
        head = rd(f, off, 8)
        try:
            cn = struct.unpack('<II', head)
            poff = off + 8
            for _ in range(min(cn[0], 64)):
                pn, pv, poff2 = prop_at(f, poff)
                if pn == b'name':
                    cname_guess = pv.rstrip(b'\x00').decode(errors='replace')
                    break
                poff = poff2
        except Exception:
            pass
        parse_props(f, off, path + '/' + cname_guess, out)
        # 继续推进到子节点结束:重新解析该子树以获得结束偏移
        end = parse_tree_end(f, off)
        off = end
    return out

def parse_tree_end(f, start):
    nprops, nchld = struct.unpack('<II', rd(f, start, 8))
    off = start + 8
    for _ in range(nprops):
        _, _, off = prop_at(f, off)
    for _ in range(nchld):
        off = parse_tree_end(f, off)
    return off

def locate(f, tstart, hits):
    """在树内查找每个 hit 所在的 节点/属性"""
    out = []
    props = parse_props(f, tstart)
    for o in hits:
        found = None
        for ppath, pname, vstart, vlen in props:
            if vstart <= o < vstart + vlen:
                found = (ppath, pname, vstart, vlen)
                break
        if found:
            ppath, pname, vstart, vlen = found
            print('   0x%x 位于节点 %s 的属性 %r (值 0x%x 起,长 %d)' % (o, ppath, pname, vstart, vlen))
            ctx = rd(f, max(0, o - 24), 64)
            print('   上下文: ' + ctx.hex(' '))
            out.append((o, ppath, pname))
        else:
            print('   0x%x 不在任何属性值范围内' % o)
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('image')
    ap.add_argument('--apply', action='store_true')
    ap.add_argument('--restore', metavar='BACKUP_JSON')
    ap.add_argument('--skip', action='append', type=lambda v: int(v, 0), default=[],
                    metavar='OFFSET', help='豁免某处人工确认过的引用(可多次)')
    args = ap.parse_args()

    with open(args.image, 'r+b') as f:
        if args.restore:
            backup = json.load(open(args.restore))
            for ent in backup['patches']:
                f.seek(ent['offset'])
                f.write(struct.pack('<Q', ent['old']))
                f.flush()
                print('restored @0x%x -> %#x' % (ent['offset'], ent['old']))
            print('恢复完成,共', len(backup['patches']), '处')
            return

        # 1. 定位 compatible 值
        hits = {}
        for tag, (olds, count, label) in TARGETS.items():
            offs = find_all(f, tag)
            hits[tag] = offs
            print('[%s] compatible 命中 %d 处 (期望 %d)' % (label, len(offs), count))
        if any(len(hits[t]) != TARGETS[t][1] for t in TARGETS):
            print('!! compatible 命中数与期望不符,中止(未做任何修改)')
            sys.exit(1)

        # 2. 每处 compatible 找它节点的 reg,校验旧值
        patches, errors = [], []
        for tag, (olds, count, label) in TARGETS.items():
            for coff in hits[tag]:
                roff = find_reg_offset(f, coff)
                if roff is None:
                    errors.append('[%s] compatible@0x%x 后 3 个属性内找不到 reg' % (label, coff)); continue
                addr, sz = struct.unpack('<QQ', rd(f, roff, 16))
                if sz != 0x200:
                    errors.append('[%s] reg@0x%x size=%#x != 0x200' % (label, roff, sz)); continue
                if addr not in olds:
                    errors.append('[%s] reg@0x%x addr=%#x 不在期望旧值 %s 中' % (label, roff, addr, sorted(hex(o) for o in olds))); continue
                patches.append({'offset': roff, 'old': addr, 'new': addr + SHIFT, 'label': label})
                print('[%s] @0x%x  %#x -> %#x' % (label, roff, addr, addr + SHIFT))

        if errors or len(patches) != 4:
            for e in errors: print('!!', e)
            print('!! 校验未通过,中止(未做任何修改)。把上面的输出发给助手。')
            sys.exit(1)

        # 3. 解析 ADT 树边界,只在树内部扫旧地址 u64,防止漏改别的引用
        #    (boot.img 里还有内核等大二进制,8 字节模式会随机撞车,全文件扫全是误报)
        bounds = adt_bounds(f, min(min(hits[t]) for t in TARGETS), tuple(TARGETS))
        if not bounds:
            print('!! 无法定位 ADT 树边界,中止(未做任何修改)。')
            sys.exit(1)
        tstart, tend = bounds
        print('ADT 树范围: 0x%x ~ 0x%x (%d bytes)' % (tstart, tend, tend - tstart))
        for old in NEW_EXPECT:
            raw = [o for o in find_all(f, struct.pack('<Q', old))
                   if tstart <= o < tend
                   and o not in {p['offset'] for p in patches if p['old'] == old}
                   and o not in args.skip]
            if raw:
                print('!! 警告: 旧地址 %#x 在 ADT 内的 reg 之外还有 %d 处出现:' % (old, len(raw)))
                locate(f, tstart, raw)
                print('!! 若上面显示它只是普通数据块里的内容(非 reg),可加 --skip 0x%x 放行;' % raw[0])
                print('!! 若它本身也是窗口地址引用,需要人工判断。中止(未做任何修改)。')
                sys.exit(1)

        if not args.apply:
            print('\n== 干跑通过:4 处 reg 全部匹配,无多余引用。加 --apply 实际写入 ==')
            return

        for p in patches:
            f.seek(p['offset'])
            f.write(struct.pack('<Q', p['new']))
            f.flush()
            print('patched @0x%x: %#x -> %#x [%s]' % (p['offset'], p['old'], p['new'], p['label']))

    bak = args.image + '.fix_adt_backup.json'
    json.dump({'image': args.image, 'patches': patches}, open(bak, 'w'), indent=1)
    print('\n写入完成,备份(回滚用):', bak)
    print('回滚命令: python3 fix_adt_windows.py', args.image, '--restore', bak)

if __name__ == '__main__':
    main()
